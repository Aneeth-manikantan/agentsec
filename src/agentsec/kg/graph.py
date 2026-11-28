"""The unified knowledge graph and GraphRAG retrieval.

Build time (`build_graph`): every source table becomes nodes and typed edges in two tables, `node` and
`edge`, inside knowledge.duckdb. Node IDs are `kind:key`, for example `technique:T1530`, `cve:CVE-2020-14343`,
`pci:7.2.1`, `checkov:CKV_AWS_18`, `aws:aws_s3`.

Run time (`GraphIndex`): the graph is loaded into memory, the customer's own setup (Terraform resources,
their references, failing checks, dependency CVEs) is added as `res:` nodes, and agents retrieve by
walking the graph (`neighbourhood`, `paths`) or by keyword search over node text (`search`, BM25).
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict, deque
from pathlib import Path

import yaml

from agentsec.paths import MAPPINGS

# Requirements and controls are endpoints: a path must not continue through a requirement to unrelated
# checks that happen to map to the same requirement.
TERMINAL_KINDS = {"pci", "dora", "nist", "cri"}
KINDS = ["technique", "cve", "cwe", "capec", "aws", "nist", "cri", "pci", "dora", "prowler", "sh", "checkov", "res"]


def _req_level(rid: str) -> str:
    parts = rid.split(".")
    return ".".join(parts[:3]) if len(parts) > 3 else rid


def build_graph(con, mappings: Path = MAPPINGS) -> dict:
    """Create `node(id, kind, label, text)` and `edge(src, rel, dst, source)` from the loaded tables and
    the mapping files. Returns counts."""
    from agentsec.kg.ids import norm_control

    nodes: dict[str, tuple[str, str, str]] = {}
    edges: set[tuple[str, str, str, str]] = set()

    def node(nid: str, kind: str, label: str = "", text: str = "") -> str:
        old = nodes.get(nid)
        if old is None or (not old[1] and label) or (not old[2] and text):
            nodes[nid] = (kind, label or (old[1] if old else ""), text or (old[2] if old else ""))
        return nid

    def edge(a: str, rel: str, b: str, source: str) -> None:
        if a != b:
            edges.add((a, rel, b, source))

    q = con.execute
    techniques = q("select id, name, status, replaced_by, description from technique").fetchall()
    for tid, name, status, repl, desc in techniques:
        node(f"technique:{tid}", "technique", f"{tid} {name}", desc or "")
        if "." in tid:
            edge(f"technique:{tid}", "subtechnique_of", node(f"technique:{tid.split('.')[0]}", "technique"), "attack")
        if status == "revoked" and repl:
            edge(f"technique:{tid}", "replaced_by", node(f"technique:{repl}", "technique"), "attack")

    for src, cap, cap_desc, mtype, tech, score in q("""select source, capability_id, capability_description,
            mapping_type, technique_id, score_category from technique_mapping""").fetchall():
        t = node(f"technique:{tech}", "technique")
        if src == "aws":
            edge(node(f"aws:{cap}", "aws", cap_desc or cap), f"{score or 'protects'}s_against", t, "mappings_explorer")
        elif src == "kev":
            edge(node(f"cve:{cap}", "cve", cap), "exploited_via" if mtype == "exploitation_technique" else "leads_to",
                 t, "mappings_explorer")
        elif src == "cri_profile":
            edge(node(f"cri:{cap}", "cri", f"CRI {cap} {cap_desc or ''}".strip()), "mitigates", t, "mappings_explorer")
        elif src == "nist_800_53":
            c = norm_control(cap)
            edge(node(f"nist:{c}", "nist", f"NIST 800-53 {c}"), "mitigates", t, "mappings_explorer")

    kev_rows = q("select cve, vendor, product, name, cwes, description from kev").fetchall()
    for cve, vendor, product, name, cwes, desc in kev_rows:
        c = node(f"cve:{cve}", "cve", f"{cve} {name or ''}".strip(), f"{vendor} {product}: {desc or ''} (KEV: exploited)")
        for w in (cwes or "").split(","):
            if w:
                edge(c, "has_weakness", node(f"cwe:{w}", "cwe"), "kev")

    for table, kind in (("skg_cwe", "cwe"), ("skg_capec", "capec")):
        info: dict[str, dict[str, str]] = defaultdict(dict)
        for subj, pred, obj in q(f"""select subject, predicate, object from {table}
                where predicate in ('name', 'description')""").fetchall():
            info[subj][pred] = obj
        for subj, d in info.items():
            node(f"{kind}:{subj}", kind, f"{subj} {d.get('name', '')}".strip(), d.get("description", "")[:600])
    for subj, obj in q("select subject, object from skg_cwe where predicate = 'child-of'").fetchall():
        edge(node(f"cwe:{subj}", "cwe"), "child_of", node(f"cwe:{obj}", "cwe"), "cwe")
    for subj, obj in q("select subject, object from skg_capec where predicate = 'related-weakness'").fetchall():
        edge(node(f"capec:{subj}", "capec"), "exploits_weakness", node(f"cwe:{obj}", "cwe"), "capec")
    for subj, obj in q("select subject, object from skg_capec where predicate = 'maps-to-technique'").fetchall():
        edge(node(f"capec:{subj}", "capec"), "maps_to", node(f"technique:{obj}", "technique"), "capec")

    for fw, rid, section, check in q("""select framework, requirement_id, section, check_id
            from prowler_requirement""").fetchall():
        p = node(f"prowler:{check}", "prowler", check)
        if fw == "PCI":
            r = _req_level(rid)
            edge(p, "maps_to", node(f"pci:{r}", "pci", f"PCI DSS {r}", (section or "").split(":", 1)[-1].strip()),
                 "prowler")
        else:
            edge(p, "maps_to", node(f"dora:{rid}", "dora", rid, section or ""), "prowler")
    for ctrl, title in q("select control_id, title from securityhub_control").fetchall():
        node(f"sh:{ctrl}", "sh", f"AWS Security Hub {ctrl}", title)
    for ctrl, fw, rid in q("select control_id, framework, requirement_id from securityhub_requirement").fetchall():
        if fw == "PCI":
            edge(node(f"sh:{ctrl}", "sh"), "maps_to", node(f"pci:{_req_level(rid)}", "pci", f"PCI DSS {_req_level(rid)}"),
                 "aws_securityhub")
        else:
            edge(node(f"sh:{ctrl}", "sh"), "maps_to", node(f"cri:{rid}", "cri", f"CRI {rid}"), "aws_securityhub")

    # Our own mapping files: crosswalk, gap mappings, resource types.
    cw = yaml.safe_load((mappings / "checkov_to_prowler.yaml").read_text()).get("crosswalk", {})
    for cid, e in cw.items():
        ck = node(f"checkov:{cid}", "checkov", cid, e.get("why", ""))
        if e.get("rel", "none") != "none":
            for pc in e.get("prowler") or []:
                edge(ck, f"{e['rel']}_to", node(f"prowler:{pc}", "prowler", pc), "crosswalk")
        if e.get("sh_rel", "none") != "none":
            for sc in e.get("sh") or []:
                edge(ck, f"{e['sh_rel']}_to", node(f"sh:{sc}", "sh"), "crosswalk")
    gap_path = mappings / "gap_mapping.yaml"
    if gap_path.exists():
        for cid, e in ((yaml.safe_load(gap_path.read_text()) or {}).get("gaps") or {}).items():
            ck = node(f"checkov:{cid}", "checkov", f"{cid} {e.get('name', '')}".strip())
            for link in e.get("links", []):
                if link.get("status") == "rejected":
                    continue
                kind = "pci" if link["framework"] == "PCI" else "dora"
                label = f"PCI DSS {link['requirement']}" if kind == "pci" else link["requirement"]
                edge(ck, "maps_to" if link.get("status") == "accepted" else "maps_to_draft",
                     node(f"{kind}:{link['requirement']}", kind, label), "gap_mapping")
    rt = yaml.safe_load((mappings / "resource_types.yaml").read_text())["types"]
    for _tf_type, e in rt.items():
        svc = node(f"aws:{e['service']}", "aws", e["service"])
        for t in e.get("techniques", []):
            edge(svc, "targeted_by", node(f"technique:{t}", "technique"), "resource_types")

    for nid, (kind, label, text) in list(nodes.items()):
        if not label:
            key = nid.split(":", 1)[1]
            nodes[nid] = (kind, f"PCI DSS {key}" if kind == "pci" else key, text)

    con.execute("drop table if exists node")
    con.execute("drop table if exists edge")
    con.execute("create table node(id varchar primary key, kind varchar, label varchar, text varchar)")
    con.execute("create table edge(src varchar, rel varchar, dst varchar, source varchar)")
    con.executemany("insert into node values (?,?,?,?)", [(k, *v) for k, v in nodes.items()])
    con.executemany("insert into edge values (?,?,?,?)", sorted(edges))
    return {"nodes": len(nodes), "edges": len(edges),
            **{f"nodes_{k}": n for k, n in Counter(v[0] for v in nodes.values()).items()}}


_TOKEN = re.compile(r"[a-z0-9][a-z0-9._-]+")


def _tokens(text: str) -> list[str]:
    return [t.strip(".-_") for t in _TOKEN.findall(text.lower()) if len(t) > 2]


class GraphIndex:
    """In-memory graph for retrieval, optionally extended with one repository's own setup."""

    def __init__(self, con):
        self.nodes: dict[str, dict] = {nid: {"kind": k, "label": lab, "text": txt}
                                       for nid, k, lab, txt in con.execute("select * from node").fetchall()}
        self.out: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
        self.inn: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
        for a, rel, b, src in con.execute("select * from edge").fetchall():
            self._edge(a, rel, b, src)
        self._bm25: dict | None = None

    def _edge(self, a: str, rel: str, b: str, source: str) -> None:
        self.out[a].append((rel, b, source))
        self.inn[b].append((rel, a, source))

    # ---------- the customer's setup ----------
    def add_environment(self, inventory, refs: dict[str, set[str]], findings=(), deps=(),
                        resource_types: Path = MAPPINGS / "resource_types.yaml") -> int:
        """Add Terraform resources as `res:` nodes linked to services, failing checks and dependency CVEs."""
        rt = yaml.safe_load(Path(resource_types).read_text())["types"]
        for r in inventory:
            nid = f"res:{r.checkov_address}"
            self.nodes[nid] = {"kind": "res", "label": r.checkov_address, "text": f"{r.type} in {r.file}"}
            if r.type in rt:
                self._edge(nid, "is_a", f"aws:{rt[r.type]['service']}", "resource_types")
                for t in rt[r.type].get("techniques", []):
                    self._edge(nid, "typically_targeted_by", f"technique:{t}", "resource_types")
        for a, targets in refs.items():
            for b in targets:
                self._edge(f"res:{a}", "references", f"res:{b}", "terraform")
        for f in findings:
            self._edge(f"res:{f.resource}", "fails", f"checkov:{f.check_id}", "checkov")
            self.nodes.setdefault(f"checkov:{f.check_id}", {"kind": "checkov", "label": f.check_id,
                                                            "text": f.check_name})
        for d in deps:
            if d.get("reachability") == "not_imported":
                continue
            for cve in d.get("cves") or [d["advisory"]]:
                cid = f"cve:{cve}"
                self.nodes.setdefault(cid, {"kind": "cve", "label": cve, "text": d.get("summary", "")})
                self._edge(f"res:{d['resource']}", "runs_vulnerable_code", cid, "dependency_scan")
        self._bm25 = None
        return len(inventory)

    # ---------- graph walking ----------
    def edges_of(self, nid: str) -> list[tuple[str, str, str, str]]:
        """(direction, rel, other, source); direction '→' outgoing, '←' incoming."""
        return [("→", rel, b, s) for rel, b, s in self.out.get(nid, [])] + \
               [("←", rel, a, s) for rel, a, s in self.inn.get(nid, [])]

    def resolve(self, ref: str) -> str:
        """Accept a node ID or a bare identifier (T1530, CVE-2021-44228, CKV_AWS_18, CWE-79, CAPEC-1, PCI 7.2.1,
        a Terraform address). Raises KeyError with a hint when nothing matches."""
        ref = (ref or "").strip()
        if ref in self.nodes:
            return ref
        guesses = []
        up = ref.upper()
        if re.fullmatch(r"T\d{4}(\.\d{3})?", up):
            guesses.append(f"technique:{up}")
        if up.startswith(("CVE-", "GHSA-")):
            guesses.append(f"cve:{up}")
        if up.startswith("CWE-"):
            guesses.append(f"cwe:{up}")
        if up.startswith("CAPEC-"):
            guesses.append(f"capec:{up}")
        if up.startswith(("CKV_", "CKV2_")):
            guesses.append(f"checkov:{up}")
        if up.startswith("DORA-"):
            guesses.append(f"dora:{ref}")
        bare = re.sub(r"^(pci( dss)?|req(uirement)?)\s*", "", ref, flags=re.I)
        if re.fullmatch(r"(\d+|A\d)(\.\d+)*", bare):
            guesses.append(f"pci:{bare}")
        guesses += [f"res:{ref.removeprefix('data.')}", f"aws:{ref}", f"prowler:{ref}", f"sh:{ref}"]
        for gid in guesses:
            if gid in self.nodes:
                return gid
        hint = self.search(ref, limit=3) if ref else []
        raise KeyError(f"No node '{ref}'. IDs look like technique:T1530, cve:CVE-2021-44228, pci:7.2.1, "
                       f"checkov:CKV_AWS_18, res:aws_s3_bucket.data"
                       + (f". Closest matches: {', '.join(h['node'] for h in hint)}" if hint else ""))

    def label(self, nid: str) -> str:
        return self.nodes.get(nid, {}).get("label") or nid

    def neighbourhood(self, nid: str, kinds: list[str] | None = None, limit: int = 40) -> list[dict]:
        out = []
        for direction, rel, other, src in self.edges_of(nid):
            if kinds and self.nodes.get(other, {}).get("kind", other.split(":")[0]) not in kinds:
                continue
            out.append({"direction": direction, "relation": rel, "node": other, "label": self.label(other),
                        "source": src})
        return out[:limit]

    def paths(self, start: str, target_kind: str, max_hops: int = 5, limit: int = 8,
              avoid: tuple[str, ...] = ("replaced_by",)) -> list[list[str]]:
        """Shortest paths (breadth-first, both directions) from `start` to nodes of `target_kind`."""
        found: list[list[str]] = []
        seen = {start}
        queue = deque([(start, [start])])
        while queue and len(found) < limit:
            cur, path = queue.popleft()
            if len(path) > max_hops + 1:
                break
            for _direction, rel, other, _src in self.edges_of(cur):
                if other in seen or rel in avoid:
                    continue
                seen.add(other)
                np = [*path, f"{rel}", other]
                if other.startswith(f"{target_kind}:"):
                    found.append(np)
                    if len(found) >= limit:
                        break
                elif other.split(":", 1)[0] not in TERMINAL_KINDS:
                    queue.append((other, np))
        return found

    def render_path(self, path: list[str]) -> str:
        return " ".join(f"[{self.label(x)}]" if i % 2 == 0 else f"-{x}-" for i, x in enumerate(path))

    # ---------- text search (BM25) ----------
    def _index(self) -> dict:
        retired = {a for a, out in self.out.items() if any(rel == "replaced_by" for rel, _, _ in out)}
        docs = {nid: _tokens(f"{n['label']} {n.get('text') or ''}") for nid, n in self.nodes.items()
                if (n.get("text") or n.get("label")) and nid not in retired}
        df: Counter = Counter()
        for toks in docs.values():
            df.update(set(toks))
        avg = sum(len(t) for t in docs.values()) / max(1, len(docs))
        return {"docs": {k: Counter(v) for k, v in docs.items()}, "len": {k: len(v) for k, v in docs.items()},
                "df": df, "n": len(docs), "avg": avg}

    def search(self, query: str, kinds: list[str] | None = None, limit: int = 8) -> list[dict]:
        if self._bm25 is None:
            self._bm25 = self._index()
        ix, k1, b = self._bm25, 1.4, 0.75
        terms = _tokens(query)
        scores: dict[str, float] = {}
        for nid, tf in ix["docs"].items():
            if kinds and self.nodes[nid]["kind"] not in kinds:
                continue
            s = 0.0
            for t in terms:
                if t in tf:
                    idf = math.log(1 + (ix["n"] - ix["df"][t] + 0.5) / (ix["df"][t] + 0.5))
                    s += idf * tf[t] * (k1 + 1) / (tf[t] + k1 * (1 - b + b * ix["len"][nid] / ix["avg"]))
            if s > 0:
                scores[nid] = s
        top = sorted(scores, key=scores.get, reverse=True)[:limit]
        return [{"node": n, "kind": self.nodes[n]["kind"], "label": self.label(n),
                 "text": self.nodes[n]["text"][:200], "score": round(scores[n], 2)} for n in top]

    # ---------- prompt context ----------
    def resource_summary(self, address: str, max_items: int = 4) -> str:
        """One line per resource: what it is, which techniques target it, which rules its failures touch,
        and which vulnerable code it runs. Built by walking the graph."""
        nid = f"res:{address}"
        if nid not in self.nodes:
            return ""
        svc = [b for rel, b, _ in self.out.get(nid, []) if rel == "is_a"]
        techs = [b for rel, b, _ in self.out.get(nid, []) if rel == "typically_targeted_by"]
        checks = [b for rel, b, _ in self.out.get(nid, []) if rel == "fails"]
        reqs: Counter = Counter()
        for c in checks:
            for p in self.paths(c, "pci", max_hops=2, limit=6):
                reqs[p[-1]] += 1
        cves = [b for rel, b, _ in self.out.get(nid, []) if rel == "runs_vulnerable_code"]
        cve_techs = {p[-1] for c in cves for p in self.paths(c, "technique", max_hops=3, limit=3)}
        parts = [address]
        if svc:
            parts.append("service " + ", ".join(self.label(s) for s in svc))
        if techs:
            parts.append("typical techniques " + ", ".join(self.label(t) for t in dict.fromkeys(techs)
                                                            if t in self.nodes))
        if reqs:
            parts.append("failing checks touch " + ", ".join(self.label(r) for r, _ in reqs.most_common(max_items)))
        if cves:
            parts.append("runs code with " + ", ".join(self.label(c) for c in cves[:max_items])
                         + (f" (→ {', '.join(sorted(self.label(t) for t in cve_techs)[:3])})" if cve_techs else ""))
        return "; ".join(parts) if len(parts) > 1 else ""
