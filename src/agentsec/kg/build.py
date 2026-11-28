"""Build data/knowledge.duckdb from the downloaded sources."""

from __future__ import annotations

import json
from pathlib import Path

import duckdb

from agentsec.kg.ids import resolve_technique
from agentsec.paths import KG_DB, SOURCES


def _ext_id(obj: dict) -> str | None:
    return next((r["external_id"] for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), None)


def load_attack(path: Path) -> tuple[list[tuple], dict[str, str], str]:
    """Return technique rows, the revoked-by map and the ATT&CK version."""
    bundle = json.loads(path.read_text())
    objs = bundle["objects"]
    version = next((o.get("x_mitre_version") for o in objs if o.get("type") == "x-mitre-collection"), "?")
    stix_to_ext: dict[str, str] = {}
    techs: dict[str, dict] = {}
    for o in objs:
        if o.get("type") != "attack-pattern":
            continue
        ext = _ext_id(o)
        if not ext:
            continue
        stix_to_ext[o["id"]] = ext
        techs[ext] = o
    replaced_by: dict[str, str] = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            a, b = stix_to_ext.get(o["source_ref"]), stix_to_ext.get(o["target_ref"])
            if a and b:
                replaced_by[a] = b
    rows = []
    for ext, o in techs.items():
        status = "revoked" if o.get("revoked") else "deprecated" if o.get("x_mitre_deprecated") else "active"
        tactics = [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
        desc = (o.get("description") or "").split("\n")[0][:600]
        rows.append((
            ext, o.get("name"), status,
            resolve_technique(ext, replaced_by) if status == "revoked" else None,
            ",".join(tactics), ",".join(o.get("x_mitre_platforms", [])),
            bool(o.get("x_mitre_is_subtechnique")), desc,
        ))
    return rows, replaced_by, version


def load_mappings_explorer(path: Path, source: str, replaced_by: dict[str, str]) -> list[tuple]:
    d = json.loads(path.read_text())
    meta = d["metadata"]
    rows = []
    for o in d["mapping_objects"]:
        if not o.get("capability_id") or not o.get("attack_object_id"):
            continue  # "non_mappable" placeholders
        raw = o["attack_object_id"]
        rows.append((
            source, o["capability_id"], o.get("capability_description"), o.get("capability_group"),
            o.get("mapping_type"), raw, resolve_technique(raw, replaced_by), o.get("score_category"),
            o.get("score_value"), (o.get("comments") or "").strip()[:800], meta.get("attack_version"),
        ))
    return rows


def load_prowler(path: Path) -> list[tuple]:
    """Prowler compliance JSON → (framework, version, requirement, name, section, check_id).

    Supports both layouts: legacy (`Requirements`/`Checks` list) and universal
    (`requirements`/`checks` dict keyed by provider).
    """
    d = json.loads(path.read_text())
    framework = d.get("Framework") or d.get("framework")
    version = d.get("Version") or d.get("version")
    rows = []
    for r in d.get("Requirements") or d.get("requirements") or []:
        rid = r.get("Id") or r.get("id")
        name = r.get("Name") or r.get("name")
        attrs = r.get("Attributes") or r.get("attributes") or {}
        if isinstance(attrs, list):
            attrs = attrs[0] if attrs else {}
        section = attrs.get("Section") or attrs.get("ArticleTitle") or attrs.get("Article") or ""
        checks = r.get("Checks") or r.get("checks") or []
        if isinstance(checks, dict):
            checks = checks.get("aws", [])
        for c in checks:
            rows.append((framework, version, rid, name, section, c))
    return rows


def load_kev(path: Path) -> tuple[list[tuple], str]:
    d = json.loads(path.read_text())
    rows = [(v["cveID"], v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"),
             v.get("dateAdded"), v.get("dueDate"), v.get("knownRansomwareCampaignUse"),
             ",".join(v.get("cwes", []) or []), (v.get("shortDescription") or "")[:600])
            for v in d["vulnerabilities"]]
    return rows, d.get("catalogVersion", "?")


def build(db_path: Path = KG_DB, sources: Path = SOURCES, log=print) -> dict:
    if db_path.exists():
        db_path.unlink()
    con = duckdb.connect(str(db_path))
    stats: dict[str, object] = {}

    tech_rows, replaced_by, attack_version = load_attack(sources / "attack/enterprise-attack.json")
    con.execute("""create table technique(id varchar primary key, name varchar, status varchar,
        replaced_by varchar, tactics varchar, platforms varchar, is_subtechnique boolean, description varchar)""")
    con.executemany("insert into technique values (?,?,?,?,?,?,?,?)", tech_rows)
    stats["attack_version"] = attack_version
    stats["techniques_active"] = sum(1 for r in tech_rows if r[2] == "active")

    con.execute("""create table technique_mapping(source varchar, capability_id varchar,
        capability_description varchar, capability_group varchar, mapping_type varchar,
        technique_id_raw varchar, technique_id varchar, score_category varchar, score_value varchar,
        comments varchar, attack_version varchar)""")
    for src, fname in [("aws", "aws.json"), ("kev", "kev.json"), ("cri_profile", "cri_profile.json"),
                       ("nist_800_53", "nist_800_53.json")]:
        rows = load_mappings_explorer(sources / "mappings_explorer" / fname, src, replaced_by)
        con.executemany("insert into technique_mapping values (?,?,?,?,?,?,?,?,?,?,?)", rows)
        stats[f"mapping_{src}"] = len(rows)

    con.execute("""create table prowler_requirement(framework varchar, version varchar,
        requirement_id varchar, requirement_name varchar, section varchar, check_id varchar)""")
    for fname in ["pci_4.0_aws.json", "dora_2022_2554.json"]:
        rows = load_prowler(sources / "prowler" / fname)
        con.executemany("insert into prowler_requirement values (?,?,?,?,?,?)", rows)
        stats[f"prowler_{fname.split('_')[0]}"] = len(rows)

    kev_rows, kev_version = load_kev(sources / "kev/known_exploited_vulnerabilities.json")
    con.execute("""create table kev(cve varchar primary key, vendor varchar, product varchar, name varchar,
        date_added varchar, due_date varchar, ransomware varchar, cwes varchar, description varchar)""")
    con.executemany("insert into kev values (?,?,?,?,?,?,?,?,?)", kev_rows)
    stats["kev_version"] = kev_version
    stats["kev"] = len(kev_rows)

    from agentsec.kg import securityhub

    sh_controls, sh_reqs = securityhub.load(sources / "securityhub")
    con.execute("create table securityhub_control(control_id varchar, title varchar, in_pci4 boolean)")
    con.executemany("insert into securityhub_control values (?,?,?)", sh_controls)
    con.execute("create table securityhub_requirement(control_id varchar, framework varchar, requirement_id varchar)")
    con.executemany("insert into securityhub_requirement values (?,?,?)", sh_reqs)
    stats["securityhub_controls_pci4"] = sum(1 for c in sh_controls if c[2])
    stats["securityhub_pci_links"] = sum(1 for r in sh_reqs if r[1] == "PCI")

    # security-kg triples (CWE, CAPEC), materialised so the DB is self-contained.
    for name in ["cwe", "capec"]:
        p = sources / "securitykg" / f"{name}.parquet"
        con.execute(f"create table skg_{name} as select subject, predicate, object from read_parquet('{p}')")
        stats[f"skg_{name}"] = con.execute(f"select count(*) from skg_{name}").fetchone()[0]

    from agentsec.kg.graph import build_graph

    g = build_graph(con)
    stats["graph_nodes"], stats["graph_edges"] = g["nodes"], g["edges"]

    manifest = sources / "manifest.json"
    con.execute("create table source_manifest(name varchar, info json)")
    if manifest.exists():
        for k, v in json.loads(manifest.read_text()).items():
            con.execute("insert into source_manifest values (?, ?)", [k, json.dumps(v)])
    con.execute("create table build_stats(key varchar, value varchar)")
    con.executemany("insert into build_stats values (?, ?)", [(k, str(v)) for k, v in stats.items()])
    con.close()
    for k, v in stats.items():
        log(f"  {k:22} {v}")
    return stats
