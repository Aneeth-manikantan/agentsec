"""Read-only queries over knowledge.duckdb. These are what the agents call as tools."""

from __future__ import annotations

from collections import defaultdict
from functools import cached_property
from pathlib import Path

import duckdb

from agentsec.kg.ids import norm_control
from agentsec.paths import KG_DB


class KnowledgeGraph:
    def __init__(self, db_path: Path = KG_DB):
        if not Path(db_path).exists():
            raise FileNotFoundError(f"{db_path} not found. Run `agentsec kg build` first.")
        self.con = duckdb.connect(str(db_path), read_only=True)

    def _rows(self, sql: str, params: list | None = None) -> list[dict]:
        cur = self.con.execute(sql, params or [])
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r, strict=True)) for r in cur.fetchall()]

    @cached_property
    def stats(self) -> dict[str, str]:
        return {r["key"]: r["value"] for r in self._rows("select * from build_stats")}

    # ---------- ATT&CK ----------
    def technique(self, tid: str) -> dict | None:
        """Technique details. Revoked IDs are followed to their replacement."""
        rows = self._rows("select * from technique where id = ?", [tid])
        if not rows:
            return None
        t = rows[0]
        if t["status"] == "revoked" and t["replaced_by"]:
            current = self.technique(t["replaced_by"])
            if current:
                current["resolved_from"] = tid
                return current
        return t

    def search_techniques(self, text: str, platform: str | None = "IaaS", limit: int = 10) -> list[dict]:
        sql = """select id, name, tactics, platforms, description from technique
                 where status = 'active' and (name ilike ? or description ilike ?)"""
        params: list = [f"%{text}%", f"%{text}%"]
        if platform:
            sql += " and platforms ilike ?"
            params.append(f"%{platform}%")
        sql += " order by is_subtechnique, id limit ?"
        params.append(limit)
        return self._rows(sql, params)

    # ---------- AWS services ----------
    def techniques_for_aws_service(self, service: str) -> list[dict]:
        """Which ATT&CK techniques an AWS service protects against / detects (Mappings Explorer)."""
        svc = service.lower().removeprefix("aws_").removeprefix("amazon_")
        return self._rows("""select m.capability_id, m.technique_id, t.name, m.score_category, m.score_value
            from technique_mapping m left join technique t on t.id = m.technique_id
            where m.source = 'aws' and lower(m.capability_id) like ? order by m.technique_id""", [f"%{svc}%"])

    # ---------- Compliance ----------
    def compliance_for_prowler_check(self, check_id: str) -> dict[str, list[dict]]:
        """PCI DSS / DORA requirements a Prowler check maps to, grouped by framework."""
        out: dict[str, list[dict]] = defaultdict(list)
        for r in self._rows("""select framework, version, requirement_id, requirement_name, section
                from prowler_requirement where check_id = ? order by framework, requirement_id""", [check_id]):
            out[r["framework"]].append({k: r[k] for k in ("requirement_id", "requirement_name", "section")})
        return dict(out)

    def securityhub_requirements(self, control_id: str) -> list[dict]:
        """PCI DSS v4.0.1 (only if the control is in Security Hub's PCI standard) and CRI Profile requirements."""
        return self._rows("""select r.framework, r.requirement_id, c.title from securityhub_requirement r
            join securityhub_control c on c.control_id = r.control_id where r.control_id = ?
            order by r.framework, r.requirement_id""", [control_id])

    def prowler_checks(self) -> set[str]:
        return {r["check_id"] for r in self._rows("select distinct check_id from prowler_requirement")}

    def cri_for_technique(self, tid: str) -> list[dict]:
        """CRI Profile diagnostic statements mapped to a technique (the route towards DORA)."""
        current = (self.technique(tid) or {}).get("id", tid)
        return self._rows("""select capability_id, capability_description, mapping_type from technique_mapping
            where source = 'cri_profile' and technique_id = ? order by capability_id""", [current])

    def nist_for_technique(self, tid: str) -> list[str]:
        """NIST 800-53 controls for a technique. Broad: use as context, never as evidence."""
        current = (self.technique(tid) or {}).get("id", tid)
        rows = self._rows("""select distinct capability_id from technique_mapping
            where source = 'nist_800_53' and technique_id = ?""", [current])
        return sorted({norm_control(r["capability_id"]) for r in rows})

    # ---------- Vulnerabilities ----------
    def kev(self, cve: str) -> dict | None:
        rows = self._rows("select * from kev where cve = ?", [cve])
        return rows[0] if rows else None

    def techniques_for_cwe(self, cwe: str) -> list[dict]:
        """CWE → CAPEC → ATT&CK, via security-kg."""
        return self._rows("""select distinct a.subject as capec, t.object as technique_raw,
                coalesce(tt.replaced_by, t.object) as technique_id
            from skg_capec a join skg_capec t on t.subject = a.subject and t.predicate = 'maps-to-technique'
            left join technique tt on tt.id = t.object
            where a.predicate = 'related-weakness' and a.object = ?""", [cwe])

    def cve_context(self, cve: str, cwes: list[str] | None = None) -> dict:
        """Everything the graph knows about a CVE: KEV status, mapped techniques, CWE-derived techniques."""
        kev = self.kev(cve)
        direct = self._rows("""select technique_id, mapping_type from technique_mapping
            where source = 'kev' and capability_id = ?""", [cve])
        cwe_list = list(cwes or [])
        if kev and kev["cwes"]:
            cwe_list += [c for c in kev["cwes"].split(",") if c and c not in cwe_list]
        via_cwe = {c: sorted({r["technique_id"] for r in self.techniques_for_cwe(c)}) for c in cwe_list}
        return {"cve": cve, "in_kev": kev is not None, "kev": kev, "techniques_direct": direct,
                "cwes": cwe_list, "techniques_via_cwe": via_cwe}
