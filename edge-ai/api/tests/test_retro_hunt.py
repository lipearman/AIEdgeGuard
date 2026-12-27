"""A CVE that CISA adds to its exploited list is looked up in stored alerts."""

import json
import os
import sys
import unittest
from datetime import UTC, date, datetime
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import intelligence, retro_hunt
from app.integrations import db

DAY = datetime(2026, 12, 1, tzinfo=UTC)
KEV = {"cve": "CVE-2026-0001", "title": "Fixture flaw", "required_action": "Patch.", "date_added": date(2026, 12, 20)}


def row(source, ip="", n=1, asset="", id=1):
    return {"source": source, "source_ip": ip, "n": n, "asset": asset, "first_seen": DAY, "last_seen": DAY, "incident_id": id}


class SummaryTests(unittest.TestCase):
    def test_outside_addresses_are_told_apart(self):
        found = retro_hunt.summarize(
            [row("suricata", "8.8.8.8", 3), row("crowdsec", "8.8.8.8", 1), row("suricata", "172.30.42.1", 5),
             row("wazuh", "", 2), row("trivy", asset="web", id=9)]
        )
        self.assertEqual((found["mentions"], found["alerts"]), (12, 11))
        self.assertEqual((found["alerts_from_outside"], found["outside_addresses"]), (4, 1))
        self.assertEqual((found["software_assets"], found["latest_incident_id"]), (["web"], 9))

    def test_incident_cannot_block_and_hides_asset_names_from_the_text(self):
        incident, analysis = retro_hunt.incident_for(KEV, retro_hunt.summarize([row("trivy", asset="secret-app")]))
        self.assertEqual((incident["severity"], incident["source_ip"]), ("high", ""))
        self.assertEqual(analysis["recommended_action"]["action_type"], "none")
        self.assertNotIn("secret-app", json.dumps(analysis) + incident["reason"])
        incident, _ = retro_hunt.incident_for(KEV, retro_hunt.summarize([row("suricata", "8.8.8.8")]))
        self.assertEqual(incident["severity"], "medium")


@unittest.skipUnless(os.getenv("EDGEGUARD_TEST_DATABASE_URL"), "isolated test database not configured")
class DatabaseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        dsn = os.environ["EDGEGUARD_TEST_DATABASE_URL"]
        if not dsn.endswith("/edgeguard_test"):
            raise RuntimeError("isolated DB required")
        change = patch.object(db.settings, "database_url", dsn)
        change.start()
        self.addCleanup(change.stop)
        await db.init_schema()
        await intelligence.init_schema()
        await retro_hunt.init_schema()
        await self.sql(
            "TRUNCATE incidents, known_vulnerabilities, cve_mentions, kev_hunts; UPDATE cve_mention_cursor SET last_id = 0"
        )

    async def sql(self, query, *args):
        async with await db._connect() as conn:
            cur = await conn.execute(query, args or None)
            rows = await cur.fetchall() if cur.description else []
            await conn.commit()
            return rows

    async def kev(self, cve):
        await self.sql(
            "INSERT INTO known_vulnerabilities(cve,vendor,product,title,description,required_action,date_added,due_date,ransomware)"
            " VALUES (%s,'v','p','Fixture','d','Patch',now(),now(),'Unknown')", cve)

    async def alert(self, name, text, source="suricata", ip="8.8.8.8", age="1 hour"):
        await self.sql(
            "INSERT INTO incidents(alert_id,source,kind,reason,source_ip,event,created_at)"
            " VALUES (%s,%s,'k','r',%s,%s,now()-%s::interval)",
            name, source, ip, json.dumps({"event": {"asset": "app", "x": text}}), age)

    async def test_index_forms_limits_and_resume(self):
        await self.alert("a", "CVE_2021_44228 and cve-2021-44228")
        await self.alert("b", " ".join(f"CVE-2020-{n}" for n in range(1000, 1040)))
        await self.alert("c", "nothing")
        await self.alert("d", "CVE-2021-1111", source="kev")
        await self.alert("e", "CVE-2021-2222", age="1 second")
        self.assertEqual([await retro_hunt.index_batch(2) for _ in range(3)], [2, 2, 0])
        got = dict(await self.sql("SELECT alert_id, count(*) FROM cve_mentions JOIN incidents ON id=incident_id GROUP BY 1"))
        self.assertEqual(got, {"a": 1, "b": 20})
        await self.sql("UPDATE incidents SET created_at = now() - interval '1 hour' WHERE alert_id = 'e'")
        self.assertEqual(await retro_hunt.index_batch(), 1)
        self.assertEqual(len(await self.sql("SELECT 1 FROM cve_mentions WHERE cve='CVE-2021-2222'")), 1)

    async def test_baseline_is_silent_then_a_new_entry_raises_one_incident(self):
        self.assertEqual(await retro_hunt.hunt(), [])  # empty catalog: no baseline yet
        self.assertEqual(await self.sql("SELECT 1 FROM kev_hunts"), [])
        await self.kev("CVE-2020-1111")
        await self.alert("a", "CVE-2020-1111")
        await self.alert("b", "CVE-2026-0001")
        await self.alert("c", "CVE-2026-0001", source="trivy", ip="")
        await retro_hunt.index_batch()
        self.assertEqual(await retro_hunt.hunt(), [])
        await self.kev("CVE-2026-0001")
        await self.kev("CVE-2026-0002")
        with patch.object(db, "set_analysis", AsyncMock(side_effect=OSError("crash"))), self.assertRaises(OSError):
            await retro_hunt.hunt()
        self.assertEqual(await retro_hunt.hunt(), ["CVE-2026-0001"])  # repeated after the crash
        self.assertEqual(await retro_hunt.hunt(), [])
        rows = await self.sql("SELECT alert_id, severity, analysis->'execution_provenance'->>'execution' FROM incidents WHERE source='kev'")
        self.assertEqual(rows, [("kev-CVE-2026-0001", "high", "retro_hunt")])
        report = await retro_hunt.report()
        self.assertEqual((report["checked"], report["checked_new"], report["found_new"]), (3, 2, 1))
        self.assertEqual([(i["cve"], i["new_entry"]) for i in report["items"]], [("CVE-2026-0001", True), ("CVE-2020-1111", False)])
        self.assertEqual((report["items"][0]["software_findings"], report["items"][0]["alerts"]), (1, 1))
        json.dumps(report, default=str)


if __name__ == "__main__":
    unittest.main()
