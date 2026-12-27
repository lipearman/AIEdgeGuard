"""The one-command pipeline test: it must fail where the pipeline is broken."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(ROOT / "edge-guard/scanners"))

import common
import pipeline_test

from app import selftest_cli, tool_findings
from app.integrations import db

GOOD = {
    "queued_at": "t",
    "analysis": {
        "attack_type": "Source Code Weakness",
        "execution_provenance": {"execution": "model", "returned_model": "m"},
        "grounding": {"status": "supported", "checked": 1},
    },
    "decisions": [{"action": "none", "status": "rejected", "policy_verdict": "deny", "executed_at": None}],
}
HEALTH = {"llm": "ok", "postgres": "ok", "redis": "ok", "crowdsec": "ok", "llm_provider": "x"}


class ScriptTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "semgrep.jsonl"
        self.path.write_text("real\n")

    def run_it(self, row, health=HEALTH, removal=0):
        state = {"removed": False, "calls": []}

        def get(path):
            if path == "/health":
                return health
            return None if state["removed"] or row is None else row

        def docker(command, **_):
            state["calls"].append(command)
            state["removed"] = not removal
            return type("Done", (), {"returncode": removal, "stdout": "", "stderr": "refused"})()

        out = io.StringIO()
        with (
            patch.object(common, "SPOOL", self.path.parent),
            patch.object(pipeline_test, "get", get),
            patch.object(pipeline_test, "WAIT", dict.fromkeys(pipeline_test.WAIT, 0)),
            patch.object(pipeline_test.subprocess, "run", docker),
            contextlib.redirect_stdout(out),
        ):
            code = pipeline_test.main()
        return code, out.getvalue(), state["calls"]

    def test_healthy_pipeline_passes_and_only_appends(self):
        code, out, calls = self.run_it(GOOD)
        self.assertEqual(code, 0, out)
        self.assertTrue(self.path.read_text().startswith("real\n"))
        self.assertEqual(len(self.path.read_text().splitlines()), 2)
        self.assertEqual(calls[0][-2], "remove")
        self.assertEqual(self.shown(), ("passed", "9 checks passed in 0s"))

    def shown(self, later=0):
        """What the Dashboard gets from the file the script just wrote."""
        with tempfile.TemporaryDirectory() as root, patch.object(tool_findings.settings, "sensor_directory", root):
            (Path(root) / "findings").mkdir()
            saved = self.path.parent / "pipeline.status.json"
            if saved.exists():
                (Path(root) / "findings/pipeline.status.json").write_text(saved.read_text())
            result = tool_findings.pipeline_test(datetime.now(UTC) + timedelta(hours=later))
        return result["state"], result["detail"]

    def test_dashboard_state_when_missing_old_or_failed(self):
        self.assertEqual(self.shown()[0], "not_run")
        self.run_it(GOOD)
        self.assertEqual((self.shown(25)[0], self.shown(27)[0]), ("passed", "stale"))
        self.run_it(GOOD, removal=1)
        self.assertEqual(self.shown(27), ("failed", "Failed at step 7 cleaned up"))

    def test_an_unexpected_answer_is_reported_as_a_failure(self):
        code, out, calls = self.run_it({**GOOD, "decisions": [{"action": "none"}]})
        self.assertEqual((code, len(calls)), (1, 1), out)
        self.assertEqual(self.shown(), ("failed", "Failed at step 6b nothing blocked"))

    def test_each_broken_stage_fails_at_that_stage_and_still_cleans_up(self):
        analysis = GOOD["analysis"]
        for row, stage in (
            (None, "2 "),
            ({**GOOD, "queued_at": None, "analysis": None}, "3 "),
            ({**GOOD, "analysis": None}, "4a"),
            ({**GOOD, "analysis": {**analysis, "execution_provenance": {"execution": "timeout"}}}, "4b"),
            ({**GOOD, "analysis": {**analysis, "grounding": {}}}, "5 "),
            ({**GOOD, "decisions": []}, "6a"),
            ({**GOOD, "decisions": [{**GOOD["decisions"][0], "status": "executed"}]}, "6b"),
        ):
            code, out, calls = self.run_it(row)
            self.assertEqual(code, 1)
            self.assertIn(f"[FAIL] {stage}", out)
            self.assertEqual(out.count("[FAIL]"), 1, out)
            self.assertEqual(len(calls), 1)
            state, detail = self.shown()
            self.assertEqual(state, "failed")
            self.assertTrue(detail.startswith(f"Failed at step {stage.strip()}"), detail)

    def test_unhealthy_service_sends_nothing(self):
        code, out, calls = self.run_it(GOOD, health={**HEALTH, "redis": "error"})
        self.assertEqual((code, calls, self.path.read_text()), (1, [], "real\n"))
        self.assertIn("redis: error", out)

    def test_failed_removal_is_a_failure(self):
        self.assertEqual(self.run_it(GOOD, removal=1)[0], 1)

    def test_the_collector_accepts_it_under_the_expected_id(self):
        with patch.object(common, "SPOOL", self.path.parent):
            alert_id = pipeline_test.send()
        incident = tool_findings.normalize_finding(json.loads(self.path.read_text().splitlines()[-1]))
        self.assertEqual((incident["alert_id"], incident["source_ip"]), (alert_id, ""))
        self.assertEqual(incident["event"]["asset"], selftest_cli.ASSET)
        self.assertEqual(incident["event"]["title"], selftest_cli.TITLE)


@unittest.skipUnless(os.getenv("EDGEGUARD_TEST_DATABASE_URL"), "isolated test database not configured")
class RemovalTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_the_selftest_alert_can_be_removed(self):
        dsn = os.environ["EDGEGUARD_TEST_DATABASE_URL"]
        if not dsn.endswith("/edgeguard_test"):
            raise RuntimeError("isolated DB required")
        with patch.object(db.settings, "database_url", dsn):
            await db.init_schema()
            async with await db._connect() as conn:
                await conn.execute("TRUNCATE incidents, decisions, campaigns")
                for name, asset, status in (("t", selftest_cli.ASSET, "rejected"), ("real", "app", "rejected"),
                                            ("t2", selftest_cli.ASSET, "rejected"),
                                            ("ran", selftest_cli.ASSET, "executed")):
                    event = json.dumps({"event": {"asset": asset, "title": selftest_cli.TITLE}})
                    await conn.execute(
                        "INSERT INTO incidents(alert_id,source,kind,event) VALUES (%s,'semgrep','code',%s)", (name, event))
                    await conn.execute(
                        "INSERT INTO decisions(incident_alert_id,action,policy_verdict,status) VALUES (%s,'none','deny',%s)",
                        (name, status))
                await conn.commit()
            # The Detection Agent clusters every analyzed alert: "t" alone, "t2" with a real one.
            alone = await db.create_campaign("", "x", "low", ["t"])
            shared = await db.create_campaign("", "y", "low", ["real", "t2"])
            self.assertTrue(await selftest_cli.remove("t2"))
            self.assertEqual([await selftest_cli.remove(n) for n in ("t", "real", "ran", "t", "nope")],
                             [True, False, False, False, False])
            async with await db._connect() as conn:
                left = await (await conn.execute("SELECT id, incident_count, incident_ids FROM campaigns")).fetchall()
                rows = await (await conn.execute("SELECT incident_alert_id FROM decisions ORDER BY 1")).fetchall()
            self.assertEqual(rows, [("ran",), ("real",)])
            self.assertEqual(left, [(shared, 1, ["real"])])
            self.assertNotEqual(alone, shared)


if __name__ == "__main__":
    unittest.main()
