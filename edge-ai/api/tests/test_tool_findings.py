"""Security-tool findings: translation, ranking, and what reaches the model."""

import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import telemetry, tool_findings, worker
from app.event_time import extract

FALCO = {
    "time": "2026-12-13T08:00:00.123456789Z",
    "priority": "Notice",
    "rule": "Terminal shell in container",
    "tags": ["container", "shell"],
    "output_fields": {
        "container.name": "erp-backend",
        "proc.name": "bash",
        "proc.cmdline": "bash -i",
        "user.name": "somchai",
    },
}
TRIVY = {
    "tool": "trivy",
    "timestamp": "2026-12-13T08:00:00+00:00",
    "severity": "high",
    "title": "2 critical vulnerabilities with a fix",
    "asset": "sarentour-api",
    "fingerprint": "trivy|sarentour-api|abc",
    "cves": ["CVE-2026-1234", "CVE-2026-99999", "not-a-cve"],
    "evidence": {"packages": ["pillow 12.3.0 -> 13.0.0"]},
}


class ToolFindingTests(unittest.IsolatedAsyncioTestCase):
    def test_falco_priorities_and_no_invented_attacker(self):
        result = tool_findings.normalize_falco(FALCO)
        self.assertEqual((result["severity"], result["kind"]), ("medium", "runtime"))
        self.assertEqual(result["source_ip"], "")
        self.assertIn("erp-backend", result["reason"])
        for priority, expected in (("Critical", "critical"), ("Warning", "high")):
            raw = {**FALCO, "priority": priority}
            self.assertEqual(tool_findings.normalize_falco(raw)["severity"], expected)
        self.assertIsNone(tool_findings.normalize_falco({**FALCO, "priority": "Informational"}))

    def test_falco_repeats_collapse_within_an_hour(self):
        first = tool_findings.normalize_falco(FALCO)["alert_id"]
        again = {**FALCO, "time": "2026-12-13T08:59:00.000000000Z"}
        later = {**FALCO, "time": "2026-12-13T09:00:00.000000000Z"}
        self.assertEqual(tool_findings.normalize_falco(again)["alert_id"], first)
        self.assertNotEqual(tool_findings.normalize_falco(later)["alert_id"], first)

    def test_event_time_is_read_from_every_tool(self):
        wrapper = tool_findings.normalize_falco(FALCO)
        observed, _, state = extract("falco", wrapper, datetime(2026, 12, 14, tzinfo=UTC))
        self.assertEqual((state, observed.hour), ("source_reported", 8))
        wrapper = tool_findings.normalize_finding(TRIVY)
        self.assertEqual(
            extract("trivy", wrapper, datetime(2026, 12, 14, tzinfo=UTC))[2], "source_reported"
        )

    async def test_known_exploited_cve_becomes_critical(self):
        with patch.object(
            tool_findings.db, "known_exploited", AsyncMock(return_value=["CVE-2026-1234"])
        ) as lookup:
            result = await tool_findings.incident_from(TRIVY, "trivy")
        lookup.assert_awaited_once_with(["CVE-2026-1234", "CVE-2026-99999"])
        self.assertEqual(result["severity"], "critical")
        with patch.object(tool_findings.db, "known_exploited", AsyncMock(return_value=[])):
            result = await tool_findings.incident_from(TRIVY, "trivy")
        self.assertEqual(result["severity"], "high")

    async def test_wrong_or_malformed_records_are_ignored(self):
        for raw in (
            {**TRIVY, "tool": "yara"},
            {**TRIVY, "severity": "urgent"},
            {**TRIVY, "title": ""},
            {**TRIVY, "fingerprint": None},
            [],
            "text",
        ):
            self.assertIsNone(await tool_findings.incident_from(raw, "trivy"))

    def test_asset_name_does_not_reach_the_model(self):
        incident = tool_findings.normalize_finding(TRIVY)
        row = {**incident, "event": incident}  # as stored by insert_incident
        evidence = json.dumps(worker._compact_evidence(row))
        self.assertNotIn("sarentour", evidence)
        self.assertIn("pillow", evidence)
        self.assertIn("CVE-2026-1234", evidence)

    async def test_spool_files_are_ingested_once_and_survive_bad_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "falco").mkdir()
            Path(directory, "findings").mkdir()
            Path(directory, "falco", "events.jsonl").write_text(
                "[1]\nnot json\n" + json.dumps(FALCO) + "\n"
            )
            Path(directory, "findings", "trivy.jsonl").write_text(json.dumps(TRIVY) + "\n")
            store = {}
            redis = AsyncMock()
            redis.get.side_effect = lambda key: store.get(key)
            redis.set.side_effect = lambda key, value: store.__setitem__(key, value)
            insert = AsyncMock(return_value=1)
            with (
                patch.object(telemetry.settings, "sensor_directory", directory),
                patch.object(telemetry.settings, "wazuh_alerts_path", directory + "/none"),
                patch.object(telemetry.db, "insert_incident", insert),
                patch.object(tool_findings.db, "known_exploited", AsyncMock(return_value=[])),
            ):
                self.assertEqual(await telemetry.ingest_once(redis), 2)
                self.assertEqual(await telemetry.ingest_once(redis), 0)

    async def test_unreadable_file_does_not_stop_other_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "falco").mkdir()
            Path(directory, "findings").mkdir()
            Path(directory, "falco", "events.jsonl").write_text(json.dumps(FALCO) + "\n")
            Path(directory, "findings", "trivy.jsonl").write_text(json.dumps(TRIVY) + "\n")
            read = telemetry.read_batch

            def denied(path, offset):
                if path.name == "events.jsonl":
                    raise PermissionError(path)
                return read(path, offset)

            redis = AsyncMock()
            redis.get.return_value = None
            insert = AsyncMock(return_value=1)
            with (
                patch.object(telemetry.settings, "sensor_directory", directory),
                patch.object(telemetry.settings, "wazuh_alerts_path", directory + "/none"),
                patch.object(telemetry, "read_batch", denied),
                patch.object(telemetry.db, "insert_incident", insert),
                patch.object(tool_findings.db, "known_exploited", AsyncMock(return_value=[])),
            ):
                self.assertEqual(await telemetry.ingest_once(redis), 1)
            self.assertEqual(insert.await_args.args[0]["source"], "trivy")

    def test_status_is_stale_when_a_tool_stops_reporting(self):
        now = datetime.now(UTC)
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory, "findings")
            folder.mkdir()
            for tool, age in (("falco", 10), ("trivy", 200000)):
                (folder / f"{tool}.status.json").write_text(
                    json.dumps({"timestamp": (now - timedelta(seconds=age)).isoformat(), "ok": True})
                )
            with patch.object(tool_findings.settings, "sensor_directory", directory):
                result = tool_findings.status(now)
        self.assertEqual(result["falco"]["state"], "online")
        self.assertEqual(result["trivy"]["state"], "stale")
        self.assertEqual(result["nuclei"]["state"], "not_connected")


if __name__ == "__main__":
    unittest.main()
