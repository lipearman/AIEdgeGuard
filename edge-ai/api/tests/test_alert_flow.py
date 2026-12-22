"""Alert Flow: each incident lands in exactly one outcome, totals add up."""

import json
import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import alert_flow


class Shape(unittest.TestCase):
    def test_totals_match_rows_and_every_outcome_is_listed(self):
        t1, t2 = datetime(2026, 12, 1, tzinfo=UTC), datetime(2026, 12, 3, tzinfo=UTC)
        rows = [
            ("suricata", "ai_skipped", 10, t2),
            ("suricata", "needs_you", 3, t1),
            ("wazuh", "no_action", 7, t2),
            ("wazuh", "needs_you", 1, t2),
        ]
        out = alert_flow.shape(rows, (2, 1, 0, 4, t1), "7d", None, t2)
        self.assertEqual(out["total"], 21)
        self.assertEqual([o["key"] for o in out["outcomes"]], list(alert_flow.OUTCOMES))
        counts = {o["key"]: o["count"] for o in out["outcomes"]}
        self.assertEqual(counts["needs_you"], 4)
        self.assertEqual(counts["contained"], 0)
        self.assertEqual(sum(counts.values()), out["total"])
        needs = next(o for o in out["outcomes"] if o["key"] == "needs_you")
        self.assertEqual(needs["oldest"], t1)
        self.assertEqual([s["source"] for s in out["sources"]], ["suricata", "wazuh"])
        self.assertEqual(sum(s["total"] for s in out["sources"]), out["total"])
        self.assertEqual(out["also"]["open_requests"], 4)

    def test_sql_counts_an_incident_once_and_only_real_actions_decide(self):
        self.assertIn("DISTINCT ON (incident_alert_id)", alert_flow.FLOW_SQL)
        self.assertIn("action <> 'none'", alert_flow.FLOW_SQL)
        for key in alert_flow.OUTCOMES:
            self.assertIn(f"'{key}'", alert_flow.FLOW_SQL)


class Events(unittest.TestCase):
    def test_events_carry_counts_and_a_cursor_only(self):
        now = datetime(2026, 12, 22, tzinfo=UTC)
        settled = [("suricata", "no_action", 3, now), ("wazuh", "no_action", 2, now), ("wazuh", "needs_you", 1, now)]
        out = alert_flow.shape_events((now, 120, 45), [("wazuh", 2), ("suricata", 5)], settled, False)
        self.assertEqual(out["cursor"], {"i": 120, "d": 45, "t": now})
        self.assertEqual(out["arrived"], [{"source": "suricata", "n": 5}, {"source": "wazuh", "n": 2}])
        self.assertEqual(out["settled"], [{"outcome": "needs_you", "n": 1}, {"outcome": "no_action", "n": 5}])
        self.assertNotIn("source_ip", repr(out))

    def test_reset_has_no_events(self):
        now = datetime(2026, 12, 22, tzinfo=UTC)
        out = alert_flow.shape_events((now, 1, 1), [], [], True)
        self.assertTrue(out["reset"])
        self.assertEqual((out["arrived"], out["settled"]), ([], []))

    def test_settled_uses_the_same_outcome_rules_as_the_totals(self):
        head, tail = alert_flow.FLOW_SQL.split("WHERE", 1)[0], alert_flow.FLOW_SQL.split("dec AS", 1)[1]
        self.assertTrue(alert_flow.SETTLED_SQL.startswith(head))
        self.assertTrue(alert_flow.SETTLED_SQL.endswith(tail))
        self.assertIn("analyzed_at > %(t0)s", alert_flow.SETTLED_SQL)
        self.assertIn("d.executed_at > %(t0)s", alert_flow.SETTLED_SQL)


class Recent(unittest.TestCase):
    def test_recent_lists_alerts_with_their_outcome_and_request(self):
        now = datetime(2026, 12, 22, tzinfo=UTC)
        rows = [
            (9, "suricata-a", now, "suricata", "network_ids", "medium", "ET SCAN SSH", "no_action", "203.0.113.5"),
            (8, "falco-b", now, "falco", "runtime", "weird", "", "queued", None),
        ]
        requests = {9: {"method": "POST", "uri": "/x"}}
        out = alert_flow.shape_recent(rows, [("medium", 5), ("high", 2), ("weird", 1)], "24h", now, requests)
        self.assertEqual(out["items"][0]["source_ip"], "203.0.113.5")
        self.assertEqual(out["items"][0]["request"], {"method": "POST", "uri": "/x"})
        self.assertIsNone(out["items"][1]["request"])
        self.assertEqual(out["counts"], {"all": 8, "critical": 0, "high": 2, "medium": 5, "low": 1})
        self.assertEqual([i["id"] for i in out["items"]], [9, 8])
        self.assertEqual(out["items"][0]["outcome"], "no_action")
        self.assertEqual(out["items"][1]["severity"], "low")
        self.assertEqual(out["items"][1]["title"], "runtime")

    def test_recent_uses_the_same_outcome_rules_as_the_totals(self):
        self.assertIn(alert_flow.OUTCOME_SQL, alert_flow.RECENT_SQL)
        self.assertIn(alert_flow.OUTCOME_SQL, alert_flow.FLOW_SQL)
        self.assertIn("kind, severity, reason", alert_flow.RECENT_SQL)
        self.assertIn("inc.source_ip", alert_flow.RECENT_SQL)
        self.assertIn("source = 'crowdsec'", alert_flow.REQUEST_SQL)

    def test_waf_request_is_read_from_the_crowdsec_alert(self):
        event = {"kind": "waf", "event": {
            "meta": [
                {"key": "method", "value": '["POST"]'},
                {"key": "target_uri", "value": '["/api/method/x"]'},
                {"key": "name", "value": '["native_rule:932235"]'},
                {"key": "msg", "value": '["Remote Command Execution"]'},
                {"key": "user_agent", "value": '["Mozilla/5.0"]'},
            ],
            "events": [
                {"meta": [{"key": "rule_name", "value": "native_rule:932235"},
                          {"key": "target_fqdn", "value": "edge.example"},
                          {"key": "data", "value": "Matched Data: & Comm"}]},
                {"meta": [{"key": "rule_name", "value": "native_rule:949110"}]},
            ],
        }}
        got = alert_flow.http_request(json.dumps(event))
        self.assertEqual(got["method"], "POST")
        self.assertEqual(got["uri"], "/api/method/x")
        self.assertEqual(got["host"], "edge.example")
        self.assertEqual(got["rule"], "native_rule:932235")
        self.assertEqual(got["data"], "Matched Data: & Comm")
        self.assertIsNone(alert_flow.http_request({"event": {"meta": []}}))
        self.assertIsNone(alert_flow.http_request("not json"))

    def test_recent_filters_by_source_and_outcome(self):
        self.assertIn("source = ANY(%(sources)s)", alert_flow.RECENT_SQL)
        self.assertIn("source = ANY(%(sources)s)", alert_flow.SEVERITY_SQL)
        self.assertIn(alert_flow.OUTCOME_SQL + " = %(outcome)s", alert_flow.RECENT_BY_OUTCOME_SQL)
        self.assertIn("LIMIT %(limit)s", alert_flow.RECENT_BY_OUTCOME_SQL)
        for sql in (alert_flow.RECENT_SQL, alert_flow.SEVERITY_SQL, alert_flow.RECENT_BY_OUTCOME_SQL):
            self.assertIn("kind = %(kind)s", sql)
        out = alert_flow.shape_recent([], None, "all", datetime(2026, 12, 22, tzinfo=UTC))
        self.assertIsNone(out["counts"])

    def test_detail_uses_the_same_outcome_rules_and_reads_one_alert(self):
        self.assertIn(alert_flow.OUTCOME_SQL, alert_flow.DETAIL_OUTCOME_SQL)
        self.assertIn("alert_id = %(alert_id)s", alert_flow.DETAIL_OUTCOME_SQL)
        self.assertIn("incident_alert_id = %(alert_id)s", alert_flow.DETAIL_DECISIONS_SQL)


if __name__ == "__main__":
    unittest.main()
