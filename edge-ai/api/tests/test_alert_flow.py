"""Alert Flow: each incident lands in exactly one outcome, totals add up."""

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


if __name__ == "__main__":
    unittest.main()
