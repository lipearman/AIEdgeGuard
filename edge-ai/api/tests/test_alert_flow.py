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
        self.assertNotIn("country", got)
        event["event"]["source"] = {"cn": "TH", "as_name": "AIS Fibre"}
        got = alert_flow.http_request(event)
        self.assertEqual((got["country"], got["provider"]), ("TH", "AIS Fibre"))
        self.assertEqual(got["device"], "คอมพิวเตอร์")  # "Mozilla/5.0" alone
        self.assertIsNone(alert_flow.http_request({"event": {"meta": []}}))
        self.assertIsNone(alert_flow.http_request("not json"))

    def test_cves_are_found_in_the_alert_and_described(self):
        event = {"alert": {"signature": "ET WEB Gravity SMTP (CVE-2026-4020)"},
                 "msg": "PHP CGI - cve-2024-4577", "again": "CVE-2026-4020"}
        self.assertEqual(alert_flow.cve_ids(event), ["CVE-2026-4020", "CVE-2024-4577"])
        self.assertEqual(alert_flow.shape_cve("CVE-1", None), {"cve": "CVE-1", "known_exploited": False})
        row = ("CVE-2024-4577", "PHP", "PHP", "PHP-CGI OS Command Injection", "Known", None, "Apply updates",
               0.94, 0.99, None)
        item = alert_flow.shape_cve("CVE-2024-4577", row)
        self.assertTrue(item["known_exploited"] and item["ransomware"])
        self.assertEqual(item["epss"], 0.94)
        self.assertIn("unnest(%(ids)s::text[])", alert_flow.CVE_SQL)

    def test_internal_addresses_come_back_after_translation(self):
        from app.redaction import restore_internal_ips
        en = "Segfault on agent (IP: 100.96.1.2) talking to 10.0.0.5 and 8.8.8.8"
        th = "เกิด segfault (IP: [internal-ip]) คุยกับ [internal-ip] และ 8.8.8.8"
        self.assertEqual(restore_internal_ips(en, th), "เกิด segfault (IP: 100.96.1.2) คุยกับ 10.0.0.5 และ 8.8.8.8")
        self.assertEqual(restore_internal_ips(en, "มี [internal-ip] ตัวเดียว"), "มี [internal-ip] ตัวเดียว")

    def test_backfill_packs_short_texts_and_skips_long_ones(self):
        from app import translate_cli
        rows = [("a" * 5000, 9), ("b" * 1000, 8), ("c" * 1500, 7), ("d" * 900, 6), ("e", 5)]
        skip = set()
        self.assertEqual(translate_cli.pack(rows, skip), ["b" * 1000, "c" * 1500])
        self.assertIn("a" * 5000, skip)

    def test_updates_are_shaped_and_aged(self):
        now = datetime(2026, 12, 22, 12, tzinfo=UTC)
        data = {"checked_at": "2026-12-22T00:05:00+00:00", "items": [
            {"name": "Traefik", "state": "update", "current": "3.6.21", "latest": "3.8.3"},
            {"name": "Wazuh", "state": "major", "current": "4.14.12", "major": "5.0.0"},
            {"name": "Falco", "state": "ok"}, {"name": "bad", "state": "<script>"}, "junk"]}
        out = alert_flow.shape_updates(data, now)
        self.assertEqual((out["pending"], out["stale"], len(out["items"])), (1, False, 3))
        self.assertTrue(alert_flow.shape_updates({}, now)["stale"])
        old = {**data, "checked_at": "2026-12-18T00:00:00+00:00"}
        self.assertTrue(alert_flow.shape_updates(old, now)["stale"])

    def test_auto_actions_mark_what_is_still_in_force(self):
        from datetime import timedelta
        now = datetime(2026, 12, 22, 12, tzinfo=UTC)
        row = {"id": 1, "created_at": now, "executed_at": now - timedelta(minutes=5), "action": "rate_limit",
               "target": "203.0.113.7", "duration_seconds": 900, "status": "executed",
               "policy_reason": "r", "incident_alert_id": "a"}
        rows = [row, {**row, "id": 2, "executed_at": now - timedelta(hours=1)},
                {**row, "id": 3, "status": "reverted"}, {**row, "id": 4, "executed_at": None, "status": "failed"}]
        out = alert_flow.shape_auto(rows, now)
        self.assertEqual([x["active"] for x in out["items"]], [True, False, False, False])
        self.assertEqual((out["active"], out["items"][0]["ends"]), (1, "2026-12-22T12:10:00+00:00"))

    def test_traffic_from_the_ip_is_summarised(self):
        t = datetime(2026, 12, 22, 9, 19, tzinfo=UTC)
        rows = [(t, "GET", "/phpinfo2.php", "h", 404, "", 54),
                (t, "GET", "/.env", "h", 403, "edgeguard@file", 54),
                (t, "GET", "/.env", "h", 404, "", 54)]
        out = alert_flow.shape_traffic(rows, alert_flow.TRAFFIC_SPAN)
        self.assertEqual((out["total"], out["paths"], out["statuses"]), (54, 2, {403: 1, 404: 2}))
        self.assertEqual(out["items"][1]["router"], "edgeguard")
        self.assertEqual(alert_flow.shape_traffic([], alert_flow.TRAFFIC_SPAN)["total"], 0)
        self.assertIn("source_ip = %(ip)s", alert_flow.TRAFFIC_SQL)

    def test_device_reads_the_user_agent(self):
        d = alert_flow.device
        self.assertEqual(d("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"),
                         "คอมพิวเตอร์ · Linux · Chrome 120")
        self.assertEqual(d("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Version/17.0 Mobile Safari/604.1"),
                         "มือถือ · iOS · Safari 17")
        self.assertEqual(d("curl/8.4.0"), "เครื่องมือ/สคริปต์ · curl")
        self.assertEqual(d("Mozilla/5.0 (compatible; Nuclei - Open-source project)"), "เครื่องมือ/สคริปต์ · nuclei")
        self.assertIsNone(d(None))

    def test_new_analyses_carry_thai_reasoning(self):
        from app.agents import analysis
        self.assertIn("reasoning_th", analysis.SYSTEM_PROMPT)
        self.assertEqual(analysis.AnalysisResult.model_fields["reasoning_th"].default, "")
        self.assertIn("remediation_th", analysis.SYSTEM_PROMPT)
        self.assertIn("analysis->>'reasoning' = %(reasoning)s", alert_flow.EXPLAIN_WRITE_SQL)
        result = analysis.AnalysisResult.model_validate({
            "attack_type": "x", "severity": "low", "confidence": 0.5, "reasoning": "r",
            "needs_human_review": False, "recommended_action": {"action_type": "none"},
            "remediation": "1. Patch PHP\n2) Tune rule 932235\n\n- Check host",
        })
        self.assertEqual(result.remediation, ["Patch PHP", "Tune rule 932235", "Check host"])
        self.assertEqual(result.remediation_th, [])
        self.assertEqual(analysis.steps(["a"] * 9), ["a"] * 5)
        self.assertEqual(analysis.steps(None), [])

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
