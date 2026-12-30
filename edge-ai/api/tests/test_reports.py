"""Attack reports: one per visit, outside addresses only, attacker text stays text."""

import json
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import report_pdf, reports
from app.agents.decision import load_policy

T0 = datetime(2026, 12, 26, 19, 11, 10, tzinfo=UTC)
IP = "9.9.9.9"


def req(s, path="/.env", status=404, method="GET", agent="Firefox"):
    return {"at": T0 + timedelta(seconds=s), "method": method, "path": path, "status": status,
            "host": "example.test", "router": "public-fallback-443@file", "agent": agent}


def incident(**kw):
    raw = {"created_at": "2026-12-26T19:11:13Z", "scenario": "crowdsecurity/http-probing",
           "source": {"cn": "BG", "as_name": "Example Net", "as_number": "1"},
           "decisions": [{"type": "ban", "duration": "29m28s"}]}
    return {"id": 1, "alert_id": "c-1", "created_at": T0 + timedelta(seconds=35), "analyzed_at": T0 + timedelta(seconds=56),
            "seen": T0, "severity": "medium", "reason": "r", "event": {"event": raw},
            "analysis": {"attack_type": "Sensitive File Probe", "confidence": 0.9, "reasoning_th": "ทดสอบ"}, **kw}


def decision(**kw):
    return {"id": 7, "created_at": T0, "executed_at": T0 + timedelta(seconds=81), "action": "temporary_ip_block",
            "duration_seconds": 900, "status": "executed", "decided_by": reports.AUTO_LABEL, "policy_verdict": "approve", **kw}


def facts(rows, **kw):
    extra = {"earlier": 0, "known_hits": 0, "reputation": [], **kw}
    return reports.facts(IP, [incident()], rows, [decision()], extra)


class Visits(unittest.TestCase):
    def test_a_pause_over_fifteen_minutes_starts_a_new_visit(self):
        times = [T0 + timedelta(minutes=m) for m in (0, 1, 16, 40, 41)]
        self.assertEqual(reports.visits(times), [(0, 2), (3, 4)])
        self.assertEqual(reports.visits([]), [])
        self.assertEqual(reports.visit_of(times, times[3] - timedelta(seconds=1)), (3, 4))
        self.assertIsNone(reports.visit_of(times, times[2] + timedelta(minutes=10)))

    def test_an_attack_that_never_pauses_is_cut(self):
        times = [T0 + timedelta(minutes=10 * n) for n in range(80)]
        parts = reports.visits(times)
        self.assertGreater(len(parts), 1)
        self.assertEqual(sum(b - a + 1 for a, b in parts), 80)
        self.assertTrue(all(times[b] - times[a] <= reports.LONGEST for a, b in parts))


class Eligible(unittest.TestCase):
    def test_only_outside_addresses_that_are_not_ours(self):
        policy = load_policy()
        self.assertTrue(reports.eligible(IP, policy))
        for ip in ("203.0.113.78", "192.0.2.1", "10.0.0.5", "172.30.42.1", "100.64.0.9", "", "nonsense",
                   next(r for r in policy["protected_ranges"] if r.endswith("/32")).removesuffix("/32")):
            self.assertFalse(reports.eligible(ip, policy), ip)

    def test_github_push_notices_are_not_an_attack(self):
        push = req(0, "/webhooks/source/github/events", 403, "POST", "GitHub-Hookshot/abc")
        self.assertTrue(reports.github_push([push]))
        self.assertFalse(reports.github_push([push, req(1)]))
        self.assertFalse(reports.github_push([]))

    def test_sql_takes_gateway_alerts_the_policy_calls_an_attack(self):
        for part in ("source = 'crowdsec'", "'waf'", "= ANY(%(types)s)", "%(confidence)s", "NOT EXISTS"):
            self.assertIn(part, reports.WAITING_SQL)


class Verdict(unittest.TestCase):
    def test_each_outcome(self):
        self.assertEqual(facts([req(0), req(1, status=403), req(2, "/", 302)])["verdict"], "clean")
        self.assertEqual(facts([req(0), req(1, "/", 200), req(2, "/_dash/app.js", 200)])["verdict"], "public")
        self.assertEqual(facts([])["verdict"], "unknown")
        for path in ("/.env", "/%2e%2e/%2e%2e/etc/passwd", "/backup.zip", "/?q=1+UNION+SELECT+2", "/.git/HEAD", "/a?x=<script>"):
            self.assertEqual(facts([req(0, path, 200)])["verdict"], "check", path)
        self.assertEqual(facts([req(0, "/login", 200, "POST")])["verdict"], "check")
        self.assertFalse(reports.risky(req(0, "/.well-known/security.txt", 200)))

    def test_ban_length_comes_from_the_time_left_when_stored(self):
        self.assertEqual(reports.seconds("23h59m1.5s"), 86341.5)
        self.assertEqual(reports.seconds(None), 0)
        self.assertEqual(reports.seconds("150ms"), 0)
        found = facts([req(0), req(7)])
        self.assertEqual(found["ban"]["minutes"], 30)
        self.assertEqual(found["after_ban"], 1)
        self.assertEqual(len(reports.notes(found)), 2)

    def test_who_decided_is_stated(self):
        self.assertIn("ระบบสั่งเอง", reports.decision_line(decision()))
        self.assertIn("ผู้ดูแลอนุมัติ", reports.decision_line(decision(decided_by="user_session_totp:someone")))
        self.assertNotIn("someone", reports.decision_line(decision(decided_by="user_session_totp:someone")))
        self.assertIn("ผู้ดูแลปฏิเสธ", reports.decision_line(decision(status="rejected", policy_verdict="pending_approval")))
        self.assertIn("policy", reports.decision_line(decision(status="rejected", policy_verdict="deny")))


class Page(unittest.TestCase):
    def test_attacker_text_is_escaped(self):
        evil = '</code><img src="http://evil.test/x"><script>1</script>'
        page = reports.build(facts([req(0, "/" + evil, agent=evil)]), [req(0, "/" + evil, agent=evil)], T0)
        self.assertNotIn("<img", page)
        self.assertNotIn("<script", page)
        self.assertIn("&lt;img", page)

    def test_long_visits_keep_the_rows_that_need_a_look(self):
        rows = [req(n / 10) for n in range(300)] + [req(40, "/.env.live", 200)]
        page = reports.build(facts(rows), rows, T0)
        self.assertEqual(page.count("<code>/"), reports.MAX_ROWS)
        self.assertIn("/.env.live", page)
        self.assertIn("จาก 301 คำขอ", page)

    def test_every_outcome_builds_and_the_summary_is_json(self):
        for rows in ([], [req(0)], [req(0, "/", 200)], [req(0, "/.env", 200)]):
            found = facts(rows)
            self.assertIn("</html>", reports.build(found, rows, T0))
            json.dumps(reports.summary(found))

    def test_only_bundled_fonts_load(self):
        self.assertTrue(report_pdf.font_path("font:mission-font-3.ttf").is_file())
        for url in ("http://evil.test/x.ttf", "file:///etc/passwd", "font:../../config.ttf", "font:mission-fonts.css"):
            with self.assertRaises(ValueError):
                report_pdf.font_path(url)


class Render(unittest.TestCase):
    def test_a_shape_without_a_letter_gets_one(self):
        from types import SimpleNamespace as Item

        cmap = Item(stream=[b"begincmap", b"<01b9> <>", b"<0112> <0e02>"])
        other = Item(stream=[b"q <>"])
        report_pdf.name_every_glyph(None, Item(objects=[cmap, other, Item()]))
        self.assertEqual(cmap.stream, [b"begincmap", b"<01b9> <0e4d>", b"<0112> <0e02>"])
        self.assertEqual(other.stream, [b"q <>"])


class Turn(unittest.IsolatedAsyncioTestCase):
    async def run_write(self, rows, now):
        answers = [[incident()], [decision()], [{"n": 0}]]
        with (patch.object(reports, "requests_near", AsyncMock(return_value=rows)), patch.object(reports, "_rows", AsyncMock(side_effect=answers)),
              patch.object(reports.db, "count_known_user_hits", AsyncMock(return_value=0)),
              patch.object(reports.knowledge, "ip_lookup", AsyncMock(return_value={"matches": []})),
              patch.object(reports, "render", AsyncMock(side_effect=RuntimeError("rendered")))):
            return await reports.write({"source_ip": IP, "seen": T0}, load_policy(), now)

    async def test_waits_until_the_address_is_silent(self):
        rows = [req(0), req(600)]
        self.assertIsNone(await self.run_write(rows, T0 + timedelta(minutes=20)))
        with self.assertRaisesRegex(RuntimeError, "rendered"):
            await self.run_write(rows, T0 + timedelta(minutes=26))

    async def test_daily_limit_and_a_failure_does_not_stop_the_rest(self):
        items = [{"id": 900 + n, "alert_id": f"c-{n}", "source_ip": f"8.8.8.{n}", "seen": T0} for n in range(9)]
        with (patch.object(reports, "waiting", AsyncMock(return_value=items)), patch.object(reports, "_retry", {}) as later,
              patch.object(reports, "_rows", AsyncMock(return_value=[{"n": reports.settings.reports_daily_limit - 2}])),
              patch.object(reports, "write", AsyncMock(side_effect=[RuntimeError("x"), 1, 2, 3])) as write, patch("sys.stderr")):
            self.assertEqual(await reports.turn(), 2)
            self.assertEqual(write.await_count, 3)
            self.assertEqual(list(later), [900])


class Access(unittest.TestCase):
    def test_reports_need_a_login(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        app = FastAPI()
        app.include_router(reports.router)
        with patch.object(reports.settings, "operation_key", "fixture"):
            client = TestClient(app)
            for path in ("/api/v1/reports", "/api/v1/reports/1/pdf"):
                self.assertEqual(client.get(path).status_code, 403, path)


if __name__ == "__main__":
    unittest.main()
