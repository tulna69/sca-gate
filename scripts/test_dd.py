"""Unit test cho logic tính SLA theo tier (không cần DefectDojo). Chạy: ./run.sh test"""
import datetime as dt
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import dd  # noqa: E402

TODAY = dt.date(2026, 11, 18)
P0 = {"tier": "P0", "sla_days": 7}
P2 = {"tier": "P2", "sla_days": 30}


def f(date, tags=(), start=None, sev="High"):
    return {"date": date, "tags": list(tags), "sla_start_date": start, "severity": sev}


class Plan(unittest.TestCase):
    def test_first_seen_uses_found_date(self):
        r = dd.plan_one(f("2026-11-10"), P0, 30, TODAY)  # High=30d, P0=7d
        self.assertEqual(r["sla_start_date"], "2026-10-18")  # 11-10 + 7 - 30
        self.assertIn("since-2026-11-10", r["tags"])
        self.assertFalse(r["escalated"])

    def test_idempotent(self):
        first = dd.plan_one(f("2026-11-10"), P0, 30, TODAY)
        again = dd.plan_one(f("2026-11-10", first["tags"], first["sla_start_date"]), P0, 30, TODAY)
        self.assertIsNone(again)

    def test_escalation_resets_clock_to_today(self):
        old = f("2026-01-01", ["tier-P2", "since-2026-01-01"], "2026-01-01")  # đã 10 tháng tuổi
        r = dd.plan_one(old, P0, 30, TODAY)
        self.assertTrue(r["escalated"])
        self.assertIn("since-2026-11-18", r["tags"])
        self.assertIn("tier-P0", r["tags"])
        self.assertNotIn("tier-P2", r["tags"])
        # hạn mới = hôm nay + 7 ngày
        expire = dt.date.fromisoformat(r["sla_start_date"]) + dt.timedelta(days=30)
        self.assertEqual(expire, TODAY + dt.timedelta(days=7))

    def test_deescalation_keeps_original_clock(self):
        old = f("2026-11-01", ["tier-P0", "since-2026-11-01"], "x")
        r = dd.plan_one(old, P2, 30, TODAY)
        self.assertIn("since-2026-11-01", r["tags"])
        self.assertFalse(r["escalated"])

    def test_legacy_finding_without_since_tag(self):
        r = dd.plan_one(f("2026-11-10", ["tier-P0"]), P0, 30, TODAY)
        self.assertIn("since-2026-11-10", r["tags"])
        self.assertFalse(r["escalated"])

    def test_keeps_foreign_tags(self):
        r = dd.plan_one(f("2026-11-10", ["team-x"]), P0, 30, TODAY)
        self.assertIn("team-x", r["tags"])

    def test_owner_tags_added_and_replaced(self):
        r = dd.plan_one(f("2026-11-10", ["owner-app", "fix-by-dev"]), dict(P0, owner="os", team="devops"), 30, TODAY)
        self.assertIn("owner-os", r["tags"])
        self.assertIn("fix-by-devops", r["tags"])
        self.assertNotIn("owner-app", r["tags"])


class Engagement(unittest.TestCase):
    """1 product, nhiều lane: finding chỉ được đọc theo engagement hiện tại."""

    def run_lane(self, engagement, engagements):
        urls = []
        dd.ENGAGEMENT = engagement
        dd.call = lambda m, u, *a, **k: {"results": engagements}
        dd.paged = lambda u: urls.append(u) or [{"id": 1}]
        return dd.live_findings(7), urls

    def test_filters_by_engagement_id(self):
        fs, urls = self.run_lane("image", [{"id": 11, "name": "lockfile"}, {"id": 12, "name": "image"}])
        self.assertEqual(len(fs), 1)
        self.assertIn("test__engagement=12", urls[0])

    def test_missing_engagement_means_nothing_known(self):
        fs, urls = self.run_lane("image", [{"id": 11, "name": "lockfile"}])
        self.assertEqual(fs, [])
        self.assertEqual(urls, [])


if __name__ == "__main__":
    unittest.main()
