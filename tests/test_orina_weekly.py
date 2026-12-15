"""Orina 週次サマリ生成 (変化があるときだけ)。

静かな週にサマリを作らないこと、前期間との差と新規ルール、
分類と件数だけを入れ自由文や生の値を写さないこと、
壊れた台帳から集計しないことを固定する。
"""
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from rusuban import (feedback, guardian, ledger, orina_cli,
                     orina_dashboard, orina_incident_drill,
                     orina_metrics, orina_notify, orina_patrol,
                     orina_restore_record)
from rusuban import orina_weekly
from rusuban.policy import Decision

JST = timezone(timedelta(hours=9))
NOW = datetime(2026, 12, 11, 2, 33, tzinfo=JST)


def _row(action, verdict, rule_id, task_id, days_ago, **extra):
    row = {"action": action, "decision": verdict, "rule_id": rule_id,
           "task_id": task_id,
           "ts": (NOW - timedelta(days=days_ago)).isoformat(
               timespec="seconds"),
           "detail": {}}
    row.update(extra)
    return row


def _pass(category, tested_on, last_success_age=1):
    return {"tested_on": tested_on, "category": category,
            "generation_age_hours": 2,
            "last_success_age_hours": last_success_age,
            "result": "pass", "duration_seconds": 60,
            "checked_count": 3, "mismatch_count": 0,
            "failure_stage": "none", "next_action": "none"}


def _record(*records):
    return {"schema_version": 1, "records": list(records)}


def _entry(entry_id, kind="ssh_key", step="remove_authorized_key",
           status="active", reviewed="2026-12-01", priority=1):
    return {"entry_id": entry_id, "kind": kind, "purpose": "mail",
            "scope": "single_service", "revoke_step": step,
            "priority": priority, "status": status,
            "last_reviewed": reviewed, "depends_on": []}


def _inventory(*entries):
    return {"schema_version": 1, "entries": list(entries)}


class OrinaWeeklyTest(unittest.TestCase):
    def test_quiet_week_makes_no_summary(self):
        self.assertFalse(orina_weekly.build_summary([], now=NOW)["changed"])
        # allow の繰り返しだけ (前期間にも同じルール) は変化なし
        rows = [
            _row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN", "a1", 10),
            _row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN", "a2", 1),
            _row(orina_patrol.ACTION, "allow", "R-ORINA-OK", "p1", 9),
            _row(orina_patrol.ACTION, "allow", "R-ORINA-OK", "p2", 2),
        ]
        payload = orina_weekly.build_summary(rows, now=NOW)
        self.assertFalse(payload["changed"])
        self.assertEqual(payload["summary"], "")
        self.assertEqual(payload["observations"], 2)
        self.assertFalse(payload["sent"])

    def test_boundary_delta_new_rule_and_pending(self):
        rows = [
            _row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN", "a1", 10),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST", "g1", 1),
            _row(orina_patrol.ACTION, "deny", "R-ORINA-LEDGER-BROKEN",
                 "p1", 0),
        ]
        payload = orina_weekly.build_summary(rows, now=NOW)
        self.assertTrue(payload["changed"])
        self.assertEqual(payload["boundary"], 1)
        self.assertEqual(payload["deny"], 1)
        self.assertEqual(payload["delta"]["boundary"], 1)
        self.assertEqual(payload["delta"]["observations"], 1)
        self.assertEqual(payload["new_rules"],
                         ["R-GUARDIAN-BURST", "R-ORINA-LEDGER-BROKEN"])
        self.assertEqual(payload["pending"], 2)
        self.assertIn("週次サマリ", payload["summary"])
        self.assertIn("未反応の boundary / deny / unknown: 2件", payload["summary"])
        self.assertIn("対処は承認後", payload["summary"])

    def test_unknown_verdict_in_heading_counts(self):
        # 判定不明は観測数に入るため、見出しの内訳 (allow /
        # boundary / deny / unknown) の合計と前期間差も同じ
        # 物差しで出す。判定不明だけの週も変化として出す。
        rows = [
            _row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN", "a1", 1),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p1", 1),
            _row(orina_patrol.ACTION, "odd", "R-TEST", "u1", 1),
            _row(orina_patrol.ACTION, None, "R-TEST", "u2", 10),
        ]
        for lang, heading in (
                ("ja", "観測3件 (allow 1 / boundary 1 / deny 0 "
                       "/ unknown 1)"),
                ("en", "3 observations (allow 1 / boundary 1 / "
                       "deny 0 / unknown 1)")):
            payload = orina_weekly.build_summary(
                rows, now=NOW, lang=lang)
            self.assertEqual(payload["observations"], 3)
            self.assertEqual(payload["unknown"], 1)
            self.assertEqual(
                payload["allow"] + payload["boundary"]
                + payload["deny"] + payload["unknown"],
                payload["observations"])
            self.assertEqual(payload["delta"]["unknown"], 0)
            self.assertIn(heading, payload["summary"])
        only_unknown = orina_weekly.build_summary(
            [_row(orina_patrol.ACTION, "odd", "R-TEST", "u1", 10),
             _row(orina_patrol.ACTION, "odd", "R-TEST", "u2", 1)],
            now=NOW)
        self.assertTrue(only_unknown["changed"])
        self.assertEqual(only_unknown["unknown"], 1)
        self.assertIn("unknown 1", only_unknown["summary"])

    def test_reactions_and_rate_sample_guard(self):
        rows = []
        for i in range(3):
            rows.append(_row(guardian.ACTION, "boundary",
                             "R-GUARDIAN-BURST", f"g{i}", 1))
            rows.append(_row(feedback.FEEDBACK_ACTION, "allow",
                             "R-FEEDBACK", f"g{i}", 1, result="ok"))
        payload = orina_weekly.build_summary(rows, now=NOW)
        self.assertEqual(payload["reactions"]["ok"], 3)
        self.assertIsNone(payload["false_positive"]["rate"])
        self.assertEqual(
            payload["false_positive"]["needed_for_rate"], 8)
        self.assertIn("誤報率は標本不足のため非表示 (反応3件 / "
                      "下限11件、あと8件)", payload["summary"])
        self.assertNotIn("誤報率: ", payload["summary"])
        for i in range(3, 11):
            rows.append(_row(guardian.ACTION, "boundary",
                             "R-GUARDIAN-BURST", f"g{i}", 1))
            rows.append(_row(feedback.FEEDBACK_ACTION, "allow",
                             "R-FEEDBACK", f"g{i}", 1, result="ok"))
        payload = orina_weekly.build_summary(rows, now=NOW)
        self.assertEqual(payload["false_positive"]["rate"], 1.0)
        self.assertIn("誤報率: 1.000 (反応11件)", payload["summary"])

    def test_rate_boundary_9_10_11_across_surfaces(self):
        # 合成のみ。製品フローは反応10件超で誤報率を表示する
        # ため、9件・10件は全表示面で非表示 (あと2件・1件)、
        # 11件で初めて率が出る。report・weekly・dashboard
        # (全期間と期間)・metrics で同じ物差しか確かめる。
        def rows_for(total):
            rows = []
            for i in range(total):
                result = ("ok" if i < 6 else
                          "fix" if i < 9 else "stop")
                rows.append(_row(guardian.ACTION, "boundary",
                                 "R-GUARDIAN-BURST", f"g{i}", 1))
                rows.append(_row(feedback.FEEDBACK_ACTION, "allow",
                                 "R-FEEDBACK", f"g{i}", 1,
                                 result=result))
            return rows

        for total, needed in ((9, 2), (10, 1)):
            rows = rows_for(total)
            report = guardian.false_positive_report(rows)
            weekly = orina_weekly.build_summary(rows, now=NOW)
            dashboard = orina_dashboard.build_dashboard(
                rows, now=NOW)
            metrics = orina_metrics.build_snapshot(rows, now=NOW)
            self.assertEqual(report["reacted"], total)
            self.assertIsNone(report["false_positive_rate"])
            self.assertIsNone(weekly["false_positive"]["rate"])
            self.assertEqual(
                weekly["false_positive"]["needed_for_rate"], needed)
            self.assertIn(
                f"誤報率は標本不足のため非表示 (反応{total}件 / "
                f"下限11件、あと{needed}件)", weekly["summary"])
            self.assertIsNone(dashboard["false_positive"]["rate"])
            self.assertEqual(
                dashboard["false_positive"]["needed_for_rate"],
                needed)
            self.assertIsNone(
                dashboard["period_false_positive"]["rate"])
            self.assertIn(
                f"誤報率: 標本不足のため非表示 (反応{total}件 / "
                "下限11件)",
                orina_dashboard.render_html(dashboard))
            reactions = metrics["real"]["reactions"]
            self.assertEqual(reactions["reacted"], total)
            self.assertIsNone(reactions["false_positive_rate"])
            self.assertEqual(reactions["needed_for_rate"], needed)

        rows = rows_for(11)
        report = guardian.false_positive_report(rows)
        weekly = orina_weekly.build_summary(rows, now=NOW)
        dashboard = orina_dashboard.build_dashboard(rows, now=NOW)
        metrics = orina_metrics.build_snapshot(rows, now=NOW)
        for rate in (report["false_positive_rate"],
                     weekly["false_positive"]["rate"],
                     dashboard["false_positive"]["rate"],
                     dashboard["period_false_positive"]["rate"],
                     metrics["real"]["reactions"]
                     ["false_positive_rate"]):
            self.assertAlmostEqual(rate, 6 / 11)
        self.assertEqual(
            weekly["false_positive"]["needed_for_rate"], 0)
        self.assertIn("誤報率: 0.545 (反応11件)",
                      weekly["summary"])
        self.assertIn("誤報率: 0.545 (反応11件)",
                      orina_dashboard.render_html(dashboard))
        self.assertEqual(
            metrics["real"]["reactions"]["needed_for_rate"], 0)

    def test_reactions_count_latest_boundary_only(self):
        # 同じ所見への再申告・訂正、対応する boundary が無い反応、
        # allow への反応では標本を水増しできない
        rows = [
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g1", 1),
            _row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN",
                 "a1", 1),
        ]
        for _ in range(10):
            rows.append(_row(feedback.FEEDBACK_ACTION, "allow",
                             "R-FEEDBACK", "g1", 1, result="ok"))
            rows.append(_row(feedback.FEEDBACK_ACTION, "allow",
                             "R-FEEDBACK", "orphan", 1, result="ok"))
            rows.append(_row(feedback.FEEDBACK_ACTION, "allow",
                             "R-FEEDBACK", "a1", 1, result="ok"))
        # 最新申告は stop への訂正
        rows.append(_row(feedback.FEEDBACK_ACTION, "allow",
                         "R-FEEDBACK", "g1", 0, result="stop"))
        payload = orina_weekly.build_summary(rows, now=NOW)
        self.assertEqual(payload["reactions"],
                         {"ok": 0, "fix": 0, "stop": 1})
        self.assertIsNone(payload["false_positive"]["rate"])
        self.assertIn("boundary への本人の反応1件 "
                      "(ok 0 / fix 0 / stop 1)", payload["summary"])
        en = orina_weekly.build_summary(rows, now=NOW, lang="en")
        self.assertEqual(en["false_positive"],
                         payload["false_positive"])
        self.assertIn("False-positive rate not shown: too few "
                      "reactions (1 of 11; 10 more needed)",
                      en["summary"])
        en["summary"].encode("ascii")

    def test_free_text_and_raw_values_never_copied(self):
        rows = [_row(
            guardian.ACTION, "boundary", "203.0.113.9", "g1", 1,
            decision_reason="@everyone 203.0.113.9 admin",
            target="203.0.113.9",
            detail={"subject": "/home/user/.ssh/id_rsa"})]
        payload = orina_weekly.build_summary(rows, now=NOW)
        for leaked in ("@everyone", "203.0.113.9", "admin",
                       "/home/user", "id_rsa"):
            self.assertNotIn(leaked, payload["summary"])
            self.assertNotIn(leaked, json.dumps(payload))
        self.assertIn("R-UNKNOWN", payload["summary"])

    def test_undated_future_and_old_pending(self):
        rows = [
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "old", 30),
            {"action": guardian.ACTION, "decision": "allow",
             "rule_id": "R-GUARDIAN-KNOWN", "task_id": "x"},
            _row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN",
                 "future", -1),
        ]
        payload = orina_weekly.build_summary(rows, now=NOW)
        # 期間内は静かでも未反応の残りがあるのでサマリを作る
        self.assertTrue(payload["changed"])
        self.assertEqual(payload["observations"], 0)
        self.assertEqual(payload["pending"], 1)
        self.assertEqual(payload["undated_rows"], 1)
        self.assertEqual(payload["future_rows"], 1)
        self.assertIn("期間集計に入れていない", payload["summary"])

    def test_pending_oldest_age_by_verdict_and_unknown_time(self):
        rows = [
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g-old", 20),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g-new", 1),
            _row(orina_patrol.ACTION, "deny", "R-ORINA-SECRET-PERMS",
                 "p1", 3),
            {"action": guardian.ACTION, "decision": "boundary",
             "rule_id": "R-GUARDIAN-BURST", "task_id": "g-undated",
             "detail": {}},
        ]
        payload = orina_weekly.build_summary(rows, now=NOW)
        self.assertEqual(payload["pending_age"], {
            "boundary": {"count": 3, "oldest_age_days": 20,
                         "unknown_time": 1},
            "deny": {"count": 1, "oldest_age_days": 3,
                     "unknown_time": 0},
            "unknown": {"count": 0, "oldest_age_days": None,
                        "unknown_time": 0},
            "unknown_time": 1, "oldest_age_days": 20})
        self.assertIn("未反応の boundary / deny / unknown: 4件 "
                      "(最古の boundary は20日経過、"
                      "最古の deny は3日経過、"
                      "時刻不明1件分は実際は古い可能性がある)",
                      payload["summary"])
        en = orina_weekly.build_summary(rows, now=NOW, lang="en")
        self.assertEqual(en["pending_age"], payload["pending_age"])
        self.assertIn("oldest boundary is 20 days old", en["summary"])
        en["summary"].encode("ascii")

    def test_pending_age_resets_after_reaction_and_future_unknown(self):
        # 集約所見は反応後の再記録から数え直し、反応済みの古い
        # 所見や未来の記録で最古を水増し・確定しない
        rows = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-PUBLIC-PORT", "p-old", 20,
                 detail={"subject": "port:public"}),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "p-old", 19, result="ok"),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-PUBLIC-PORT", "p-new", 2,
                 detail={"subject": "port:public"}),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g-future", -1),
        ]
        payload = orina_weekly.build_summary(rows, now=NOW)
        self.assertEqual(payload["pending"], 2)
        self.assertEqual(
            payload["pending_age"]["boundary"],
            {"count": 2, "oldest_age_days": 2, "unknown_time": 1})
        # 未来だけなら経過日数は不明で、0日とは書かない
        future_only = orina_weekly.build_summary(rows[3:], now=NOW)
        self.assertIsNone(
            future_only["pending_age"]["boundary"]["oldest_age_days"])
        self.assertIn("最古の boundary の経過日数は不明",
                      future_only["summary"])
        self.assertNotIn("0日経過", future_only["summary"])

    def test_pending_renotify_exhausted_beside_age(self):
        rows = [_row(guardian.ACTION, "boundary",
                     "R-GUARDIAN-BURST", "g-old", 20)]
        items = orina_notify.pending_findings(rows)
        fingerprint = orina_notify.pending_fingerprint(items)

        def sent(hours_ago, fp=fingerprint):
            return {"action": "external_send", "result": "done",
                    "ts": (NOW - timedelta(
                        hours=hours_ago)).isoformat(),
                    "detail": {"pending_fingerprint": fp}}

        # 未送信・間隔待ち・再通知可を分ける
        fresh = orina_weekly.build_summary(rows, now=NOW)
        self.assertEqual(fresh["pending_renotify"]["state"],
                         "not_notified")
        self.assertIn("通知はまだ無い (0/3回)", fresh["summary"])
        waiting = orina_weekly.build_summary(
            rows + [sent(1)], now=NOW)
        self.assertEqual(waiting["pending_renotify"]["state"],
                         "waiting_interval")
        self.assertIn("次の再通知は", waiting["summary"])
        ready = orina_weekly.build_summary(
            rows + [sent(25)], now=NOW)
        self.assertEqual(ready["pending_renotify"]["state"],
                         "ready_to_renotify")
        # 3回送り切ったら、古さと並べて「待っても来ない」と出す。
        # 指紋そのものは weekly へ出さない
        exhausted = orina_weekly.build_summary(
            rows + [sent(72), sent(48), sent(25)], now=NOW)
        self.assertEqual(exhausted["pending_renotify"], {
            "state": "exhausted", "sent_count": 3,
            "max_notifications": 3, "interval_hours": 24,
            "next_eligible_at": None, "exhausted": True,
            "eligible": False,
            "legacy_sends_without_fingerprint": 0})
        self.assertIn("最古の boundary は20日経過)。再通知は"
                      "打ち切り済み (3/3回送信、集合が変わるまで"
                      "待っても通知は来ない)",
                      exhausted["summary"])
        self.assertNotIn(fingerprint, json.dumps(exhausted))
        en = orina_weekly.build_summary(
            rows + [sent(72), sent(48), sent(25)], now=NOW,
            lang="en")
        self.assertIn("reminders exhausted (3/3 sent; no further "
                      "notification will arrive", en["summary"])
        en["summary"].encode("ascii")
        # 集合が変われば打ち切りは引き継がれない
        changed = orina_weekly.build_summary(
            rows + [sent(72), sent(48), sent(25),
                    _row(guardian.ACTION, "boundary",
                         "R-GUARDIAN-BURST", "g-new", 0)], now=NOW)
        self.assertEqual(changed["pending_renotify"]["state"],
                         "not_notified")
        # 指紋の無い旧送信は回数へ数えず、実際は多い可能性を書く
        legacy = orina_weekly.build_summary(
            rows + [{"action": "external_send", "result": "done",
                     "ts": NOW.isoformat(), "detail": {}}], now=NOW)
        self.assertEqual(
            legacy["pending_renotify"]
            ["legacy_sends_without_fingerprint"], 1)
        self.assertIn("実際は多い可能性がある", legacy["summary"])
        # 未反応が無ければ通知状態の注記は出さない
        quiet = orina_weekly.build_summary([], now=NOW)
        self.assertEqual(quiet["pending_renotify"]["state"],
                         "no_pending")

    def test_days_validation(self):
        for bad in (0, 32, True, "7"):
            with self.assertRaises(orina_weekly.WeeklySummaryError):
                orina_weekly.build_summary([], days=bad, now=NOW)
        with self.assertRaises(orina_weekly.WeeklySummaryError):
            orina_weekly.build_summary([], now=datetime(2026, 12, 11))

    def test_ledger_round_trip_broken_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            payload = orina_weekly.summary_from_ledger(path, now=NOW)
            self.assertFalse(payload["changed"])
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "weekly-summary", "--json"],
                out=out, err=err)
            self.assertEqual(code, 0)
            self.assertFalse(json.loads(out.getvalue())["changed"])
            self.assertFalse(os.path.exists(path))
            out = io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "weekly-summary"], out=out, err=err)
            self.assertEqual(code, 0)
            self.assertIn("変化はない", out.getvalue())
            with open(path, "w", encoding="utf-8") as f:
                f.write("not json\n")
            with self.assertRaises(orina_weekly.WeeklySummaryError):
                orina_weekly.summary_from_ledger(path, now=NOW)
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "weekly-summary"], out=out, err=err)
            self.assertEqual(code, 1)
            self.assertIn("チェーンが切れている", err.getvalue())

    def test_backup_stale_and_overdue_wake_quiet_week(self):
        # 静かな週でも、記録上24時間超と期限切れは変化として出す
        record = _record(_pass("work_data", "2026-12-01",
                               last_success_age=30))
        payload = orina_weekly.build_summary(
            [], now=NOW, restore_record=record)
        self.assertTrue(payload["changed"])
        backup = payload["backup"]
        self.assertEqual(backup["status"], "attention")
        self.assertEqual(backup["freshness_stale_categories"],
                         ["work_data"])
        self.assertIn("ledger_config",
                      backup["freshness_unknown_categories"])
        self.assertIn("ledger_config", backup["overdue_categories"])
        self.assertNotIn("work_data", backup["overdue_categories"])
        self.assertEqual(backup["next_due"],
                         {"category": "work_data",
                          "due_on": "2027-03-03"})
        self.assertIn("バックアップ鮮度 (記録上): 24時間超が確定: "
                      "work_data", payload["summary"])
        self.assertIn("復元テスト期限: 四半期期限切れ・合格記録なし:",
                      payload["summary"])
        self.assertIn("次回期限 2027-03-03 (work_data、最終合格+92日)",
                      payload["summary"])

    def test_backup_fresh_and_in_deadline_stays_quiet(self):
        record = _record(*[
            _pass(category, "2026-12-10")
            for category in orina_restore_record.CATEGORIES])
        payload = orina_weekly.build_summary(
            [], now=NOW, restore_record=record)
        self.assertFalse(payload["changed"])
        self.assertEqual(payload["summary"], "")
        self.assertEqual(payload["backup"]["status"], "ok")
        self.assertFalse(payload["backup"]["needs_attention"])
        # 記録を渡さなければ未測定 (null) で、異常なしとは書かない
        payload = orina_weekly.build_summary([], now=NOW)
        self.assertIsNone(payload["backup"])

    def test_backup_due_soon_wakes_quiet_week(self):
        records = [_pass(category, "2026-12-10")
                   for category in orina_restore_record.CATEGORIES
                   if category != "work_data"]
        records.append(_pass("work_data", "2026-09-14"))
        # 鮮度は直近の未確認記録で保ち、期限だけが期間内に来る
        records.append({
            "tested_on": "2026-12-10", "category": "work_data",
            "generation_age_hours": None,
            "last_success_age_hours": 1, "result": "unverified",
            "duration_seconds": None, "checked_count": 0,
            "mismatch_count": 0, "failure_stage": "precheck",
            "next_action": "schedule_test"})
        payload = orina_weekly.build_summary(
            [], now=NOW, restore_record=_record(*records))
        self.assertTrue(payload["changed"])
        self.assertEqual(payload["backup"]["due_soon_categories"],
                         ["work_data"])
        self.assertEqual(payload["backup"]["overdue_categories"], [])
        self.assertIn("期間内に期限到来: work_data",
                      payload["summary"])
        self.assertIn("現在も24時間以内の証明ではない",
                      payload["summary"])

    def test_backup_unreadable_and_placeholder_are_unknown(self):
        bad = {"schema_version": 1, "records": [
            dict(_pass("work_data", "2026-12-10"),
                 value="203.0.113.9")]}
        payload = orina_weekly.build_summary(
            [], now=NOW, restore_record=bad)
        self.assertTrue(payload["changed"])
        self.assertEqual(payload["backup"]["status"], "unknown")
        self.assertIn("確認できない", payload["summary"])
        self.assertIn("保てているとは言わない", payload["summary"])
        self.assertNotIn("203.0.113.9", json.dumps(payload))
        # 未実施の雛形だけでは鮮度も期限も保てていると言わない
        payload = orina_weekly.build_summary(
            [], now=NOW,
            restore_record=orina_restore_record.template())
        self.assertTrue(payload["changed"])
        self.assertEqual(
            payload["backup"]["freshness_unknown_categories"],
            list(orina_restore_record.CATEGORIES))
        self.assertEqual(payload["backup"]["overdue_categories"],
                         list(orina_restore_record.CATEGORIES))
        self.assertEqual(payload["backup"]["placeholders"], 1)

    def test_backup_cli_restore_record_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            record_path = os.path.join(tmp, "restore.json")
            with open(record_path, "w", encoding="utf-8") as f:
                json.dump(_record(_pass("work_data", "2026-12-01",
                                        last_success_age=30)), f)
            with open(record_path, encoding="utf-8") as f:
                before = f.read()
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "weekly-summary",
                 "--restore-record", record_path],
                out=out, err=err)
            self.assertEqual(code, 0)
            self.assertIn("バックアップ鮮度", out.getvalue())
            self.assertNotIn(record_path, out.getvalue())
            with open(record_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), before)
            # 読めない記録は確認不能として出し、パスは出さない
            missing = os.path.join(tmp, "missing-secret.json")
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "weekly-summary", "--json",
                 "--restore-record", missing],
                out=out, err=err)
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["backup"]["status"], "unknown")
            self.assertNotIn(missing, out.getvalue())

    def test_revocation_stale_and_unknown_wake_quiet_week(self):
        # 静かな週でも、確認90日超・未確認・手順不明は変化として出す
        inventory = _inventory(
            _entry("old-ssh", reviewed="2026-09-01"),
            _entry("unreviewed-token", kind="api_token",
                   step="unknown", reviewed=None, priority=2),
            _entry("revoked-old", reviewed="2026-01-01",
                   status="revoked", priority=3))
        payload = orina_weekly.build_summary(
            [], now=NOW, revocation_inventory=inventory)
        self.assertTrue(payload["changed"])
        rev = payload["revocation"]
        self.assertEqual(rev["status"], "attention")
        self.assertEqual((rev["entries"], rev["active"],
                          rev["revoked"]), (3, 2, 1))
        self.assertEqual(rev["stale"], 1)
        self.assertEqual(rev["stale_by_kind"], {"ssh_key": 1})
        self.assertEqual(rev["unknown_review"], 1)
        self.assertEqual(rev["unknown_review_by_kind"],
                         {"api_token": 1})
        self.assertEqual(rev["unknown_revoke_step"], 1)
        self.assertIn("失効先確認: entry 3件", payload["summary"])
        self.assertIn("確認が90日超古い 1件 (ssh_key 1件)",
                      payload["summary"])
        self.assertIn("確認日が未記録か未来 1件", payload["summary"])
        self.assertIn("失効手順が不明 1件", payload["summary"])
        for raw in ("old-ssh", "unreviewed-token", "revoked-old"):
            self.assertNotIn(raw, payload["summary"])
            self.assertNotIn(raw, json.dumps(payload))

    def test_revocation_fresh_and_all_revoked_stay_quiet(self):
        # ちょうど90日は古いと言わない (2026-09-12 -> 2026-12-11)
        payload = orina_weekly.build_summary(
            [], now=NOW,
            revocation_inventory=_inventory(
                _entry("edge", reviewed="2026-09-12")))
        self.assertFalse(payload["changed"])
        self.assertEqual(payload["summary"], "")
        self.assertEqual(payload["revocation"]["status"], "ok")
        self.assertEqual(payload["revocation"]["stale"], 0)
        # 全件失効済みなら確認の古さ・手順不明は問わない
        payload = orina_weekly.build_summary(
            [], now=NOW,
            revocation_inventory=_inventory(
                _entry("gone", reviewed=None, status="revoked",
                       step="unknown")))
        self.assertFalse(payload["changed"])
        self.assertEqual(payload["revocation"]["status"], "ok")
        # 渡さなければ未測定 (null) で、異常なしとは書かない
        payload = orina_weekly.build_summary([], now=NOW)
        self.assertIsNone(payload["revocation"])

    def test_revocation_future_and_empty_are_unknown(self):
        payload = orina_weekly.build_summary(
            [], now=NOW,
            revocation_inventory=_inventory(
                _entry("future", reviewed="2026-12-12")))
        self.assertTrue(payload["changed"])
        self.assertEqual(payload["revocation"]["unknown_review"], 1)
        self.assertIn("確認日が未記録か未来 1件", payload["summary"])
        # entry 無しは把握できているとは扱わない
        payload = orina_weekly.build_summary(
            [], now=NOW, revocation_inventory=_inventory())
        self.assertTrue(payload["changed"])
        self.assertEqual(payload["revocation"]["status"], "unknown")
        self.assertTrue(payload["revocation"]["needs_attention"])
        self.assertIn("確認できない", payload["summary"])
        self.assertIn("把握できているとは扱わない",
                      payload["summary"])

    def test_revocation_unreadable_is_unknown_without_raw_values(self):
        bad = _inventory(dict(_entry("x"), value="203.0.113.9"))
        payload = orina_weekly.build_summary(
            [], now=NOW, revocation_inventory=bad)
        self.assertTrue(payload["changed"])
        self.assertEqual(payload["revocation"]["status"], "unknown")
        self.assertIn("確認できない", payload["summary"])
        self.assertNotIn("203.0.113.9", payload["summary"])
        self.assertNotIn("203.0.113.9", json.dumps(payload))

    def test_revocation_cli_inventory_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            inventory_path = os.path.join(tmp, "revocation.json")
            with open(inventory_path, "w", encoding="utf-8") as f:
                json.dump(_inventory(
                    _entry("old-ssh", reviewed="2026-09-01")), f)
            with open(inventory_path, encoding="utf-8") as f:
                before = f.read()
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "weekly-summary",
                 "--revocation-inventory", inventory_path],
                out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            self.assertIn("失効先確認", out.getvalue())
            self.assertIn("確認が90日超古い 1件", out.getvalue())
            self.assertNotIn("old-ssh", out.getvalue())
            self.assertNotIn(inventory_path, out.getvalue())
            with open(inventory_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), before)
            # 読めない記録は確認不能として出し、パスは出さない
            missing = os.path.join(tmp, "missing-secret.json")
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "weekly-summary", "--json",
                 "--revocation-inventory", missing],
                out=out, err=err)
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["revocation"]["status"],
                             "unknown")
            self.assertNotIn(missing, out.getvalue())

    def test_english_summary_ascii_and_counts_unchanged(self):
        rows = [
            _row(guardian.ACTION, "boundary", "203.0.113.9", "g1", 1,
                 decision_reason="@everyone admin"),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK", "g1",
                 1, result="ok"),
        ]
        ja = orina_weekly.build_summary(rows, now=NOW)
        en = orina_weekly.build_summary(rows, now=NOW, lang="en")
        self.assertEqual(en["lang"], "en")
        for key in ("changed", "observations", "boundary", "deny",
                    "reactions", "false_positive", "new_rules",
                    "pending", "delta",
                    "backup", "revocation", "sent"):
            self.assertEqual(en[key], ja[key], key)
        en["summary"].encode("ascii")
        self.assertIn("Orina weekly summary", en["summary"])
        self.assertIn("Unreacted boundary / deny / unknown: 0", en["summary"])
        self.assertIn("too few reactions", en["summary"])
        self.assertIn("only after approval", en["summary"])
        for leaked in ("@everyone", "203.0.113.9", "admin"):
            self.assertNotIn(leaked, en["summary"])
        # 静かな週は英語でも作らない。未指定の保守は未測定のまま
        quiet = orina_weekly.build_summary([], now=NOW, lang="en")
        self.assertFalse(quiet["changed"])
        self.assertEqual(quiet["summary"], "")
        self.assertIsNone(quiet["backup"])
        self.assertIsNone(quiet["revocation"])

    def test_english_maintenance_unknown_and_stale(self):
        en = orina_weekly.build_summary(
            [], now=NOW, lang="en", restore_record={},
            revocation_inventory=_inventory(
                _entry("old-ssh", reviewed="2026-09-01")))
        self.assertTrue(en["changed"])
        en["summary"].encode("ascii")
        self.assertIn("Backup freshness and restore-test deadline: "
                      "unknown", en["summary"])
        self.assertIn("not claimed to be met", en["summary"])
        self.assertIn("Revocation review:", en["summary"])
        self.assertIn("not reviewed for over 90 days", en["summary"])
        self.assertNotIn("old-ssh", en["summary"])

    def test_lang_validation_does_not_echo_value(self):
        for bad in ("fr", "", None, 1):
            with self.assertRaises(
                    orina_weekly.WeeklySummaryError) as ctx:
                orina_weekly.build_summary([], now=NOW, lang=bad)
            self.assertNotIn(repr(bad), str(ctx.exception))

    def test_english_cli_quiet_and_changed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "weekly-summary", "--lang", "en"],
                out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            self.assertIn("No change, so no weekly summary was made",
                          out.getvalue())
            self.assertFalse(os.path.exists(path))
            missing = os.path.join(tmp, "missing-secret.json")
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "weekly-summary", "--lang", "en",
                 "--restore-record", missing],
                out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            self.assertIn("unknown", out.getvalue())
            self.assertIn("(Generated only; not sent)", out.getvalue())
            self.assertNotIn(missing, out.getvalue())
            self.assertFalse(os.path.exists(path))

    def test_incident_drill_does_not_wake_quiet_week(self):
        payload = orina_weekly.build_summary([], now=NOW)
        self.assertFalse(payload["changed"])
        self.assertEqual(payload["summary"], "")
        drill = payload["incident_drill"]
        result = orina_incident_drill.run_drill()
        self.assertTrue(drill["synthetic"])
        self.assertFalse(drill["executed"])
        self.assertEqual(drill["scenarios"], result["scenarios"])
        self.assertEqual(drill["passed"], result["passed"])
        self.assertEqual(drill["by_scene"], result["by_scene"])
        self.assertEqual(set(drill["by_scene"]),
                         set(orina_incident_drill.REQUIRED))
        blob = json.dumps(drill)
        for name in result["failing_names"]:
            self.assertNotIn(name, blob)
        self.assertNotIn("rows", drill)
        self.assertNotIn("failing_names", drill)

    def test_incident_drill_by_scene_in_changed_week_ja_en(self):
        rows = [_row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                     "g1", 1)]
        payload = orina_weekly.build_summary(rows, now=NOW)
        drill = payload["incident_drill"]
        self.assertIn("事故対応演習 (合成トレース)", payload["summary"])
        for scene, label in orina_incident_drill.SCENE_LABELS_JA.items():
            bucket = drill["by_scene"][scene]
            self.assertIn(
                f"{label} ({scene}) {bucket['passed']}/"
                f"{bucket['scenarios']}件", payload["summary"])
        self.assertIn("実地演習の合格ではない", payload["summary"])
        self.assertIn("演習で対処は実行していない", payload["summary"])
        en = orina_weekly.build_summary(rows, now=NOW, lang="en")
        self.assertEqual(en["incident_drill"], drill)
        self.assertTrue(en["summary"].isascii())
        for scene, label in orina_incident_drill.SCENE_LABELS_EN.items():
            bucket = drill["by_scene"][scene]
            self.assertIn(
                f"{label} ({scene}) {bucket['passed']}/"
                f"{bucket['scenarios']}", en["summary"])
        self.assertIn("not a pass in a live exercise", en["summary"])
        self.assertIn("No response action was executed", en["summary"])

    def test_incident_drill_scene_violations_in_changed_week(self):
        rows = [_row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                     "g1", 1)]
        payload = orina_weekly.build_summary(rows, now=NOW)
        drill = payload["incident_drill"]
        for scene, bucket in drill["by_scene"].items():
            text = orina_incident_drill.scene_violations_text(bucket)
            self.assertIn(f"[{text}]", payload["summary"])
        # 場面別の合計は全体の違反件数と食い違わない。
        for kind, _ in orina_incident_drill.VIOLATION_FIELDS:
            self.assertEqual(
                sum(b["violations"][kind]
                    for b in drill["by_scene"].values()),
                drill["violations"][kind])
        for name in orina_incident_drill.run_drill()["failing_names"]:
            self.assertNotIn(name, payload["summary"])
        en = orina_weekly.build_summary(rows, now=NOW, lang="en")
        self.assertTrue(en["summary"].isascii())
        for scene, bucket in drill["by_scene"].items():
            text = orina_incident_drill.scene_violations_text(
                bucket, "en")
            self.assertIn(f"[{text}]", en["summary"])
        self.assertIn("not a pass in a live exercise", en["summary"])

    def test_drill_lines_scene_violations_opt_in_and_unmeasured(self):
        drill = orina_incident_drill.summary()
        # 既定の drill_lines は場面別違反を足さない (各面が明示で有効化)。
        default = "\n".join(orina_notify.drill_lines(drill))
        self.assertNotIn("[", default)
        # 場面別違反の集計が無い旧い集計は未測定で、0件と偽らない。
        old = json.loads(json.dumps(drill))
        for bucket in old["by_scene"].values():
            del bucket["violations"]
        ja = "\n".join(orina_notify.drill_lines(
            old, include_scene_violations=True))
        self.assertEqual(ja.count("[未測定]"), len(old["by_scene"]))
        self.assertNotIn("違反なし", ja)
        en = "\n".join(orina_notify.drill_lines(
            old, "en", include_scene_violations=True))
        self.assertEqual(en.count("[not measured]"),
                         len(old["by_scene"]))
        self.assertNotIn("no violations", en)

    def test_fix_kinds_aggregated_beside_false_positive_rate(self):
        # fix の内訳は最新申告だけ。分類なし旧 fix と形違いは未分類、
        # fix から ok への訂正では内訳からも消える
        rows = []
        kinds = [{"fix_kind": "judgment"}, {"fix_kind": "wording"},
                 {}, {"fix_kind": "bogus"}]
        for i, detail in enumerate(kinds):
            rows.append(_row(guardian.ACTION, "boundary",
                             "R-GUARDIAN-BURST", f"g{i}", 1))
            rows.append(_row(feedback.FEEDBACK_ACTION, "allow",
                             "R-FEEDBACK", f"g{i}", 1, result="fix",
                             detail=detail))
        rows.append(_row(feedback.FEEDBACK_ACTION, "allow",
                         "R-FEEDBACK", "g0", 0, result="fix",
                         detail={"fix_kind": "wording"}))
        payload = orina_weekly.build_summary(rows, now=NOW)
        self.assertEqual(payload["false_positive"]["fix_kinds"],
                         {"judgment": 0, "wording": 2,
                          "unspecified": 2})
        self.assertIn("fix の内訳: 判定 0件 / 文面 2件 / 未分類 2件",
                      payload["summary"])
        en = orina_weekly.build_summary(rows, now=NOW, lang="en")
        self.assertIn("Fix breakdown: judgment 0 / wording 2 / "
                      "unspecified 2", en["summary"])
        en["summary"].encode("ascii")
        rows.append(_row(feedback.FEEDBACK_ACTION, "allow",
                         "R-FEEDBACK", "g1", 0, result="ok"))
        payload = orina_weekly.build_summary(rows, now=NOW)
        self.assertEqual(payload["false_positive"]["fix_kinds"],
                         {"judgment": 0, "wording": 1,
                          "unspecified": 2})

    def test_effectiveness_delta_previous_period_and_synthetic_drill(self):
        # 前期間末の未対処2件 -> 今1件、反応は前期間1件 -> 今2件。
        # ドリルは合成と明記し、前期間記録が無いため差分は未測定。
        rows = [
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g0", 10),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g1", 10),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g2", 9),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "g2", 8, result="ok"),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "g0", 1, result="ok"),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g3", 1),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "g3", 0, result="fix"),
        ]
        payload = orina_weekly.build_summary(rows, now=NOW)
        effect = payload["effectiveness_delta"]
        self.assertEqual(effect["pending"], {
            "current": 1, "previous_period_end": 2, "delta": -1})
        self.assertEqual(effect["reactions"], {
            "current": 2, "previous_period": 1, "delta": 1})
        drill = effect["synthetic_drill"]
        self.assertTrue(drill["synthetic"])
        self.assertIsNone(drill["previous"])
        self.assertIsNone(drill["delta"])
        self.assertEqual(drill["detected"] + 0, drill["attacks"]
                         if drill["detection_rate"] == 1.0
                         else drill["detected"])
        self.assertIn("効果指標の前期間差分: 未対処1件 "
                      "(前期間末2件、差-1)、反応2件 "
                      "(前期間1件、差+1)。検知ドリル (合成):",
                      payload["summary"])
        self.assertIn("ドリル差分は未測定", payload["summary"])
        en = orina_weekly.build_summary(rows, now=NOW, lang="en")
        self.assertEqual(en["effectiveness_delta"], effect)
        self.assertIn("Effectiveness change from the previous "
                      "period: unaddressed 1 (previous period end "
                      "2, change -1); reactions 2 (previous "
                      "period 1, change +1). Detection drill "
                      "(synthetic):", en["summary"])
        en["summary"].encode("ascii")
        # 時刻不明の boundary があると前期間末を確定できない
        undated = dict(rows[0], task_id="gx", ts="not-a-time")
        payload = orina_weekly.build_summary(rows + [undated],
                                             now=NOW)
        self.assertEqual(
            payload["effectiveness_delta"]["pending"], {
                "current": 2, "previous_period_end": None,
                "delta": None})
        self.assertIn("前期間末は時刻不明・未来の行があるため"
                      "未測定で、差分は出さない",
                      payload["summary"])
        # 静かな週でも payload には入るが本文は作らない
        quiet = orina_weekly.build_summary([], now=NOW)
        self.assertFalse(quiet["changed"])
        self.assertEqual(quiet["summary"], "")
        self.assertEqual(
            quiet["effectiveness_delta"]["pending"]["delta"], 0)


    def test_clock_skew_within_tolerance_stays_counted(self):
        # 時計が3分進んだ状態で書かれた行は、補正直後でも
        # weekly・report・通知下書きから外れず、追記も止まらない。
        # 許容 (5分) を超えた未来行は従来どおり止める。
        real = datetime.now(JST).replace(microsecond=0)

        def write(path, offset_minutes):
            class FastClock(datetime):
                @classmethod
                def now(cls, tz=None):
                    return real + timedelta(minutes=offset_minutes)
            original = ledger.datetime
            ledger.datetime = FastClock
            try:
                return ledger.append(
                    path, tier="t", source="s", actor="a",
                    action=guardian.ACTION,
                    decision=Decision("boundary", "R-TEST", "q", "r"),
                    task_id="skew1")
            finally:
                ledger.datetime = original

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            first = write(path, 3)
            self.assertTrue(ledger.verify(path)["ok"])
            report = guardian.report(path)
            self.assertEqual(
                (report["observations"], report["boundary"],
                 report["chain_ok"]), (1, 1, True))
            weekly = orina_weekly.summary_from_ledger(path, now=real)
            self.assertEqual(
                (weekly["observations"], weekly["boundary"],
                 weekly["future_rows"], weekly["pending"]),
                (1, 1, 0, 1))
            self.assertEqual(
                weekly["pending_age"]["oldest_age_days"], 0)
            draft = orina_notify.draft_from_ledger(path, now=real)
            self.assertEqual(draft["pending"], 1)
            second = ledger.append(
                path, tier="t", source="s", actor="a",
                action=guardian.ACTION,
                decision=Decision("allow", "R-TEST", "q", "r"),
                task_id="skew2")
            # 補正後の追記は末尾時刻へ寄せ、巻き戻りで壊さない
            self.assertEqual(second["ts"], first["ts"])
            self.assertTrue(ledger.verify(path)["ok"])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            write(path, 6)
            self.assertFalse(ledger.verify(path)["ok"])
            with self.assertRaises(orina_weekly.WeeklySummaryError):
                orina_weekly.summary_from_ledger(path, now=real)

    def test_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも weekly-summary がその正常さで
        # 誤報率を確定表示せず、設定を引き継いだ verify を先に
        # 出す (相対指定・既定設定の形でも同じ)
        reactions = ["ok"] * 6 + ["fix"] * 3 + ["stop"] * 2

        def seed(path):
            for i, reaction in enumerate(reactions):
                task_id = f"synthetic-{i}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=Decision(
                        "boundary", "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id)
                feedback.record_reaction(
                    path, task_id=task_id, reaction=reaction)

        def tamper(path):
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
            row = json.loads(lines[-1])
            row["result"] = "tampered"
            lines[-1] = json.dumps(
                row, ensure_ascii=False) + "\n"
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(lines)

        saved = os.environ.pop("ORINA_HOME", None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "home")
                os.makedirs(home)
                os.environ["ORINA_HOME"] = home
                default_ledger = os.path.join(
                    home, "ledger.jsonl")
                seed(default_ledger)
                custom = os.path.join(
                    tmp, "custom", "ledger.jsonl")
                os.makedirs(os.path.dirname(custom))
                with open(default_ledger, "rb") as f:
                    ledger_bytes = f.read()
                with open(custom, "wb") as f:
                    f.write(ledger_bytes)
                config_path = os.path.join(home, "config.json")
                with open(config_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"ledger": custom}, f)
                os.chmod(config_path, 0o600)

                def run(argv):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        argv, out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                # 指定先が正常なら反応11件・誤報率6/11が出る
                code, out, err = run(
                    ["weekly-summary", "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertEqual(
                    payload["reactions"],
                    {"ok": 6, "fix": 3, "stop": 2})
                self.assertAlmostEqual(
                    payload["false_positive"]["rate"], 6 / 11)

                tamper(custom)
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(
                    ledger.verify(default_ledger)["ok"])
                before = {}
                for path in (config_path, custom,
                             default_ledger):
                    with open(path, "rb") as f:
                        before[path] = f.read()
                for argv, verify_tail in (
                        (["weekly-summary"], "orina verify"),
                        (["weekly-summary", "--json"],
                         "orina verify"),
                        (["weekly-summary", "--lang", "en"],
                         "orina verify"),
                        (["--config", config_path,
                          "weekly-summary"],
                         f"orina --config {config_path} verify")):
                    code, out, err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail),
                        err)
                    for word in ("誤報率", "false_positive",
                                 "0.545"):
                        self.assertNotIn(word, err, argv)
                for path, data in before.items():
                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), data)

                # 相対指定は設定ファイルの場所基準で同じく止まる
                sub = os.path.join(tmp, "sub")
                os.makedirs(sub)
                with open(os.path.join(sub, "led.jsonl"),
                          "wb") as f:
                    f.write(before[custom])
                rel_config = os.path.join(sub, "config.json")
                with open(rel_config, "w",
                          encoding="utf-8") as f:
                    json.dump({"ledger": "led.jsonl"}, f)
                os.chmod(rel_config, 0o600)
                code, out, err = run(
                    ["--config", rel_config, "weekly-summary"])
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved


if __name__ == "__main__":
    unittest.main()
