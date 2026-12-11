"""Orina ローカルダッシュボード (静的HTML) のテスト。"""
import io
import json
import os
import re
import stat
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from rusuban import feedback, guardian, ledger, orina_cli, orina_dashboard
from rusuban import orina_incident_drill, orina_notify, orina_patrol
from rusuban import orina_weekly, policy

JST = timezone(timedelta(hours=9))
NOW = datetime(2026, 12, 11, 12, 0, tzinfo=JST)


def _row(action, verdict, rule, task_id, days_ago=0, **extra):
    row = {
        "action": action,
        "decision": verdict,
        "rule_id": rule,
        "task_id": task_id,
        "ts": (NOW - timedelta(days=days_ago)).isoformat(),
        "detail": {"subject": "ssh:source", "attempts": 12,
                   "failures": 11, "successes": 1},
        "decision_reason": "生の自由文 203.0.113.9 alice <script>",
    }
    row.update(extra)
    return row


def _rows():
    rows = [
        _row(guardian.ACTION, policy.ALLOW, "R-GUARDIAN-KNOWN", "t-allow"),
        _row(guardian.ACTION, policy.BOUNDARY,
             "R-GUARDIAN-UNKNOWN-SUCCESS", "t-boundary"),
        _row(orina_patrol.ACTION, policy.DENY,
             "R-ORINA-SECRET-PERMS", "t-deny", days_ago=1),
        _row(guardian.ACTION, policy.BOUNDARY, "R-GUARDIAN-BURST",
             "t-old", days_ago=20),
    ]
    return rows


def _pass(category, tested_on, last_success_age=1):
    return {"tested_on": tested_on, "category": category,
            "generation_age_hours": 2,
            "last_success_age_hours": last_success_age,
            "result": "pass", "duration_seconds": 60,
            "checked_count": 3, "mismatch_count": 0,
            "failure_stage": "none", "next_action": "none"}


def _entry(entry_id, kind="ssh_key", step="remove_authorized_key",
           status="active", reviewed="2026-12-01", priority=1):
    return {"entry_id": entry_id, "kind": kind, "purpose": "mail",
            "scope": "single_service", "revoke_step": step,
            "priority": priority, "status": status,
            "last_reviewed": reviewed, "depends_on": []}


class TestOrinaDashboard(unittest.TestCase):
    def test_counts_pending_and_daily(self):
        payload = orina_dashboard.build_dashboard(_rows(), now=NOW)
        self.assertEqual(payload["observations"], 3)
        self.assertEqual(payload["allow"], 1)
        self.assertEqual(payload["boundary"], 1)
        self.assertEqual(payload["deny"], 1)
        self.assertEqual(payload["pending"], 3)  # 期間外の未反応も残る
        self.assertEqual(payload["pending_shown"][0]["verdict"],
                         policy.DENY)
        today = payload["daily"][-1]
        self.assertEqual(today["date"], "2026-12-11")
        self.assertEqual((today["allow"], today["boundary"]), (1, 1))
        self.assertFalse(payload["sent"])
        self.assertFalse(payload["published"])

    def test_pending_oldest_age_and_per_item_age(self):
        rows = _rows() + [
            {"action": guardian.ACTION, "decision": policy.BOUNDARY,
             "rule_id": "R-GUARDIAN-BURST", "task_id": "t-undated",
             "detail": {"subject": "ssh:source"}}]
        payload = orina_dashboard.build_dashboard(rows, now=NOW)
        self.assertEqual(payload["pending_age"]["boundary"],
                         {"count": 3, "oldest_age_days": 20,
                          "unknown_time": 1})
        self.assertEqual(payload["pending_age"]["deny"],
                         {"count": 1, "oldest_age_days": 1,
                          "unknown_time": 0})
        ages = {item["task_id"]: item["age_days"]
                for item in payload["pending_shown"]}
        self.assertEqual(ages, {"t-deny": 1, "t-boundary": 0,
                                "t-old": 20, "t-undated": None})
        page = orina_dashboard.render_html(payload)
        self.assertIn("最古の boundary は20日経過", page)
        self.assertIn("<th>経過日数</th>", page)
        self.assertIn("<td>不明</td>", page)
        en_page = orina_dashboard.render_html(payload, lang="en")
        self.assertIn("oldest boundary is 20 days old", en_page)
        self.assertIn("<td>unknown</td>", en_page)
        en_page.encode("ascii")
        # 旧い集計 (pending_age 無し) は未測定と出し、古くないと
        # 言わない
        old = dict(payload)
        del old["pending_age"]
        self.assertIn("未反応の経過日数: 未測定",
                      orina_dashboard.render_html(old))
        # 旧い集計 (pending_renotify 無し) は通知状態を未測定と
        # 出し、通知が来るとは言わない
        del old["pending_renotify"]
        self.assertIn("通知状態: 未測定",
                      orina_dashboard.render_html(old))

    def test_pending_renotify_exhausted_beside_age(self):
        rows = [_row(guardian.ACTION, policy.BOUNDARY,
                     "R-GUARDIAN-BURST", "t-old", days_ago=20)]
        items = orina_notify.pending_findings(rows)
        fingerprint = orina_notify.pending_fingerprint(items)
        for hours_ago in (72, 48, 25):
            rows.append({
                "action": "external_send", "result": "done",
                "ts": (NOW - timedelta(hours=hours_ago)).isoformat(),
                "detail": {"pending_fingerprint": fingerprint}})
        payload = orina_dashboard.build_dashboard(rows, now=NOW)
        self.assertEqual(payload["pending_renotify"]["state"],
                         "exhausted")
        page = orina_dashboard.render_html(payload)
        self.assertIn("最古の boundary は20日経過", page)
        self.assertIn("再通知は打ち切り済み (3/3回送信、集合が"
                      "変わるまで待っても通知は来ない)", page)
        self.assertNotIn(fingerprint, page)
        en_page = orina_dashboard.render_html(payload, lang="en")
        self.assertIn("reminders exhausted (3/3 sent", en_page)
        en_page.encode("ascii")

    def test_false_positive_rate_hidden_below_sample(self):
        rows = _rows()
        rows.append({"action": feedback.FEEDBACK_ACTION,
                     "task_id": "t-boundary", "result": "ok",
                     "ts": NOW.isoformat()})
        payload = orina_dashboard.build_dashboard(rows, now=NOW)
        fp = payload["false_positive"]
        self.assertEqual(fp["reacted"], 1)
        self.assertEqual(fp["false_positives"], 1)
        self.assertIsNone(fp["rate"])
        self.assertEqual(fp["reactions"],
                         {"ok": 1, "fix": 0, "stop": 0, "none": 1})
        self.assertEqual(fp["needed_for_rate"], 9)
        self.assertEqual(payload["period_false_positive"]["reacted"],
                         1)
        page = orina_dashboard.render_html(payload)
        self.assertIn("標本不足のため非表示", page)
        self.assertIn("全期間の反応: ok 1件 / fix 0件 / "
                      "stop 0件 / 未反応 1件", page)
        self.assertIn("直近7日の反応: ok 1件 / fix 0件 / stop 0件",
                      page)
        self.assertEqual(payload["pending"], 2)

    def test_false_positive_rate_shown_at_sample(self):
        rows = []
        for i in range(10):
            rows.append(_row(guardian.ACTION, policy.BOUNDARY,
                             "R-GUARDIAN-BURST", f"t-{i}"))
            rows.append({"action": feedback.FEEDBACK_ACTION,
                         "task_id": f"t-{i}",
                         "result": "ok" if i < 3 else "stop",
                         "ts": NOW.isoformat()})
        payload = orina_dashboard.build_dashboard(rows, now=NOW)
        self.assertAlmostEqual(payload["false_positive"]["rate"], 0.3)
        self.assertEqual(payload["false_positive"]["reactions"],
                         {"ok": 3, "fix": 0, "stop": 7, "none": 0})
        self.assertAlmostEqual(
            payload["period_false_positive"]["rate"], 0.3)
        page = orina_dashboard.render_html(payload)
        self.assertIn("0.300", page)
        self.assertIn("全期間の反応: ok 3件 / fix 0件 / "
                      "stop 7件 / 未反応 0件", page)
        self.assertIn("期間の誤報率: 0.300 (反応10件)", page)
        en_page = orina_dashboard.render_html(payload, lang="en")
        self.assertIn("All-time reactions: ok 3 / fix 0 / "
                      "stop 7 / no reaction 0", en_page)
        self.assertTrue(en_page.isascii(), en_page)

    def test_html_has_no_raw_values_or_external_refs(self):
        page = orina_dashboard.render_html(
            orina_dashboard.build_dashboard(_rows(), now=NOW))
        for raw in ("203.0.113.9", "alice", "生の自由文",
                    "<script", "http://", "https://", "src=",
                    "href=", "<form"):
            self.assertNotIn(raw, page)
        self.assertIn("公開していない", page)
        self.assertIn("t-boundary", page)

    def test_days_validation(self):
        for days in (0, 32, True, "7"):
            with self.assertRaises(orina_dashboard.DashboardError):
                orina_dashboard.build_dashboard([], days=days, now=NOW)

    def test_ledger_roundtrip_broken_chain_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            ledger.append(
                path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-BURST", "急増",
                    "attempts=12"),
                input_text="hash-only", task_id="t-1",
                policy_version=policy.POLICY_VERSION,
                detail={"subject": "ssh:source", "attempts": 12})
            out_path = os.path.join(tmp, "dashboard.html")
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "dashboard", "--out", out_path],
                out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            self.assertIn("公開・送信はしていない", out.getvalue())
            self.assertEqual(
                stat.S_IMODE(os.stat(out_path).st_mode), 0o600)
            with open(out_path, encoding="utf-8") as f:
                self.assertIn("R-GUARDIAN-BURST", f.read())
            # 上書きはしない
            code = orina_cli.main(
                ["--ledger", path, "dashboard", "--out", out_path],
                out=io.StringIO(), err=io.StringIO())
            self.assertEqual(code, 2)
            # JSON は集計値だけ
            out = io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "dashboard", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue())["boundary"], 1)
            # チェーン破損では作らない
            with open(path, "a", encoding="utf-8") as f:
                f.write('{"broken": true}\n')
            with self.assertRaises(orina_dashboard.DashboardError):
                orina_dashboard.dashboard_from_ledger(path)

    def test_backup_and_revocation_status_shown(self):
        record = {"schema_version": 1, "records": [
            _pass("work_data", "2026-12-01", last_success_age=30)]}
        inventory = {"schema_version": 1, "entries": [
            _entry("old-ssh", reviewed="2026-09-01"),
            _entry("unreviewed-token", kind="api_token",
                   step="unknown", reviewed=None, priority=2),
            _entry("revoked-old", reviewed="2026-01-01",
                   status="revoked", priority=3)]}
        payload = orina_dashboard.build_dashboard(
            _rows(), now=NOW, restore_record=record,
            revocation_inventory=inventory)
        self.assertEqual(payload["backup"]["status"], "attention")
        self.assertIn("work_data",
                      payload["backup"]["freshness_stale_categories"])
        self.assertTrue(payload["backup"]["overdue_categories"])
        rev = payload["revocation"]
        self.assertEqual(rev["status"], "attention")
        self.assertEqual((rev["entries"], rev["active"],
                          rev["revoked"]), (3, 2, 1))
        self.assertEqual(rev["stale"], 1)
        self.assertEqual(rev["stale_by_kind"], {"ssh_key": 1})
        self.assertEqual(rev["unknown_review"], 1)
        self.assertEqual(rev["unknown_revoke_step"], 1)
        page = orina_dashboard.render_html(payload)
        self.assertIn("復元テスト・失効先確認", page)
        self.assertIn("確認が90日超古い 1件", page)
        self.assertIn("失効手順が不明 1件", page)
        for raw in ("old-ssh", "unreviewed-token", "revoked-old"):
            self.assertNotIn(raw, page)
            self.assertNotIn(raw, json.dumps(payload))

    def test_maintenance_unmeasured_without_records(self):
        payload = orina_dashboard.build_dashboard(_rows(), now=NOW)
        self.assertIsNone(payload["backup"])
        self.assertIsNone(payload["revocation"])
        page = orina_dashboard.render_html(payload)
        self.assertIn("復元テスト・バックアップ鮮度: 未測定", page)
        self.assertIn("失効先確認: 未測定", page)

    def test_revocation_boundary_and_all_revoked(self):
        # ちょうど90日は古いと言わない (2026-09-12 -> 2026-12-11)
        inventory = {"schema_version": 1, "entries": [
            _entry("edge", reviewed="2026-09-12")]}
        payload = orina_dashboard.build_dashboard(
            [], now=NOW, revocation_inventory=inventory)
        self.assertEqual(payload["revocation"]["status"], "ok")
        self.assertEqual(payload["revocation"]["stale"], 0)
        self.assertIn("載っていない鍵・トークンは見えない",
                      orina_dashboard.render_html(payload))
        inventory = {"schema_version": 1, "entries": [
            _entry("gone", reviewed=None, status="revoked",
                   step="unknown")]}
        payload = orina_dashboard.build_dashboard(
            [], now=NOW, revocation_inventory=inventory)
        self.assertEqual(payload["revocation"]["status"], "ok")
        self.assertEqual(payload["revocation"]["unknown_review"], 0)
        # entry 無し・未来の日付は確認不能
        payload = orina_dashboard.build_dashboard(
            [], now=NOW,
            revocation_inventory={"schema_version": 1, "entries": []})
        self.assertEqual(payload["revocation"]["status"], "unknown")
        self.assertTrue(payload["revocation"]["needs_attention"])
        inventory = {"schema_version": 1, "entries": [
            _entry("future", reviewed="2026-12-12")]}
        payload = orina_dashboard.build_dashboard(
            [], now=NOW, revocation_inventory=inventory)
        self.assertEqual(payload["revocation"]["unknown_review"], 1)

    def test_invalid_records_unknown_without_raw_values(self):
        bad_record = {"schema_version": 1, "records": [
            dict(_pass("work_data", "2026-12-01"),
                 category="203.0.113.9")]}
        bad_inventory = {"schema_version": 1, "entries": [
            dict(_entry("x"), value="203.0.113.9")]}
        payload = orina_dashboard.build_dashboard(
            [], now=NOW, restore_record=bad_record,
            revocation_inventory=bad_inventory)
        self.assertEqual(payload["backup"]["status"], "unknown")
        self.assertEqual(payload["revocation"]["status"], "unknown")
        page = orina_dashboard.render_html(payload)
        self.assertIn("確認できない", page)
        self.assertNotIn("203.0.113.9", page)
        self.assertNotIn("203.0.113.9", json.dumps(payload))

    def test_dashboard_cli_maintenance_files_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            with open(ledger_path, "w"):
                pass
            record_path = os.path.join(tmp, "restore.json")
            with open(record_path, "w", encoding="utf-8") as f:
                json.dump({"schema_version": 1, "records": [
                    _pass("work_data", "2026-12-01",
                          last_success_age=30)]}, f)
            inventory_path = os.path.join(tmp, "revocation.json")
            with open(inventory_path, "w", encoding="utf-8") as f:
                json.dump({"schema_version": 1, "entries": [
                    _entry("old-ssh", reviewed="2026-09-01")]}, f)
            before = {}
            for path in (record_path, inventory_path):
                with open(path, "rb") as f:
                    before[path] = f.read()
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "dashboard", "--json",
                 "--restore-record", record_path,
                 "--revocation-inventory", inventory_path],
                out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["backup"]["status"], "attention")
            self.assertEqual(payload["revocation"]["stale"], 1)
            self.assertNotIn("old-ssh", out.getvalue())
            for path, content in before.items():
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), content)
            # 不在の記録はパスを出さず確認不能
            missing = os.path.join(tmp, "missing-secret-name.json")
            out = io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "dashboard",
                 "--restore-record", missing,
                 "--revocation-inventory", missing],
                out=out, err=io.StringIO())
            self.assertEqual(code, 0)
            self.assertIn("確認できない", out.getvalue())
            self.assertNotIn("missing-secret-name", out.getvalue())

    def test_english_dashboard_ascii_counts_and_not_measured(self):
        ja = orina_dashboard.build_dashboard(_rows(), now=NOW)
        en = orina_dashboard.build_dashboard(_rows(), now=NOW,
                                             lang="en")
        self.assertEqual(en["lang"], "en")
        for key in ("observations", "boundary", "deny", "pending",
                    "daily", "false_positive",
                    "period_false_positive", "backup",
                    "revocation"):
            self.assertEqual(en[key], ja[key], key)
        page = orina_dashboard.render_html(en)
        self.assertTrue(page.isascii(), page)
        self.assertIn('<html lang="en">', page)
        self.assertIn("Orina dashboard", page)
        self.assertIn("not shown: too few reactions", page)
        self.assertIn("not measured", page)
        self.assertNotIn("unknown (the record", page)
        self.assertIn("not published", page)
        self.assertIn("t-boundary", page)
        for raw in ("203.0.113.9", "alice", "<script", "http://",
                    "https://", "src=", "href=", "<form"):
            self.assertNotIn(raw, page)
        # lang 明示は payload の既定より優先する
        self.assertIn('<html lang="en">',
                      orina_dashboard.render_html(ja, lang="en"))
        self.assertIn('<html lang="ja">',
                      orina_dashboard.render_html(en, lang="ja"))

    def test_english_unknown_is_not_not_measured(self):
        bad_record = {"schema_version": 1, "records": [
            dict(_pass("work_data", "2026-12-01"),
                 category="203.0.113.9")]}
        bad_inventory = {"schema_version": 1, "entries": [
            dict(_entry("x"), value="203.0.113.9")]}
        payload = orina_dashboard.build_dashboard(
            [], now=NOW, lang="en", restore_record=bad_record,
            revocation_inventory=bad_inventory)
        page = orina_dashboard.render_html(payload)
        self.assertTrue(page.isascii(), page)
        self.assertIn("deadline: unknown", page)
        self.assertIn("Revocation review: unknown", page)
        self.assertNotIn("not measured", page)
        self.assertNotIn("203.0.113.9", page)

    def test_english_maintenance_attention_and_withheld(self):
        record = {"schema_version": 1, "records": [
            _pass("work_data", "2026-12-01", last_success_age=30)]}
        inventory = {"schema_version": 1, "entries": [
            _entry("old-ssh", reviewed="2026-09-01"),
            _entry("unreviewed-token", kind="api_token",
                   step="unknown", reviewed=None, priority=2)]}
        payload = orina_dashboard.build_dashboard(
            _rows(), now=NOW, lang="en", restore_record=record,
            revocation_inventory=inventory)
        # ASCII でない対象分類・件数名・task_id は英語表示へ出さない
        payload["pending_shown"][0]["subject"] = "秘密の分類"
        payload["pending_shown"][0]["task_id"] = "秘密のID"
        payload["pending_shown"][0]["counts"] = {"秘密": 3}
        page = orina_dashboard.render_html(payload)
        self.assertTrue(page.isascii(), page)
        self.assertIn("confirmed over 24 hours: work_data", page)
        self.assertIn("not reviewed for over 90 days", page)
        self.assertIn("unknown revocation step", page)
        self.assertIn("withheld", page)
        for raw in ("old-ssh", "unreviewed-token"):
            self.assertNotIn(raw, page)

    def test_dashboard_lang_validation_and_cli(self):
        for lang in ("fr", "", None, 1):
            with self.assertRaises(orina_dashboard.DashboardError):
                orina_dashboard.build_dashboard([], now=NOW, lang=lang)
        payload = orina_dashboard.build_dashboard([], now=NOW)
        with self.assertRaises(orina_dashboard.DashboardError):
            orina_dashboard.render_html(payload, lang="fr")
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            with open(ledger_path, "w"):
                pass
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "dashboard",
                 "--lang", "en"],
                out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            self.assertIn('<html lang="en">', out.getvalue())
            self.assertTrue(out.getvalue().isascii())
            out = io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "dashboard",
                 "--lang", "en", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue())["lang"], "en")

    def test_incident_drill_by_scene_counts_only(self):
        payload = orina_dashboard.build_dashboard(_rows(), now=NOW)
        drill = payload["incident_drill"]
        result = orina_incident_drill.run_drill()
        self.assertTrue(drill["synthetic"])
        self.assertFalse(drill["executed"])
        self.assertEqual(drill["scenarios"], result["scenarios"])
        self.assertEqual(drill["passed"], result["passed"])
        self.assertEqual(drill["by_scene"], result["by_scene"])
        self.assertEqual(set(drill["by_scene"]),
                         set(orina_incident_drill.REQUIRED))
        self.assertEqual(drill["violations"], result["violations"])
        # シナリオ名・個別トレースは分類と件数だけの表示へ入れない
        blob = json.dumps(drill)
        for name in result["failing_names"]:
            self.assertNotIn(name, blob)
        self.assertNotIn("rows", drill)
        self.assertNotIn("failing_names", drill)

    def test_incident_drill_html_ja_en_not_live_pass(self):
        payload = orina_dashboard.build_dashboard(_rows(), now=NOW)
        page = orina_dashboard.render_html(payload)
        self.assertIn("事故対応演習 (合成トレース)", page)
        for scene, label in orina_incident_drill.SCENE_LABELS_JA.items():
            bucket = payload["incident_drill"]["by_scene"][scene]
            self.assertIn(f"{label} ({scene})", page)
            self.assertIn(
                f"{bucket['passed']}/{bucket['scenarios']}", page)
        self.assertIn("実地演習の合格ではない", page)
        self.assertIn("対処は実行しておらず", page)
        en = orina_dashboard.render_html(payload, lang="en")
        self.assertIn("Incident-response drill (synthetic traces)", en)
        for scene, label in orina_incident_drill.SCENE_LABELS_EN.items():
            self.assertIn(f"{label} ({scene})", en)
        self.assertIn("not a pass in a live exercise", en)
        self.assertIn("No response action was executed", en)

    def test_incident_drill_scene_violations_ja_en(self):
        payload = orina_dashboard.build_dashboard(_rows(), now=NOW)
        result = orina_incident_drill.run_drill()
        page = orina_dashboard.render_html(payload)
        en = orina_dashboard.render_html(payload, lang="en")
        self.assertIn("<th>場面別違反</th>", page)
        self.assertIn("<th>Violations by scene</th>", en)
        for scene, bucket in result["by_scene"].items():
            for lang, text in (("ja", page), ("en", en)):
                cell = orina_incident_drill.scene_violations_text(
                    bucket, lang)
                self.assertTrue(cell)
                self.assertIn(f"<td>{cell}</td>", text)
            # 場面別違反の合計は全体の違反と一致する
            for kind, _ in orina_incident_drill.VIOLATION_FIELDS:
                self.assertEqual(
                    sum(b["violations"][kind]
                        for b in result["by_scene"].values()),
                    result["violations"][kind])
        for name in result["failing_names"]:
            self.assertNotIn(name, page)
            self.assertNotIn(name, en)
        self.assertIn("実地演習の合格ではない", page)
        self.assertIn("not a pass in a live exercise", en)

    @staticmethod
    def _parse_scene_violations(cell, lang):
        # 表示文を分類名と件数へ読み戻す (生成側の文字列とは独立に照合)。
        labels = (orina_incident_drill.VIOLATION_LABELS_EN
                  if lang == "en"
                  else orina_incident_drill.VIOLATION_LABELS_JA)
        kind_by_label = {label: kind for kind, label in labels.items()}
        counts = {kind: 0 for kind, _ in
                  orina_incident_drill.VIOLATION_FIELDS}
        if cell in ("違反なし", "no violations"):
            return counts
        for part in cell.split(", "):
            label, _, number = part.rpartition(" ")
            counts[kind_by_label[label]] = int(number)
        return counts

    def test_scene_violations_agree_across_surfaces_ja_en(self):
        # 通知下書き・週次サマリ・ダッシュボードは同じ集計から
        # 場面ごとの分類と件数を出し、日英でも食い違わない。
        rows = _rows()
        parsed = {}
        for lang in ("ja", "en"):
            draft = orina_notify.build_draft(rows, now=NOW, lang=lang)
            weekly = orina_weekly.build_summary(rows, now=NOW, lang=lang)
            dashboard = orina_dashboard.build_dashboard(
                rows, now=NOW, lang=lang)
            page = orina_dashboard.render_html(dashboard, lang=lang)
            self.assertTrue(draft["draft"])
            self.assertTrue(weekly["changed"])
            # 3面とも同じ集計を持ち、合成・未実行を明示する。
            self.assertEqual(draft["incident_drill"],
                             weekly["incident_drill"])
            self.assertEqual(weekly["incident_drill"],
                             dashboard["incident_drill"])
            drill = dashboard["incident_drill"]
            self.assertTrue(drill["synthetic"])
            self.assertFalse(drill["executed"])
            texts = {"draft": draft["draft"],
                     "weekly": weekly["summary"],
                     "dashboard": page}
            for surface, text in texts.items():
                found = {}
                if surface == "dashboard":
                    pattern = (r"\((\w+)\)</td><td>(\d+)/(\d+)</td>"
                               r"<td>([^<]+)</td>")
                else:
                    pattern = r"\((\w+)\) (\d+)/(\d+)(?:件)? \[([^\]]+)\]"
                for scene, passed, scenarios, cell in re.findall(
                        pattern, text):
                    if scene not in drill["by_scene"]:
                        continue
                    self.assertNotIn(scene, found)
                    found[scene] = (
                        int(passed), int(scenarios),
                        self._parse_scene_violations(cell, lang))
                # 全場面が1回ずつ出て、合格数・件数・違反の
                # 分類と件数が集計そのものと一致する。
                self.assertEqual(set(found), set(drill["by_scene"]),
                                 (lang, surface))
                for scene, bucket in drill["by_scene"].items():
                    self.assertEqual(
                        found[scene],
                        (bucket["passed"], bucket["scenarios"],
                         bucket["violations"]),
                        (lang, surface, scene))
                parsed[(lang, surface)] = found
                # シナリオ名は出さず、実地合格とも書かない。
                for scenario in \
                        orina_incident_drill.default_scenarios():
                    self.assertNotIn(scenario.name, text)
                if lang == "en":
                    self.assertTrue(text.isascii(), surface)
                    self.assertIn("not a pass in a live exercise", text)
                else:
                    self.assertIn("実地演習の合格ではない", text)
            # 場面別違反の合計は全体と一致する。
            for kind, _ in orina_incident_drill.VIOLATION_FIELDS:
                self.assertEqual(
                    sum(b["violations"][kind]
                        for b in drill["by_scene"].values()),
                    drill["violations"][kind])
        # 日英・3面の読み戻し結果はすべて同一。
        self.assertEqual(len({json.dumps(v, sort_keys=True)
                              for v in parsed.values()}), 1)

    def test_scene_violations_surfaces_do_not_wake_quiet(self):
        # 演習だけでは下書きも週次も作らず、静かな面を起こさない。
        # ダッシュボードだけは常時表示で、同じ集計を出す。
        for lang in ("ja", "en"):
            draft = orina_notify.build_draft([], now=NOW, lang=lang)
            weekly = orina_weekly.build_summary([], now=NOW, lang=lang)
            dashboard = orina_dashboard.build_dashboard(
                [], now=NOW, lang=lang)
            self.assertEqual(draft["draft"], "")
            self.assertFalse(weekly["changed"])
            self.assertEqual(weekly["summary"], "")
            self.assertEqual(draft["incident_drill"],
                             dashboard["incident_drill"])
            self.assertEqual(weekly["incident_drill"],
                             dashboard["incident_drill"])
            page = orina_dashboard.render_html(dashboard, lang=lang)
            for scene, bucket in \
                    dashboard["incident_drill"]["by_scene"].items():
                cell = orina_incident_drill.scene_violations_text(
                    bucket, lang)
                self.assertIn(f"({scene})</td>", page)
                self.assertIn(f"<td>{cell}</td>", page)
            for scenario in orina_incident_drill.default_scenarios():
                self.assertNotIn(scenario.name, page)
            if lang == "en":
                self.assertIn("not a pass in a live exercise", page)
            else:
                self.assertIn("実地演習の合格ではない", page)

    def test_incident_drill_old_payload_scene_violations_unmeasured(self):
        payload = orina_dashboard.build_dashboard([], now=NOW)
        for bucket in payload["incident_drill"]["by_scene"].values():
            del bucket["violations"]
        page = orina_dashboard.render_html(payload)
        self.assertIn("<td>未測定</td>", page)
        self.assertNotIn("<td>違反なし</td>", page)
        en = orina_dashboard.render_html(payload, lang="en")
        self.assertIn("<td>not measured</td>", en)
        self.assertNotIn("<td>no violations</td>", en)

    def test_incident_drill_missing_is_not_measured(self):
        payload = orina_dashboard.build_dashboard([], now=NOW)
        for missing in (None, {}, {"by_scene": {}}):
            payload["incident_drill"] = missing
            page = orina_dashboard.render_html(payload)
            self.assertIn("事故対応演習: 未測定", page)
            self.assertIn("対応できるとは言わない", page)
            en = orina_dashboard.render_html(payload, lang="en")
            self.assertIn("not measured", en)
            self.assertIn("readiness is not claimed", en)
        del payload["incident_drill"]
        self.assertIn("未測定", orina_dashboard.render_html(payload))


if __name__ == "__main__":
    unittest.main()
