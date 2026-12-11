"""復元テスト記録の雛形検証のテスト。値は持たない。"""
import datetime
import io
import json
import os
import stat
import tempfile
import unittest

from rusuban import orina_cli, orina_restore_record as rr

AS_OF = datetime.date(2026, 12, 11)


def _record(**over):
    base = {"tested_on": "2026-12-01", "category": "work_data",
            "generation_age_hours": 5, "last_success_age_hours": 5,
            "result": "pass", "duration_seconds": 600,
            "checked_count": 120, "mismatch_count": 0,
            "failure_stage": "none", "next_action": "cleanup_proposal"}
    base.update(over)
    return base


def _doc(*records):
    return {"schema_version": 1, "records": list(records)}


class TestRestoreRecord(unittest.TestCase):
    def test_template_is_placeholder_not_a_pass(self):
        summary = rr.summarize(rr.template(), as_of=AS_OF)
        self.assertEqual(summary["records"], 0)
        self.assertEqual(summary["placeholders"], 1)
        self.assertEqual(summary["by_result"],
                         {"pass": 0, "fail": 0, "unverified": 0})
        self.assertEqual(set(summary["overdue_categories"]),
                         set(rr.CATEGORIES))
        self.assertFalse(summary["executed"])

    def test_pass_fail_unverified_and_overdue(self):
        doc = _doc(
            _record(),
            _record(category="ledger_config", result="fail",
                    failure_stage="content_check", mismatch_count=2,
                    next_action="investigate_mismatch"),
            _record(category="account_recovery", result="unverified",
                    failure_stage="precheck", duration_seconds=None,
                    checked_count=0, generation_age_hours=None,
                    last_success_age_hours=30,
                    next_action="fix_access"),
            _record(category="revocation_inventory",
                    tested_on="2026-01-01"),
        )
        summary = rr.summarize(doc, as_of=AS_OF)
        self.assertEqual(summary["by_result"],
                         {"pass": 2, "fail": 1, "unverified": 1})
        self.assertEqual(summary["last_pass_on"]["work_data"],
                         "2026-12-01")
        # 四半期超の合格と、合格が無い分類だけが overdue。
        self.assertEqual(
            set(summary["overdue_categories"]),
            {"ledger_config", "account_recovery",
             "revocation_inventory"})
        self.assertEqual(summary["stale_backup_records"], 1)
        self.assertEqual(summary["unmeasured_duration"], 1)
        self.assertEqual(summary["max_duration_seconds"], 600)

    def test_pass_requires_evidence(self):
        for over in ({"duration_seconds": None},
                     {"generation_age_hours": None},
                     {"checked_count": 0},
                     {"mismatch_count": 1},
                     {"failure_stage": "restore"},
                     {"next_action": "fix_backup"}):
            with self.assertRaises(rr.RecordError, msg=str(over)):
                rr.validate(_doc(_record(**over)), as_of=AS_OF)

    def test_fail_and_unverified_need_stage_and_action(self):
        for over in ({"result": "fail"},
                     {"result": "fail", "failure_stage": "restore",
                      "next_action": "none"},
                     {"result": "unverified",
                      "next_action": "fix_access"},
                     {"result": "unverified",
                      "failure_stage": "precheck",
                      "next_action": "none"}):
            with self.assertRaises(rr.RecordError, msg=str(over)):
                rr.validate(_doc(_record(**over)), as_of=AS_OF)

    def test_unknown_keys_and_secret_like_values_rejected(self):
        secret = "x" * 40
        for over in ({"value": "dummy"}, {"path": "/tmp/x"},
                     {"category": secret},
                     {"next_action": "mail someone@example.com"}):
            with self.assertRaises(rr.RecordError) as ctx:
                rr.validate(_doc(_record(**over)), as_of=AS_OF)
            self.assertNotIn(secret, str(ctx.exception))
            self.assertNotIn("example.com", str(ctx.exception))

    def test_bad_numbers_dates_and_placeholder_shape(self):
        for over in ({"checked_count": True},
                     {"duration_seconds": -1},
                     {"mismatch_count": 121},
                     {"tested_on": "2026-12-12"},
                     {"tested_on": "not-a-date"},
                     {"tested_on": None},
                     {"generation_age_hours": 1.5}):
            with self.assertRaises(rr.RecordError, msg=str(over)):
                rr.validate(_doc(_record(**over)), as_of=AS_OF)

    def test_load_is_read_only_and_rejects_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "record.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(_doc(_record()), f)
            with open(path, "rb") as f:
                before = f.read()
            self.assertEqual(rr.load(path)["records"][0]["result"],
                             "pass")
            with open(path, "rb") as f:
                self.assertEqual(f.read(), before)
            with open(path, "w", encoding="utf-8") as f:
                f.write('{"schema_version": 1, "schema_version": 1,'
                        ' "records": []}')
            with self.assertRaises(rr.RecordError):
                rr.load(path)

    def test_cli_template_and_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "record.json")
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(orina_cli.main(
                ["restore-record-template", "--out", path],
                out=out, err=err), 0)
            self.assertEqual(
                stat.S_IMODE(os.stat(path).st_mode), 0o600)
            # 上書き禁止。
            self.assertEqual(orina_cli.main(
                ["restore-record-template", "--out", path],
                out=io.StringIO(), err=io.StringIO()), 2)
            out = io.StringIO()
            self.assertEqual(orina_cli.main(
                ["restore-record-check", "--file", path, "--json"],
                out=out, err=io.StringIO()), 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["records"], 0)
            self.assertFalse(payload["executed"])
            # 壊れた記録は値を出さずに止まる。
            with open(path, "w", encoding="utf-8") as f:
                json.dump(_doc(_record(category="y" * 40)), f)
            err = io.StringIO()
            self.assertEqual(orina_cli.main(
                ["restore-record-check", "--file", path],
                out=io.StringIO(), err=err), 1)
            self.assertNotIn("y" * 40, err.getvalue())

    def test_run_plan_one_category_approval_and_timing(self):
        for category in rr.CATEGORIES:
            plan = rr.run_plan(category)
            self.assertEqual(plan["category"], category)
            self.assertFalse(plan["executed"])
            self.assertTrue(plan["requires_approval"])
            self.assertIn(category, plan["approval_text"])
            self.assertIn("本番への上書き", plan["approval_text"])
            self.assertIn("含まない", plan["approval_text"])
            self.assertEqual(
                [s["stage"] for s in plan["steps"]],
                ["generation_selection", "precheck", "restore",
                 "content_check", "timing", "cleanup"])
            # 記録の骨格は未実施のまま検証を通り、合格に数えない。
            skeleton = plan["record_skeleton"]
            self.assertEqual(skeleton["records"][0]["category"],
                             category)
            summary = rr.summarize(skeleton, as_of=AS_OF)
            self.assertEqual(summary["records"], 0)
            self.assertIn(category, summary["overdue_categories"])
        text = rr.render_run_plan()
        for phrase in ("空の隔離先", "計測開始時刻",
                       "復元開始から中身の確認完了まで",
                       "推定で埋めず未測定", "削除は",
                       "別途本人の承認後", "復元は実行していない",
                       "orina verify"):
            self.assertIn(phrase, text)
        en = rr.render_run_plan("work_data", "en")
        self.assertTrue(en.isascii())
        self.assertIn("empty isolated target", en)
        self.assertIn("separate owner approval", en)
        with self.assertRaises(rr.RecordError):
            rr.run_plan("nope")
        # CLI: 既定は ledger_config 1件、JSONでも実行しない。
        out = io.StringIO()
        self.assertEqual(orina_cli.main(
            ["restore-test-plan", "--json"],
            out=out, err=io.StringIO()), 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["category"], "ledger_config")
        self.assertFalse(payload["executed"])
        self.assertTrue(payload["requires_approval"])

    def test_next_test_queue_deadline_order_and_one_approval(self):
        doc = _doc(
            _record(tested_on="2026-01-01"),  # work_data 期限 2026-04-03
            _record(category="ledger_config",
                    tested_on="2026-08-01"),  # 期限 2026-11-01
            _record(category="account_recovery", result="fail",
                    failure_stage="content_check", mismatch_count=2,
                    next_action="investigate_mismatch"),
            # revocation_inventory は記録なし (合格記録なし)
        )
        summary = rr.summarize(doc, as_of=AS_OF)
        self.assertEqual(
            [e["category"] for e in summary["next_test_queue"]],
            ["account_recovery", "revocation_inventory",
             "work_data", "ledger_config"])
        self.assertEqual(summary["overdue_categories"],
                         [e["category"]
                          for e in summary["next_test_queue"]])
        queue = {e["category"]: e
                 for e in summary["next_test_queue"]}
        self.assertEqual(queue["account_recovery"]["state"],
                         "never_passed")
        self.assertIsNone(queue["account_recovery"]["due_on"])
        self.assertEqual(queue["account_recovery"]["last_result"],
                         "fail")
        self.assertEqual(queue["work_data"]["due_on"], "2026-04-03")
        self.assertEqual(queue["work_data"]["days_overdue"], 252)
        nxt = summary["next_test"]
        self.assertEqual(nxt["category"], "account_recovery")
        self.assertEqual(nxt["remaining_categories"], 3)
        self.assertIn("account_recovery", nxt["approval_text"])
        self.assertIn("含まない", nxt["approval_text"])
        self.assertNotIn("work_data", nxt["approval_text"])
        self.assertFalse(nxt["executed"])
        self.assertTrue(nxt["requires_approval"])
        self.assertEqual(
            nxt["plan_command"],
            "orina restore-test-plan --category account_recovery")
        text = rr.render_text(doc, as_of=AS_OF)
        self.assertIn("次に実施する1分類: account_recovery", text)
        self.assertIn("残り 3 分類はこの承認に含めない", text)
        # 英語でも順序は同じで承認文は1分類だけ。
        en = rr.summarize(doc, as_of=AS_OF, lang="en")
        self.assertTrue(en["next_test"]["approval_text"].isascii())
        self.assertTrue(
            en["next_test"]["plan_command"].endswith("--lang en"))
        self.assertTrue(rr.render_text(doc, as_of=AS_OF,
                                       lang="en").isascii())
        # 全分類が四半期以内に合格していれば次はない。
        fresh = _doc(*[_record(category=c, tested_on="2026-12-01")
                       for c in rr.CATEGORIES])
        done = rr.summarize(fresh, as_of=AS_OF)
        self.assertEqual(done["next_test_queue"], [])
        self.assertIsNone(done["next_test"])
        self.assertIn("期限切れ分類なし",
                      rr.render_text(fresh, as_of=AS_OF))
        # CLI: --lang en の JSON でも次1件と承認要が出る。
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "record.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc, f)
            out = io.StringIO()
            self.assertEqual(orina_cli.main(
                ["restore-record-check", "--file", path,
                 "--lang", "en", "--json"],
                out=out, err=io.StringIO()), 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["next_test"]["category"],
                             "account_recovery")
            self.assertFalse(payload["next_test"]["executed"])


    def test_next_test_precheck_one_screen(self):
        # 次1分類だけ、隔離先・世代・想定件数・復号手段・
        # 承認文・中止条件が1画面にそろい、全項目が本人の
        # 確認待ちのまま (確認済みと言わない)。
        doc = _doc(
            _record(tested_on="2026-01-01"),
            _record(category="account_recovery", result="fail",
                    failure_stage="content_check", mismatch_count=2,
                    next_action="investigate_mismatch"),
        )
        summary = rr.summarize(doc, as_of=AS_OF)
        nxt = summary["next_test"]
        pre = nxt["precheck"]
        self.assertEqual(pre["category"], "account_recovery")
        self.assertEqual(
            [c["key"] for c in pre["checks"]],
            ["generation", "isolated_target", "expected_count",
             "decryption"])
        self.assertTrue(all(c["status"] == "owner_to_confirm"
                            for c in pre["checks"]))
        self.assertFalse(pre["all_confirmed"])
        self.assertFalse(pre["executed"])
        self.assertTrue(pre["requires_approval"])
        self.assertEqual(pre["approval_text"], nxt["approval_text"])
        self.assertNotIn("work_data", pre["approval_text"])
        self.assertEqual(len(pre["abort_conditions"]), 3)
        text = rr.render_text(doc, as_of=AS_OF)
        for phrase in ("実施前チェック (次1分類だけ",
                       "- 世代:", "- 隔離先:", "- 想定件数:",
                       "- 復号手段:", "[本人が確認]", "中止条件:",
                       "隔離先が空でない", "実復元・削除は承認後"):
            self.assertIn(phrase, text)
        self.assertEqual(text.count("[本人が確認]"), 4)
        # 英語でも同じ形で ASCII のみ。
        en = rr.summarize(doc, as_of=AS_OF, lang="en")
        self.assertTrue(
            en["next_test"]["precheck"]["approval_text"].isascii())
        en_text = rr.render_text(doc, as_of=AS_OF, lang="en")
        self.assertTrue(en_text.isascii())
        for phrase in ("Pre-run check (next category only",
                       "- Generation:", "- Isolated target:",
                       "- Expected count:", "- Decryption means:",
                       "[owner to confirm]", "Abort conditions:"):
            self.assertIn(phrase, en_text)
        # 全分類が期限内なら実施前チェックも出ない。
        fresh = _doc(*[_record(category=c, tested_on="2026-12-01")
                       for c in rr.CATEGORIES])
        self.assertIsNone(rr.summarize(fresh, as_of=AS_OF)
                          ["next_test"])
        self.assertNotIn("実施前チェック",
                         rr.render_text(fresh, as_of=AS_OF))
        # CLI JSON でも precheck が出て実行はしない。
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "record.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc, f)
            out = io.StringIO()
            self.assertEqual(orina_cli.main(
                ["restore-record-check", "--file", path, "--json"],
                out=out, err=io.StringIO()), 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["next_test"]["precheck"]["category"],
                "account_recovery")
            self.assertFalse(
                payload["next_test"]["precheck"]["executed"])


    def test_precheck_confirmed_record_and_unconfirmed_conditions(self):
        # 確認済みは未実施行の precheck 欄に本人が書いた分だけ。
        # 未確認が1つでも残る合格は拒否し、欄なし旧記録と
        # 実施済み記録の確認は次回へ引き継がない。
        all_confirmed = {key: "confirmed" for key in rr.PRECHECK_KEYS}
        partial = dict(all_confirmed, expected_count="unconfirmed")
        placeholder = {"tested_on": None,
                       "category": "account_recovery",
                       "generation_age_hours": None,
                       "last_success_age_hours": None,
                       "result": "unverified",
                       "duration_seconds": None, "checked_count": 0,
                       "mismatch_count": 0,
                       "failure_stage": "precheck",
                       "next_action": "schedule_test",
                       "precheck": partial}
        doc = _doc(placeholder)
        pre = rr.summarize(doc, as_of=AS_OF)["next_test"]["precheck"]
        self.assertTrue(pre["recorded"])
        self.assertEqual(pre["confirmed_count"], 3)
        self.assertEqual(pre["unconfirmed_keys"], ["expected_count"])
        self.assertFalse(pre["all_confirmed"])
        self.assertFalse(pre["executed"])
        self.assertTrue(pre["requires_approval"])
        by_key = {c["key"]: c for c in pre["checks"]}
        self.assertEqual(by_key["generation"]["status"], "confirmed")
        self.assertEqual(by_key["expected_count"]["status"],
                         "owner_to_confirm")
        self.assertIn("想定する確認件数が分からない",
                      by_key["expected_count"]
                      ["leave_unconfirmed_when"])
        text = rr.render_text(doc, as_of=AS_OF)
        self.assertEqual(text.count("[確認済みとして記録]"), 3)
        self.assertEqual(text.count("[本人が確認]"), 1)
        self.assertIn("未確認のまま残す条件", text)
        self.assertIn("推測や前回の確認で埋めない", text)
        # 4項目すべて確認済みでも承認要・未実行のまま。
        done = _doc(dict(placeholder, precheck=all_confirmed))
        pre_done = rr.summarize(done, as_of=AS_OF)["next_test"]["precheck"]
        self.assertTrue(pre_done["all_confirmed"])
        self.assertTrue(pre_done["requires_approval"])
        self.assertFalse(pre_done["executed"])
        # 食い違う未実施行があれば未確認へ倒す。
        clash = _doc(dict(placeholder, precheck=all_confirmed),
                     dict(placeholder, precheck=partial))
        self.assertEqual(
            rr.summarize(clash, as_of=AS_OF)
            ["next_test"]["precheck"]["unconfirmed_keys"],
            ["expected_count"])
        # 実施済み記録の確認・欄なしは次回へ引き継がない。
        past = _doc(_record(category="account_recovery",
                            result="fail",
                            failure_stage="content_check",
                            mismatch_count=1,
                            next_action="investigate_mismatch",
                            precheck=all_confirmed))
        pre_past = rr.summarize(past, as_of=AS_OF)["next_test"]["precheck"]
        self.assertFalse(pre_past["recorded"])
        self.assertEqual(pre_past["confirmed_count"], 0)
        # 未確認が残る合格、項目不足・分類外の値は拒否する。
        with self.assertRaises(rr.RecordError):
            rr.validate(_doc(_record(precheck=partial)), as_of=AS_OF)
        rr.validate(_doc(_record(precheck=all_confirmed)),
                    as_of=AS_OF)
        for bad in ({"generation": "confirmed"},
                    dict(all_confirmed, generation="yes"),
                    dict(all_confirmed, extra="confirmed")):
            with self.assertRaises(rr.RecordError):
                rr.validate(_doc(_record(precheck=bad)), as_of=AS_OF)
        # 英語でも同じ形で ASCII のみ。
        en_text = rr.render_text(doc, as_of=AS_OF, lang="en")
        self.assertTrue(en_text.isascii())
        self.assertIn("[recorded as confirmed]", en_text)
        self.assertIn("leave unconfirmed when", en_text)

    def test_approval_presentation_only_when_precheck_all_confirmed(self):
        # 承認提示は precheck 4/4 のときだけ次1分類分を1件出す。
        # 未確認が残れば出さず、残り分類は提示に含めない。
        all_confirmed = {key: "confirmed" for key in rr.PRECHECK_KEYS}
        partial = dict(all_confirmed, decryption="unconfirmed")
        placeholder = {"tested_on": None,
                       "category": "account_recovery",
                       "generation_age_hours": None,
                       "last_success_age_hours": None,
                       "result": "unverified",
                       "duration_seconds": None, "checked_count": 0,
                       "mismatch_count": 0,
                       "failure_stage": "precheck",
                       "next_action": "schedule_test",
                       "precheck": partial}
        nxt = rr.summarize(_doc(placeholder),
                           as_of=AS_OF)["next_test"]
        self.assertIsNone(nxt["approval_presentation"])
        text = rr.render_text(_doc(placeholder), as_of=AS_OF)
        self.assertIn("承認提示: まだ出さない (precheck 3/4", text)
        self.assertIn("decryption", text)
        self.assertNotIn("承認提示 (1件だけ)", text)
        done = _doc(dict(placeholder, precheck=all_confirmed))
        nxt_done = rr.summarize(done, as_of=AS_OF)["next_test"]
        pres = nxt_done["approval_presentation"]
        self.assertEqual(pres["category"], "account_recovery")
        self.assertEqual(pres["approval_text"],
                         nxt_done["approval_text"])
        self.assertNotIn("work_data", pres["approval_text"])
        self.assertFalse(pres["remaining_included"])
        self.assertEqual(pres["remaining_categories"],
                         nxt_done["remaining_categories"])
        self.assertGreater(pres["remaining_categories"], 0)
        self.assertEqual(pres["precheck_confirmed_count"], 4)
        self.assertTrue(pres["precheck_all_confirmed"])
        self.assertFalse(pres["executed"])
        self.assertTrue(pres["requires_approval"])
        text_done = rr.render_text(done, as_of=AS_OF)
        self.assertIn("承認提示 (1件だけ): precheck 4/4", text_done)
        self.assertIn("実復元・削除は承認後で未実行", text_done)
        # 承認文の本文表示は1回だけ (提示は参照に留める)。
        self.assertEqual(
            text_done.count(nxt_done["approval_text"]), 1)
        en = rr.summarize(done, as_of=AS_OF, lang="en")["next_test"]
        self.assertTrue(
            en["approval_presentation"]["scope_note"].isascii())
        en_text = rr.render_text(done, as_of=AS_OF, lang="en")
        self.assertTrue(en_text.isascii())
        self.assertIn("Approval presentation (one item only)",
                      en_text)
        en_partial = rr.render_text(_doc(placeholder),
                                    as_of=AS_OF, lang="en")
        self.assertIn("Approval presentation: not yet", en_partial)

    def test_deferral_record_and_re_present_conditions(self):
        # 承認提示を見送るときの記録欄と再提示条件は、提示が
        # 出る次1分類にだけ添える。見送りは承認でも実施でもない。
        all_confirmed = {key: "confirmed" for key in rr.PRECHECK_KEYS}
        placeholder = {"tested_on": None,
                       "category": "account_recovery",
                       "generation_age_hours": None,
                       "last_success_age_hours": None,
                       "result": "unverified",
                       "duration_seconds": None, "checked_count": 0,
                       "mismatch_count": 0,
                       "failure_stage": "precheck",
                       "next_action": "schedule_test",
                       "precheck": all_confirmed}
        done = _doc(placeholder)
        pres = rr.summarize(done, as_of=AS_OF)["next_test"][
            "approval_presentation"]
        defer = pres["deferral_record"]
        self.assertEqual(defer["category"], "account_recovery")
        self.assertEqual(defer["record_fields"],
                         ["deferred_on", "reason_class",
                          "re_present_on"])
        self.assertIsNone(defer["deferred_on"])
        self.assertIsNone(defer["reason_class"])
        self.assertIsNone(defer["re_present_on"])
        self.assertIn("no_time", defer["reason_classes"])
        self.assertFalse(defer["free_text"])
        self.assertFalse(defer["remaining_included"])
        self.assertTrue(defer["deferral_is_not_approval"])
        self.assertTrue(defer["deferral_is_not_execution"])
        self.assertTrue(defer["category_stays_next"])
        self.assertFalse(defer["executed"])
        self.assertEqual(len(defer["re_present_conditions"]), 4)
        joined = " ".join(defer["re_present_conditions"])
        self.assertIn("re_present_on", joined)
        self.assertIn("自動で提示し直さない", joined)
        self.assertIn("precheck 4項目", joined)
        self.assertIn("流用しない", joined)
        self.assertNotIn("work_data", joined)
        text = rr.render_text(done, as_of=AS_OF)
        self.assertIn("見送る場合の記録欄 (この1分類だけ", text)
        self.assertIn("次に提示し直す条件", text)
        # 未確認が残り提示が出ない間は見送り欄も出さない。
        partial = _doc(dict(placeholder, precheck=dict(
            all_confirmed, decryption="unconfirmed")))
        self.assertIsNone(rr.summarize(
            partial, as_of=AS_OF)["next_test"][
                "approval_presentation"])
        self.assertNotIn("見送る場合の記録欄",
                         rr.render_text(partial, as_of=AS_OF))
        # 英語でも同じ形で ASCII のみ。
        en = rr.summarize(done, as_of=AS_OF, lang="en")["next_test"][
            "approval_presentation"]["deferral_record"]
        self.assertTrue(" ".join(
            en["re_present_conditions"]).isascii())
        en_text = rr.render_text(done, as_of=AS_OF, lang="en")
        self.assertTrue(en_text.isascii())
        self.assertIn("Deferral record fields", en_text)
        self.assertIn("never reused", en_text)


if __name__ == "__main__":
    unittest.main()
