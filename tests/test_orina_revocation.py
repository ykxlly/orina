import copy
import datetime
import io
import json
import os
import pathlib
import stat
import tempfile
import unittest
from unittest import mock

from rusuban import guardian, ledger, orina_cli, policy
from rusuban import orina_revocation as rev


def entry(**over):
    base = {"entry_id": "mail-password", "kind": "password",
            "purpose": "mail", "scope": "account_wide",
            "revoke_step": "rotate_password", "priority": 1,
            "status": "active", "last_reviewed": "2026-12-01",
            "depends_on": []}
    base.update(over)
    return base


def inventory(*entries):
    return {"schema_version": 1, "entries": list(entries)}


class RevocationTest(unittest.TestCase):
    def test_template_is_classification_only_and_valid(self):
        data = rev.template()
        self.assertEqual(rev.validate(data), data)
        text = json.dumps(data)
        for marker in ("example-", "unknown"):
            self.assertIn(marker, text)
        summary = rev.summarize(data, as_of=datetime.date(2026, 12, 11))
        self.assertEqual(summary["entries"], 3)
        self.assertEqual(summary["unreviewed"], 3)
        self.assertFalse(summary["executed"])

    def test_value_keys_and_secret_like_strings_rejected(self):
        for bad in (entry(value="x"), entry(secret="x"),
                    entry(entry_id="a@b.example"),
                    entry(entry_id="host-192.168.0.1"),
                    entry(kind="x" * 40)):
            with self.assertRaises(rev.InventoryError) as ctx:
                rev.validate(inventory(bad))
            self.assertNotIn("192.168", str(ctx.exception))
            self.assertNotIn("a@b", str(ctx.exception))

    def test_vocabulary_priority_and_date_checked(self):
        for bad in (entry(kind="nope"), entry(purpose="nope"),
                    entry(priority=0), entry(priority=True),
                    entry(last_reviewed="2026-13-01"),
                    entry(status="gone")):
            with self.assertRaises(rev.InventoryError):
                rev.validate(inventory(bad))

    def test_duplicates_missing_and_cyclic_dependencies(self):
        with self.assertRaises(rev.InventoryError):
            rev.validate(inventory(entry(), entry()))
        with self.assertRaises(rev.InventoryError):
            rev.validate(inventory(entry(depends_on=["missing"])))
        a = entry(entry_id="a-one", depends_on=["b-two"])
        b = entry(entry_id="b-two", depends_on=["a-one"])
        with self.assertRaises(rev.InventoryError):
            rev.validate(inventory(a, b))

    def test_checklist_order_and_revoked_excluded(self):
        data = inventory(
            entry(entry_id="api-token", kind="api_token",
                  purpose="automation", priority=1,
                  revoke_step="revoke_token",
                  depends_on=["mail-password"]),
            entry(),
            entry(entry_id="old-key", kind="ssh_key",
                  purpose="server_access", priority=1,
                  revoke_step="remove_authorized_key",
                  status="revoked"))
        ids = [i["entry_id"] for i in rev.checklist(data)]
        self.assertEqual(ids, ["mail-password", "api-token"])
        text = rev.render_text(data)
        self.assertIn("失効の実行は本人の承認後", text)

    def test_summary_counts_stale_and_unknown_step(self):
        data = inventory(
            entry(last_reviewed="2026-01-01"),
            entry(entry_id="ssh-key", kind="ssh_key",
                  purpose="server_access",
                  revoke_step="unknown", last_reviewed=None))
        summary = rev.summarize(
            data, as_of=datetime.date(2026, 12, 11))
        self.assertEqual(summary["stale_review"], 1)
        self.assertEqual(summary["unreviewed"], 1)
        self.assertEqual(summary["unknown_revoke_step"], 1)
        self.assertEqual(summary["by_kind"],
                         {"password": 1, "ssh_key": 1})

    def test_next_review_only_near_in_due_order_one_at_a_time(self):
        as_of = datetime.date(2026, 12, 11)
        rows = [
            entry(entry_id="unreviewed", priority=2,
                  last_reviewed=None),
            entry(entry_id="future-date", priority=1,
                  last_reviewed="2026-12-20"),
            entry(entry_id="overdue", priority=1,
                  last_reviewed="2026-09-01"),
            entry(entry_id="due-today", priority=1,
                  last_reviewed="2026-09-12"),
            entry(entry_id="due-soon", priority=1,
                  last_reviewed="2026-09-19"),
            entry(entry_id="far", priority=1,
                  last_reviewed="2026-09-20"),
            entry(entry_id="revoked-old", priority=1,
                  status="revoked", last_reviewed="2026-01-01"),
        ]
        result = rev.next_review(inventory(*rows), as_of=as_of)
        # 確認不能 (未記録・未来) が先で、同順位は priority 順。
        self.assertEqual(result["next_review"]["entry_id"],
                         "future-date")
        self.assertEqual(result["next_review"]["reason"],
                         "future_review_date")
        self.assertIsNone(result["next_review"]["next_review_on"])
        # 近いのは確認不能2+期限切れ+当日+7日後 = 5件。8日後と
        # 失効済みは候補に入らず、残りは次1件に含めない。
        self.assertEqual(result["next_review_queue_count"], 5)
        self.assertEqual(result["next_review_remaining_count"], 4)
        self.assertFalse(result["next_review_remaining_included"])
        self.assertFalse(result["executed"])
        # 確認不能を除くと期限日の古い順に1件ずつ進む。
        dated = [r for r in rows
                 if r["entry_id"] not in ("unreviewed", "future-date")]
        first = rev.next_review(inventory(*dated), as_of=as_of)
        self.assertEqual(first["next_review"]["entry_id"], "overdue")
        self.assertEqual(first["next_review"]["next_review_on"],
                         "2026-11-30")
        self.assertEqual(first["next_review"]["days_overdue"], 11)
        rest = [r for r in dated if r["entry_id"] != "overdue"]
        second = rev.next_review(inventory(*rest), as_of=as_of)
        self.assertEqual(second["next_review"]["reason"], "due_today")
        self.assertEqual(second["next_review"]["days_until"], 0)
        rest = [r for r in rest if r["entry_id"] != "due-today"]
        third = rev.next_review(inventory(*rest), as_of=as_of)
        self.assertEqual(third["next_review"]["reason"], "due_soon")
        self.assertEqual(third["next_review"]["days_until"], 7)
        # 近い分類が無ければ遠い分類を次1件にしない。
        far_only = [r for r in rest if r["entry_id"] != "due-soon"]
        none = rev.next_review(inventory(*far_only), as_of=as_of)
        self.assertIsNone(none["next_review"])
        self.assertEqual(none["next_review_queue_count"], 0)
        text = rev.render_text(inventory(*rows), as_of=as_of)
        next_lines = [line for line in text.splitlines()
                      if line.startswith("次に確認する1件:")]
        self.assertEqual(len(next_lines), 1)
        self.assertIn("future-date", next_lines[0])
        self.assertIn("残り4件はこの1件に含めない", next_lines[0])
        self.assertNotIn("far", next_lines[0])
        self.assertIn("次に確認する1件: なし",
                      rev.render_text(inventory(*far_only),
                                      as_of=as_of))

    def test_nearest_when_none_date_and_days_without_classification(self):
        as_of = datetime.date(2026, 12, 11)
        rows = [
            # 次回確認日 2026-12-19 (8日後) が最も近い。
            entry(entry_id="far-nearest", priority=2,
                  last_reviewed="2026-09-20"),
            entry(entry_id="far-later", priority=1,
                  last_reviewed="2026-12-01"),
            # 失効済みは次回確認日が近くても数えない。
            entry(entry_id="revoked-old", priority=1,
                  status="revoked", last_reviewed="2026-09-21"),
        ]
        result = rev.next_review(inventory(*rows), as_of=as_of)
        self.assertIsNone(result["next_review"])
        nearest = result["next_review_nearest_when_none"]
        self.assertEqual(nearest["next_review_on"], "2026-12-19")
        self.assertEqual(nearest["days_until"], 8)
        self.assertFalse(nearest["classification_included"])
        self.assertTrue(nearest["requires_owner_approval"])
        self.assertFalse(result["executed"])
        # 本文の「なし」行は日付と残り日数だけで、分類名は出さない。
        text = rev.render_text(inventory(*rows), as_of=as_of)
        none_lines = [line for line in text.splitlines()
                      if line.startswith("次に確認する1件:")]
        self.assertEqual(len(none_lines), 1)
        self.assertIn("最も近い次回確認日は 2026-12-19 (あと8日)",
                      none_lines[0])
        self.assertIn("分類名は出さない", none_lines[0])
        for marker in ("far-nearest", "far-later", "revoked-old"):
            self.assertNotIn(marker, none_lines[0])
        # 近い分類があるときはこの提示を出さない。
        rows.append(entry(entry_id="due-soon", priority=1,
                          last_reviewed="2026-09-19"))
        near = rev.next_review(inventory(*rows), as_of=as_of)
        self.assertEqual(near["next_review"]["entry_id"], "due-soon")
        self.assertIsNone(near["next_review_nearest_when_none"])
        self.assertNotIn(
            "最も近い次回確認日は",
            rev.render_text(inventory(*rows), as_of=as_of))
        # 次回確認日を持つ分類が無ければ日付も出さない。
        revoked_only = [r for r in rows
                        if r["entry_id"] == "revoked-old"]
        empty = rev.next_review(inventory(*revoked_only), as_of=as_of)
        self.assertIsNone(empty["next_review_nearest_when_none"])
        self.assertIn(
            "次回確認日を持つ分類も無い",
            rev.render_text(inventory(*revoked_only), as_of=as_of))
        # CLI JSON にも同じ形で出る。
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "revocation.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(inventory(*rows[:2]), f)
            out = io.StringIO()
            with mock.patch.object(rev, "_today_date",
                                   return_value=as_of):
                code = orina_cli.main(
                    ["revocation-check", "--file", path, "--json"],
                    out=out)
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["next_review_nearest_when_none"]
                ["next_review_on"], "2026-12-19")
            self.assertNotIn(
                "far-nearest",
                json.dumps(payload["next_review_nearest_when_none"]))

    def test_verify_after_recording_shows_how_next_advances(self):
        as_of = datetime.date(2026, 12, 11)
        rows = [
            entry(entry_id="unreviewed", priority=1,
                  last_reviewed=None),
            entry(entry_id="overdue", priority=1,
                  last_reviewed="2026-09-01"),
            entry(entry_id="far", priority=1,
                  last_reviewed="2026-12-01"),
        ]
        result = rev.next_review(inventory(*rows), as_of=as_of)
        verify = result["next_review_verify_after_recording"]
        self.assertEqual(verify["entry_id"], "unreviewed")
        self.assertEqual(verify["record_field"], "last_reviewed")
        self.assertEqual(
            verify["record_value_if_reviewed_today"], "2026-12-11")
        self.assertEqual(
            (verify["queue_count_before"],
             verify["queue_count_after"],
             verify["remaining_count_after"]), (2, 1, 0))
        self.assertTrue(verify["current_entry_leaves_near_queue"])
        self.assertEqual(verify["advances_to"], "remaining_head")
        self.assertIn("83_or_more_days_old",
                      verify["if_same_entry_still_next"])
        self.assertFalse(verify["writes_file"])
        self.assertTrue(verify["requires_owner_approval"])
        # 残りの分類名は確認1行へ出さない。
        text = rev.render_text(inventory(*rows), as_of=as_of)
        verify_lines = [line for line in text.splitlines()
                        if line.startswith("記録後の確認1行:")]
        self.assertEqual(len(verify_lines), 1)
        self.assertIn("近い分類が2件→1件", verify_lines[0])
        self.assertIn("次1件が残りの先頭へ進む", verify_lines[0])
        self.assertNotIn("overdue", verify_lines[0])
        # 案内どおり今日を記録すると、次1件は残りの先頭へ進む。
        rows[0]["last_reviewed"] = "2026-12-11"
        after = rev.next_review(inventory(*rows), as_of=as_of)
        self.assertEqual(after["next_review"]["entry_id"], "overdue")
        self.assertEqual(after["next_review_queue_count"], 1)
        # 最後の1件を記録すれば次1件は「なし」になる。
        last_verify = after["next_review_verify_after_recording"]
        self.assertEqual(last_verify["advances_to"], "none")
        self.assertEqual(
            (last_verify["queue_count_before"],
             last_verify["queue_count_after"]), (1, 0))
        self.assertIn(
            "次1件が「なし」になる",
            rev.render_text(inventory(*rows), as_of=as_of))
        rows[1]["last_reviewed"] = "2026-12-11"
        done = rev.next_review(inventory(*rows), as_of=as_of)
        self.assertIsNone(done["next_review"])
        self.assertIsNone(done["next_review_verify_after_recording"])
        self.assertNotIn(
            "記録後の確認1行:",
            rev.render_text(inventory(*rows), as_of=as_of))


    def test_record_guide_only_for_unverifiable_next(self):
        as_of = datetime.date(2026, 12, 11)
        # 未記録: 記録欄は last_reviewed、確認していないなら null のまま。
        rows = [entry(entry_id="unreviewed", priority=1,
                      last_reviewed=None),
                entry(entry_id="overdue", priority=1,
                      last_reviewed="2026-09-01")]
        result = rev.next_review(inventory(*rows), as_of=as_of)
        guide = result["next_review_record_guide"]
        self.assertEqual(guide["entry_id"], "unreviewed")
        self.assertEqual(guide["reason"], "unreviewed")
        self.assertEqual(guide["record_field"], "last_reviewed")
        self.assertIsNone(guide["current_last_reviewed"])
        self.assertEqual(
            guide["record_value_if_reviewed_today"], "2026-12-11")
        self.assertTrue(guide["record_only_if_actually_reviewed"])
        self.assertEqual(guide["if_not_reviewed_today"], "leave_null")
        self.assertIsNone(guide["future_date_fix"])
        self.assertFalse(guide["remaining_included"])
        self.assertFalse(guide["writes_file"])
        self.assertFalse(guide["revocation_included"])
        self.assertTrue(guide["requires_owner_approval"])
        text = rev.render_text(inventory(*rows), as_of=as_of)
        guide_lines = [line for line in text.splitlines()
                       if line.startswith("確認日の記録欄:")]
        self.assertEqual(len(guide_lines), 1)
        self.assertIn("last_reviewed (現在 null)", guide_lines[0])
        self.assertIn("確認していないのに今日を入れず", guide_lines[0])
        self.assertNotIn("overdue", guide_lines[0])
        # 未来: 実際の過去日が分かればその日へ、分からなければ
        # 推測せず null へ戻す。今日へ置き換えるのは今日確認したときだけ。
        rows[0]["last_reviewed"] = "2027-01-05"
        result = rev.next_review(inventory(*rows), as_of=as_of)
        guide = result["next_review_record_guide"]
        self.assertEqual(guide["reason"], "future_review_date")
        self.assertEqual(guide["current_last_reviewed"], "2027-01-05")
        self.assertEqual(guide["if_not_reviewed_today"],
                         "set_to_null_until_reviewed")
        fix = guide["future_date_fix"]
        self.assertTrue(fix["do_not_keep_future_date"])
        self.assertEqual(fix["if_actual_review_date_known"],
                         "correct_to_actual_past_date")
        self.assertEqual(fix["if_actual_review_date_unknown"],
                         "set_to_null")
        self.assertTrue(fix["do_not_guess_date"])
        self.assertTrue(
            fix["do_not_record_today_unless_reviewed_today"])
        text = rev.render_text(inventory(*rows), as_of=as_of)
        guide_lines = [line for line in text.splitlines()
                       if line.startswith("確認日の記録欄:")]
        self.assertEqual(len(guide_lines), 1)
        self.assertIn("未来日付 2027-01-05", guide_lines[0])
        self.assertIn("推測で日付を作らず null へ戻して", guide_lines[0])
        self.assertIn("確認していないのに今日へ置き換えない",
                      guide_lines[0])
        self.assertNotIn("overdue", guide_lines[0])
        # 案内どおり null へ戻すと未記録として次1件に残り、
        # 今日確認して記録すれば残りの先頭へ進む。
        rows[0]["last_reviewed"] = None
        self.assertEqual(
            rev.next_review(inventory(*rows), as_of=as_of)
            ["next_review"]["reason"], "unreviewed")
        rows[0]["last_reviewed"] = "2026-12-11"
        after = rev.next_review(inventory(*rows), as_of=as_of)
        self.assertEqual(after["next_review"]["entry_id"], "overdue")
        # 期限切れの次1件には期限用の記録欄が出て、次なしでは出ない。
        self.assertEqual(
            after["next_review_record_guide"]["reason"], "overdue")
        self.assertIn(
            "確認日の記録欄:",
            rev.render_text(inventory(*rows), as_of=as_of))
        rows[1]["last_reviewed"] = "2026-12-11"
        done = rev.next_review(inventory(*rows), as_of=as_of)
        self.assertIsNone(done["next_review_record_guide"])
        # CLI JSON にも同じ案内が載る (雛形は未記録が次1件)。
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "inv.json")
            orina_cli.main(["revocation-template", "--out", path],
                           out=io.StringIO(), err=io.StringIO())
            out = io.StringIO()
            self.assertEqual(orina_cli.main(
                ["revocation-check", "--file", path, "--json"],
                out=out, err=io.StringIO()), 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["next_review_record_guide"]["entry_id"],
                "example-mail-password")
            self.assertEqual(
                payload["next_review_record_guide"]["record_field"],
                "last_reviewed")

    def test_record_guide_for_due_next_separates_revocation(self):
        as_of = datetime.date(2026, 12, 11)
        # 期限切れ・当日・7日以内はどれも、記録欄と「確認しても
        # 失効・更新は別承認」がその1件だけに付く。
        cases = [
            ("overdue", "2026-09-01", "2026-11-30", "2026-09-05"),
            ("due_today", "2026-09-12", "2026-12-11", "2026-09-15"),
            ("due_soon", "2026-09-19", "2026-12-18", "2026-09-19"),
        ]
        for reason, reviewed, due_on, rest_reviewed in cases:
            rows = [entry(entry_id="due-next", priority=1,
                          last_reviewed=reviewed),
                    entry(entry_id="rest-entry", priority=1,
                          last_reviewed=rest_reviewed)]
            result = rev.next_review(inventory(*rows), as_of=as_of)
            guide = result["next_review_record_guide"]
            self.assertEqual(guide["entry_id"], "due-next")
            self.assertEqual(guide["reason"], reason)
            self.assertEqual(guide["record_field"], "last_reviewed")
            self.assertEqual(guide["current_last_reviewed"], reviewed)
            self.assertEqual(guide["next_review_on"], due_on)
            self.assertEqual(
                guide["record_value_if_reviewed_today"], "2026-12-11")
            self.assertTrue(guide["record_only_if_actually_reviewed"])
            self.assertEqual(guide["if_not_reviewed_today"],
                             "leave_current_date")
            self.assertIsNone(guide["future_date_fix"])
            self.assertTrue(
                guide["review_recording_is_not_revocation_or_renewal"])
            self.assertTrue(
                guide["revocation_requires_separate_approval"])
            self.assertTrue(guide["renewal_requires_separate_approval"])
            self.assertFalse(guide["revocation_included"])
            self.assertFalse(guide["renewal_included"])
            self.assertFalse(guide["remaining_included"])
            self.assertFalse(guide["writes_file"])
            self.assertTrue(guide["requires_owner_approval"])
            text = rev.render_text(inventory(*rows), as_of=as_of)
            guide_lines = [line for line in text.splitlines()
                           if line.startswith("確認日の記録欄:")]
            self.assertEqual(len(guide_lines), 1)
            self.assertIn(f"last_reviewed (現在 {reviewed}、"
                          f"次回確認日 {due_on})", guide_lines[0])
            self.assertIn("確認していないのに今日を入れず、"
                          "現在の日付のまま残す", guide_lines[0])
            self.assertIn("確認日の記録は失効でも更新でもなく、"
                          "確認しても失効・更新はこの記録とは別の"
                          "承認が要る", guide_lines[0])
            self.assertNotIn("rest-entry", guide_lines[0])
            # 案内どおり今日を記録しても失効・更新は起きず、
            # 状態は active のまま次1件だけが残りの先頭へ進む。
            rows[0]["last_reviewed"] = "2026-12-11"
            after = rev.next_review(inventory(*rows), as_of=as_of)
            self.assertEqual(rows[0]["status"], "active")
            self.assertEqual(after["next_review"]["entry_id"],
                             "rest-entry")
        # 次なしでは記録欄も出ない。
        done = rev.next_review(
            inventory(entry(last_reviewed="2026-12-01")), as_of=as_of)
        self.assertIsNone(done["next_review_record_guide"])
        # CLI JSON にも同じ案内が載る。
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "inv.json")
            pathlib.Path(path).write_text(json.dumps(inventory(
                entry(entry_id="due-next",
                      last_reviewed="2026-09-01"))),
                encoding="utf-8")
            out = io.StringIO()
            self.assertEqual(orina_cli.main(
                ["revocation-check", "--file", path, "--json"],
                out=out, err=io.StringIO()), 0)
            payload = json.loads(out.getvalue())
            guide = payload["next_review_record_guide"]
            self.assertEqual(guide["reason"], "overdue")
            self.assertTrue(
                guide["revocation_requires_separate_approval"])
            self.assertTrue(guide["renewal_requires_separate_approval"])
            self.assertFalse(payload["executed"])

    def test_template_out_shows_only_check_command_next(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "my revocation.json")
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(orina_cli.main(
                ["revocation-template", "--out", path],
                out=out, err=err), 0)
            text = out.getvalue()
            # 次の手は書き出し先を引き継ぐ検証1コマンドだけ。
            self.assertEqual(text.count("revocation-check"), 1)
            self.assertIn(
                "分類を埋めた後の次の手はこの1コマンドだけ: "
                f"orina revocation-check --file '{path}'", text)
            self.assertIn("秘密情報の値は書かない", text)
            self.assertIn("失効は実行しない。失効は承認後", text)
            # 案内先をそのまま打てば検証できる (失効はしない)。
            check = io.StringIO()
            self.assertEqual(orina_cli.main(
                ["revocation-check", "--file", path, "--json"],
                out=check, err=io.StringIO()), 0)
            self.assertFalse(json.loads(check.getvalue())["executed"])
            # 既存ファイルでは次の手を出さず上書きもしない。
            before = pathlib.Path(path).read_bytes()
            out2, err2 = io.StringIO(), io.StringIO()
            self.assertEqual(orina_cli.main(
                ["revocation-template", "--out", path],
                out=out2, err=err2), 2)
            self.assertNotIn("revocation-check", out2.getvalue())
            self.assertEqual(pathlib.Path(path).read_bytes(), before)
            # --out --json でも同じ次の手だけを機械可読に出す。
            path2 = os.path.join(tmp, "inv2.json")
            out3 = io.StringIO()
            self.assertEqual(orina_cli.main(
                ["revocation-template", "--out", path2, "--json"],
                out=out3, err=io.StringIO()), 0)
            payload = json.loads(out3.getvalue())
            self.assertEqual(payload["written"], path2)
            step = payload["next_step"]
            self.assertTrue(step["only_next_command"])
            self.assertEqual(
                step["command"],
                f"orina revocation-check --file {path2}")
            self.assertTrue(step["run_after_filling_classifications"])
            self.assertFalse(step["write_values"])
            self.assertFalse(step["revocation_executed"])
            self.assertTrue(step["revocation_requires_owner_approval"])
        # 標準出力の雛形には書き出し先が無いので次の手は付けない。
        out = io.StringIO()
        self.assertEqual(orina_cli.main(
            ["revocation-template", "--json"],
            out=out, err=io.StringIO()), 0)
        self.assertNotIn("next_step", json.loads(out.getvalue()))

    def test_load_is_read_only_and_rejects_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "inv.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(inventory(entry()), f)
            before = pathlib.Path(path).read_bytes()
            self.assertEqual(rev.load(path)["entries"][0]["kind"],
                             "password")
            self.assertEqual(pathlib.Path(path).read_bytes(), before)
            with open(path, "w", encoding="utf-8") as f:
                f.write('{"schema_version":1,"schema_version":1,'
                        '"entries":[]}')
            with self.assertRaises(rev.InventoryError):
                rev.load(path)

    def test_load_rejects_fifo_and_broken_link(self):
        # 合成のみ。置き場が FIFO へ差し替えられると素の open は
        # 書き手待ちで止まる (修正前は3秒で戻らないことを実測)。
        # 壊れたリンクも即 InventoryError、通常ファイルは読める。
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "fifo.json")
            os.mkfifo(fifo)
            with self.assertRaises(rev.InventoryError):
                rev.load(fifo)
            broken = os.path.join(tmp, "broken.json")
            os.symlink(os.path.join(tmp, "missing.json"), broken)
            with self.assertRaises(rev.InventoryError):
                rev.load(broken)
            path = os.path.join(tmp, "inv.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(inventory(entry()), f)
            self.assertEqual(rev.load(path)["entries"][0]["kind"],
                             "password")

    def test_cli_template_and_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "inv.json")
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(orina_cli.main(
                ["revocation-template", "--out", path],
                out=out, err=err), 0)
            self.assertEqual(
                stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(orina_cli.main(
                ["revocation-template", "--out", path],
                out=io.StringIO(), err=io.StringIO()), 2)
            out = io.StringIO()
            self.assertEqual(orina_cli.main(
                ["revocation-check", "--file", path, "--json"],
                out=out, err=io.StringIO()), 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["entries"], 3)
            self.assertFalse(payload["executed"])
            self.assertEqual(len(payload["checklist"]), 3)
            self.assertEqual(payload["next_review"]["entry_id"],
                             "example-mail-password")
            self.assertEqual(payload["next_review"]["reason"],
                             "unreviewed")
            self.assertEqual(payload["next_review_queue_count"], 3)
            self.assertEqual(
                payload["next_review_remaining_count"], 2)
            verify = payload["next_review_verify_after_recording"]
            self.assertEqual(verify["entry_id"],
                             "example-mail-password")
            self.assertEqual(
                (verify["queue_count_before"],
                 verify["queue_count_after"]), (3, 2))
            self.assertEqual(verify["advances_to"],
                             "remaining_head")
            self.assertFalse(verify["writes_file"])



    def test_write_template_fsyncs_file_then_parent_dir(self):
        # 本体 fsync だけでは新規ファイルのディレクトリ登録が
        # クラッシュで消えうる。親固定の失敗は成功にしない
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.json")
            events, real = [], os.fsync
            def recording(fd):
                kind = ("dir" if stat.S_ISDIR(os.fstat(fd).st_mode)
                        else "file")
                events.append(f"fsync:{kind}")
                return real(fd)
            with mock.patch.object(os, "fsync", recording):
                rev.write_template(path)
            self.assertEqual(events, ["fsync:file", "fsync:dir"])
            path2 = os.path.join(d, "t2.json")
            calls = [0]
            def failing_dir(fd):
                calls[0] += 1
                if calls[0] == 2:
                    raise OSError("boom " + path2)
                return real(fd)
            with mock.patch.object(os, "fsync", failing_dir):
                with self.assertRaises(OSError) as ctx:
                    rev.write_template(path2)
            self.assertNotIn(path2, str(ctx.exception))
            self.assertTrue(os.path.exists(path2))



    def test_default_as_of_uses_later_of_jst_and_device_date(self):
        utc = datetime.timezone.utc
        self.assertEqual(
            rev._today_date(datetime.datetime(2026, 12, 11, 15, 30,
                                            tzinfo=utc)),
            datetime.date(2026, 12, 12))

        # UTC+14では現地2026-12-12 01:00でもJSTは12-11 20:00。
        # 現地当日の日付入力を未来扱いにしない。
        plus14 = datetime.timezone(datetime.timedelta(hours=14))
        self.assertEqual(
            rev._today_date(datetime.datetime(
                2026, 12, 12, 1, 0, tzinfo=plus14)),
            datetime.date(2026, 12, 12))
        # JST 2026-12-12基準でちょうど90日は古いと言わない
        data = inventory(entry(last_reviewed="2026-09-13"))
        with mock.patch.object(
                rev, "_today_date",
                return_value=datetime.date(2026, 12, 12)):
            self.assertEqual(rev.summarize(data)["stale_review"], 0)
            nxt = rev.next_review(data)
            self.assertEqual(nxt["next_review"]["days_until"], 0)

    def test_cli_template_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも revocation-template が雛形を作らず、
        # 設定を引き継いだ verify を先に出す (相対指定も同じ)
        saved = os.environ.pop("ORINA_HOME", None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "home")
                os.makedirs(home)
                os.environ["ORINA_HOME"] = home
                default_ledger = os.path.join(home, "ledger.jsonl")
                ledger.append(
                    default_ledger, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                        "synthetic", "attempts=1"),
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1})
                custom = os.path.join(tmp, "custom", "ledger.jsonl")
                os.makedirs(os.path.dirname(custom))
                with open(default_ledger, "rb") as f:
                    ledger_bytes = f.read()
                with open(custom, "wb") as f:
                    f.write(ledger_bytes)
                config_path = os.path.join(home, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"ledger": custom}, f)
                os.chmod(config_path, 0o600)

                def run(argv):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(argv, out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                # 指定先が正常なら雛形を作れる
                ok_out = os.path.join(tmp, "ok.json")
                code, out, err = run(
                    ["revocation-template", "--out", ok_out])
                self.assertEqual(code, 0, err)
                self.assertTrue(os.path.exists(ok_out))
                code, out, err = run(["revocation-template", "--json"])
                self.assertEqual(code, 0, err)
                self.assertEqual(
                    len(json.loads(out)["entries"]), 3)

                with open(custom, encoding="utf-8") as f:
                    lines = f.readlines()
                row = json.loads(lines[-1])
                row["result"] = "tampered"
                lines[-1] = json.dumps(
                    row, ensure_ascii=False) + "\n"
                with open(custom, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(ledger.verify(default_ledger)["ok"])
                before = {}
                for path in (config_path, custom, default_ledger):
                    with open(path, "rb") as f:
                        before[path] = f.read()

                for i, (argv, verify_tail) in enumerate((
                        (["revocation-template"], "orina verify"),
                        (["revocation-template", "--json"],
                         "orina verify"),
                        (["revocation-template", "--out",
                          os.path.join(tmp, "no1.json")],
                         "orina verify"),
                        (["revocation-template", "--out",
                          os.path.join(tmp, "no2.json"), "--json"],
                         "orina verify"),
                        (["--config", config_path,
                          "revocation-template", "--out",
                          os.path.join(tmp, "no3.json")],
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom, "revocation-template",
                          "--json"],
                         f"orina --ledger {custom} verify"))):
                    code, out, err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    for word in ("example-", "revocation-check",
                                 "雛形を書いた"):
                        self.assertNotIn(word, err, argv)
                    for name in ("no1.json", "no2.json", "no3.json"):
                        self.assertFalse(
                            os.path.exists(os.path.join(tmp, name)))
                for path, data in before.items():
                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), data)

                # 相対指定は設定ファイルの場所基準で同じく止まる
                sub = os.path.join(tmp, "sub")
                os.makedirs(sub)
                with open(os.path.join(sub, "led.jsonl"), "wb") as f:
                    f.write(before[custom])
                rel_config = os.path.join(sub, "config.json")
                with open(rel_config, "w", encoding="utf-8") as f:
                    json.dump({"ledger": "led.jsonl"}, f)
                os.chmod(rel_config, 0o600)
                rel_out = os.path.join(sub, "no.json")
                code, out, err = run(
                    ["--config", rel_config, "revocation-template",
                     "--out", rel_out])
                self.assertEqual((code, out), (1, ""))
                self.assertFalse(os.path.exists(rel_out))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
                with open(os.path.join(sub, "led.jsonl"), "rb") as f:
                    self.assertEqual(f.read(), before[custom])
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved


    def test_cli_check_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも revocation-check が失効チェックリストを
        # 確定として出さず、設定を引き継いだ verify を先に出す
        saved = os.environ.pop("ORINA_HOME", None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "home")
                os.makedirs(home)
                os.environ["ORINA_HOME"] = home
                default_ledger = os.path.join(home, "ledger.jsonl")
                ledger.append(
                    default_ledger, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                        "synthetic", "attempts=1"),
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1})
                custom = os.path.join(tmp, "custom", "ledger.jsonl")
                os.makedirs(os.path.dirname(custom))
                with open(default_ledger, "rb") as f:
                    ledger_bytes = f.read()
                with open(custom, "wb") as f:
                    f.write(ledger_bytes)
                config_path = os.path.join(home, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"ledger": custom}, f)
                os.chmod(config_path, 0o600)
                inv_path = os.path.join(tmp, "inventory.json")
                with open(inv_path, "w", encoding="utf-8") as f:
                    json.dump(rev.template(), f)

                def run(argv):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(argv, out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                # 指定先が正常ならチェックリストを出せる
                code, out, err = run(
                    ["revocation-check", "--file", inv_path, "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertEqual(payload["entries"], 3)
                self.assertIn("checklist", payload)
                code, out, err = run(
                    ["revocation-check", "--file", inv_path])
                self.assertEqual(code, 0, err)
                self.assertIn("検証のみ", out)

                with open(custom, encoding="utf-8") as f:
                    lines = f.readlines()
                row = json.loads(lines[-1])
                row["result"] = "tampered"
                lines[-1] = json.dumps(
                    row, ensure_ascii=False) + "\n"
                with open(custom, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(ledger.verify(default_ledger)["ok"])
                before = {}
                for path in (config_path, custom, default_ledger,
                             inv_path):
                    with open(path, "rb") as f:
                        before[path] = f.read()

                for argv, verify_tail in (
                        (["revocation-check", "--file", inv_path],
                         "orina verify"),
                        (["revocation-check", "--file", inv_path,
                          "--json"], "orina verify"),
                        (["--config", config_path,
                          "revocation-check", "--file", inv_path,
                          "--json"],
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom, "revocation-check",
                          "--file", inv_path],
                         f"orina --ledger {custom} verify")):
                    code, out, err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    for word in ("example-", "checklist",
                                 "検証のみ"):
                        self.assertNotIn(word, err, argv)
                for path, data in before.items():
                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), data)

                # 相対指定は設定ファイルの場所基準で同じく止まる
                sub = os.path.join(tmp, "sub")
                os.makedirs(sub)
                with open(os.path.join(sub, "led.jsonl"), "wb") as f:
                    f.write(before[custom])
                rel_config = os.path.join(sub, "config.json")
                with open(rel_config, "w", encoding="utf-8") as f:
                    json.dump({"ledger": "led.jsonl"}, f)
                os.chmod(rel_config, 0o600)
                code, out, err = run(
                    ["--config", rel_config, "revocation-check",
                     "--file", inv_path, "--json"])
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
                with open(os.path.join(sub, "led.jsonl"), "rb") as f:
                    self.assertEqual(f.read(), before[custom])
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved



if __name__ == "__main__":
    unittest.main()
