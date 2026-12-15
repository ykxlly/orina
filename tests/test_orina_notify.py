"""Orina Discord通知の下書き生成。

送信しないこと、未反応だけを集約すること、台帳の自由文や
生の値を下書きへ写さないこと、Discord上限内に収まることを固定する。
"""
import io
import json
import os
import re
import shlex
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from rusuban import (approval_cards, feedback, gate, guardian,
                    ledger, orina_cli,
                    orina_incident_drill, orina_notify)
from rusuban import (orina_patrol, orina_restore_record,
                     orina_revocation, policy)

JST = timezone(timedelta(hours=9))
NOW = datetime(2026, 12, 11, 4, 23, tzinfo=JST)


def _row(action, verdict, rule_id, task_id, detail=None, **extra):
    row = {"action": action, "decision": verdict, "rule_id": rule_id,
           "task_id": task_id, "detail": detail or {}}
    row.update(extra)
    return row


def _pass(category, tested_on, last_success_age=1):
    return {"tested_on": tested_on, "category": category,
            "generation_age_hours": 2,
            "last_success_age_hours": last_success_age,
            "result": "pass", "duration_seconds": 60,
            "checked_count": 3, "mismatch_count": 0,
            "failure_stage": "none", "next_action": "none"}


def _fresh_record(tested_on="2026-12-11"):
    return {"schema_version": 1, "records": [
        _pass(category, tested_on)
        for category in orina_restore_record.CATEGORIES]}


def _entry(entry_id, reviewed="2026-12-01", step="remove_authorized_key",
           status="active"):
    return {"entry_id": entry_id, "kind": "ssh_key", "purpose": "mail",
            "scope": "single_service", "revoke_step": step,
            "priority": 1, "status": status,
            "last_reviewed": reviewed, "depends_on": []}


def _inventory(*entries):
    return {"schema_version": 1, "entries": list(entries)}


class OrinaNotifyTest(unittest.TestCase):
    def test_empty_and_allow_only_make_no_draft(self):
        self.assertEqual(orina_notify.build_draft([])["draft"], "")
        rows = [_row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN",
                     "t1", {"attempts": 3})]
        payload = orina_notify.build_draft(rows)
        self.assertEqual(payload["draft"], "")
        self.assertEqual(payload["pending"], 0)
        self.assertFalse(payload["sent"])

    def test_unknown_verdict_pending_draft_and_reaction(self):
        # 判定が読めない観測だけでも未反応・下書き・経過日数へ
        # unknown として出し、沈黙しない。巡回の繰り返しは
        # boundary と同じく集約し、反応で消える
        ts = "2026-12-10T04:23:00+09:00"
        rows = [
            _row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN",
                 "a1", ts=ts),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "b1", ts=ts),
            _row(orina_patrol.ACTION, "deny", "R-ORINA-X",
                 "d1", ts=ts),
            _row(guardian.ACTION, "???", "R-GUARDIAN-BURST",
                 "u1", ts=ts),
            _row(orina_patrol.ACTION, None,
                 "R-ORINA-SECRET-PERMS", "u2",
                 {"subject": "secret:x"}, ts=ts),
            _row(orina_patrol.ACTION, "",
                 "R-ORINA-SECRET-PERMS", "u3",
                 {"subject": "secret:x"}, ts=ts),
        ]
        items = orina_notify.pending_findings(rows)
        self.assertEqual(
            [(i["verdict"], i["task_id"], i["repeats"])
             for i in items],
            [("deny", "d1", 1), ("unknown", "u1", 1),
             ("unknown", "u3", 2), ("boundary", "b1", 1)])
        # 判定不明はルール名だけでプレイブック場面へ案内しない
        self.assertTrue(all(
            not i["playbook_scenes"] for i in items
            if i["verdict"] == "unknown"))
        age = orina_notify.pending_age_summary(items, NOW)
        self.assertEqual(age["unknown"]["count"], 2)
        self.assertEqual(age["unknown"]["oldest_age_days"], 1)
        for lang, header in (
                ("ja", "未反応の観測が4件ある (boundary 1 / "
                       "deny 1 / unknown 2)"),
                ("en", "4 unreacted observations (boundary 1 / "
                       "deny 1 / unknown 2)")):
            payload = orina_notify.build_draft(
                rows, now=NOW, lang=lang)
            self.assertEqual(
                (payload["pending"], payload["boundary"],
                 payload["deny"], payload["unknown"]),
                (4, 1, 1, 2))
            self.assertIn(header, payload["draft"])
            self.assertIn("[unknown]", payload["draft"])
            self.assertFalse(payload["sent"])
        # unknown だけでも下書きができ、反応でその分は消える
        unknown_only = rows[3:]
        self.assertEqual(
            orina_notify.build_draft(
                unknown_only, now=NOW)["pending"], 2)
        reacted = unknown_only + [
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "u1", result="ok")]
        self.assertEqual(
            [(i["verdict"], i["task_id"]) for i in
             orina_notify.pending_findings(reacted)],
            [("unknown", "u3")])

    def test_reacted_excluded_and_patrol_repeats_grouped(self):
        rows = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SSH-PASSWORD", "p1",
                 {"subject": "windows:lenovo:sshd", "count": 1}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SSH-PASSWORD", "p2",
                 {"subject": "windows:lenovo:sshd", "count": 1}),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g1", {"attempts": 12, "failures": 12,
                        "successes": 0, "invalid_users": 2}),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "g1", result="ok"),
        ]
        payload = orina_notify.build_draft(rows)
        self.assertEqual(payload["pending"], 1)
        self.assertIn("同じ所見の記録2回分を集約", payload["draft"])
        self.assertIn("orina react p2 ok|fix|stop`", payload["draft"])
        self.assertNotIn("orina react g1 ok|fix|stop`", payload["draft"])
        self.assertIn("対処・送信は承認後", payload["draft"])

    def test_deny_first_and_counts_shown(self):
        rows = [
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                 {"attempts": 1, "successes": 1, "failures": 0}),
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-LEDGER-BROKEN", "p1",
                 {"subject": "ledger", "count": 1}),
        ]
        draft = orina_notify.build_draft(rows)["draft"]
        self.assertLess(draft.index("[deny]"), draft.index("[boundary]"))
        self.assertIn("成功1", draft)

    def test_free_text_and_raw_values_never_copied(self):
        rows = [_row(
            guardian.ACTION, "boundary", "R-GUARDIAN-BURST", "g1",
            {"attempts": 5, "subject": "/home/user/.ssh/id_rsa",
             "note": "203.0.113.9 admin"},
            decision_reason="@everyone 203.0.113.9 admin",
            target="203.0.113.9")]
        draft = orina_notify.build_draft(rows)["draft"]
        for leaked in ("@everyone", "203.0.113.9", "admin",
                       "/home/user", "id_rsa"):
            self.assertNotIn(leaked, draft)
        self.assertIn("認証失敗の急増", draft)

    def test_limit_and_discord_cap(self):
        rows = [_row(guardian.ACTION, "boundary",
                     "R-GUARDIAN-FIRST-SEEN", f"g{i}",
                     {"attempts": 1}) for i in range(50)]
        payload = orina_notify.build_draft(rows, limit=50)
        self.assertLessEqual(len(payload["draft"]),
                             orina_notify.DISCORD_MAX_CHARS)
        self.assertLess(payload["shown"], 50)
        self.assertIn("ほか", payload["draft"])
        with self.assertRaises(orina_notify.NotifyDraftError):
            orina_notify.build_draft(rows, limit=0)
        with self.assertRaises(orina_notify.NotifyDraftError):
            orina_notify.build_draft(rows, limit=True)

    def test_limit_boundaries_one_and_max_accepted(self):
        # 下限1と上限 MAX_LIMIT はどちらも受け付け、日英で
        # pending / shown と省略行の件数が一致する。
        rows = [_row(guardian.ACTION, "boundary",
                     "R-GUARDIAN-FIRST-SEEN", f"g{i}",
                     {"attempts": 1}) for i in range(3)]
        for lang in ("ja", "en"):
            one = orina_notify.build_draft(
                rows, limit=1, now=NOW, lang=lang)
            self.assertEqual(
                (one["pending"], one["shown"]), (3, 1), lang)
            self.assertIn("orina react g0 ok|fix|stop`", one["draft"], lang)
            self.assertNotIn("orina react g1 ok|fix|stop`", one["draft"], lang)
            self.assertIn(
                "- 2 more not included in the draft"
                if lang == "en" else "- ほか2件は下書きに入れていない",
                one["draft"], lang)
            full = orina_notify.build_draft(
                rows, limit=orina_notify.MAX_LIMIT, now=NOW,
                lang=lang)
            self.assertEqual(
                (full["pending"], full["shown"]), (3, 3), lang)
            for i in range(3):
                self.assertIn(f"orina react g{i} ok|fix|stop`", full["draft"], lang)
            self.assertNotIn("more not included", full["draft"], lang)
            self.assertNotIn("ほか", full["draft"], lang)
            self.assertLessEqual(
                len(full["draft"]), orina_notify.DISCORD_MAX_CHARS,
                lang)
            self.assertFalse(full["sent"], lang)

    def test_limit_out_of_range_and_wrong_type_refused_no_echo(self):
        # 最大値+1・0・負・小数 (整数値の小数も)・文字列
        # (数字の文字列も)・None・bool は、渡した値を
        # エラー文へ写さずに同じ文面で拒否する。下書きが
        # 無い入力でも検証を先に行い、黙って空を返さない。
        rows = [_row(guardian.ACTION, "boundary",
                     "R-GUARDIAN-FIRST-SEEN", "g0",
                     {"attempts": 1})]
        expected = (f"limit は1-{orina_notify.MAX_LIMIT}の整数で"
                    "指定する")
        invalid = (orina_notify.MAX_LIMIT + 1, 0, -987654, 987654321,
                   1.5, 2.0, "10", "limit-sentinel-xyz", None,
                   True, False)
        for lang in ("ja", "en"):
            for limit in invalid:
                with self.assertRaises(
                        orina_notify.NotifyDraftError) as caught:
                    orina_notify.build_draft(
                        rows, limit=limit, now=NOW, lang=lang)
                self.assertEqual(
                    str(caught.exception), expected, (lang, limit))
                for leaked in ("987654", "1.5", "2.0",
                               "limit-sentinel-xyz", "None",
                               "True", "False"):
                    self.assertNotIn(
                        leaked, str(caught.exception),
                        (lang, limit))
                with self.assertRaises(
                        orina_notify.NotifyDraftError):
                    orina_notify.build_draft(
                        [], limit=limit, now=NOW, lang=lang)
        # CLI 経由でも最大値+1と負数は同じ文面で止まり、
        # 台帳ファイルを作らない。
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            for limit in (str(orina_notify.MAX_LIMIT + 1),
                          "-987654"):
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--ledger", path, "notify-draft",
                     f"--limit={limit}"],
                    out=out, err=err)
                self.assertEqual(code, 1, limit)
                self.assertEqual(out.getvalue(), "", limit)
                self.assertEqual(
                    err.getvalue(), expected + "\n", limit)
                self.assertNotIn("987654", err.getvalue(), limit)
                self.assertFalse(os.path.exists(path), limit)

    def test_shown_omitted_and_finding_lines_agree_for_each_limit(self):
        # 表示上限をどう絞っても、日英とも shown は下書き内の
        # 所見行数と一致し、省略件数は pending - shown ちょうど
        # 1行だけ出る (全部入れば出ない)。表示されるのは先頭から
        # shown 件だけで、省略された task_id は本文へ残らない。
        omitted_pattern = {
            "ja": re.compile(
                r"^- ほか(\d+)件は下書きに入れていない$",
                re.MULTILINE),
            "en": re.compile(
                r"^- (\d+) more not included in the draft$",
                re.MULTILINE),
        }
        for pending in (1, 3, 10, 20, 50):
            rows = [_row(guardian.ACTION, "boundary",
                         "R-GUARDIAN-FIRST-SEEN", f"g{i}",
                         {"attempts": 1}) for i in range(pending)]
            for lang in ("ja", "en"):
                previous_shown = 0
                for limit in (1, 2, 3, 5, 10, 20,
                              orina_notify.MAX_LIMIT):
                    payload = orina_notify.build_draft(
                        rows, limit=limit, now=NOW, lang=lang)
                    draft = payload["draft"]
                    finding_lines = [
                        line for line in draft.splitlines()
                        if line.startswith(("- [boundary] ",
                                            "- [deny] "))]
                    shown_ids = [
                        re.search(r"orina react (g\d+) ok\|fix\|stop`$", line).group(1)
                        for line in finding_lines]
                    where = (pending, lang, limit)
                    self.assertEqual(payload["pending"], pending,
                                     where)
                    self.assertEqual(payload["shown"],
                                     len(finding_lines), where)
                    self.assertLessEqual(
                        payload["shown"], min(limit, pending), where)
                    self.assertGreaterEqual(payload["shown"],
                                            previous_shown, where)
                    previous_shown = payload["shown"]
                    self.assertEqual(
                        shown_ids,
                        [f"g{i}" for i in range(payload["shown"])],
                        where)
                    for i in range(payload["shown"], pending):
                        self.assertNotIn(f"orina react g{i} ok|fix|stop`", draft,
                                         where)
                    omitted = omitted_pattern[lang].findall(draft)
                    rest = pending - payload["shown"]
                    self.assertEqual(
                        omitted, [str(rest)] if rest else [], where)
                    self.assertLessEqual(
                        len(draft), orina_notify.DISCORD_MAX_CHARS,
                        where)
                    self.assertFalse(payload["sent"], where)

    def test_char_cap_omission_counts_beyond_the_limit(self):
        # 上限内でも Discord の文字数で絞られた分は省略へ数える。
        # 上限が文字数の容量より小さい間は上限どおり入り、上限を
        # 容量より大きくしても shown は増えず、増えた上限分を
        # 省略から差し引いたりしない。日英どちらでも起きる形で
        # 確かめる (英語は10件でも、日本語は50件で絞られる)。
        cases = (("en", 10), ("ja", 50))
        for lang, pending in cases:
            rows = [_row(guardian.ACTION, "boundary",
                         "R-GUARDIAN-FIRST-SEEN", f"g{i}",
                         {"attempts": 1}) for i in range(pending)]
            capped = orina_notify.build_draft(
                rows, limit=orina_notify.MAX_LIMIT, now=NOW,
                lang=lang)
            # 上限は pending 以上あるのに文字数で入りきらない。
            self.assertLess(capped["shown"], pending, lang)
            self.assertLess(capped["shown"],
                            orina_notify.MAX_LIMIT, lang)
            rest = pending - capped["shown"]
            self.assertIn(
                f"- {rest} more not included in the draft"
                if lang == "en" else
                f"- ほか{rest}件は下書きに入れていない",
                capped["draft"], lang)
            # 容量ちょうど・容量+1・最大値では shown も省略も
            # 変わらない。容量より小さい上限では上限どおり入る。
            for limit in (capped["shown"], capped["shown"] + 1,
                          orina_notify.MAX_LIMIT):
                payload = orina_notify.build_draft(
                    rows, limit=limit, now=NOW, lang=lang)
                self.assertEqual(payload["shown"], capped["shown"],
                                 (lang, limit))
                self.assertEqual(payload["pending"], pending,
                                 (lang, limit))
            smaller = orina_notify.build_draft(
                rows, limit=capped["shown"] - 1, now=NOW, lang=lang)
            self.assertEqual(smaller["shown"], capped["shown"] - 1,
                             lang)
            smaller_rest = pending - smaller["shown"]
            self.assertEqual(smaller_rest, rest + 1, lang)
            self.assertIn(
                f"- {smaller_rest} more not included in the draft"
                if lang == "en" else
                f"- ほか{smaller_rest}件は下書きに入れていない",
                smaller["draft"], lang)

    def test_ledger_roundtrip_and_broken_chain_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            row = ledger.append(
                path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=decision, input_text="canonical",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0})
            payload = orina_notify.draft_from_ledger(path)
            self.assertEqual(payload["pending"], 1)
            self.assertIn(orina_notify.react_code(row["task_id"]), payload["draft"])
            self.assertNotIn(row["task_id"], payload["draft"])
            with open(path, "a", encoding="utf-8") as f:
                f.write('{"broken": true}\n')
            with self.assertRaises(orina_notify.NotifyDraftError):
                orina_notify.draft_from_ledger(path)

    def test_playbook_scenes_guided_in_draft_and_payload(self):
        rows = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p1",
                 {"subject": "secret:ssh_key", "count": 1}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                 {"attempts": 1, "successes": 1}),
        ]
        payload = orina_notify.build_draft(rows)
        draft = payload["draft"]
        self.assertIn("プレイブック docs/orina-incident-playbook.md",
                      draft)
        self.assertIn("まず「共通の初動」", draft)
        self.assertIn("「場面1: 鍵漏えい」2件", draft)
        self.assertIn("「場面2: アカウント侵害」1件", draft)
        self.assertIn("案内は診断ではなく確認順序の提示", draft)
        self.assertIn("場面: アカウント侵害・鍵漏えい", draft)
        scenes = {s["scene"]: s
                  for s in payload["playbook"]["scenes"]}
        self.assertEqual(scenes["key_leak"]["findings"], 2)
        self.assertEqual(scenes["key_leak"]["rules"],
                         ["R-GUARDIAN-UNKNOWN-SUCCESS",
                          "R-ORINA-SECRET-PERMS"])
        self.assertEqual(
            scenes["account_compromise"]["findings"], 1)
        self.assertEqual(payload["playbook"]["doc"],
                         "docs/orina-incident-playbook.md")
        self.assertFalse(payload["sent"])

    def test_maintenance_findings_get_no_incident_scene(self):
        rows = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-UPDATES-PENDING", "p1",
                 {"subject": "apt", "count": 3}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SSH-PASSWORD", "p2",
                 {"subject": "windows:lenovo:sshd", "count": 1}),
        ]
        payload = orina_notify.build_draft(rows)
        self.assertEqual(payload["playbook"]["scenes"], [])
        self.assertNotIn("プレイブック", payload["draft"])
        self.assertNotIn("場面:", payload["draft"])

    def test_common_initial_only_wording(self):
        rows = [_row(guardian.ACTION, "boundary",
                     "R-GUARDIAN-BURST", "g1",
                     {"attempts": 12, "failures": 12})]
        payload = orina_notify.build_draft(rows)
        self.assertIn("該当は「共通の初動」1件だけ",
                      payload["draft"])
        self.assertNotIn("場面1", payload["draft"])
        self.assertNotIn("場面2", payload["draft"])
        self.assertEqual(
            [s["scene"] for s in payload["playbook"]["scenes"]],
            ["common_initial"])

    def test_reacted_and_unknown_rules_get_no_guidance(self):
        rows = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p1",
                 {"subject": "secret:ssh_key", "count": 1}),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "p1", result="ok"),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SOMETHING-NEW", "p2",
                 {"subject": "misc", "count": 1}),
        ]
        payload = orina_notify.build_draft(rows)
        self.assertEqual(payload["pending"], 1)
        self.assertEqual(payload["playbook"]["scenes"], [])
        # 演習の場面別結果には場面名が出るが、プレイブック案内は無い。
        self.assertNotIn("プレイブック", payload["draft"])
        self.assertNotIn("場面1", payload["draft"])

    def test_every_rule_has_explicit_guidance_decision(self):
        known = set(orina_patrol.RULES) \
            | set(orina_notify._GUARDIAN_RULES) \
            | {"R-GUARDIAN-KNOWN"}
        guided = set(orina_notify.PLAYBOOK_GUIDANCE)
        unguided = set(orina_notify.NO_PLAYBOOK_SCENE)
        self.assertEqual(guided & unguided, set())
        self.assertEqual(guided | unguided, known)
        for scenes in orina_notify.PLAYBOOK_GUIDANCE.values():
            self.assertTrue(scenes)
            for scene in scenes:
                self.assertIn(scene, orina_notify.PLAYBOOK_SCENES)
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, orina_notify.PLAYBOOK_DOC),
                  encoding="utf-8") as f:
            playbook = f.read()
        for title in orina_notify.PLAYBOOK_SCENES.values():
            self.assertIn(f"## {title}", playbook)

    def test_playbook_scene_titles_match_both_playbooks(self):
        # 案内先の場面分類は日英で同じ並びで、見出しは各文書に
        # ちょうど1回だけ実在する。番号付き場面は演習の場面と
        # 同じ分類で、共通初動だけが演習の場面ではない節を指す。
        ja = orina_notify.PLAYBOOK_SCENES
        en = orina_notify.PLAYBOOK_SCENES_EN
        self.assertEqual(list(ja), list(en))
        self.assertEqual(len(set(ja.values())), len(ja))
        self.assertEqual(len(set(en.values())), len(en))
        self.assertTrue(all(t.isascii() for t in en.values()))
        numbered = [scene for scene in ja if scene != "common_initial"]
        self.assertEqual(
            set(numbered),
            {"key_leak", "account_compromise",
             "revocation_procedure_unknown"})
        self.assertTrue(
            set(numbered) <= set(orina_incident_drill.REQUIRED))
        self.assertNotIn("common_initial",
                         orina_incident_drill.REQUIRED)
        for scene in numbered:
            self.assertEqual(
                "## " + ja[scene],
                orina_incident_drill
                .JAPANESE_PLAYBOOK_SCENE_HEADINGS[scene])
            self.assertEqual(
                "## " + en[scene],
                orina_incident_drill
                .ENGLISH_PLAYBOOK_SCENE_HEADINGS[scene])
        root = os.path.join(os.path.dirname(__file__), "..")
        for doc, titles in ((orina_notify.PLAYBOOK_DOC, ja),
                            (orina_notify.PLAYBOOK_DOC_EN, en)):
            with open(os.path.join(root, doc), encoding="utf-8") as f:
                headings = [line.rstrip("\n") for line in f
                            if line.startswith("## ")]
            for title in titles.values():
                self.assertEqual(headings.count("## " + title), 1,
                                 (doc, title))

    def test_maintenance_findings_are_not_guided_to_incident_scenes(self):
        # 保守・設定・確認不能の所見は、単独でも事故場面へ寄せない。
        # 例外は保守要対応の失効手順不明だけで、場面5・source=
        # maintenance として事故所見とは分けて案内する。
        guided = {scene for scenes in
                  orina_notify.PLAYBOOK_GUIDANCE.values()
                  for scene in scenes}
        self.assertNotIn("revocation_procedure_unknown", guided)
        self.assertTrue(guided <= set(orina_notify.PLAYBOOK_SCENES))
        for rule_id in sorted(orina_notify.NO_PLAYBOOK_SCENE):
            rows = [_row(orina_patrol.ACTION, "boundary", rule_id,
                         "m1", {"subject": "misc", "count": 1})]
            for lang in ("ja", "en"):
                payload = orina_notify.build_draft(rows, lang=lang)
                self.assertEqual(payload["playbook"]["scenes"], [],
                                 (rule_id, lang))
        payload = orina_notify.build_draft(
            [], now=NOW, revocation_inventory=_inventory(
                _entry("e1", step="unknown")))
        self.assertEqual(
            [(s["scene"], s["source"])
             for s in payload["playbook"]["scenes"]],
            [("revocation_procedure_unknown", "maintenance")])

    def test_every_drill_scene_has_explicit_guidance_decision(self):
        # 演習の全場面は、所見から案内する場面・保守要対応からだけ
        # 案内する場面5・所見だけでは案内しない場面 (3・4・誤報) の
        # どれか1つへ明示する。場面を足して分類を忘れると落ちる。
        guided = {scene for scenes in
                  orina_notify.PLAYBOOK_GUIDANCE.values()
                  for scene in scenes} - {"common_initial"}
        maintenance_only = {"revocation_procedure_unknown"}
        unguided = set(orina_notify.NO_PLAYBOOK_GUIDANCE_SCENES)
        self.assertEqual(unguided, {"unreachable_owner",
                                    "backup_restore", "false_alarm"})
        self.assertEqual(guided & maintenance_only, set())
        self.assertEqual(guided & unguided, set())
        self.assertEqual(maintenance_only & unguided, set())
        self.assertEqual(guided | maintenance_only | unguided,
                         set(orina_incident_drill.REQUIRED))
        self.assertEqual(
            guided | maintenance_only | unguided,
            set(orina_incident_drill.JAPANESE_PLAYBOOK_SCENE_HEADINGS))
        self.assertEqual(
            guided | maintenance_only | unguided,
            set(orina_incident_drill.ENGLISH_PLAYBOOK_SCENE_HEADINGS))
        # 案内先の表にも、寄せない場面は入らない (共通初動は別)。
        for scenes in (orina_notify.PLAYBOOK_SCENES,
                       orina_notify.PLAYBOOK_SCENES_EN):
            self.assertEqual(set(scenes) & unguided, set())
            self.assertEqual(set(scenes) - {"common_initial"},
                             guided | maintenance_only)

    def test_findings_never_guide_to_scene3_scene4_or_false_alarm(self):
        # 連絡不能・復旧・誤報に寄せたくなる所見を並べても、
        # 日英ともプレイブック案内は付かず、見出しも出ない。
        # (演習の場面別結果の分類名は別で、案内ではない。)
        tempting = ("R-ORINA-HOST-UNREACHABLE", "R-ORINA-HOST-OFFLINE",
                    "R-ORINA-BACKUP-STALE", "R-ORINA-BACKUP-UNKNOWN",
                    "R-ORINA-RESTORE-DUE-SOON",
                    "R-ORINA-RESTORE-OVERDUE",
                    "R-ORINA-RESTORE-UNKNOWN", "R-ORINA-OK",
                    "R-GUARDIAN-KNOWN")
        self.assertTrue(set(tempting)
                        <= orina_notify.NO_PLAYBOOK_SCENE)
        rows = [_row(orina_patrol.ACTION, "boundary", rule_id,
                     f"t{i}", {"subject": "misc", "count": 1})
                for i, rule_id in enumerate(tempting)]
        headings = {
            "ja": ("場面3", "場面4", "誤報だったとき"),
            "en": ("Scene 3", "Scene 4",
                   "When it was a false alarm"),
        }
        for lang in ("ja", "en"):
            payload = orina_notify.build_draft(rows, lang=lang)
            self.assertEqual(payload["playbook"]["scenes"], [], lang)
            for item in orina_notify.pending_findings(rows):
                self.assertEqual(item["playbook_scenes"], [],
                                 (lang, item["rule_id"]))
            for heading in headings[lang]:
                self.assertNotIn(heading, payload["draft"], lang)

    def test_playbook_guidance_matches_between_languages(self):
        # 同じ所見では、場面分類・件数・ルール・由来は日英で
        # 一致し、案内先文書と見出しだけが言語で切り替わる。
        # 両場面を案内する所見、繰り返しの集約、案内しない所見、
        # 保守要対応の場面5を混ぜても集計は言語で変わらない。
        rows = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p1",
                 {"subject": "secret:ssh_key", "count": 1}),
            # 同じ巡回所見の繰り返しは1件へ集約される。
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p2",
                 {"subject": "secret:ssh_key", "count": 1}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-UNKNOWN", "p3",
                 {"subject": "secret:token", "count": 1}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-TAILNET-NEW", "p4",
                 {"subject": "tailnet", "count": 1}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-TAILNET-GONE", "p5",
                 {"subject": "tailnet", "count": 1}),
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-LEDGER-BROKEN", "p6",
                 {"subject": "ledger", "count": 1}),
            # 案内しない保守・到達不能の所見は件数へ入らない。
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-BACKUP-STALE", "p7",
                 {"subject": "backup", "count": 1}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-HOST-UNREACHABLE", "p8",
                 {"subject": "host", "count": 1}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                 {"attempts": 1, "successes": 1}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-OFF-HOURS", "g2", {"attempts": 1}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-BURST", "g3", {"attempts": 9}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-BURST", "g4", {"attempts": 7}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-FIRST-SEEN", "g5", {"attempts": 1}),
        ]
        inventory = _inventory(
            _entry("e1", step="unknown"),
            _entry("e2", step="unknown"),
            _entry("e3", step="unknown", status="revoked"))
        payloads = {
            lang: orina_notify.build_draft(
                rows, now=NOW, lang=lang,
                revocation_inventory=inventory)
            for lang in ("ja", "en")}
        expected = [
            ("common_initial", 5,
             ["R-GUARDIAN-BURST", "R-GUARDIAN-FIRST-SEEN",
              "R-ORINA-LEDGER-BROKEN", "R-ORINA-SECRET-UNKNOWN"],
             "findings"),
            ("key_leak", 3,
             ["R-GUARDIAN-UNKNOWN-SUCCESS",
              "R-ORINA-SECRET-PERMS", "R-ORINA-SECRET-UNKNOWN"],
             "findings"),
            ("account_compromise", 4,
             ["R-GUARDIAN-OFF-HOURS",
              "R-GUARDIAN-UNKNOWN-SUCCESS",
              "R-ORINA-TAILNET-GONE", "R-ORINA-TAILNET-NEW"],
             "findings"),
            ("revocation_procedure_unknown", 2,
             ["maintenance:revocation-unknown-step"],
             "maintenance"),
        ]
        docs = {"ja": orina_notify.PLAYBOOK_DOC,
                "en": orina_notify.PLAYBOOK_DOC_EN}
        titles = {"ja": orina_notify.PLAYBOOK_SCENES,
                  "en": orina_notify.PLAYBOOK_SCENES_EN}
        for lang, payload in payloads.items():
            playbook = payload["playbook"]
            self.assertEqual(playbook["doc"], docs[lang], lang)
            self.assertEqual(
                [(s["scene"], s["findings"], s["rules"], s["source"])
                 for s in playbook["scenes"]],
                expected, lang)
            self.assertEqual(
                [s["title"] for s in playbook["scenes"]],
                [titles[lang][scene] for scene, *_ in expected],
                lang)
            # 場面5の案内先も表示言語の文書で、他言語の文書は
            # 下書きへ混ざらない。
            self.assertEqual(playbook["scenes"][-1]["doc"],
                             docs[lang], lang)
            self.assertIn(docs[lang], payload["draft"], lang)
            other = "en" if lang == "ja" else "ja"
            self.assertNotIn(docs[other], payload["draft"], lang)
            self.assertFalse(payload["sent"], lang)
        self.assertEqual(payloads["ja"]["pending"],
                         payloads["en"]["pending"])
        self.assertIn("「場面1: 鍵漏えい」3件",
                      payloads["ja"]["draft"])
        self.assertIn('"Scene 1: leaked key" x3',
                      payloads["en"]["draft"])
        self.assertTrue(payloads["en"]["draft"].isascii())

    def test_each_guidance_rule_matches_between_languages(self):
        # 案内するルールを1件ずつ出しても、場面分類・件数・
        # ルールは日英で一致し、案内先文書だけが切り替わる。
        for rule_id, scenes in sorted(
                orina_notify.PLAYBOOK_GUIDANCE.items()):
            action = (guardian.ACTION
                      if rule_id.startswith("R-GUARDIAN-")
                      else orina_patrol.ACTION)
            rows = [_row(action, "boundary", rule_id, "t1",
                         {"subject": "misc", "count": 1,
                          "attempts": 1})]
            normalized = {}
            for lang in ("ja", "en"):
                payload = orina_notify.build_draft(rows, lang=lang)
                normalized[lang] = [
                    (s["scene"], s["findings"], s["rules"],
                     s["source"])
                    for s in payload["playbook"]["scenes"]]
                self.assertEqual(
                    payload["playbook"]["doc"],
                    orina_notify.PLAYBOOK_DOC if lang == "ja"
                    else orina_notify.PLAYBOOK_DOC_EN,
                    (rule_id, lang))
            self.assertEqual(normalized["ja"], normalized["en"],
                             rule_id)
            self.assertEqual(
                [scene for scene, *_ in normalized["ja"]],
                [scene for scene in orina_notify.PLAYBOOK_SCENES
                 if scene in scenes], rule_id)
            self.assertTrue(
                all(findings == 1 and rules == [rule_id]
                    for _scene, findings, rules, _source
                    in normalized["ja"]), rule_id)

    def _playbook_guidance_lines(self, draft, lang):
        prefix = "Playbook " if lang == "en" else "プレイブック "
        return [line for line in draft.splitlines()
                if line.startswith(prefix)]

    def _assert_guidance_uses_real_headings(self, payload, lang):
        # 案内文の引用見出しは、案内先文書に実在する見出しだけ。
        # 「診断」とは書かず、否定形で確認順序の提示だと明記する。
        doc = (orina_notify.PLAYBOOK_DOC_EN if lang == "en"
               else orina_notify.PLAYBOOK_DOC)
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, doc), encoding="utf-8") as f:
            headings = {line[3:].rstrip("\n") for line in f
                        if line.startswith("## ")}
        lines = self._playbook_guidance_lines(payload["draft"], lang)
        self.assertTrue(lines, lang)
        quoted = []
        for line in lines:
            pattern = r'"([^"]+)"' if lang == "en" else r"「([^」]+)」"
            quoted.extend(re.findall(pattern, line))
            self.assertIn(doc, line, lang)
        self.assertTrue(quoted, lang)
        for title in quoted:
            self.assertIn(title, headings, (lang, title))
        text = "\n".join(lines)
        if lang == "en":
            self.assertEqual(text.count("diagnosis"), 1, text)
            self.assertIn("not a diagnosis", text)
            for phrase in ("diagnosed", "diagnosis is", "diagnosis:",
                           "diagnostic result"):
                self.assertNotIn(phrase, text.lower())
            self.assertTrue(payload["draft"].isascii())
        else:
            self.assertEqual(text.count("診断"), 1, text)
            self.assertIn("案内は診断ではなく確認順序の提示", text)
            for phrase in ("診断結果", "診断した", "診断です", "診断："):
                self.assertNotIn(phrase, text)
        self.assertFalse(payload["sent"], lang)
        return lines, quoted

    def _assert_guidance_quote_separation(self, payload, lang,
                                          expected_titles):
        # 案内見出しの引用は表示言語の形だけ。日本語は「」だけ、
        # 英語は直線の二重引用符だけで、他言語の引用符や
        # 丸い引用符・二重鉤括弧などは混ざらない。
        lines = self._playbook_guidance_lines(payload["draft"], lang)
        self.assertEqual(len(lines), 1, lang)
        line = lines[0]
        forbidden = ('“”‘’『』〈〉《》«»')
        for mark in forbidden:
            self.assertNotIn(mark, line, (lang, mark, line))
        if lang == "ja":
            self.assertNotIn('"', line, line)
            self.assertNotIn("'", line, line)
            self.assertEqual(line.count("「"), len(expected_titles),
                             line)
            self.assertEqual(line.count("」"), len(expected_titles),
                             line)
            quoted = re.findall(r"「([^「」]+)」", line)
            rest = re.sub(r"「[^「」]+」", "", line)
            self.assertNotIn("「", rest, line)
            self.assertNotIn("」", rest, line)
        else:
            self.assertNotIn("「", line, line)
            self.assertNotIn("」", line, line)
            self.assertNotIn("'", line, line)
            self.assertEqual(line.count('"'),
                             2 * len(expected_titles), line)
            quoted = re.findall(r'"([^"]+)"', line)
            rest = re.sub(r'"[^"]+"', "", line)
            self.assertNotIn('"', rest, line)
            self.assertTrue(line.isascii(), line)
        self.assertEqual(quoted, expected_titles, (lang, line))
        self.assertTrue(all(title.strip() for title in quoted), lang)
        # payload 側の見出し自体は引用符を持たず、引用は
        # 表示のときだけ付く。
        for scene in payload["playbook"]["scenes"]:
            for mark in '「」"“”‘’『』':
                self.assertNotIn(mark, scene["title"],
                                 (lang, scene, mark))
        self.assertFalse(payload["sent"], lang)
        return line

    def test_common_initial_only_guidance_wording_both_languages(self):
        # 共通初動だけの所見では、日英とも「だけ/only」の形で
        # 実在見出しを1つだけ案内し、番号付き場面へ寄せない。
        rows = [
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g1", {"attempts": 12, "failures": 12}),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-FIRST-SEEN",
                 "g2", {"attempts": 1}),
            _row(orina_patrol.ACTION, "deny", "R-ORINA-LEDGER-BROKEN",
                 "p1", {"subject": "ledger", "count": 1}),
        ]
        expected = {
            "ja": "プレイブック docs/orina-incident-playbook.md: "
                  "該当は「共通の初動」3件だけ。"
                  "案内は診断ではなく確認順序の提示。",
            "en": "Playbook docs/orina-incident-playbook-en.md: "
                  'only "Common first steps" x3 applies. '
                  "This is a confirmation order, not a diagnosis.",
        }
        for lang in ("ja", "en"):
            payload = orina_notify.build_draft(rows, lang=lang)
            lines, quoted = self._assert_guidance_uses_real_headings(
                payload, lang)
            self.assertEqual(lines, [expected[lang]], lang)
            titles = (orina_notify.PLAYBOOK_SCENES_EN if lang == "en"
                      else orina_notify.PLAYBOOK_SCENES)
            self.assertEqual(quoted, [titles["common_initial"]], lang)
            self.assertEqual(
                [(s["scene"], s["findings"])
                 for s in payload["playbook"]["scenes"]],
                [("common_initial", 3)], lang)
            for scene in ("key_leak", "account_compromise",
                          "revocation_procedure_unknown"):
                self.assertNotIn(titles[scene], lines[0], (lang, scene))

    def test_multiple_scene_guidance_wording_both_languages(self):
        # 複数場面では共通初動を先に置き、該当場面は実在見出しと
        # 件数だけで並べる。共通初動自体も該当する場合は件数つきで
        # 該当場面側にも残し、集計と表示を食い違わせない。
        cases = [
            (
                [_row(orina_patrol.ACTION, "boundary",
                      "R-ORINA-SECRET-PERMS", "p1",
                      {"subject": "secret:ssh_key", "count": 1}),
                 _row(orina_patrol.ACTION, "boundary",
                      "R-ORINA-TAILNET-NEW", "p2",
                      {"subject": "tailnet", "count": 1})],
                [("key_leak", 1), ("account_compromise", 1)],
                {
                    "ja": "プレイブック docs/orina-incident-playbook.md: "
                          "まず「共通の初動」、該当場面は"
                          "「場面1: 鍵漏えい」1件・"
                          "「場面2: アカウント侵害」1件。"
                          "案内は診断ではなく確認順序の提示。",
                    "en": "Playbook docs/orina-incident-playbook-en.md: "
                          'start with "Common first steps"; '
                          'matching scenes: "Scene 1: leaked key" x1, '
                          '"Scene 2: compromised account" x1. '
                          "This is a confirmation order, "
                          "not a diagnosis.",
                },
            ),
            (
                [_row(orina_patrol.ACTION, "boundary",
                      "R-ORINA-SECRET-UNKNOWN", "p1",
                      {"subject": "secret:token", "count": 1}),
                 _row(guardian.ACTION, "boundary",
                      "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                      {"attempts": 1, "successes": 1})],
                [("common_initial", 1), ("key_leak", 2),
                 ("account_compromise", 1)],
                {
                    "ja": "プレイブック docs/orina-incident-playbook.md: "
                          "まず「共通の初動」、該当場面は"
                          "「共通の初動」1件・「場面1: 鍵漏えい」2件・"
                          "「場面2: アカウント侵害」1件。"
                          "案内は診断ではなく確認順序の提示。",
                    "en": "Playbook docs/orina-incident-playbook-en.md: "
                          'start with "Common first steps"; '
                          'matching scenes: "Common first steps" x1, '
                          '"Scene 1: leaked key" x2, '
                          '"Scene 2: compromised account" x1. '
                          "This is a confirmation order, "
                          "not a diagnosis.",
                },
            ),
        ]
        for rows, scenes, expected in cases:
            for lang in ("ja", "en"):
                payload = orina_notify.build_draft(rows, lang=lang)
                lines, quoted = \
                    self._assert_guidance_uses_real_headings(
                        payload, lang)
                self.assertEqual(lines, [expected[lang]], lang)
                titles = (orina_notify.PLAYBOOK_SCENES_EN
                          if lang == "en"
                          else orina_notify.PLAYBOOK_SCENES)
                # 先頭は常に共通初動の案内で、残りは集計の場面順。
                self.assertEqual(
                    quoted,
                    [titles["common_initial"]]
                    + [titles[scene] for scene, _ in scenes],
                    lang)
                self.assertEqual(
                    [(s["scene"], s["findings"])
                     for s in payload["playbook"]["scenes"]],
                    scenes, lang)

    def test_playbook_guidance_doc_exists_and_matches_language(self):
        # 案内先は表示言語の文書で、実ファイルとして存在する。
        # 事故場面と保守要対応の場面5が併記されても案内先は
        # 同じ言語の文書だけで、他言語の文書は混ざらない。
        # 案内が無い下書きでも payload の案内先は言語どおりで、
        # 下書き本文へ文書名は出さない。
        root = os.path.join(os.path.dirname(__file__), "..")
        docs = {"ja": orina_notify.PLAYBOOK_DOC,
                "en": orina_notify.PLAYBOOK_DOC_EN}
        self.assertNotEqual(docs["ja"], docs["en"])
        rows = [_row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", "p1",
                     {"subject": "secret:ssh_key", "count": 1})]
        inventory = _inventory(_entry("e1", step="unknown"))
        for lang, doc in docs.items():
            self.assertTrue(
                os.path.isfile(os.path.join(root, doc)), doc)
            payload = orina_notify.build_draft(
                rows, now=NOW, lang=lang,
                revocation_inventory=inventory)
            self.assertEqual(payload["playbook"]["doc"], doc, lang)
            self.assertEqual(
                [s.get("doc", doc)
                 for s in payload["playbook"]["scenes"]],
                [doc] * len(payload["playbook"]["scenes"]), lang)
            lines = self._playbook_guidance_lines(
                payload["draft"], lang)
            self.assertEqual(len(lines), 1, lang)
            # 事故場面の案内と場面5の案内で、同じ文書を2回指す。
            self.assertEqual(lines[0].count(doc), 2, lang)
            other = docs["en" if lang == "ja" else "ja"]
            self.assertNotIn(other, payload["draft"], lang)
            self.assertNotIn(other, json.dumps(payload), lang)
            quiet = orina_notify.build_draft([], lang=lang)
            self.assertEqual(quiet["playbook"]["doc"], doc, lang)
            self.assertEqual(quiet["playbook"]["scenes"], [], lang)
            self.assertNotIn(doc, quiet["draft"], lang)
            self.assertFalse(payload["sent"], lang)

    def test_playbook_scene_headings_precede_their_bodies_once(self):
        # 案内する各場面の見出しは、案内先文書の中で場面の並び
        # どおりに1回だけ現れ、その直後に本文が続く。見出しより
        # 前に同じ題名の言及は無く、本文が空の見出しも作らない。
        # 他言語の見出しは案内先文書へ混ざらない。
        root = os.path.join(os.path.dirname(__file__), "..")
        cases = {
            "ja": (orina_notify.PLAYBOOK_DOC,
                   orina_notify.PLAYBOOK_SCENES,
                   orina_notify.PLAYBOOK_SCENES_EN),
            "en": (orina_notify.PLAYBOOK_DOC_EN,
                   orina_notify.PLAYBOOK_SCENES_EN,
                   orina_notify.PLAYBOOK_SCENES),
        }
        for lang, (doc, titles, other_titles) in cases.items():
            with open(os.path.join(root, doc),
                      encoding="utf-8") as f:
                text = f.read()
            lines = text.splitlines()
            positions = []
            for scene, title in titles.items():
                self.assertEqual(text.count(title), 1,
                                 (lang, scene, title))
                heading = "## " + title
                found = [i for i, line in enumerate(lines)
                         if line == heading]
                self.assertEqual(len(found), 1, (lang, scene))
                start = found[0]
                positions.append(start)
                end = next(
                    (i for i in range(start + 1, len(lines))
                     if lines[i].startswith("## ")),
                    len(lines))
                body = [line for line in lines[start + 1:end]
                        if line.strip()]
                self.assertTrue(body, (lang, scene))
                self.assertFalse(
                    body[0].startswith("#"), (lang, scene))
                # 見出しの前に題名は現れない (本文より前は
                # 見出しそのものだけ)。
                self.assertNotIn(title, "\n".join(lines[:start]),
                                 (lang, scene))
            self.assertEqual(positions, sorted(positions), lang)
            self.assertEqual(len(set(positions)), len(positions),
                             lang)
            for title in other_titles.values():
                self.assertNotIn("## " + title, lines,
                                 (lang, title))

    def test_playbook_guidance_line_position_both_languages(self):
        # 案内行は所見一覧 (入れていない分の行を含む) と保守行より
        # 後、承認フッターの直前に1行だけ出る。事故場面と場面5が
        # 併記されても行は増えず、案内が所見より前に戻らない。
        rows = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p1",
                 {"subject": "secret:ssh_key", "count": 1}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                 {"attempts": 1, "successes": 1}),
        ]
        inventory = _inventory(_entry("e1", step="unknown"))
        markers = {
            "ja": ("保守要対応 (", "- ほか1件は下書きに入れていない",
                   "対処・送信は承認後。"),
            "en": ("Maintenance needing attention (",
                   "- 1 more not included in the draft",
                   "Actions and sending only after approval. "),
        }
        for lang, (maintenance_head, omitted, footer) \
                in markers.items():
            payload = orina_notify.build_draft(
                rows, limit=1, now=NOW, lang=lang,
                revocation_inventory=inventory)
            lines = payload["draft"].splitlines()
            guidance = self._playbook_guidance_lines(
                payload["draft"], lang)
            self.assertEqual(len(guidance), 1, lang)
            at = lines.index(guidance[0])
            # 承認フッターの直前で、最後から2行目。
            self.assertEqual(at, len(lines) - 2, lang)
            self.assertTrue(lines[-1].startswith(footer), lang)
            # 所見の行と、入れていない分の行より後。
            finding_at = [i for i, line in enumerate(lines)
                          if "orina react " in line]
            self.assertTrue(finding_at, lang)
            self.assertLess(max(finding_at), at, lang)
            self.assertLess(lines.index(omitted), at, lang)
            # 保守の見出しとその明細行より後。明細は見出し直後の
            # 「- 」行で、演習の行が始まるまでが保守行。
            head_at = next(i for i, line in enumerate(lines)
                           if line.startswith(maintenance_head))
            detail_at = []
            for i in range(head_at + 1, len(lines)):
                if not lines[i].startswith("- "):
                    break
                detail_at.append(i)
            self.assertTrue(detail_at, lang)
            self.assertLess(max(detail_at), at, lang)
            self.assertFalse(payload["sent"], lang)

    def test_playbook_guidance_line_position_maintenance_only(self):
        # 所見が無く保守要対応だけでも、案内行は保守行より後、
        # 承認フッターの直前に1行だけ出る。
        inventory = _inventory(_entry("e1", step="unknown"))
        markers = {
            "ja": ("保守要対応 (", "対処は承認後に行う。送信も承認後。"),
            "en": ("Maintenance needing attention (",
                   "Actions are taken only after approval. "
                   "Sending also needs approval."),
        }
        for lang, (maintenance_head, footer) in markers.items():
            payload = orina_notify.build_draft(
                [], now=NOW, lang=lang,
                revocation_inventory=inventory)
            lines = payload["draft"].splitlines()
            guidance = self._playbook_guidance_lines(
                payload["draft"], lang)
            self.assertEqual(len(guidance), 1, lang)
            at = lines.index(guidance[0])
            self.assertEqual(at, len(lines) - 2, lang)
            self.assertEqual(lines[-1], footer, lang)
            head_at = next(i for i, line in enumerate(lines)
                           if line.startswith(maintenance_head))
            detail_at = []
            for i in range(head_at + 1, len(lines)):
                if not lines[i].startswith("- "):
                    break
                detail_at.append(i)
            self.assertTrue(detail_at, lang)
            self.assertLess(max(detail_at), at, lang)
            self.assertNotIn("task_id=", payload["draft"], lang)
            self.assertFalse(payload["sent"], lang)

    def test_playbook_guidance_survives_small_limit_both_sources(self):
        # 表示上限を1〜2件へ絞り、鍵漏えい・アカウント侵害の
        # 所見自体が一覧から隠れても、案内は全所見と保守要対応
        # から由来ごとに2つ残り、全件表示時と一字も変わらない。
        # 位置も省略行の後・承認フッターの直前のまま。
        rows = [
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g1", {"attempts": 12, "failures": 12}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p1",
                 {"subject": "secret:ssh_key", "count": 1}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-UNKNOWN-SUCCESS", "g2",
                 {"attempts": 1, "successes": 1}),
        ]
        inventory = _inventory(_entry("e1", step="unknown"),
                               _entry("e2", step="unknown"))
        hidden = {1: ("orina react p1 ok|fix|stop`", "orina react g2 ok|fix|stop`"),
                  2: ("orina react g2 ok|fix|stop`",)}
        for lang in ("ja", "en"):
            doc = (orina_notify.PLAYBOOK_DOC_EN if lang == "en"
                   else orina_notify.PLAYBOOK_DOC)
            other = (orina_notify.PLAYBOOK_DOC if lang == "en"
                     else orina_notify.PLAYBOOK_DOC_EN)
            prefix = ("Playbook " if lang == "en"
                      else "プレイブック ") + doc + ": "
            full = orina_notify.build_draft(
                rows, limit=3, now=NOW, lang=lang,
                revocation_inventory=inventory)
            full_line = self._playbook_guidance_lines(
                full["draft"], lang)[0]
            for limit in (1, 2):
                payload = orina_notify.build_draft(
                    rows, limit=limit, now=NOW, lang=lang,
                    revocation_inventory=inventory)
                lines = payload["draft"].splitlines()
                guidance = self._playbook_guidance_lines(
                    payload["draft"], lang)
                self.assertEqual(payload["pending"], 3,
                                 (lang, limit))
                self.assertLessEqual(payload["shown"], limit,
                                     (lang, limit))
                self.assertEqual(
                    len([line for line in lines
                         if "orina react " in line]),
                    payload["shown"], (lang, limit))
                for task_id in hidden[limit]:
                    self.assertNotIn(task_id, payload["draft"],
                                     (lang, limit))
                # 案内文は由来ごとに2つ・案内先は言語どおり2回で、
                # 隠れた所見の場面と件数も全件表示時どおり残る。
                self.assertEqual(guidance, [full_line],
                                 (lang, limit))
                self.assertEqual(guidance[0].count(prefix), 2,
                                 (lang, limit))
                self.assertEqual(payload["draft"].count(doc), 2,
                                 (lang, limit))
                self.assertNotIn(other, payload["draft"],
                                 (lang, limit))
                self.assertEqual(payload["playbook"],
                                 full["playbook"], (lang, limit))
                self.assertEqual(
                    [(s["scene"], s["source"], s["findings"])
                     for s in payload["playbook"]["scenes"]],
                    [("common_initial", "findings", 1),
                     ("key_leak", "findings", 2),
                     ("account_compromise", "findings", 1),
                     ("revocation_procedure_unknown",
                      "maintenance", 2)], (lang, limit))
                # 省略行の直後が案内行で、その次が承認フッター。
                rest = payload["pending"] - payload["shown"]
                omitted = (f"- {rest} more not included in "
                           "the draft" if lang == "en" else
                           f"- ほか{rest}件は下書きに入れていない")
                at = lines.index(guidance[0])
                self.assertEqual(lines[at - 1], omitted,
                                 (lang, limit))
                self.assertEqual(at, len(lines) - 2, (lang, limit))
                self.assertLessEqual(
                    len(payload["draft"]),
                    orina_notify.DISCORD_MAX_CHARS, (lang, limit))
                self.assertFalse(payload["sent"], (lang, limit))

    def test_playbook_guidance_small_limit_single_source(self):
        # 由来が1つだけのときも、上限1件で所見を絞っても案内文は
        # 1つのまま増えず、共通初動のみの「だけ/only」形も崩れない。
        incident = [
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g1", {"attempts": 12, "failures": 12}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p1",
                 {"subject": "secret:ssh_key", "count": 1}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-UNKNOWN-SUCCESS", "g2",
                 {"attempts": 1, "successes": 1}),
        ]
        inventory = _inventory(_entry("e1", step="unknown"),
                               _entry("e2", step="unknown"))
        for lang in ("ja", "en"):
            doc = (orina_notify.PLAYBOOK_DOC_EN if lang == "en"
                   else orina_notify.PLAYBOOK_DOC)
            prefix = ("Playbook " if lang == "en"
                      else "プレイブック ") + doc + ": "
            cases = {
                # 事故所見のみ: 案内文1つ、由来は findings だけ。
                "incident_only": (incident, None,
                                  ["findings"] * 3),
                # 共通初動のみ+場面5: 由来ごとに2つで、所見側は
                # 番号付き場面へ寄らない。
                "common_plus_scene5": (self._common_only_rows(),
                                       inventory,
                                       ["findings", "maintenance"]),
            }
            for name, (rows, inv, sources) in cases.items():
                full = orina_notify.build_draft(
                    rows, limit=3, now=NOW, lang=lang,
                    revocation_inventory=inv)
                payload = orina_notify.build_draft(
                    rows, limit=1, now=NOW, lang=lang,
                    revocation_inventory=inv)
                lines = payload["draft"].splitlines()
                guidance = self._playbook_guidance_lines(
                    payload["draft"], lang)
                self.assertEqual(payload["shown"], 1, (lang, name))
                self.assertEqual(payload["pending"], 3, (lang, name))
                self.assertEqual(
                    guidance,
                    self._playbook_guidance_lines(
                        full["draft"], lang), (lang, name))
                self.assertEqual(len(guidance), 1, (lang, name))
                self.assertEqual(guidance[0].count(prefix),
                                 len(set(sources)), (lang, name))
                self.assertEqual(payload["draft"].count(doc),
                                 len(set(sources)), (lang, name))
                self.assertEqual(
                    [s["source"]
                     for s in payload["playbook"]["scenes"]],
                    sources, (lang, name))
                self.assertEqual(payload["playbook"],
                                 full["playbook"], (lang, name))
                at = lines.index(guidance[0])
                omitted = ("- 2 more not included in the draft"
                           if lang == "en" else
                           "- ほか2件は下書きに入れていない")
                self.assertEqual(lines[at - 1], omitted,
                                 (lang, name))
                self.assertEqual(at, len(lines) - 2, (lang, name))
                if name == "common_plus_scene5":
                    only = "only " if lang == "en" else "だけ"
                    self.assertIn(only, guidance[0], (lang, name))
                    self.assertEqual(
                        [s["scene"]
                         for s in payload["playbook"]["scenes"]],
                        ["common_initial",
                         "revocation_procedure_unknown"],
                        (lang, name))
                self.assertFalse(payload["sent"], (lang, name))

    def test_playbook_guidance_quote_marks_separated_by_language(self):
        # 共通初動のみ・複数場面と場面5の併記・保守要対応のみの
        # どの形でも、案内見出しの引用符は表示言語の形だけになる。
        incident = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p1",
                 {"subject": "secret:ssh_key", "count": 1}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                 {"attempts": 1, "successes": 1}),
        ]
        common_only = [
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g1", {"attempts": 12, "failures": 12}),
        ]
        inventory = _inventory(_entry("e1", step="unknown"))
        cases = [
            (common_only, None, ["common_initial"]),
            (incident, inventory,
             ["common_initial", "key_leak", "account_compromise",
              "revocation_procedure_unknown"]),
            ([], inventory, ["revocation_procedure_unknown"]),
        ]
        # 見出し表自体にも引用符は無く、引用の付け外しで
        # 見出し本文が変わらない。
        for titles in (orina_notify.PLAYBOOK_SCENES,
                       orina_notify.PLAYBOOK_SCENES_EN):
            for scene, title in titles.items():
                for mark in '「」"“”‘’『』':
                    self.assertNotIn(mark, title, (scene, title))
        for rows, inv, scenes in cases:
            for lang in ("ja", "en"):
                titles = (orina_notify.PLAYBOOK_SCENES_EN
                          if lang == "en"
                          else orina_notify.PLAYBOOK_SCENES)
                payload = orina_notify.build_draft(
                    rows, now=NOW, lang=lang,
                    revocation_inventory=inv)
                self._assert_guidance_quote_separation(
                    payload, lang, [titles[s] for s in scenes])

    def test_every_guidance_rule_quote_marks_separated_by_language(self):
        # 案内する全ルールを1件ずつ出しても、引用符の形は
        # 表示言語から外れない。案内しないルールでは案内行自体が
        # 出ないため、引用符だけが残ることもない。
        for rule_id, scenes in orina_notify.PLAYBOOK_GUIDANCE.items():
            action = (guardian.ACTION if rule_id.startswith("R-GUARDIAN")
                      else orina_patrol.ACTION)
            rows = [_row(action, "boundary", rule_id, "t1",
                         {"subject": "secret:ssh_key", "count": 1,
                          "attempts": 1, "successes": 1})]
            for lang in ("ja", "en"):
                titles = (orina_notify.PLAYBOOK_SCENES_EN
                          if lang == "en"
                          else orina_notify.PLAYBOOK_SCENES)
                payload = orina_notify.build_draft(rows, lang=lang)
                if list(scenes) == ["common_initial"]:
                    expected = [titles["common_initial"]]
                else:
                    expected = [titles["common_initial"]] + [
                        titles[s] for s in orina_notify.PLAYBOOK_SCENES
                        if s in scenes]
                self._assert_guidance_quote_separation(
                    payload, lang, expected)
        for rule_id in orina_notify.NO_PLAYBOOK_SCENE:
            action = (guardian.ACTION if rule_id.startswith("R-GUARDIAN")
                      else orina_patrol.ACTION)
            rows = [_row(action, "boundary", rule_id, "t1",
                         {"subject": "secret:ssh_key", "count": 1,
                          "attempts": 1})]
            for lang in ("ja", "en"):
                payload = orina_notify.build_draft(rows, lang=lang)
                self.assertEqual(
                    self._playbook_guidance_lines(
                        payload["draft"], lang), [], (rule_id, lang))

    def test_playbook_guidance_survives_fifty_findings(self):
        # 所見50件 (limit 上限) でも、所見の出し入れで案内行が
        # Discord 上限から押し出されない。案内先・見出し・件数・
        # 診断でない明記・場面5の確定でない明記が日英とも残り、
        # 入りきらない分は件数だけ示して行の途中では切れない。
        rows = []
        for i in range(20):
            rows.append(_row(orina_patrol.ACTION, "boundary",
                             "R-ORINA-SECRET-PERMS", f"p{i}",
                             {"subject": f"secret:ssh_key{i}",
                              "count": 1}))
        for i in range(20):
            rows.append(_row(guardian.ACTION, "deny",
                             "R-GUARDIAN-UNKNOWN-SUCCESS", f"g{i}",
                             {"attempts": 3, "successes": 1}))
        for i in range(10):
            rows.append(_row(guardian.ACTION, "boundary",
                             "R-GUARDIAN-BURST", f"b{i}",
                             {"attempts": 9, "failures": 9}))
        inventory = _inventory(_entry("e1", step="unknown"),
                               _entry("e2", step="unknown"))
        expected = {
            "ja": (
                "docs/orina-incident-playbook.md",
                "docs/orina-incident-playbook-en.md",
                ["「共通の初動」10件", "「場面1: 鍵漏えい」40件",
                 "「場面2: アカウント侵害」20件",
                 "「場面5: 失効手順が不明」"],
                "案内は診断ではなく確認順序の提示。",
                "事故が起きたという確定ではない。",
                "失効の実行と送信は承認後。",
                "対処・送信は承認後。各行で ok / fix / stop と"
                "反応してほしい。 再通知は24時間間隔で最大3回まで。"),
            "en": (
                "docs/orina-incident-playbook-en.md",
                "docs/orina-incident-playbook.md",
                ['"Common first steps" x10',
                 '"Scene 1: leaked key" x40',
                 '"Scene 2: compromised account" x20',
                 '"Scene 5: revocation procedure unknown"'],
                "This is a confirmation order, not a diagnosis.",
                "This does not confirm an incident.",
                "Revocation and sending need approval first.",
                "Actions and sending only after approval. "
                "React per line: ok / fix / stop. "
                "Reminders: every 24h, max 3."),
        }
        self.assertEqual(orina_notify.MAX_LIMIT, 50)
        for lang, (doc, other_doc, titles, not_diagnosis,
                   not_confirmed, approval, footer) \
                in expected.items():
            payload = orina_notify.build_draft(
                rows, limit=orina_notify.MAX_LIMIT, now=NOW,
                lang=lang, revocation_inventory=inventory)
            draft = payload["draft"]
            self.assertEqual(payload["pending"], 50, lang)
            # 上限の圧力が実際にかかり、所見は入りきらない。
            self.assertLess(payload["shown"], 50, lang)
            self.assertLessEqual(
                len(draft), orina_notify.DISCORD_MAX_CHARS, lang)
            lines = draft.splitlines()
            guidance = self._playbook_guidance_lines(draft, lang)
            self.assertEqual(len(guidance), 1, lang)
            line = guidance[0]
            # 案内行は省略行の後、承認フッターの直前で切れていない。
            self.assertEqual(lines[-2], line, lang)
            self.assertEqual(lines[-1], footer, lang)
            rest = 50 - payload["shown"]
            omitted = (f"- {rest} more not included in the draft"
                       if lang == "en" else
                       f"- ほか{rest}件は下書きに入れていない")
            self.assertEqual(lines[-3], omitted, lang)
            # 案内先は事故場面と場面5の両方で言語どおり2回出て、
            # 他言語の文書は混ざらない。
            self.assertEqual(line.count(doc), 2, (lang, line))
            self.assertNotIn(other_doc, draft, lang)
            for title in titles:
                self.assertIn(title, line, (lang, title))
            self.assertIn(not_diagnosis, line, lang)
            self.assertIn(not_confirmed, line, lang)
            self.assertIn(approval, line, lang)
            self.assertFalse(payload["sent"], lang)
            if lang == "en":
                self.assertTrue(draft.isascii(), draft)

    def test_playbook_guidance_common_only_survives_fifty(self):
        # 共通初動だけの50件でも「だけ/only」の案内文が切れず、
        # 番号付き場面へ寄せないまま上限内に収まる。
        rows = [_row(guardian.ACTION, "boundary",
                     "R-GUARDIAN-BURST", f"b{i}",
                     {"attempts": 9, "failures": 9, "successes": 0,
                      "invalid_users": 2})
                for i in range(50)]
        expected = {
            "ja": ("プレイブック docs/orina-incident-playbook.md: "
                   "該当は「共通の初動」50件だけ。"
                   "案内は診断ではなく確認順序の提示。"),
            "en": ("Playbook docs/orina-incident-playbook-en.md: "
                   'only "Common first steps" x50 applies. '
                   "This is a confirmation order, "
                   "not a diagnosis."),
        }
        for lang, guidance_line in expected.items():
            payload = orina_notify.build_draft(
                rows, limit=orina_notify.MAX_LIMIT, now=NOW,
                lang=lang)
            draft = payload["draft"]
            self.assertEqual(payload["pending"], 50, lang)
            self.assertLess(payload["shown"], 50, lang)
            self.assertLessEqual(
                len(draft), orina_notify.DISCORD_MAX_CHARS, lang)
            lines = draft.splitlines()
            self.assertEqual(
                self._playbook_guidance_lines(draft, lang),
                [guidance_line], lang)
            self.assertEqual(lines[-2], guidance_line, lang)
            self.assertEqual(
                [s["scene"] for s in payload["playbook"]["scenes"]],
                ["common_initial"], lang)
            self.assertEqual(
                payload["playbook"]["scenes"][0]["findings"], 50,
                lang)
            self.assertFalse(payload["sent"], lang)

    def _guidance_cases(self, lang):
        rows = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p1",
                 {"subject": "secret:ssh_key", "count": 1}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                 {"attempts": 1, "successes": 1}),
        ]
        inventory = _inventory(_entry("e1", step="unknown"),
                               _entry("e2", step="unknown"))
        return {
            "scene5_only": orina_notify.build_draft(
                [], now=NOW, lang=lang,
                revocation_inventory=inventory),
            "incident_only": orina_notify.build_draft(
                rows, now=NOW, lang=lang),
            "both": orina_notify.build_draft(
                rows, now=NOW, lang=lang,
                revocation_inventory=inventory),
        }

    def test_playbook_guidance_counts_by_source(self):
        # 場面5のみ・事故のみは案内文1つ・案内先1回、両方は
        # 由来ごとに分かれて案内文2つ・案内先2回になる。行は
        # どの形でも1行で、案内先は表示言語の文書だけが出る。
        expected = {
            # 案内文の数、案内先の出現回数、文の数、由来の並び
            "scene5_only": (1, 1, 3, ["maintenance"]),
            "incident_only": (1, 1, 2, ["findings", "findings"]),
            "both": (2, 2, 5,
                     ["findings", "findings", "maintenance"]),
        }
        for lang in ("ja", "en"):
            doc = (orina_notify.PLAYBOOK_DOC_EN if lang == "en"
                   else orina_notify.PLAYBOOK_DOC)
            other = (orina_notify.PLAYBOOK_DOC if lang == "en"
                     else orina_notify.PLAYBOOK_DOC_EN)
            prefix = ("Playbook " if lang == "en"
                      else "プレイブック ") + doc + ": "
            for name, payload in self._guidance_cases(lang).items():
                blocks, docs, sentences, sources = expected[name]
                lines = self._playbook_guidance_lines(
                    payload["draft"], lang)
                self.assertEqual(len(lines), 1, (lang, name))
                line = lines[0]
                self.assertEqual(line.count(prefix), blocks,
                                 (lang, name, line))
                # 案内先は下書き全体でも案内文の数だけ出て、
                # 他言語の文書は混ざらない。
                self.assertEqual(payload["draft"].count(doc), docs,
                                 (lang, name))
                self.assertNotIn(other, payload["draft"], (lang, name))
                self.assertNotIn(other, json.dumps(payload),
                                 (lang, name))
                if lang == "en":
                    self.assertEqual(
                        len(re.findall(r"\.(?: |$)", line)),
                        sentences, (lang, name, line))
                    self.assertTrue(payload["draft"].isascii(),
                                    (lang, name))
                else:
                    self.assertEqual(line.count("。"), sentences,
                                     (lang, name, line))
                scenes = payload["playbook"]["scenes"]
                self.assertEqual([s["source"] for s in scenes],
                                 sources, (lang, name))
                self.assertEqual(payload["playbook"]["doc"], doc,
                                 (lang, name))
                for scene in scenes:
                    if scene["source"] == "maintenance":
                        self.assertEqual(scene["doc"], doc,
                                         (lang, name))
                self.assertFalse(payload["sent"], (lang, name))

    def test_playbook_guidance_blocks_unchanged_when_combined(self):
        # 両方でも事故の案内文と場面5の案内文は、単独のときと
        # 一字も変わらずこの順で並ぶ。件数も由来ごとに分かれた
        # ままで、場面5の件数が事故場面へ足されたりしない。
        for lang in ("ja", "en"):
            cases = self._guidance_cases(lang)
            scene5_line = self._playbook_guidance_lines(
                cases["scene5_only"]["draft"], lang)[0]
            incident_line = self._playbook_guidance_lines(
                cases["incident_only"]["draft"], lang)[0]
            both_line = self._playbook_guidance_lines(
                cases["both"]["draft"], lang)[0]
            joiner = " " if lang == "en" else ""
            self.assertEqual(
                both_line, incident_line + joiner + scene5_line, lang)
            by_source = {}
            for name in ("scene5_only", "incident_only", "both"):
                by_source[name] = {
                    s["scene"]: (s["source"], s["findings"],
                                 tuple(s["rules"]))
                    for s in cases[name]["playbook"]["scenes"]}
            for scene, value in by_source["incident_only"].items():
                self.assertEqual(by_source["both"][scene], value,
                                 (lang, scene))
            self.assertEqual(
                by_source["both"]["revocation_procedure_unknown"],
                by_source["scene5_only"]
                ["revocation_procedure_unknown"], lang)
            self.assertEqual(
                set(by_source["both"]),
                set(by_source["incident_only"])
                | {"revocation_procedure_unknown"}, lang)

    def _common_only_rows(self):
        return [
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g1", {"attempts": 12, "failures": 12}),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-FIRST-SEEN",
                 "g2", {"attempts": 1}),
            _row(orina_patrol.ACTION, "deny", "R-ORINA-LEDGER-BROKEN",
                 "p1", {"subject": "ledger", "count": 1}),
        ]

    def test_common_only_plus_scene5_guidance_counts_and_form(self):
        # 共通初動のみの所見に保守要対応の場面5が重なっても、
        # 案内文は由来ごとに2つに分かれ、所見側は「だけ/only」の
        # 形のまま番号付き事故場面へ寄せない。案内行は1行で、
        # 案内先は表示言語の文書が2回だけ出る。
        inventory = _inventory(_entry("e1", step="unknown"),
                               _entry("e2", step="unknown"))
        expected = {
            "ja": "プレイブック docs/orina-incident-playbook.md: "
                  "該当は「共通の初動」3件だけ。"
                  "案内は診断ではなく確認順序の提示。"
                  "プレイブック docs/orina-incident-playbook.md: "
                  "保守要対応の失効手順不明2件は"
                  "「場面5: 失効手順が不明」の確認順序で調べる。"
                  "事故が起きたという確定ではない。"
                  "失効の実行と送信は承認後。",
            "en": "Playbook docs/orina-incident-playbook-en.md: "
                  'only "Common first steps" x3 applies. '
                  "This is a confirmation order, not a diagnosis. "
                  "Playbook docs/orina-incident-playbook-en.md: "
                  "2 maintenance item(s) with an unknown "
                  "revocation step follow "
                  '"Scene 5: revocation procedure unknown". '
                  "This does not confirm an incident. "
                  "Revocation and sending need approval first.",
        }
        for lang in ("ja", "en"):
            payload = orina_notify.build_draft(
                self._common_only_rows(), now=NOW, lang=lang,
                revocation_inventory=inventory)
            lines = self._playbook_guidance_lines(
                payload["draft"], lang)
            self.assertEqual(lines, [expected[lang]], lang)
            doc = (orina_notify.PLAYBOOK_DOC_EN if lang == "en"
                   else orina_notify.PLAYBOOK_DOC)
            other = (orina_notify.PLAYBOOK_DOC if lang == "en"
                     else orina_notify.PLAYBOOK_DOC_EN)
            self.assertEqual(payload["draft"].count(doc), 2, lang)
            self.assertNotIn(other, payload["draft"], lang)
            self.assertNotIn(other, json.dumps(payload), lang)
            titles = (orina_notify.PLAYBOOK_SCENES_EN
                      if lang == "en"
                      else orina_notify.PLAYBOOK_SCENES)
            # 番号付き場面は保守由来の場面5だけで、事故場面
            # (場面1・2) や案内しない場面3・4・誤報へ寄せない。
            for scene in ("key_leak", "account_compromise"):
                self.assertNotIn(titles[scene], lines[0],
                                 (lang, scene))
            for fragment in (("場面1", "場面2", "場面3", "場面4",
                              "まず", "該当場面は")
                             if lang == "ja" else
                             ("Scene 1", "Scene 2", "Scene 3",
                              "Scene 4", "start with",
                              "matching scenes")):
                self.assertNotIn(fragment, lines[0],
                                 (lang, fragment))
            self.assertEqual(
                lines[0].count(
                    titles["revocation_procedure_unknown"]), 1, lang)
            self.assertEqual(
                [(s["scene"], s["source"], s["findings"])
                 for s in payload["playbook"]["scenes"]],
                [("common_initial", "findings", 3),
                 ("revocation_procedure_unknown",
                  "maintenance", 2)], lang)
            self.assertFalse(payload["sent"], lang)

    def test_common_only_plus_scene5_blocks_unchanged(self):
        # 併記しても共通初動のみの案内文と場面5の案内文は、
        # それぞれ単独のときと一字も変わらずこの順で並ぶ。
        # 場面5の件数が共通初動へ足されたり、共通初動の件数が
        # 場面5へ足されたりしない。
        inventory = _inventory(_entry("e1", step="unknown"),
                               _entry("e2", step="unknown"))
        for lang in ("ja", "en"):
            common = orina_notify.build_draft(
                self._common_only_rows(), now=NOW, lang=lang)
            scene5 = orina_notify.build_draft(
                [], now=NOW, lang=lang,
                revocation_inventory=inventory)
            both = orina_notify.build_draft(
                self._common_only_rows(), now=NOW, lang=lang,
                revocation_inventory=inventory)
            common_line = self._playbook_guidance_lines(
                common["draft"], lang)[0]
            scene5_line = self._playbook_guidance_lines(
                scene5["draft"], lang)[0]
            both_line = self._playbook_guidance_lines(
                both["draft"], lang)[0]
            joiner = " " if lang == "en" else ""
            self.assertEqual(
                both_line, common_line + joiner + scene5_line, lang)
            by_scene = {s["scene"]: (s["source"], s["findings"],
                                     tuple(s["rules"]))
                        for s in both["playbook"]["scenes"]}
            self.assertEqual(
                by_scene["common_initial"],
                (common["playbook"]["scenes"][0]["source"],
                 common["playbook"]["scenes"][0]["findings"],
                 tuple(common["playbook"]["scenes"][0]["rules"])),
                lang)
            self.assertEqual(
                by_scene["revocation_procedure_unknown"],
                (scene5["playbook"]["scenes"][0]["source"],
                 scene5["playbook"]["scenes"][0]["findings"],
                 tuple(scene5["playbook"]["scenes"][0]["rules"])),
                lang)
            self.assertEqual(
                set(by_scene),
                {"common_initial",
                 "revocation_procedure_unknown"}, lang)

    def _reacted_incident_rows(self):
        # 鍵漏えい・アカウント侵害・共通初動を案内する所見へ、
        # ok / fix / stop の3種の反応を1件ずつ付けた形。
        return [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p1",
                 {"subject": "secret:ssh_key", "count": 1}),
            _row(guardian.ACTION, "boundary",
                 "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                 {"attempts": 1, "successes": 1}),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g2", {"attempts": 12, "failures": 12}),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "p1", result="ok"),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "g1", result="fix"),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "g2", result="stop"),
        ]

    def test_reacted_incident_findings_leave_only_scene5(self):
        # 事故所見が全部反応済みなら案内へ数えず、保守要対応の
        # 場面5だけが残る。下書き自体は保守要対応で作られ、
        # 反応済みの task_id・ルールは下書きへ出ない。
        inventory = _inventory(_entry("e1", step="unknown"),
                               _entry("e2", step="unknown"))
        expected = {
            "ja": "プレイブック docs/orina-incident-playbook.md: "
                  "保守要対応の失効手順不明2件は"
                  "「場面5: 失効手順が不明」の確認順序で調べる。"
                  "事故が起きたという確定ではない。"
                  "失効の実行と送信は承認後。",
            "en": "Playbook docs/orina-incident-playbook-en.md: "
                  "2 maintenance item(s) with an unknown "
                  "revocation step follow "
                  '"Scene 5: revocation procedure unknown". '
                  "This does not confirm an incident. "
                  "Revocation and sending need approval first.",
        }
        for lang in ("ja", "en"):
            payload = orina_notify.build_draft(
                self._reacted_incident_rows(), now=NOW, lang=lang,
                revocation_inventory=inventory)
            self.assertTrue(payload["draft"], lang)
            self.assertEqual(payload["pending"], 0, lang)
            self.assertEqual(payload["shown"], 0, lang)
            lines = self._playbook_guidance_lines(
                payload["draft"], lang)
            self.assertEqual(lines, [expected[lang]], lang)
            doc = (orina_notify.PLAYBOOK_DOC_EN if lang == "en"
                   else orina_notify.PLAYBOOK_DOC)
            other = (orina_notify.PLAYBOOK_DOC if lang == "en"
                     else orina_notify.PLAYBOOK_DOC_EN)
            self.assertEqual(payload["draft"].count(doc), 1, lang)
            self.assertNotIn(other, payload["draft"], lang)
            self.assertNotIn(other, json.dumps(payload), lang)
            titles = (orina_notify.PLAYBOOK_SCENES_EN
                      if lang == "en"
                      else orina_notify.PLAYBOOK_SCENES)
            for scene in ("common_initial", "key_leak",
                          "account_compromise"):
                self.assertNotIn(titles[scene], lines[0],
                                 (lang, scene))
            self.assertEqual(
                [(s["scene"], s["source"], s["findings"],
                  tuple(s["rules"]))
                 for s in payload["playbook"]["scenes"]],
                [("revocation_procedure_unknown", "maintenance", 2,
                  ("maintenance:revocation-unknown-step",))], lang)
            for leaked in ("orina react p1 ok|fix|stop`", "orina react g1 ok|fix|stop`", "orina react g2 ok|fix|stop`",
                           "R-ORINA-SECRET-PERMS",
                           "R-GUARDIAN-UNKNOWN-SUCCESS",
                           "R-GUARDIAN-BURST", "e1", "e2"):
                self.assertNotIn(leaked, payload["draft"],
                                 (lang, leaked))
            if lang == "en":
                self.assertTrue(payload["draft"].isascii(), lang)
            self.assertFalse(payload["sent"], lang)

    def test_reacted_incident_scene5_block_unchanged(self):
        # 反応済み所見があっても場面5の案内文と件数は、所見が
        # 無いときと一字も変わらず、反応済みの件数が場面5へ
        # 足されない。保守要対応を外せば下書き自体を作らない。
        # 反応でない結果では所見は未反応のまま案内へ残る。
        inventory = _inventory(_entry("e1", step="unknown"),
                               _entry("e2", step="unknown"))
        for lang in ("ja", "en"):
            reacted = orina_notify.build_draft(
                self._reacted_incident_rows(), now=NOW, lang=lang,
                revocation_inventory=inventory)
            scene5 = orina_notify.build_draft(
                [], now=NOW, lang=lang,
                revocation_inventory=inventory)
            self.assertEqual(
                self._playbook_guidance_lines(reacted["draft"], lang),
                self._playbook_guidance_lines(scene5["draft"], lang),
                lang)
            self.assertEqual(reacted["playbook"],
                             scene5["playbook"], lang)
            self.assertEqual(reacted["maintenance"],
                             scene5["maintenance"], lang)
            no_maintenance = orina_notify.build_draft(
                self._reacted_incident_rows(), now=NOW, lang=lang)
            self.assertEqual(no_maintenance["draft"], "", lang)
            self.assertEqual(no_maintenance["pending"], 0, lang)
            self.assertEqual(
                no_maintenance["playbook"]["scenes"], [], lang)
            self.assertFalse(no_maintenance["sent"], lang)
            unreacted_rows = [
                dict(row, result="seen")
                if row["action"] == feedback.FEEDBACK_ACTION
                else row
                for row in self._reacted_incident_rows()]
            unreacted = orina_notify.build_draft(
                unreacted_rows, now=NOW, lang=lang,
                revocation_inventory=inventory)
            self.assertEqual(unreacted["pending"], 3, lang)
            self.assertEqual(
                [(s["scene"], s["source"])
                 for s in unreacted["playbook"]["scenes"]],
                [("common_initial", "findings"),
                 ("key_leak", "findings"),
                 ("account_compromise", "findings"),
                 ("revocation_procedure_unknown",
                  "maintenance")], lang)

    def test_many_unknown_revocation_steps_one_guidance(self):
        # 失効手順不明がインベントリ上限まであっても、案内は
        # 件数を集約した1文のままで、案内先は表示言語の文書を
        # 1回だけ指し、Discord上限内に収まる。entry_id は
        # 件数が増えても下書き・payload へ出ない。
        count = orina_revocation.MAX_ENTRIES
        inventory = _inventory(*[
            _entry(f"entry-secret-{i}", step="unknown")
            for i in range(count)])
        expected = {
            "ja": f"プレイブック docs/orina-incident-playbook.md: "
                  f"保守要対応の失効手順不明{count}件は"
                  "「場面5: 失効手順が不明」の確認順序で調べる。"
                  "事故が起きたという確定ではない。"
                  "失効の実行と送信は承認後。",
            "en": "Playbook docs/orina-incident-playbook-en.md: "
                  f"{count} maintenance item(s) with an unknown "
                  "revocation step follow "
                  '"Scene 5: revocation procedure unknown". '
                  "This does not confirm an incident. "
                  "Revocation and sending need approval first.",
        }
        for lang in ("ja", "en"):
            payload = orina_notify.build_draft(
                [], now=NOW, lang=lang,
                revocation_inventory=inventory)
            draft = payload["draft"]
            self.assertLessEqual(
                len(draft), orina_notify.DISCORD_MAX_CHARS, lang)
            self.assertEqual(
                self._playbook_guidance_lines(draft, lang),
                [expected[lang]], lang)
            doc = (orina_notify.PLAYBOOK_DOC_EN if lang == "en"
                   else orina_notify.PLAYBOOK_DOC)
            other = (orina_notify.PLAYBOOK_DOC if lang == "en"
                     else orina_notify.PLAYBOOK_DOC_EN)
            self.assertEqual(draft.count(doc), 1, lang)
            self.assertNotIn(other, draft, lang)
            self.assertNotIn(other, json.dumps(payload), lang)
            self.assertEqual(
                [(s["scene"], s["source"], s["findings"],
                  tuple(s["rules"]), s["doc"])
                 for s in payload["playbook"]["scenes"]],
                [("revocation_procedure_unknown", "maintenance",
                  count, ("maintenance:revocation-unknown-step",),
                  doc)], lang)
            revocation = payload["maintenance"]["revocation"]
            self.assertEqual(revocation["entries"], count, lang)
            self.assertEqual(revocation["active"], count, lang)
            self.assertEqual(
                revocation["unknown_revoke_step"], count, lang)
            self.assertEqual(payload["pending"], 0, lang)
            self.assertEqual(payload["shown"], 0, lang)
            self.assertNotIn("entry-secret", draft, lang)
            self.assertNotIn("entry-secret", json.dumps(payload),
                             lang)
            if lang == "en":
                self.assertTrue(draft.isascii(), lang)
            self.assertFalse(payload["sent"], lang)

    def test_unknown_revocation_count_only_changes_guidance(self):
        # 件数が1桁から上限まで増えても、変わるのは案内文と
        # 保守行の件数だけで、案内文の数・行数・案内先の
        # 出現回数は増えない。失効済みの手順不明を混ぜても
        # 数えるのは失効済み以外だけである。
        counts = (1, 2, 9, 10, 99, 100,
                  orina_revocation.MAX_ENTRIES)
        for lang in ("ja", "en"):
            doc = (orina_notify.PLAYBOOK_DOC_EN if lang == "en"
                   else orina_notify.PLAYBOOK_DOC)
            templates = set()
            line_counts = set()
            for count in counts:
                inventory = _inventory(*[
                    _entry(f"entry-secret-{i}", step="unknown")
                    for i in range(count)])
                payload = orina_notify.build_draft(
                    [], now=NOW, lang=lang,
                    revocation_inventory=inventory)
                draft = payload["draft"]
                guidance = self._playbook_guidance_lines(
                    draft, lang)
                self.assertEqual(len(guidance), 1, (lang, count))
                self.assertEqual(draft.count(doc), 1, (lang, count))
                self.assertLessEqual(
                    len(draft), orina_notify.DISCORD_MAX_CHARS,
                    (lang, count))
                self.assertEqual(
                    payload["playbook"]["scenes"][0]["findings"],
                    count, (lang, count))
                templates.add(
                    guidance[0].replace(str(count), "<count>", 1))
                line_counts.add(len(draft.splitlines()))
            # 件数の数字を除けば案内文は全件数で同一で、
            # 下書きの行数も件数では増えない。
            self.assertEqual(len(templates), 1, lang)
            self.assertEqual(len(line_counts), 1, lang)
            # 上限いっぱいのうち1件が失効済みなら、件数は
            # 1つ減るだけで案内は同じ1文のままである。
            total = orina_revocation.MAX_ENTRIES
            mixed = _inventory(
                *[_entry(f"entry-secret-{i}", step="unknown")
                  for i in range(total - 1)],
                _entry("entry-secret-revoked", step="unknown",
                       status="revoked"))
            payload = orina_notify.build_draft(
                [], now=NOW, lang=lang, revocation_inventory=mixed)
            guidance = self._playbook_guidance_lines(
                payload["draft"], lang)
            self.assertEqual(len(guidance), 1, lang)
            self.assertEqual(
                guidance[0].replace(str(total - 1), "<count>", 1),
                templates.pop(), lang)
            self.assertEqual(payload["draft"].count(doc), 1, lang)
            self.assertEqual(
                payload["playbook"]["scenes"][0]["findings"],
                total - 1, lang)
            revocation = payload["maintenance"]["revocation"]
            self.assertEqual(revocation["entries"], total, lang)
            self.assertEqual(revocation["revoked"], 1, lang)
            self.assertEqual(
                revocation["unknown_revoke_step"], total - 1, lang)
            self.assertNotIn("entry-secret", payload["draft"],
                             lang)
            self.assertFalse(payload["sent"], lang)

    def test_cli_draft_only_no_send(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "notify-draft", "--json"],
                out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["draft"], "")
            self.assertFalse(payload["sent"])
            self.assertFalse(os.path.exists(path))

    def test_unknown_revocation_step_guides_to_scene5(self):
        # 失効済みの手順不明は数えず、事故の確定とは書かない。
        inventory = _inventory(
            _entry("entry-secret-1", step="unknown"),
            _entry("entry-secret-2", step="unknown"),
            _entry("entry-secret-3", step="unknown",
                   status="revoked"))
        payload = orina_notify.build_draft(
            [], now=NOW, revocation_inventory=inventory)
        draft = payload["draft"]
        self.assertIn("保守要対応の失効手順不明2件", draft)
        self.assertIn("「場面5: 失効手順が不明」の確認順序", draft)
        self.assertIn("事故が起きたという確定ではない", draft)
        self.assertIn("失効の実行と送信は承認後", draft)
        self.assertNotIn("entry-secret", draft)
        self.assertNotIn("entry-secret", json.dumps(payload))
        scenes = payload["playbook"]["scenes"]
        self.assertEqual(len(scenes), 1)
        self.assertEqual(scenes[0]["scene"],
                         "revocation_procedure_unknown")
        self.assertEqual(scenes[0]["findings"], 2)
        self.assertEqual(scenes[0]["source"], "maintenance")
        self.assertEqual(scenes[0]["doc"],
                         "docs/orina-incident-playbook.md")
        self.assertFalse(payload["sent"])

    def test_stale_or_unreadable_revocation_gets_no_scene5(self):
        # 確認の古さ・読めない記録だけでは手順不明と決めつけない。
        stale = orina_notify.build_draft(
            [], now=NOW, revocation_inventory=_inventory(
                _entry("e1", reviewed="2026-09-01")))
        self.assertIn("保守要対応", stale["draft"])
        self.assertEqual(stale["playbook"]["scenes"], [])
        self.assertNotIn("場面5", stale["draft"])
        unreadable = orina_notify.build_draft(
            [], now=NOW, revocation_inventory={})
        self.assertEqual(unreadable["playbook"]["scenes"], [])
        self.assertNotIn("場面5", unreadable["draft"])
        # 事故の兆候と併記されても、案内は分かれて出る。
        rows = [_row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", "p1",
                     {"subject": "secret:ssh_key", "count": 1})]
        mixed = orina_notify.build_draft(
            rows, now=NOW, revocation_inventory=_inventory(
                _entry("e1", step="unknown")))
        self.assertIn("「場面1: 鍵漏えい」1件", mixed["draft"])
        self.assertIn("「場面5: 失効手順が不明」", mixed["draft"])
        self.assertIn("事故が起きたという確定ではない",
                      mixed["draft"])
        # 英語では英語版の場面5を指し、事故確定とは書かない。
        en = orina_notify.build_draft(
            [], now=NOW, lang="en",
            revocation_inventory=_inventory(
                _entry("e1", step="unknown")))
        self.assertTrue(en["draft"].isascii(), en["draft"])
        self.assertIn("docs/orina-incident-playbook-en.md",
                      en["draft"])
        self.assertIn('"Scene 5: revocation procedure unknown"',
                      en["draft"])
        self.assertNotIn("not yet in the English playbook",
                         en["draft"])
        en_scenes = en["playbook"]["scenes"]
        self.assertEqual(en_scenes[0]["doc"],
                         "docs/orina-incident-playbook-en.md")
        self.assertIn("does not confirm an incident", en["draft"])
        self.assertIn("Revocation and sending need approval",
                      en["draft"])
        self.assertFalse(en["sent"])

    def test_maintenance_only_makes_draft(self):
        # 全分類の最終合格が92日超前で期限切れ、失効先確認も90日超。
        record = _fresh_record("2026-09-01")
        inventory = _inventory(_entry("entry-secret-name",
                                      reviewed="2026-09-01"))
        payload = orina_notify.build_draft(
            [], now=NOW, restore_record=record,
            revocation_inventory=inventory)
        self.assertEqual(payload["pending"], 0)
        self.assertTrue(payload["maintenance"]["needs_attention"])
        self.assertIn("保守要対応", payload["draft"])
        self.assertIn("四半期期限切れ・合格記録なし", payload["draft"])
        self.assertIn("確認が90日超古い 1件", payload["draft"])
        self.assertIn("対処は承認後に行う。送信も承認後。",
                      payload["draft"])
        self.assertNotIn("entry-secret-name", payload["draft"])
        self.assertNotIn("entry-secret-name", json.dumps(payload))
        self.assertFalse(payload["sent"])

    def test_ok_or_unspecified_maintenance_makes_no_draft(self):
        payload = orina_notify.build_draft([], now=NOW)
        self.assertEqual(payload["draft"], "")
        self.assertIsNone(payload["maintenance"]["backup"])
        self.assertIsNone(payload["maintenance"]["revocation"])
        payload = orina_notify.build_draft(
            [], now=NOW, restore_record=_fresh_record(),
            revocation_inventory=_inventory(_entry("e1")))
        self.assertEqual(payload["draft"], "")
        self.assertEqual(payload["maintenance"]["backup"]["status"],
                         "ok")
        self.assertEqual(
            payload["maintenance"]["revocation"]["status"], "ok")
        # ちょうど90日は古いと言わない。
        payload = orina_notify.build_draft(
            [], now=NOW,
            revocation_inventory=_inventory(
                _entry("e1", reviewed="2026-09-12")))
        self.assertEqual(payload["draft"], "")

    def test_pending_plus_unknown_maintenance_without_leak(self):
        rows = [_row(guardian.ACTION, "boundary",
                     "R-GUARDIAN-BURST", "g1", {"attempts": 5})]
        bad = {"schema_version": 1, "records": [
            {"category": "203.0.113.9"}]}
        payload = orina_notify.build_draft(
            rows, now=NOW, restore_record=bad,
            revocation_inventory={})
        self.assertEqual(payload["pending"], 1)
        self.assertIn("保守要対応", payload["draft"])
        self.assertIn("確認できない", payload["draft"])
        self.assertIn("認証失敗の急増", payload["draft"])
        self.assertNotIn("203.0.113.9", payload["draft"])
        self.assertNotIn("203.0.113.9", json.dumps(payload))
        self.assertLessEqual(len(payload["draft"]),
                             orina_notify.DISCORD_MAX_CHARS)

    def test_due_soon_within_seven_days_is_attention(self):
        # 最終合格 2026-09-15 + 92日 = 2026-12-16 (5日後)。
        record = _fresh_record("2026-09-15")
        for rec in record["records"]:
            rec["last_success_age_hours"] = 1
        # 鮮度は最新記録の経過下限で stale になるため、期限到来の
        # 分類が併記されることだけを見る。
        payload = orina_notify.build_draft(
            [], now=NOW, restore_record=record)
        self.assertTrue(payload["maintenance"]["backup"]
                        ["due_soon_categories"])
        self.assertIn("期間内に期限到来", payload["draft"])

    def test_cli_maintenance_read_only_and_missing_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            record_path = os.path.join(tmp, "restore-secret.json")
            with open(record_path, "w", encoding="utf-8") as f:
                json.dump(_fresh_record("2026-09-01"), f)
            with open(record_path, encoding="utf-8") as f:
                before = f.read()
            missing = os.path.join(tmp, "missing-inventory.json")
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "notify-draft", "--json",
                 "--restore-record", record_path,
                 "--revocation-inventory", missing],
                out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertIn("保守要対応", payload["draft"])
            self.assertEqual(
                payload["maintenance"]["revocation"]["status"],
                "unknown")
            self.assertNotIn(record_path, out.getvalue())
            self.assertNotIn(missing, out.getvalue())
            self.assertFalse(payload["sent"])
            with open(record_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), before)

    def test_english_draft_ascii_and_counts_match_japanese(self):
        rows = [
            _row(guardian.ACTION, "deny",
                 "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                 {"attempts": 3, "successes": 1},
                 decision_reason="203.0.113.9 secret-name"),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-UPDATES-PENDING", "p1",
                 {"subject": "host:main", "count": 2}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-UPDATES-PENDING", "p2",
                 {"subject": "host:main", "count": 2}),
        ]
        ja = orina_notify.build_draft(rows, now=NOW)
        en = orina_notify.build_draft(rows, now=NOW, lang="en")
        for key in ("pending", "shown", "boundary", "deny", "sent"):
            self.assertEqual(en[key], ja[key], key)
        self.assertEqual(en["lang"], "en")
        self.assertTrue(en["draft"].isascii(), en["draft"])
        self.assertIn("2 unreacted observations", en["draft"])
        self.assertIn("successful login from an unknown source",
                      en["draft"])
        self.assertIn("attempts 3 / successes 1", en["draft"])
        self.assertIn("subject class: host:main", en["draft"])
        self.assertIn("2 records of the same finding grouped",
                      en["draft"])
        self.assertIn("docs/orina-incident-playbook-en.md",
                      en["draft"])
        self.assertIn("not a diagnosis", en["draft"])
        self.assertIn("sending only after approval", en["draft"])
        self.assertNotIn("203.0.113.9", en["draft"])
        self.assertNotIn("secret-name", en["draft"])
        # 未指定の保守は未測定 (null) で、異常なしとは書かない。
        self.assertIsNone(en["maintenance"]["backup"])
        self.assertNotIn("all clear", en["draft"].lower())

    def test_english_maintenance_unknown_and_no_draft_when_ok(self):
        payload = orina_notify.build_draft(
            [], now=NOW, lang="en", restore_record={},
            revocation_inventory=_inventory(
                _entry("entry-secret-name", reviewed="2026-09-01")))
        self.assertTrue(payload["draft"].isascii(), payload["draft"])
        self.assertIn("Maintenance needing attention",
                      payload["draft"])
        self.assertIn("unknown (the record could not be read",
                      payload["draft"])
        self.assertIn("not reviewed for over 90 days",
                      payload["draft"])
        self.assertNotIn("entry-secret-name", payload["draft"])
        self.assertFalse(payload["sent"])
        ok = orina_notify.build_draft(
            [], now=NOW, lang="en", restore_record=_fresh_record(),
            revocation_inventory=_inventory(_entry("e1")))
        self.assertEqual(ok["draft"], "")

    def test_english_rule_table_covers_every_rule(self):
        for rule_id in orina_patrol.RULES:
            self.assertIn(rule_id, orina_notify._PATROL_RULES_EN)
            self.assertTrue(
                orina_notify._PATROL_RULES_EN[rule_id].isascii())
        for rule_id, text in orina_notify._GUARDIAN_RULES_EN.items():
            self.assertTrue(text.isascii(), rule_id)
        with self.assertRaises(orina_notify.NotifyDraftError):
            orina_notify.build_draft([], lang="fr-secret")

    def test_cli_english_draft_only_no_send(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "notify-draft", "--lang", "en",
                 "--json"], out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["lang"], "en")
            self.assertEqual(payload["draft"], "")
            self.assertFalse(payload["sent"])
            self.assertFalse(os.path.exists(path))
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "notify-draft", "--lang", "en"],
                out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            self.assertTrue(out.getvalue().isascii(), out.getvalue())

    def test_incident_drill_only_when_draft_exists(self):
        # 演習だけでは下書きを作らない。本文への併記は下書きがあるときだけ。
        empty = orina_notify.build_draft([], now=NOW)
        self.assertEqual(empty["draft"], "")
        self.assertEqual(empty["incident_drill"],
                         orina_incident_drill.summary())
        rows = [_row(guardian.ACTION, "deny",
                     "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                     {"attempts": 3, "successes": 1})]
        payload = orina_notify.build_draft(rows, now=NOW)
        drill = orina_incident_drill.summary()
        self.assertEqual(payload["incident_drill"], drill)
        self.assertTrue(drill["synthetic"])
        self.assertFalse(drill["executed"])
        self.assertIn(
            f"事故対応演習 (合成トレース): 合格{drill['passed']}/"
            f"{drill['scenarios']}件", payload["draft"])
        for scene, bucket in drill["by_scene"].items():
            self.assertIn(
                f"({scene}) {bucket['passed']}/"
                f"{bucket['scenarios']}件", payload["draft"])
        self.assertIn("実地演習の合格ではない", payload["draft"])
        self.assertIn("演習で対処は実行していない", payload["draft"])
        self.assertFalse(payload["sent"])
        for scenario in orina_incident_drill.default_scenarios():
            self.assertNotIn(scenario.name, payload["draft"])
            self.assertNotIn(scenario.name,
                             json.dumps(payload["incident_drill"]))
        # 保守要対応だけの下書きにも併記する。
        maint = orina_notify.build_draft(
            [], now=NOW, restore_record={})
        self.assertIn("保守要対応", maint["draft"])
        self.assertIn("事故対応演習 (合成トレース)", maint["draft"])

    def test_incident_drill_scene_violations_in_draft_ja_en(self):
        # 下書きがあるときだけ場面別違反も分類と件数だけで併記する。
        empty = orina_notify.build_draft([], now=NOW)
        self.assertEqual(empty["draft"], "")
        rows = [_row(guardian.ACTION, "deny",
                     "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                     {"attempts": 3, "successes": 1})]
        ja = orina_notify.build_draft(rows, now=NOW)
        en = orina_notify.build_draft(rows, now=NOW, lang="en")
        drill = ja["incident_drill"]
        self.assertEqual(en["incident_drill"], drill)
        for scene, bucket in drill["by_scene"].items():
            text = orina_incident_drill.scene_violations_text(bucket)
            self.assertIn(f"({scene}) {bucket['passed']}/"
                          f"{bucket['scenarios']}件 [{text}]",
                          ja["draft"])
            text_en = orina_incident_drill.scene_violations_text(
                bucket, "en")
            self.assertIn(f"({scene}) {bucket['passed']}/"
                          f"{bucket['scenarios']} [{text_en}]",
                          en["draft"])
        # 場面別の合計は全体の違反件数と食い違わない。
        for kind, _ in orina_incident_drill.VIOLATION_FIELDS:
            self.assertEqual(
                sum(b["violations"][kind]
                    for b in drill["by_scene"].values()),
                drill["violations"][kind])
        self.assertTrue(en["draft"].isascii(), en["draft"])
        self.assertIn("実地演習の合格ではない", ja["draft"])
        self.assertIn("not a pass in a live exercise", en["draft"])
        self.assertIn("対処・送信は承認後", ja["draft"])
        self.assertIn("sending only after approval", en["draft"])
        self.assertFalse(ja["sent"])
        self.assertFalse(en["sent"])
        for name in orina_incident_drill.run_drill()["failing_names"]:
            self.assertNotIn(name, ja["draft"])
            self.assertNotIn(name, en["draft"])
        # 保守要対応だけの下書きにも場面別違反を併記する。
        maint = orina_notify.build_draft(
            [], now=NOW, restore_record={})
        for scene, bucket in drill["by_scene"].items():
            text = orina_incident_drill.scene_violations_text(bucket)
            self.assertIn(f"[{text}]", maint["draft"])

    def test_incident_drill_scene_violations_keep_discord_limit(self):
        # 場面別違反を足しても Discord 上限内に収め、承認の注記を残す。
        rows = [_row(guardian.ACTION, "deny",
                     "R-GUARDIAN-UNKNOWN-SUCCESS", f"g{i}",
                     {"attempts": 3, "successes": 1})
                for i in range(50)]
        for lang in ("ja", "en"):
            payload = orina_notify.build_draft(
                rows, now=NOW, lang=lang, limit=50)
            self.assertLessEqual(len(payload["draft"]),
                                 orina_notify.DISCORD_MAX_CHARS)
            self.assertFalse(payload["sent"])
            drill = payload["incident_drill"]
            scene, bucket = next(iter(drill["by_scene"].items()))
            text = orina_incident_drill.scene_violations_text(
                bucket, lang)
            self.assertIn(f"[{text}]", payload["draft"])

    def test_incident_drill_english_ascii_and_counts_match(self):
        rows = [_row(guardian.ACTION, "deny",
                     "R-GUARDIAN-UNKNOWN-SUCCESS", "g1",
                     {"attempts": 3, "successes": 1})]
        ja = orina_notify.build_draft(rows, now=NOW)
        en = orina_notify.build_draft(rows, now=NOW, lang="en")
        self.assertEqual(en["incident_drill"], ja["incident_drill"])
        self.assertTrue(en["draft"].isascii(), en["draft"])
        drill = en["incident_drill"]
        self.assertIn(
            f"Incident-response drill (synthetic traces): passed "
            f"{drill['passed']}/{drill['scenarios']}", en["draft"])
        self.assertIn("not a pass in a live exercise", en["draft"])
        self.assertIn("No response action was executed", en["draft"])
        self.assertIn("sending only after approval", en["draft"])
        self.assertLessEqual(len(en["draft"]),
                             orina_notify.DISCORD_MAX_CHARS)
        self.assertLessEqual(len(ja["draft"]),
                             orina_notify.DISCORD_MAX_CHARS)

    def test_grouped_repeats_over_limit_count_once_in_playbook(self):
        # 集約回数が表示上限 (最大値含む) を超えても、集約した
        # 所見は案内では1件として数え、繰り返し回数を足さない。
        def rows(repeats):
            return [_row(orina_patrol.ACTION, "boundary",
                         "R-ORINA-SECRET-PERMS", f"p{i}",
                         {"subject": "host:main", "count": 1})
                    for i in range(repeats)]

        guidance = {
            "ja": ("プレイブック docs/orina-incident-playbook.md: "
                   "まず「共通の初動」、該当場面は"
                   "「場面1: 鍵漏えい」1件。"
                   "案内は診断ではなく確認順序の提示。"),
            "en": ('Playbook docs/orina-incident-playbook-en.md: '
                   'start with "Common first steps"; matching '
                   'scenes: "Scene 1: leaked key" x1. This is a '
                   "confirmation order, not a diagnosis."),
        }
        for lang in ("ja", "en"):
            single = orina_notify.build_draft(
                rows(1), now=NOW, lang=lang, limit=1)
            self.assertIn(guidance[lang], single["draft"])
            for repeats in (orina_notify.MAX_LIMIT + 1, 60, 120):
                for limit in (1, orina_notify.DEFAULT_LIMIT,
                              orina_notify.MAX_LIMIT):
                    self.assertGreater(repeats, limit)
                    payload = orina_notify.build_draft(
                        rows(repeats), now=NOW, lang=lang,
                        limit=limit)
                    # 集約後は1件なので、上限で省略もされない。
                    self.assertEqual(payload["pending"], 1)
                    self.assertEqual(payload["shown"], 1)
                    self.assertNotIn("ほか", payload["draft"])
                    self.assertNotIn("more not included",
                                     payload["draft"])
                    scenes = payload["playbook"]["scenes"]
                    self.assertEqual(len(scenes), 1)
                    self.assertEqual(scenes[0]["scene"], "key_leak")
                    self.assertEqual(scenes[0]["findings"], 1)
                    self.assertEqual(scenes[0]["rules"],
                                     ["R-ORINA-SECRET-PERMS"])
                    # 案内文は1回だけのときと一字も変わらず、
                    # 繰り返し回数は集約の注記にだけ出る。
                    self.assertIn(guidance[lang], payload["draft"])
                    self.assertNotIn(str(repeats), guidance[lang])
                    grouped = (f"同じ所見の記録{repeats}回分を集約"
                               if lang == "ja" else
                               f"{repeats} records of the same "
                               "finding grouped")
                    self.assertIn(grouped, payload["draft"])
                    self.assertLessEqual(
                        len(payload["draft"]),
                        orina_notify.DISCORD_MAX_CHARS)
                    self.assertFalse(payload["sent"])

    def test_grouped_repeats_over_limit_per_scene_counts(self):
        # 場面ごとに集約回数が上限を超えても、各場面の案内件数は
        # 集約した所見の数だけで、省略件数も集約後の数で数える。
        specs = (("host:a", "R-ORINA-SECRET-PERMS"),
                 ("host:b", "R-ORINA-TAILNET-NEW"),
                 ("host:c", "R-ORINA-LEDGER-BROKEN"))
        repeats = orina_notify.MAX_LIMIT + 5
        rows = [_row(orina_patrol.ACTION, "boundary", rule,
                     f"p{subject[-1]}{i}",
                     {"subject": subject, "count": 1})
                for subject, rule in specs
                for i in range(repeats)]
        expected_scenes = ["common_initial", "key_leak",
                           "account_compromise"]
        guidance = {
            "ja": ("プレイブック docs/orina-incident-playbook.md: "
                   "まず「共通の初動」、該当場面は"
                   "「共通の初動」1件・「場面1: 鍵漏えい」1件・"
                   "「場面2: アカウント侵害」1件。"
                   "案内は診断ではなく確認順序の提示。"),
            "en": ('Playbook docs/orina-incident-playbook-en.md: '
                   'start with "Common first steps"; matching '
                   'scenes: "Common first steps" x1, '
                   '"Scene 1: leaked key" x1, '
                   '"Scene 2: compromised account" x1. This is a '
                   "confirmation order, not a diagnosis."),
        }
        omission = {"ja": "- ほか2件は下書きに入れていない",
                    "en": "- 2 more not included in the draft"}
        payloads = {}
        for lang in ("ja", "en"):
            payload = orina_notify.build_draft(
                rows, now=NOW, lang=lang, limit=1)
            payloads[lang] = payload
            # 3所見×repeats回でも集約後は3件、上限1件で省略は2件。
            self.assertEqual(payload["pending"], 3)
            self.assertEqual(payload["shown"], 1)
            self.assertIn(omission[lang], payload["draft"])
            scenes = payload["playbook"]["scenes"]
            self.assertEqual([s["scene"] for s in scenes],
                             expected_scenes)
            self.assertEqual([s["findings"] for s in scenes],
                             [1, 1, 1])
            self.assertIn(guidance[lang], payload["draft"])
            self.assertNotIn(str(repeats), guidance[lang])
            self.assertNotIn(str(repeats * len(specs)),
                             guidance[lang])
            self.assertFalse(payload["sent"])
        # 日英で場面・件数・由来は一致し、案内先だけが切り替わる。
        for ja_scene, en_scene in zip(
                payloads["ja"]["playbook"]["scenes"],
                payloads["en"]["playbook"]["scenes"]):
            for key in ("scene", "findings", "rules", "source"):
                self.assertEqual(en_scene[key], ja_scene[key], key)


    def _line_kinds(self, draft, lang):
        # 下書きの各行を役割へ分類する。分類できない行は
        # そのまま返し、並びの期待値と食い違って落ちる。
        markers = {
            "ja": (("header", "Orina: "),
                   ("maintenance", "保守要対応"),
                   ("maintenance_detail", "- 失効先確認"),
                   ("drill", "事故対応演習 (合成トレース)"),
                   ("drill_note", "合成トレースでの測定であり"),
                   ("finding", "- ["),
                   ("omitted", "- ほか"),
                   ("playbook", "プレイブック docs/"),
                   ("footer", "対処")),
            "en": (("header", "Orina: "),
                   ("maintenance", "Maintenance needing attention"),
                   ("maintenance_detail", "- Revocation review"),
                   ("drill", "Incident-response drill"),
                   ("drill_note", "Measured on synthetic traces"),
                   ("finding", "- ["),
                   ("omitted", "- "),
                   ("playbook", "Playbook docs/"),
                   ("footer", "Actions")),
        }[lang]
        kinds = []
        for line in draft.splitlines():
            for kind, prefix in markers:
                if kind == "omitted" and lang == "en":
                    matched = "more not included" in line
                else:
                    matched = line.startswith(prefix)
                if matched:
                    kinds.append(kind)
                    break
            else:
                kinds.append(line)
        return kinds

    def test_draft_section_order_fixed_across_limits(self):
        # 上限を絞っても広げても、演習行・所見一覧・省略行・
        # 案内行・承認フッターの並びは入れ替わらない。
        rows = [_row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", f"p{i}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(20)]
        inventory = _inventory(_entry("e1", step="unknown"))
        for lang in ("ja", "en"):
            fixed = {}
            for limit in (1, 2, 3, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                payload = orina_notify.build_draft(
                    rows, now=NOW, lang=lang, limit=limit,
                    revocation_inventory=inventory)
                kinds = self._line_kinds(payload["draft"], lang)
                expected = (["header", "maintenance",
                             "maintenance_detail", "drill",
                             "drill_note"]
                            + ["finding"] * payload["shown"]
                            + ["omitted", "playbook", "footer"])
                self.assertEqual(kinds, expected, (lang, limit))
                self.assertGreater(payload["shown"], 0)
                self.assertLess(payload["shown"], payload["pending"])
                lines = payload["draft"].splitlines()
                # 演習2行・案内行・フッターは上限で切れたり
                # 並び替えられたりせず、どの上限でも同一の行。
                block = tuple(lines[kinds.index("drill"):
                                    kinds.index("drill") + 2]
                              + [lines[kinds.index("playbook")],
                                 lines[-1]])
                fixed.setdefault("block", block)
                self.assertEqual(block, fixed["block"], (lang, limit))
                self.assertLessEqual(len(payload["draft"]),
                                     orina_notify.DISCORD_MAX_CHARS)
                self.assertFalse(payload["sent"])
            # 全部入る件数では省略行だけが消え、残りの並びは同じ。
            for count in (1, 2):
                payload = orina_notify.build_draft(
                    rows[:count], now=NOW, lang=lang,
                    limit=orina_notify.MAX_LIMIT,
                    revocation_inventory=inventory)
                self.assertEqual(payload["shown"], count)
                self.assertEqual(
                    self._line_kinds(payload["draft"], lang),
                    ["header", "maintenance", "maintenance_detail",
                     "drill", "drill_note"]
                    + ["finding"] * count
                    + ["playbook", "footer"], (lang, count))

    def test_draft_section_order_without_findings_or_guidance(self):
        # 所見が無い保守のみ・案内が付かない所見でも、残る
        # 演習行と承認フッターの前後関係は崩れない。
        inventory = _inventory(_entry("e1", step="unknown"))
        no_guidance = [_row(orina_patrol.ACTION, "boundary",
                            "R-ORINA-BACKUP-STALE", f"p{i}",
                            {"subject": f"host:{i}", "count": 1})
                       for i in range(20)]
        for lang in ("ja", "en"):
            for limit in (1, orina_notify.MAX_LIMIT):
                maint = orina_notify.build_draft(
                    [], now=NOW, lang=lang, limit=limit,
                    revocation_inventory=inventory)
                self.assertEqual(maint["pending"], 0)
                self.assertEqual(
                    self._line_kinds(maint["draft"], lang),
                    ["header", "maintenance", "maintenance_detail",
                     "drill", "drill_note", "playbook", "footer"],
                    (lang, limit))
                payload = orina_notify.build_draft(
                    no_guidance, now=NOW, lang=lang, limit=limit)
                self.assertEqual(payload["playbook"]["scenes"], [])
                self.assertEqual(
                    self._line_kinds(payload["draft"], lang),
                    ["header", "drill", "drill_note"]
                    + ["finding"] * payload["shown"]
                    + ["omitted", "footer"], (lang, limit))
                self.assertFalse(payload["sent"])
                self.assertFalse(maint["sent"])

    def test_header_is_single_first_line_with_counts(self):
        # 保守のみ・所見のみ・両方とも、ヘッダーは先頭の1行
        # だけで、件数表記が2行目へ溢れたり繰り返されたり
        # しない。件数の桁数が増えても同じ。
        inventory = _inventory(_entry("e1", step="unknown"))
        headers = {
            "ja": {
                "findings": (
                    "Orina: 未反応の観測が{n}件ある "
                    "(boundary {b} / deny {d} / unknown 0)。"
                    "記録のみで、遮断・設定変更はしていない。"),
                "maintenance": (
                    "Orina: 未反応の観測はないが、保守要対応が"
                    "ある。記録のみで、復元・失効・設定変更は"
                    "していない。"),
                "second": {"findings": "事故対応演習",
                           "maintenance": "保守要対応",
                           "both": "保守要対応"},
                "count": "未反応の観測が{n}件ある "
                         "(boundary {b} / deny {d} / unknown 0)",
            },
            "en": {
                "findings": (
                    "Orina: {n} unreacted observations "
                    "(boundary {b} / deny {d} / unknown 0). Recording only: "
                    "nothing was blocked and no settings were "
                    "changed."),
                "maintenance": (
                    "Orina: no unreacted observations, but "
                    "maintenance needs attention. Recording "
                    "only: no restore, revocation, or settings "
                    "change was executed."),
                "second": {"findings": "Incident-response drill",
                           "maintenance":
                               "Maintenance needing attention",
                           "both": "Maintenance needing attention"},
                "count": "{n} unreacted observations "
                         "(boundary {b} / deny {d} / unknown 0)",
            },
        }
        for lang in ("ja", "en"):
            spec = headers[lang]
            # 保守のみ: 件数は0でも「0件」とは書かず、2行目は
            # 保守見出し。保守明細が増えてもヘッダーは不変。
            for entries in (1, 200):
                payload = orina_notify.build_draft(
                    [], now=NOW, lang=lang,
                    revocation_inventory=_inventory(*[
                        _entry(f"e{i}", step="unknown")
                        for i in range(entries)]))
                lines = payload["draft"].splitlines()
                self.assertEqual(lines[0], spec["maintenance"],
                                 (lang, entries))
                self.assertTrue(lines[1].startswith(
                    spec["second"]["maintenance"]), (lang, entries))
                self.assertEqual(
                    [line for line in lines
                     if line.startswith("Orina: ")],
                    [spec["maintenance"]], (lang, entries))
                self.assertNotIn("0", lines[0], (lang, entries))
            # 所見のみ・両方: boundary / deny の内訳と合計が
            # 1行目にだけ、ちょうど1回出る。
            for boundary, deny in ((1, 0), (0, 1), (9, 1),
                                   (10, 90), (123, 7)):
                rows = (
                    [_row(guardian.ACTION, "boundary",
                          "R-GUARDIAN-FIRST-SEEN", f"b{i}",
                          {"attempts": 1})
                     for i in range(boundary)]
                    + [_row(guardian.ACTION, "deny",
                            "R-GUARDIAN-UNKNOWN-SUCCESS", f"d{i}",
                            {"attempts": 1, "successes": 1,
                             "failures": 0})
                       for i in range(deny)])
                total = boundary + deny
                expected = spec["findings"].format(
                    n=total, b=boundary, d=deny)
                count_text = spec["count"].format(
                    n=total, b=boundary, d=deny)
                for shape, kwargs in (
                        ("findings", {}),
                        ("both", {"revocation_inventory": inventory})):
                    for limit in (1, orina_notify.MAX_LIMIT):
                        payload = orina_notify.build_draft(
                            rows, now=NOW, lang=lang, limit=limit,
                            **kwargs)
                        lines = payload["draft"].splitlines()
                        key = (lang, shape, boundary, deny, limit)
                        self.assertEqual(payload["pending"], total,
                                         key)
                        self.assertEqual(payload["boundary"],
                                         boundary, key)
                        self.assertEqual(payload["deny"], deny, key)
                        self.assertEqual(lines[0], expected, key)
                        self.assertNotIn("\n", lines[0], key)
                        self.assertTrue(
                            payload["draft"].startswith(
                                expected + "\n"), key)
                        self.assertTrue(lines[1].startswith(
                            spec["second"][shape]), key)
                        self.assertNotIn(count_text, lines[1], key)
                        self.assertEqual(
                            payload["draft"].count(count_text), 1,
                            key)
                        self.assertEqual(
                            [line for line in lines
                             if line.startswith("Orina: ")],
                            [expected], key)
                        self.assertFalse(payload["sent"], key)

    def test_header_unchanged_by_maintenance_and_limit(self):
        # 保守要対応を足しても表示上限を変えても、所見側の
        # ヘッダーは1行のまま一字も変わらず、保守の件数が
        # ヘッダーへ混ざらない。所見も保守も無ければ
        # ヘッダーだけの下書きは作らない。
        rows = [_row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", f"p{i}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(20)]
        for lang in ("ja", "en"):
            base = None
            for limit in (1, 2, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                for entries in (0, 1, 50):
                    kwargs = {}
                    if entries:
                        kwargs["revocation_inventory"] = _inventory(
                            *[_entry(f"e{i}", step="unknown")
                              for i in range(entries)])
                    payload = orina_notify.build_draft(
                        rows, now=NOW, lang=lang, limit=limit,
                        **kwargs)
                    lines = payload["draft"].splitlines()
                    key = (lang, limit, entries)
                    base = lines[0] if base is None else base
                    self.assertEqual(lines[0], base, key)
                    self.assertEqual(
                        sum(1 for line in lines
                            if line.startswith("Orina: ")), 1, key)
                    # 2行目は保守見出しか演習行で、ヘッダーの
                    # 続き (件数・記録のみの明記) ではない。
                    self.assertFalse(
                        lines[1].startswith("Orina:"), key)
                    for fragment in ("boundary", "deny",
                                     "記録のみ", "Recording only"):
                        self.assertNotIn(fragment, lines[1], key)
            empty = orina_notify.build_draft([], now=NOW, lang=lang)
            self.assertEqual(empty["draft"], "", lang)
            self.assertNotIn("Orina:", empty["draft"], lang)

    def _stale_restore_record(self):
        return {"schema_version": 1, "records": [
            _pass(category, "2025-01-01", last_success_age=100)
            for category in orina_restore_record.CATEGORIES]}

    def test_maintenance_block_before_drill_across_counts(self):
        # 保守見出し・明細はまとまって演習2行の直前に置かれ、
        # 明細の件数・所見の件数・表示上限が変わっても
        # 入れ替わらない。明細の中の並びも固定する。
        stale = self._stale_restore_record()
        shapes = {
            "revocation": {
                "kwargs": {"revocation_inventory": _inventory(
                    _entry("e1", step="unknown"))},
                "ja": ["保守要対応", "- 失効先確認"],
                "en": ["Maintenance needing attention",
                       "- Revocation review"],
            },
            "backup": {
                "kwargs": {"restore_record": stale},
                "ja": ["保守要対応", "- バックアップ鮮度",
                       "- 復元テスト期限"],
                "en": ["Maintenance needing attention",
                       "- Backup freshness",
                       "- Restore-test deadline"],
            },
            "both": {
                "kwargs": {
                    "restore_record": stale,
                    "revocation_inventory": _inventory(
                        _entry("e1", step="unknown"),
                        _entry("e2", reviewed="2020-01-01"))},
                "ja": ["保守要対応", "- バックアップ鮮度",
                       "- 復元テスト期限", "- 失効先確認"],
                "en": ["Maintenance needing attention",
                       "- Backup freshness",
                       "- Restore-test deadline",
                       "- Revocation review"],
            },
            "unreadable": {
                "kwargs": {"restore_record": {},
                           "revocation_inventory": {}},
                "ja": ["保守要対応",
                       "- バックアップ鮮度と復元テスト期限",
                       "- 失効先確認"],
                "en": ["Maintenance needing attention",
                       "- Backup freshness and restore-test",
                       "- Revocation review"],
            },
            "many_entries": {
                "kwargs": {"revocation_inventory": _inventory(*[
                    _entry(f"e{i}", step="unknown")
                    for i in range(200)])},
                "ja": ["保守要対応", "- 失効先確認"],
                "en": ["Maintenance needing attention",
                       "- Revocation review"],
            },
        }
        findings = [_row(orina_patrol.ACTION, "boundary",
                         "R-ORINA-SECRET-PERMS", f"p{i}",
                         {"subject": f"host:{i}", "count": 1})
                    for i in range(50)]
        for lang in ("ja", "en"):
            drill = orina_notify.drill_lines(
                orina_incident_drill.summary(), lang,
                include_scene_violations=True)
            self.assertEqual(len(drill), 2, lang)
            for shape, spec in shapes.items():
                prefixes = spec[lang]
                block = None
                for count in (0, 1, 20, 50):
                    for limit in (1, orina_notify.DEFAULT_LIMIT,
                                  orina_notify.MAX_LIMIT):
                        payload = orina_notify.build_draft(
                            findings[:count], now=NOW, lang=lang,
                            limit=limit, **spec["kwargs"])
                        lines = payload["draft"].splitlines()
                        key = (lang, shape, count, limit)
                        # ヘッダーの直後から保守ブロックが続き、
                        # その直後に演習2行が来る。
                        self.assertTrue(
                            lines[0].startswith("Orina: "), key)
                        self.assertEqual(
                            [line[:len(prefix)]
                             for line, prefix in zip(
                                 lines[1:1 + len(prefixes)],
                                 prefixes)],
                            prefixes, key)
                        start = 1 + len(prefixes)
                        self.assertEqual(lines[start:start + 2],
                                         drill, key)
                        # 保守ブロックと演習2行は所見の件数・
                        # 上限で書き換わらず、他所へ繰り返されない。
                        current = tuple(lines[1:start])
                        block = current if block is None else block
                        self.assertEqual(current, block, key)
                        self.assertEqual(
                            sum(1 for line in lines
                                if line.startswith(prefixes[0])),
                            1, key)
                        self.assertEqual(
                            sum(1 for line in lines
                                if line == drill[0]), 1, key)
                        self.assertEqual(
                            sum(1 for line in lines
                                if line == drill[1]), 1, key)
                        # 所見一覧は演習2行の後から始まる。
                        if payload["shown"]:
                            self.assertTrue(
                                lines[start + 2].startswith("- ["),
                                key)
                        self.assertLessEqual(
                            len(payload["draft"]),
                            orina_notify.DISCORD_MAX_CHARS, key)
                        self.assertFalse(payload["sent"], key)

    def test_drill_position_shifts_only_by_maintenance_block(self):
        # 保守が無ければ演習2行はヘッダーの直後。保守を足すと
        # 演習は保守ブロックの行数だけ後ろへずれ、演習行自体は
        # 変わらない。明細の一部だけでも残りの並びは保たれる。
        rows = [_row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", "p0",
                     {"subject": "host:0", "count": 1})]
        stale = self._stale_restore_record()
        variants = (
            ("none", {}),
            ("revocation", {"revocation_inventory": _inventory(
                _entry("e1", step="unknown"))}),
            ("backup", {"restore_record": stale}),
            ("both", {"restore_record": stale,
                      "revocation_inventory": _inventory(
                          _entry("e1", step="unknown"))}),
        )
        detail_order = {
            "ja": ("- バックアップ鮮度", "- 復元テスト期限",
                   "- 失効先確認"),
            "en": ("- Backup freshness", "- Restore-test deadline",
                   "- Revocation review"),
        }
        for lang in ("ja", "en"):
            drill = orina_notify.drill_lines(
                orina_incident_drill.summary(), lang,
                include_scene_violations=True)
            positions = {}
            for shape, kwargs in variants:
                for limit in (1, orina_notify.MAX_LIMIT):
                    payload = orina_notify.build_draft(
                        rows, now=NOW, lang=lang, limit=limit,
                        **kwargs)
                    lines = payload["draft"].splitlines()
                    key = (lang, shape, limit)
                    at = lines.index(drill[0])
                    positions.setdefault(shape, at)
                    self.assertEqual(at, positions[shape], key)
                    self.assertEqual(lines[at:at + 2], drill, key)
                    # ヘッダーと演習の間は保守見出し・明細だけ。
                    between = lines[1:at]
                    if shape == "none":
                        self.assertEqual(between, [], key)
                    else:
                        heading = ("保守要対応" if lang == "ja"
                                   else "Maintenance needing")
                        self.assertTrue(
                            between[0].startswith(heading), key)
                        details = between[1:]
                        self.assertTrue(details, key)
                        ranks = []
                        for line in details:
                            matched = [i for i, prefix in enumerate(
                                detail_order[lang])
                                if line.startswith(prefix)]
                            self.assertEqual(len(matched), 1, key)
                            ranks.append(matched[0])
                        self.assertEqual(ranks, sorted(ranks), key)
                        self.assertEqual(len(set(ranks)),
                                         len(ranks), key)
                    self.assertFalse(payload["sent"], key)
            # ずれ幅は保守ブロックの行数ちょうどで、明細が
            # 増えるほど演習は後ろへ下がるだけ。
            self.assertEqual(positions["none"], 1, lang)
            self.assertLess(positions["revocation"],
                            positions["backup"], lang)
            self.assertLess(positions["backup"],
                            positions["both"], lang)

    def _finding_lines(self, draft):
        return [line for line in draft.splitlines()
                if line.startswith("- [")]

    def test_finding_order_deny_before_boundary_across_limits(self):
        # 記録順で boundary と deny が交互に混ざっていても、
        # 所見行は deny を先に・同じ判定の中では記録順に並ぶ。
        # 表示上限 (と文字数) で絞られるときは末尾側から
        # 省略され、先頭側の並びは入れ替わらない。
        patterns = (
            ("boundary", "deny", "boundary", "deny", "deny",
             "boundary", "deny", "boundary", "boundary", "deny",
             "boundary", "deny"),
            ("deny", "boundary") * 3,
            ("boundary",) * 4,
            ("deny",) * 4,
            ("boundary", "boundary", "deny"),
            ("deny", "boundary", "boundary"),
        )
        for verdicts in patterns:
            rows = [_row(orina_patrol.ACTION, verdict,
                         "R-ORINA-SECRET-PERMS", f"item-{i:02d}",
                         {"subject": f"host:{i}", "count": 1})
                    for i, verdict in enumerate(verdicts)]
            expected = [f"item-{i:02d}" for i, verdict
                        in enumerate(verdicts) if verdict == "deny"]
            expected += [f"item-{i:02d}" for i, verdict
                         in enumerate(verdicts)
                         if verdict == "boundary"]
            self.assertEqual(
                [item["task_id"]
                 for item in orina_notify.pending_findings(rows)],
                expected, verdicts)
            for lang in ("ja", "en"):
                for limit in (1, 2, 3, 5, len(rows) - 1, len(rows),
                              orina_notify.MAX_LIMIT):
                    payload = orina_notify.build_draft(
                        rows, now=NOW, lang=lang, limit=limit)
                    key = (verdicts, lang, limit)
                    lines = payload["draft"].splitlines()
                    findings = self._finding_lines(payload["draft"])
                    shown_ids = [re.search(r"orina react (\S+) ok\|fix\|stop`$", line)
                                 .group(1) for line in findings]
                    # 表示分は期待する並びの先頭から連続し、
                    # 省略分は末尾側だけに残る。
                    self.assertEqual(shown_ids,
                                     expected[:payload["shown"]], key)
                    self.assertEqual(len(findings),
                                     payload["shown"], key)
                    self.assertLessEqual(payload["shown"],
                                         min(limit, len(rows)), key)
                    shown_verdicts = [
                        re.match(r"- \[(deny|boundary)\]", line)
                        .group(1) for line in findings]
                    self.assertEqual(
                        shown_verdicts,
                        sorted(shown_verdicts,
                               key=lambda v: v != "deny"), key)
                    for task_id in expected[payload["shown"]:]:
                        self.assertNotIn(f"orina react {task_id} ok|fix|stop`",
                                         payload["draft"], key)
                    rest = len(rows) - payload["shown"]
                    omitted = (f"- {rest} more not included in "
                               "the draft" if lang == "en" else
                               f"- ほか{rest}件は下書きに"
                               "入れていない")
                    if rest:
                        self.assertEqual(lines.count(omitted), 1, key)
                        self.assertEqual(
                            lines[lines.index(findings[-1]) + 1],
                            omitted, key)
                    else:
                        self.assertFalse(
                            any("more not included" in line
                                or "入れていない" in line
                                for line in lines), key)
                    self.assertLessEqual(
                        len(payload["draft"]),
                        orina_notify.DISCORD_MAX_CHARS, key)
                    self.assertFalse(payload["sent"], key)

    def test_finding_order_grouped_verdict_flip_across_limits(self):
        # 集約された巡回所見は最新の判定で deny / boundary の
        # どちら側に並ぶかが決まり、同じ判定の中の位置は
        # 最初の記録順のまま。判定が反転しても上限で絞る
        # ときの省略は末尾側から起きる。
        rows = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "item-00",
                 {"subject": "host:0", "count": 1}),
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-SECRET-PERMS", "item-01",
                 {"subject": "host:1", "count": 1}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "item-02",
                 {"subject": "host:2", "count": 1}),
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-SECRET-PERMS", "item-03",
                 {"subject": "host:3", "count": 1}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "item-04",
                 {"subject": "host:4", "count": 1}),
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-SECRET-PERMS", "item-05",
                 {"subject": "host:5", "count": 1}),
            # host:2 は boundary から deny へ、host:3 は
            # deny から boundary へ反転する。
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-SECRET-PERMS", "item-12",
                 {"subject": "host:2", "count": 2}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "item-13",
                 {"subject": "host:3", "count": 2}),
        ]
        expected = [("deny", "host:1", "item-01", 1),
                    ("deny", "host:2", "item-12", 2),
                    ("deny", "host:5", "item-05", 1),
                    ("boundary", "host:0", "item-00", 1),
                    ("boundary", "host:3", "item-13", 2),
                    ("boundary", "host:4", "item-04", 1)]
        self.assertEqual(
            [(item["verdict"], item["subject"], item["task_id"],
              item["repeats"])
             for item in orina_notify.pending_findings(rows)],
            expected)
        expected_ids = [entry[2] for entry in expected]
        for lang in ("ja", "en"):
            for limit in (1, 2, 3, 4, 5, 6,
                          orina_notify.MAX_LIMIT):
                payload = orina_notify.build_draft(
                    rows, now=NOW, lang=lang, limit=limit)
                key = (lang, limit)
                self.assertEqual(payload["pending"], 6, key)
                self.assertEqual(payload["deny"], 3, key)
                self.assertEqual(payload["boundary"], 3, key)
                findings = self._finding_lines(payload["draft"])
                shown_ids = [re.search(r"orina react (\S+) ok\|fix\|stop`$", line)
                             .group(1) for line in findings]
                self.assertEqual(shown_ids,
                                 expected_ids[:payload["shown"]], key)
                # 上限3件までは deny だけ、4件目から boundary。
                if payload["shown"] <= 3:
                    self.assertNotIn("- [boundary]",
                                     payload["draft"], key)
                for task_id in expected_ids[payload["shown"]:]:
                    self.assertNotIn(f"orina react {task_id} ok|fix|stop`",
                                     payload["draft"], key)
                self.assertFalse(payload["sent"], key)


    def _component_counts(self, draft, lang):
        # 各行を構成要素へ分類して数える。分類できない行は
        # "unknown" に入り、期待値と食い違って落ちる。
        prefixes = {
            "ja": (("header", ("Orina: ",)),
                   ("maintenance", ("保守要対応",)),
                   ("maintenance_detail",
                    ("- 失効先確認", "- バックアップ", "- 復元テスト")),
                   ("drill", ("事故対応演習 (合成トレース)",
                              "合成トレースでの測定であり")),
                   ("finding", ("- [",)),
                   ("omitted", ("- ほか",)),
                   ("playbook", ("プレイブック docs/",)),
                   ("footer", ("対処",))),
            "en": (("header", ("Orina: ",)),
                   ("maintenance", ("Maintenance needing attention",)),
                   ("maintenance_detail",
                    ("- Revocation review", "- Backup", "- Restore-test")),
                   ("drill", ("Incident-response drill",
                              "Measured on synthetic traces")),
                   ("finding", ("- [",)),
                   ("omitted", ("- ",)),
                   ("playbook", ("Playbook docs/",)),
                   ("footer", ("Actions",))),
        }[lang]
        counts = {kind: 0 for kind, _ in prefixes}
        counts["unknown"] = 0
        for line in draft.split("\n") if draft else []:
            for kind, starts in prefixes:
                if line.startswith(starts):
                    counts[kind] += 1
                    break
            else:
                counts["unknown"] += 1
        return counts

    def test_draft_line_count_is_sum_of_components_all_combinations(self):
        # 日英・上限・保守の有無・案内の有無の全組み合わせで、
        # 空行と末尾改行が無く、行数は構成要素の合計と一致する。
        findings = {
            # 名前: (行, pending, 所見由来の案内があるか)
            "none": ([], 0, False),
            "guidance": ([_row(orina_patrol.ACTION, "boundary",
                               "R-ORINA-SECRET-PERMS", "p0",
                               {"subject": "host:0", "count": 1})],
                         1, True),
            "no_guidance": ([_row(orina_patrol.ACTION, "boundary",
                                  "R-ORINA-BACKUP-STALE", "p0",
                                  {"subject": "host:0", "count": 1})],
                            1, False),
            "many": ([_row(orina_patrol.ACTION, "boundary",
                           "R-ORINA-SECRET-PERMS", f"p{i}",
                           {"subject": f"host:{i}", "count": 1})
                      for i in range(20)], 20, True),
        }
        maintenance = {
            # 名前: (引数, 要対応か, 保守明細の行数, 保守由来の案内)
            "none": ({}, False, 0, False),
            "ok": ({"restore_record": _fresh_record(),
                    "revocation_inventory":
                        _inventory(_entry("e1"))}, False, 0, False),
            "revocation_unknown_step": (
                {"revocation_inventory":
                    _inventory(_entry("e1", step="unknown"))},
                True, 1, True),
            "revocation_stale": (
                {"revocation_inventory":
                    _inventory(_entry("e1", reviewed="2026-01-01"))},
                True, 1, False),
            "backup_old": ({"restore_record":
                            _fresh_record("2026-09-01")},
                           True, 2, False),
            "backup_unreadable": ({"restore_record": {}},
                                  True, 1, False),
            "both_unreadable": ({"restore_record": {},
                                 "revocation_inventory": {}},
                                True, 2, False),
            "both": ({"restore_record": _fresh_record("2026-09-01"),
                      "revocation_inventory":
                          _inventory(_entry("e1", step="unknown"))},
                     True, 3, True),
        }
        for lang in ("ja", "en"):
            for limit in (1, 2, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                for fname, (rows, pending, finding_guidance) \
                        in findings.items():
                    for mname, (kwargs, needs, details,
                                maintenance_guidance) \
                            in maintenance.items():
                        key = (lang, limit, fname, mname)
                        payload = orina_notify.build_draft(
                            rows, now=NOW, lang=lang, limit=limit,
                            **kwargs)
                        draft = payload["draft"]
                        exists = bool(pending or needs)
                        self.assertEqual(payload["pending"], pending, key)
                        self.assertEqual(
                            payload["maintenance"]["needs_attention"],
                            needs, key)
                        self.assertEqual(bool(payload["playbook"]["scenes"]),
                                         finding_guidance
                                         or maintenance_guidance, key)
                        if not exists:
                            # 下書きが無いときは改行1つも残さない。
                            self.assertEqual(draft, "", key)
                            self.assertEqual(payload["shown"], 0, key)
                            continue
                        expected = {
                            "header": 1,
                            "maintenance": 1 if needs else 0,
                            "maintenance_detail": details,
                            "drill": 2,
                            "finding": payload["shown"],
                            "omitted": 1 if pending > payload["shown"]
                                       else 0,
                            "playbook": 1 if (finding_guidance
                                              or maintenance_guidance)
                                        else 0,
                            "footer": 1,
                            "unknown": 0,
                        }
                        self.assertEqual(
                            self._component_counts(draft, lang),
                            expected, key)
                        # 空行・先頭/末尾改行・CR・行末空白が無く、
                        # 行数は構成要素の合計そのもの。
                        self.assertNotIn("\n\n", draft, key)
                        self.assertNotIn("\r", draft, key)
                        self.assertFalse(draft.startswith("\n"), key)
                        self.assertFalse(draft.endswith("\n"), key)
                        lines = draft.split("\n")
                        self.assertEqual(len(lines),
                                         sum(expected.values()), key)
                        self.assertEqual(len(lines),
                                         len(draft.splitlines()), key)
                        for line in lines:
                            self.assertTrue(line.strip(), key)
                            self.assertEqual(line, line.strip(), key)
                        self.assertLessEqual(
                            len(draft),
                            orina_notify.DISCORD_MAX_CHARS, key)
                        self.assertFalse(payload["sent"], key)

    def test_draft_line_count_stays_aggregated_at_maximum_input(self):
        # 所見50件・失効手順不明200件でも、保守明細と案内は
        # 集約された行数のままで、空行や末尾改行は増えない。
        rows = [_row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", f"p{i}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(50)]
        inventory = _inventory(*[_entry(f"e{i}", step="unknown")
                                 for i in range(200)])
        for lang in ("ja", "en"):
            for limit in (1, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                key = (lang, limit)
                payload = orina_notify.build_draft(
                    rows, now=NOW, lang=lang, limit=limit,
                    restore_record=_fresh_record("2026-09-01"),
                    revocation_inventory=inventory)
                draft = payload["draft"]
                self.assertLess(payload["shown"], payload["pending"], key)
                expected = {"header": 1, "maintenance": 1,
                            "maintenance_detail": 3, "drill": 2,
                            "finding": payload["shown"], "omitted": 1,
                            "playbook": 1, "footer": 1, "unknown": 0}
                self.assertEqual(self._component_counts(draft, lang),
                                 expected, key)
                self.assertNotIn("\n\n", draft, key)
                self.assertFalse(draft.endswith("\n"), key)
                self.assertEqual(len(draft.split("\n")),
                                 sum(expected.values()), key)
                self.assertLessEqual(len(draft),
                                     orina_notify.DISCORD_MAX_CHARS, key)
                self.assertFalse(payload["sent"], key)


    # 承認フッターの全文。所見があるときだけ反応の案内が入る。
    _FOOTERS = {
        ("ja", True): ("対処・送信は承認後。各行で "
                       "ok / fix / stop と反応してほしい。 "
                       "再通知は24時間間隔で最大3回まで。"),
        ("ja", False): "対処は承認後に行う。送信も承認後。",
        ("en", True): ("Actions and sending only after "
                       "approval. React per line: "
                       "ok / fix / stop. "
                       "Reminders: every 24h, max 3."),
        ("en", False): ("Actions are taken only after approval. "
                        "Sending also needs approval."),
    }

    def _assert_footer_is_last_line_once(self, payload, lang, key):
        draft = payload["draft"]
        footer = self._FOOTERS[(lang, payload["pending"] > 0)]
        lines = draft.split("\n")
        # 最終行そのものがフッター全文で、同じ行は他に無い。
        self.assertEqual(lines[-1], footer, key)
        self.assertEqual(lines.count(footer), 1, key)
        self.assertEqual(draft.count(footer), 1, key)
        # フッターの核になる文も下書き全体で1回だけ。
        # 保守見出しや案内行の承認表現とは重ならない。
        for phrase in (("各行で ok / fix / stop",)
                       if lang == "ja" and payload["pending"] > 0
                       else ("対処は承認後に行う。", "送信も承認後。")
                       if lang == "ja" else
                       ("React per line: ok / fix / stop",)
                       if payload["pending"] > 0 else
                       ("Actions are taken only after approval.",
                        "Sending also needs approval.")):
            self.assertEqual(draft.count(phrase), 1, (key, phrase))
        # 他言語のフッターは混ざらない。
        other = "en" if lang == "ja" else "ja"
        for has_items in (True, False):
            self.assertNotIn(self._FOOTERS[(other, has_items)],
                             draft, key)
        # フッターの後ろに改行や空白も付かない。
        self.assertTrue(draft.endswith(footer), key)
        self.assertLessEqual(len(draft),
                             orina_notify.DISCORD_MAX_CHARS, key)
        self.assertFalse(payload["sent"], key)
        return footer

    def test_footer_is_always_last_line_once_all_combinations(self):
        # 日英・上限・保守・案内の有無の全組み合わせで、承認
        # フッターは常に最終1行だけで重複しない。
        findings = {
            "none": [],
            "guidance": [_row(orina_patrol.ACTION, "boundary",
                              "R-ORINA-SECRET-PERMS", "p0",
                              {"subject": "host:0", "count": 1})],
            "no_guidance": [_row(orina_patrol.ACTION, "boundary",
                                 "R-ORINA-BACKUP-STALE", "p0",
                                 {"subject": "host:0", "count": 1})],
            "many": [_row(orina_patrol.ACTION, "boundary",
                          "R-ORINA-SECRET-PERMS", f"p{i}",
                          {"subject": f"host:{i}", "count": 1})
                     for i in range(20)],
        }
        maintenance = {
            "none": {},
            "ok": {"restore_record": _fresh_record(),
                   "revocation_inventory":
                       _inventory(_entry("e1"))},
            "revocation_unknown_step": {
                "revocation_inventory":
                    _inventory(_entry("e1", step="unknown"))},
            "revocation_stale": {
                "revocation_inventory":
                    _inventory(_entry("e1", reviewed="2026-01-01"))},
            "backup_old": {"restore_record":
                           _fresh_record("2026-09-01")},
            "both_unreadable": {"restore_record": {},
                                "revocation_inventory": {}},
            "both": {"restore_record": _fresh_record("2026-09-01"),
                     "revocation_inventory":
                         _inventory(_entry("e1", step="unknown"))},
        }
        for lang in ("ja", "en"):
            seen = {}
            for limit in (1, 2, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                for fname, rows in findings.items():
                    for mname, kwargs in maintenance.items():
                        key = (lang, limit, fname, mname)
                        payload = orina_notify.build_draft(
                            rows, now=NOW, lang=lang, limit=limit,
                            **kwargs)
                        if not payload["draft"]:
                            # 下書きが無ければフッターも残さない。
                            self.assertEqual(payload["pending"], 0, key)
                            self.assertFalse(
                                payload["maintenance"]
                                ["needs_attention"], key)
                            continue
                        footer = self._assert_footer_is_last_line_once(
                            payload, lang, key)
                        # 上限・保守・案内が変わっても、所見の
                        # 有無が同じならフッターは一字も変わらない。
                        seen.setdefault(payload["pending"] > 0,
                                        set()).add(footer)
            self.assertEqual(
                seen, {True: {self._FOOTERS[(lang, True)]},
                       False: {self._FOOTERS[(lang, False)]}}, lang)
            # 所見ありの形は保守のみの形に反応案内を足したもので、
            # 反応案内は所見が無いときには出ない。
            self.assertNotEqual(self._FOOTERS[(lang, True)],
                                self._FOOTERS[(lang, False)], lang)

    def test_footer_survives_maximum_input_without_duplication(self):
        # 所見50件・失効手順不明200件で文字数上限に当たっても、
        # フッターは切れず最終行に1回だけ残る。所見をすべて
        # 反応済みにすると保守のみの短い形へ切り替わる。
        rows = [_row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", f"p{i}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(50)]
        inventory = _inventory(*[_entry(f"e{i}", step="unknown")
                                 for i in range(200)])
        reacted = rows + [
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 f"p{i}", result="ok") for i in range(50)]
        for lang in ("ja", "en"):
            for limit in (1, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                key = (lang, limit)
                payload = orina_notify.build_draft(
                    rows, now=NOW, lang=lang, limit=limit,
                    restore_record=_fresh_record("2026-09-01"),
                    revocation_inventory=inventory)
                self.assertLess(payload["shown"],
                                payload["pending"], key)
                self._assert_footer_is_last_line_once(
                    payload, lang, key)
                # 案内行がある形でもフッターは案内行の直後で最後。
                lines = payload["draft"].split("\n")
                self.assertTrue(
                    lines[-2].startswith(
                        "プレイブック docs/" if lang == "ja"
                        else "Playbook docs/"), key)
                quiet = orina_notify.build_draft(
                    reacted, now=NOW, lang=lang, limit=limit,
                    revocation_inventory=inventory)
                self.assertEqual(quiet["pending"], 0, key)
                self._assert_footer_is_last_line_once(
                    quiet, lang, key)
                self.assertNotIn("orina react", quiet["draft"], key)

    # 演習行の2行目 (注記) の全文。1行目は件数を含むため
    # payload の集計から生成した行と突き合わせる。
    _DRILL_NOTES = {
        "ja": ("合成トレースでの測定であり、実地演習の合格ではない。"
               "演習で対処は実行していない"),
        "en": ("Measured on synthetic traces only; this is not a pass "
               "in a live exercise. No response action was executed "
               "in the drill"),
    }

    def _assert_drill_lines_exactly_two(self, payload, lang, key):
        draft = payload["draft"]
        lines = draft.split("\n")
        expected = orina_notify.drill_lines(
            payload["incident_drill"], lang,
            include_scene_violations=True)
        # 生成側もちょうど2行で、2行は互いに異なる。
        self.assertEqual(len(expected), 2, key)
        self.assertNotEqual(expected[0], expected[1], key)
        self.assertEqual(expected[1], self._DRILL_NOTES[lang], key)
        # 下書きの中で連続した2行としてちょうど1組だけ現れる。
        starts = [i for i in range(len(lines) - 1)
                  if lines[i:i + 2] == expected]
        self.assertEqual(len(starts), 1, key)
        for line in expected:
            self.assertEqual(lines.count(line), 1, key)
            self.assertEqual(draft.count(line), 1, key)
        # 見出しと注記の核も下書き全体で各1回だけ。
        for phrase in (("事故対応演習 (合成トレース):",
                        "合成トレースでの測定であり、"
                        "実地演習の合格ではない。")
                       if lang == "ja" else
                       ("Incident-response drill (synthetic traces):",
                        "Measured on synthetic traces only;")):
            self.assertEqual(draft.count(phrase), 1, (key, phrase))
        # 他言語の演習行は混ざらない。
        other = "en" if lang == "ja" else "ja"
        self.assertNotIn(self._DRILL_NOTES[other], draft, key)
        self.assertNotIn(
            "Incident-response drill" if lang == "ja"
            else "事故対応演習", draft, key)
        self.assertLessEqual(len(draft),
                             orina_notify.DISCORD_MAX_CHARS, key)
        self.assertFalse(payload["sent"], key)
        return tuple(expected)

    def test_drill_lines_always_exactly_two_all_combinations(self):
        # 日英・上限・保守・案内の有無の全組み合わせで、演習行は
        # 常にちょうど2行で重複せず、内容も変わらない。
        findings = {
            "none": [],
            "guidance": [_row(orina_patrol.ACTION, "boundary",
                              "R-ORINA-SECRET-PERMS", "p0",
                              {"subject": "host:0", "count": 1})],
            "no_guidance": [_row(orina_patrol.ACTION, "boundary",
                                 "R-ORINA-BACKUP-STALE", "p0",
                                 {"subject": "host:0", "count": 1})],
            "many": [_row(orina_patrol.ACTION, "boundary",
                          "R-ORINA-SECRET-PERMS", f"p{i}",
                          {"subject": f"host:{i}", "count": 1})
                     for i in range(20)],
        }
        maintenance = {
            "none": {},
            "ok": {"restore_record": _fresh_record(),
                   "revocation_inventory":
                       _inventory(_entry("e1"))},
            "revocation_unknown_step": {
                "revocation_inventory":
                    _inventory(_entry("e1", step="unknown"))},
            "revocation_stale": {
                "revocation_inventory":
                    _inventory(_entry("e1", reviewed="2026-01-01"))},
            "backup_old": {"restore_record":
                           _fresh_record("2026-09-01")},
            "both_unreadable": {"restore_record": {},
                                "revocation_inventory": {}},
            "both": {"restore_record": _fresh_record("2026-09-01"),
                     "revocation_inventory":
                         _inventory(_entry("e1", step="unknown"))},
        }
        for lang in ("ja", "en"):
            seen = set()
            for limit in (1, 2, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                for fname, rows in findings.items():
                    for mname, kwargs in maintenance.items():
                        key = (lang, limit, fname, mname)
                        payload = orina_notify.build_draft(
                            rows, now=NOW, lang=lang, limit=limit,
                            **kwargs)
                        if not payload["draft"]:
                            # 演習だけでは下書きも演習行も作らない。
                            self.assertEqual(payload["draft"], "", key)
                            continue
                        seen.add(self._assert_drill_lines_exactly_two(
                            payload, lang, key))
            # 上限・保守・案内によらず同じ2行の組だけが出る。
            self.assertEqual(len(seen), 1, lang)
            self.assertEqual(
                next(iter(seen))[1], self._DRILL_NOTES[lang], lang)

    def test_drill_lines_survive_maximum_input_without_duplication(self):
        # 所見50件・失効手順不明200件で文字数上限に当たっても、
        # 演習行は切れずちょうど2行のまま。全件反応済みの
        # 保守のみの下書きでも同じ2行で、反応が無ければ残らない。
        rows = [_row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", f"p{i}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(50)]
        inventory = _inventory(*[_entry(f"e{i}", step="unknown")
                                 for i in range(200)])
        reacted = rows + [
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 f"p{i}", result="ok") for i in range(50)]
        for lang in ("ja", "en"):
            seen = set()
            for limit in (1, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                key = (lang, limit)
                payload = orina_notify.build_draft(
                    rows, now=NOW, lang=lang, limit=limit,
                    restore_record=_fresh_record("2026-09-01"),
                    revocation_inventory=inventory)
                self.assertLess(payload["shown"],
                                payload["pending"], key)
                seen.add(self._assert_drill_lines_exactly_two(
                    payload, lang, key))
                quiet = orina_notify.build_draft(
                    reacted, now=NOW, lang=lang, limit=limit,
                    revocation_inventory=inventory)
                self.assertEqual(quiet["pending"], 0, key)
                seen.add(self._assert_drill_lines_exactly_two(
                    quiet, lang, key))
            self.assertEqual(len(seen), 1, lang)

    def _assert_no_mention_or_control(self, payload, key):
        draft = payload["draft"]
        # Discord のメンション記法はどれも出ない。@ 自体も無い。
        for token in ("@everyone", "@here", "<@", "<@!", "<@&",
                      "<#", "<:", "@"):
            self.assertNotIn(token, draft, (key, token))
        # 改行以外の制御文字 (タブ・CR・C0/C1・DEL・双方向制御・
        # BOM) は混ざらない。
        bad = [ch for ch in draft if ch != "\n" and (
            ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F
            or ch in "\u202a\u202b\u202c\u202d\u202e"
                     "\u2066\u2067\u2068\u2069\ufeff")]
        self.assertEqual(bad, [], key)
        self.assertNotIn("\t", draft, key)
        self.assertLessEqual(len(draft),
                             orina_notify.DISCORD_MAX_CHARS, key)
        self.assertFalse(payload["sent"], key)

    def test_no_mention_or_control_all_combinations(self):
        # 日英・上限・保守・案内の有無の全組み合わせで、所見・
        # 保守・案内がそろう形でもメンション記法と制御文字は
        # 出ない。下書きが無い形でも残らない。
        findings = {
            "none": [],
            "guidance": [_row(orina_patrol.ACTION, "boundary",
                              "R-ORINA-SECRET-PERMS", "p0",
                              {"subject": "host:0", "count": 1})],
            "no_guidance": [_row(orina_patrol.ACTION, "boundary",
                                 "R-ORINA-BACKUP-STALE", "p0",
                                 {"subject": "host:0", "count": 1})],
            "many": [_row(orina_patrol.ACTION, "boundary",
                          "R-ORINA-SECRET-PERMS", f"p{i}",
                          {"subject": f"host:{i}", "count": 1})
                     for i in range(20)],
        }
        maintenance = {
            "none": {},
            "ok": {"restore_record": _fresh_record(),
                   "revocation_inventory":
                       _inventory(_entry("e1"))},
            "revocation_unknown_step": {
                "revocation_inventory":
                    _inventory(_entry("e1", step="unknown"))},
            "revocation_stale": {
                "revocation_inventory":
                    _inventory(_entry("e1", reviewed="2026-01-01"))},
            "backup_old": {"restore_record":
                           _fresh_record("2026-09-01")},
            "both_unreadable": {"restore_record": {},
                                "revocation_inventory": {}},
            "both": {"restore_record": _fresh_record("2026-09-01"),
                     "revocation_inventory":
                         _inventory(_entry("e1", step="unknown"))},
        }
        complete = 0
        for lang in ("ja", "en"):
            for limit in (1, 2, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                for fname, rows in findings.items():
                    for mname, kwargs in maintenance.items():
                        key = (lang, limit, fname, mname)
                        payload = orina_notify.build_draft(
                            rows, now=NOW, lang=lang, limit=limit,
                            **kwargs)
                        self._assert_no_mention_or_control(
                            payload, key)
                        if (payload["pending"] > 0
                                and payload["maintenance"]
                                ["needs_attention"]
                                and payload["playbook"]["scenes"]):
                            complete += 1
        # 所見・保守・案内がそろう形を実際に通している。
        self.assertGreater(complete, 0)

    def test_mention_and_control_in_inputs_do_not_leak(self):
        # 台帳の自由文・対象分類・task_id・entry_id にメンション
        # 記法や制御文字が入っていても下書きへ写らない。最大
        # 入力でも同じ。
        poison = "@everyone @here <@123> <@!123> <@&123> <#123>\t\r\x00\x1b\u202e"
        rows = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p0",
                 {"subject": "host:0", "count": 1},
                 decision_reason=poison),
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-SECRET-PERMS", poison,
                 {"subject": poison, "count": 1},
                 decision_reason=poison),
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "g0", {"attempts": 3}, decision_reason=poison),
        ] + [_row(orina_patrol.ACTION, "boundary",
                  "R-ORINA-SECRET-PERMS", f"p{i + 1}",
                  {"subject": f"host:{i + 1}", "count": 1},
                  decision_reason=poison) for i in range(49)]
        inventory = _inventory(
            _entry(poison, step="unknown"),
            *[_entry(f"e{i}", step="unknown") for i in range(199)])
        for lang in ("ja", "en"):
            for limit in (1, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                key = (lang, limit)
                payload = orina_notify.build_draft(
                    rows, now=NOW, lang=lang, limit=limit,
                    restore_record=_fresh_record("2026-09-01"),
                    revocation_inventory=inventory)
                self.assertTrue(payload["draft"], key)
                self.assertTrue(
                    payload["playbook"]["scenes"], key)
                self._assert_no_mention_or_control(payload, key)
                dumped = json.dumps(payload, ensure_ascii=False)
                for token in ("@everyone", "@here", "<@", "\t"):
                    self.assertNotIn(token, dumped, (key, token))

    def _assert_omitted_line_zero_or_one(self, payload, lang, key):
        draft = payload["draft"]
        rest = payload["pending"] - payload["shown"]
        self.assertGreaterEqual(rest, 0, key)
        patterns = {
            "ja": re.compile(
                r"^- ほか(\d+)件は下書きに入れていない$",
                re.MULTILINE),
            "en": re.compile(
                r"^- (\d+) more not included in the draft$",
                re.MULTILINE),
        }
        # 省略行は表示言語で0行か1行だけ、他言語の形は出ない。
        self.assertEqual(patterns[lang].findall(draft),
                         [str(rest)] if rest else [], key)
        other = "en" if lang == "ja" else "ja"
        self.assertEqual(patterns[other].findall(draft), [], key)
        lines = draft.split("\n") if draft else []
        findings = [line for line in lines
                    if line.startswith(("- [boundary] ",
                                        "- [deny] "))]
        self.assertEqual(len(findings), payload["shown"], key)
        if rest:
            omitted = (f"- ほか{rest}件は下書きに入れていない"
                       if lang == "ja" else
                       f"- {rest} more not included in the draft")
            self.assertEqual(lines.count(omitted), 1, key)
            self.assertEqual(draft.count(omitted), 1, key)
            at = lines.index(omitted)
            # 所見一覧の直後に置き、案内行があればその直前、
            # 無ければ承認フッターの直前になる。
            if findings:
                self.assertEqual(lines[at - 1], findings[-1], key)
            following = lines[at + 1]
            self.assertTrue(
                following.startswith(
                    ("プレイブック docs/", "対処・送信は承認後")
                    if lang == "ja" else
                    ("Playbook docs/",
                     "Actions and sending only after")), key)
            if payload["playbook"]["scenes"]:
                self.assertTrue(following.startswith(
                    "プレイブック docs/" if lang == "ja"
                    else "Playbook docs/"), key)
        self.assertLessEqual(len(draft),
                             orina_notify.DISCORD_MAX_CHARS, key)
        self.assertFalse(payload["sent"], key)
        return rest

    def test_omitted_line_zero_or_one_all_combinations(self):
        # 日英・上限・保守・案内の有無の全組み合わせで、省略行は
        # 0行か1行だけで件数は pending - shown と一致する。
        # 保守・案内があっても省略行は増えない。
        findings = {
            "none": [],
            "one": [_row(orina_patrol.ACTION, "boundary",
                         "R-ORINA-SECRET-PERMS", "p0",
                         {"subject": "host:0", "count": 1})],
            "no_guidance_many": [
                _row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-BACKUP-STALE", f"p{i}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(20)],
            "guidance_many": [
                _row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", f"p{i}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(20)],
        }
        maintenance = {
            "none": {},
            "ok": {"restore_record": _fresh_record(),
                   "revocation_inventory":
                       _inventory(_entry("e1"))},
            "revocation_unknown_step": {
                "revocation_inventory":
                    _inventory(_entry("e1", step="unknown"))},
            "revocation_stale": {
                "revocation_inventory":
                    _inventory(_entry("e1", reviewed="2026-01-01"))},
            "backup_old": {"restore_record":
                           _fresh_record("2026-09-01")},
            "both_unreadable": {"restore_record": {},
                                "revocation_inventory": {}},
            "both": {"restore_record": _fresh_record("2026-09-01"),
                     "revocation_inventory":
                         _inventory(_entry("e1", step="unknown"))},
        }
        seen = {0: 0, 1: 0}
        complete = 0
        for lang in ("ja", "en"):
            for limit in (1, 2, 3, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                for fname, rows in findings.items():
                    for mname, kwargs in maintenance.items():
                        key = (lang, limit, fname, mname)
                        payload = orina_notify.build_draft(
                            rows, now=NOW, lang=lang, limit=limit,
                            **kwargs)
                        rest = self._assert_omitted_line_zero_or_one(
                            payload, lang, key)
                        seen[1 if rest else 0] += 1
                        if (rest and payload["maintenance"]
                                ["needs_attention"]
                                and payload["playbook"]["scenes"]):
                            complete += 1
        # 省略あり・なしと、保守・案内・省略がそろう形を
        # 実際に通している。
        self.assertGreater(seen[0], 0)
        self.assertGreater(seen[1], 0)
        self.assertGreater(complete, 0)

    def test_omitted_line_boundary_and_maintenance_not_counted(self):
        # 上限が pending-1・pending・pending+1 の境目では省略は
        # 1件・なし・なしと切り替わる。保守要対応が200件でも
        # pending へは数えず、所見が無ければ省略行は出ない。
        rows = [_row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", f"p{i}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(3)]
        inventory = _inventory(*[_entry(f"e{i}", step="unknown")
                                 for i in range(200)])
        for lang in ("ja", "en"):
            for limit, shown, rest in ((2, 2, 1), (3, 3, 0),
                                       (4, 3, 0)):
                key = (lang, limit)
                payload = orina_notify.build_draft(
                    rows, now=NOW, lang=lang, limit=limit)
                self.assertEqual(payload["pending"], 3, key)
                self.assertEqual(payload["shown"], shown, key)
                self.assertEqual(
                    self._assert_omitted_line_zero_or_one(
                        payload, lang, key), rest, key)
                # 保守・案内を足して文字数で絞られても、省略は
                # pending - shown の1行だけ (保守は数えない)。
                with_maintenance = orina_notify.build_draft(
                    rows, now=NOW, lang=lang, limit=limit,
                    restore_record=_fresh_record("2026-09-01"),
                    revocation_inventory=inventory)
                self.assertEqual(with_maintenance["pending"], 3, key)
                self._assert_omitted_line_zero_or_one(
                    with_maintenance, lang, key + ("maintenance",))
            # 保守のみ (手順不明200件) では省略行は0行。
            quiet = orina_notify.build_draft(
                [], now=NOW, lang=lang, limit=1,
                revocation_inventory=inventory)
            self.assertEqual(quiet["pending"], 0, lang)
            self.assertEqual(quiet["shown"], 0, lang)
            self.assertTrue(quiet["draft"], lang)
            self.assertEqual(
                self._assert_omitted_line_zero_or_one(
                    quiet, lang, (lang, "maintenance_only")), 0, lang)
            # 所見50件で文字数上限に当たっても省略行は1行だけ。
            many = [_row(orina_patrol.ACTION, "boundary",
                         "R-ORINA-SECRET-PERMS", f"p{i}",
                         {"subject": f"host:{i}", "count": 1})
                    for i in range(50)]
            capped = orina_notify.build_draft(
                many, now=NOW, lang=lang,
                limit=orina_notify.MAX_LIMIT,
                restore_record=_fresh_record("2026-09-01"),
                revocation_inventory=inventory)
            self.assertLess(capped["shown"], capped["pending"], lang)
            self.assertGreater(
                self._assert_omitted_line_zero_or_one(
                    capped, lang, (lang, "capped")), 0, lang)


    _MAINTENANCE_HEADINGS = {
        "ja": "保守要対応 (復元・失効の確認。実行は承認後):",
        "en": ("Maintenance needing attention (restore and "
               "revocation checks; execution only after approval):"),
    }
    _MAINTENANCE_DETAIL_PREFIXES = {
        "ja": {
            "backup_unknown": "- バックアップ鮮度と復元テスト期限: ",
            "backup_freshness": "- バックアップ鮮度 (記録上): ",
            "restore_deadline": "- 復元テスト期限: ",
            "revocation": "- 失効先確認: ",
        },
        "en": {
            "backup_unknown": ("- Backup freshness and "
                               "restore-test deadline: "),
            "backup_freshness": "- Backup freshness (as recorded): ",
            "restore_deadline": "- Restore-test deadline: ",
            "revocation": "- Revocation review: ",
        },
    }

    def _assert_maintenance_heading_and_details(self, payload, lang, key):
        draft = payload["draft"]
        lines = draft.split("\n") if draft else []
        maintenance = payload["maintenance"]
        heading = self._MAINTENANCE_HEADINGS[lang]
        other = "en" if lang == "ja" else "ja"
        # 保守見出しは表示言語で0行か1行だけ、他言語の形は出ない。
        self.assertEqual(lines.count(heading),
                         1 if maintenance["needs_attention"] else 0,
                         key)
        self.assertEqual(draft.count(heading),
                         1 if maintenance["needs_attention"] else 0,
                         key)
        self.assertNotIn(self._MAINTENANCE_HEADINGS[other], draft, key)
        # 明細の分類は保守の状態から決まる並びで、各分類は
        # ちょうど1回だけ。要対応でない側の明細は足さない。
        expected = []
        backup = maintenance["backup"]
        if backup and backup["needs_attention"]:
            if backup["status"] == "unknown":
                expected.append("backup_unknown")
            else:
                expected.extend(
                    ["backup_freshness", "restore_deadline"])
        revocation = maintenance["revocation"]
        if revocation and revocation["needs_attention"]:
            expected.append("revocation")
        self.assertEqual(len(expected), len(set(expected)), key)
        prefixes = self._MAINTENANCE_DETAIL_PREFIXES[lang]
        found = []
        for line in lines:
            for name, prefix in prefixes.items():
                if line.startswith(prefix):
                    found.append(name)
        self.assertEqual(found, expected, key)
        for name, prefix in prefixes.items():
            self.assertEqual(
                draft.count(prefix),
                1 if name in expected else 0, (key, name))
        for prefix in self._MAINTENANCE_DETAIL_PREFIXES[other].values():
            self.assertNotIn(prefix, draft, key)
        details = [line for line in lines
                   if any(line.startswith(prefix)
                          for prefix in prefixes.values())]
        self.assertEqual(len(details), len(set(details)), key)
        if maintenance["needs_attention"]:
            # 見出しはヘッダーの直後、明細はその直後にまとまり、
            # 次は演習行になる (上限・案内で散らばらない)。
            self.assertTrue(draft, key)
            self.assertEqual(lines[1], heading, key)
            self.assertEqual(lines[2:2 + len(details)], details, key)
            self.assertTrue(
                lines[2 + len(details)].startswith(
                    "事故対応演習 (合成トレース):" if lang == "ja"
                    else "Incident-response drill"), key)
            block = tuple(lines[1:2 + len(details)])
        else:
            self.assertEqual(details, [], key)
            block = ()
        self.assertLessEqual(len(draft),
                             orina_notify.DISCORD_MAX_CHARS, key)
        self.assertFalse(payload["sent"], key)
        return block

    def test_maintenance_heading_zero_or_one_all_combinations(self):
        # 日英・上限・案内の有無の全組み合わせで、保守見出しは
        # 0行か1行だけで、明細の分類は重複せず要対応の側だけ出る。
        findings = {
            "none": [],
            "guidance": [_row(orina_patrol.ACTION, "boundary",
                              "R-ORINA-SECRET-PERMS", "p0",
                              {"subject": "host:0", "count": 1})],
            "no_guidance": [_row(orina_patrol.ACTION, "boundary",
                                 "R-ORINA-BACKUP-STALE", "p0",
                                 {"subject": "host:0", "count": 1})],
            "guidance_many": [
                _row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", f"p{i}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(20)],
        }
        maintenance = {
            "none": {},
            "ok": {"restore_record": _fresh_record(),
                   "revocation_inventory":
                       _inventory(_entry("e1"))},
            "revocation_unknown_step": {
                "revocation_inventory":
                    _inventory(_entry("e1", step="unknown"))},
            "revocation_stale": {
                "revocation_inventory":
                    _inventory(_entry("e1", reviewed="2026-01-01"))},
            "backup_old": {"restore_record":
                           _fresh_record("2026-09-01")},
            "backup_unreadable": {"restore_record": {}},
            "revocation_unreadable": {"revocation_inventory": {}},
            "both_unreadable": {"restore_record": {},
                                "revocation_inventory": {}},
            "both": {"restore_record": _fresh_record("2026-09-01"),
                     "revocation_inventory":
                         _inventory(_entry("e1", step="unknown"))},
            "backup_ok_revocation_bad": {
                "restore_record": _fresh_record(),
                "revocation_inventory":
                    _inventory(_entry("e1", step="unknown"))},
            "backup_bad_revocation_ok": {
                "restore_record": _fresh_record("2026-09-01"),
                "revocation_inventory": _inventory(_entry("e1"))},
        }
        seen_headings = {0: 0, 1: 0}
        seen_detail_counts = set()
        complete = 0
        for lang in ("ja", "en"):
            for limit in (1, 2, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                for fname, rows in findings.items():
                    for mname, kwargs in maintenance.items():
                        key = (lang, limit, fname, mname)
                        payload = orina_notify.build_draft(
                            rows, now=NOW, lang=lang, limit=limit,
                            **kwargs)
                        block = self._assert_maintenance_heading_and_details(
                            payload, lang, key)
                        seen_headings[1 if block else 0] += 1
                        seen_detail_counts.add(
                            max(0, len(block) - 1))
                        if (block and payload["playbook"]["scenes"]
                                and payload["pending"] > 0):
                            complete += 1
        # 見出しなし・あり、明細0〜3行、所見・保守・案内が
        # そろう形を実際に通している。
        self.assertGreater(seen_headings[0], 0)
        self.assertGreater(seen_headings[1], 0)
        self.assertEqual(seen_detail_counts, {0, 1, 2, 3})
        self.assertGreater(complete, 0)

    def test_maintenance_block_invariant_at_maximum_input(self):
        # 所見50件・失効手順不明200件で文字数上限に当たっても、
        # 保守見出しは1行・明細は分類ごとに1行だけのまま切れない。
        # 上限・所見・案内の出し入れでも保守ブロックは変わらない。
        rows = [_row(orina_patrol.ACTION, "boundary",
                     "R-ORINA-SECRET-PERMS", f"p{i}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(50)]
        inventory = _inventory(*[_entry(f"e{i}", step="unknown")
                                 for i in range(200)])
        reacted = rows + [
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 f"p{i}", result="ok") for i in range(50)]
        for lang in ("ja", "en"):
            blocks = set()
            for limit in (1, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                key = (lang, limit)
                capped = orina_notify.build_draft(
                    rows, now=NOW, lang=lang, limit=limit,
                    restore_record=_fresh_record("2026-09-01"),
                    revocation_inventory=inventory)
                self.assertLess(capped["shown"],
                                capped["pending"], key)
                blocks.add(
                    self._assert_maintenance_heading_and_details(
                        capped, lang, key))
                quiet = orina_notify.build_draft(
                    reacted, now=NOW, lang=lang, limit=limit,
                    restore_record=_fresh_record("2026-09-01"),
                    revocation_inventory=inventory)
                self.assertEqual(quiet["pending"], 0, key)
                blocks.add(
                    self._assert_maintenance_heading_and_details(
                        quiet, lang, key + ("maintenance_only",)))
            # 同じ保守状態ならブロックは1種類だけ (見出し+明細3行)。
            self.assertEqual(len(blocks), 1, lang)
            self.assertEqual(len(next(iter(blocks))), 4, lang)
            # 保守のみ・両方読めない形でも見出し1行・明細2行。
            unreadable = orina_notify.build_draft(
                [], now=NOW, lang=lang, limit=1,
                restore_record={}, revocation_inventory={})
            block = self._assert_maintenance_heading_and_details(
                unreadable, lang, (lang, "both_unreadable"))
            self.assertEqual(len(block), 3, lang)
            # 保守が無ければ所見が最大でも見出し・明細は出ない。
            plain = orina_notify.build_draft(
                rows, now=NOW, lang=lang,
                limit=orina_notify.MAX_LIMIT)
            self.assertEqual(
                self._assert_maintenance_heading_and_details(
                    plain, lang, (lang, "no_maintenance")), (), lang)


    def _assert_pending_counts(self, payload, lang, limit, key):
        counts = tuple(payload[name] for name in
                       ("pending", "boundary", "deny", "unknown",
                        "shown"))
        for value in counts:
            self.assertIs(type(value), int, key)
            self.assertGreaterEqual(value, 0, key)
        pending, boundary, deny, unknown, shown = counts
        # 内訳の合計は未反応の総数と一致し、表示分は総数と
        # 表示上限のどちらも超えない。
        self.assertEqual(boundary + deny + unknown, pending, key)
        self.assertLessEqual(shown, pending, key)
        self.assertLessEqual(shown, limit, key)
        lines = payload["draft"].split("\n") \
            if payload["draft"] else []
        shown_boundary = sum(
            1 for line in lines
            if line.startswith("- [boundary] "))
        shown_deny = sum(
            1 for line in lines if line.startswith("- [deny] "))
        shown_unknown = sum(
            1 for line in lines if line.startswith("- [unknown] "))
        self.assertEqual(
            shown_boundary + shown_deny + shown_unknown, shown, key)
        self.assertLessEqual(shown_boundary, boundary, key)
        self.assertLessEqual(shown_deny, deny, key)
        self.assertLessEqual(shown_unknown, unknown, key)
        if pending:
            pattern = (
                r"未反応の観測が(\d+)件ある "
                r"\(boundary (\d+) / deny (\d+) / unknown (\d+)\)"
                if lang == "ja" else
                r"(\d+) unreacted observations "
                r"\(boundary (\d+) / deny (\d+) / unknown (\d+)\)")
            found = re.findall(pattern, payload["draft"])
            self.assertEqual(
                found, [(str(pending), str(boundary), str(deny),
                         str(unknown))],
                key)
        else:
            self.assertEqual(
                (boundary, deny, unknown, shown), (0, 0, 0, 0), key)
            self.assertNotIn("(boundary ", payload["draft"], key)
        self.assertLessEqual(len(payload["draft"]),
                             orina_notify.DISCORD_MAX_CHARS, key)
        self.assertFalse(payload["sent"], key)
        return counts

    def test_pending_counts_all_combinations(self):
        # 日英・上限・保守・案内の有無の全組み合わせで
        # boundary + deny = pending、shown は pending と上限の
        # どちらも超えず、ヘッダーの件数表記とも一致する。
        def mixed(rule_id, count):
            return [_row(orina_patrol.ACTION,
                         "deny" if i % 3 == 0 else "boundary",
                         rule_id, f"p{i}",
                         {"subject": f"host:{i}", "count": 1})
                    for i in range(count)]

        findings = {
            "none": [],
            "boundary_only": mixed("R-ORINA-SECRET-PERMS", 1),
            "deny_only": [_row(orina_patrol.ACTION, "deny",
                               "R-ORINA-SECRET-PERMS", "p0",
                               {"subject": "host:0", "count": 1})],
            "mixed": mixed("R-ORINA-SECRET-PERMS", 6),
            "no_guidance_many": mixed("R-ORINA-BACKUP-STALE", 20),
            "guidance_many": mixed("R-ORINA-SECRET-PERMS", 20),
        }
        # boundary_only は mixed の先頭が deny になるため直す。
        findings["boundary_only"][0]["decision"] = "boundary"
        maintenance = {
            "none": {},
            "ok": {"restore_record": _fresh_record(),
                   "revocation_inventory":
                       _inventory(_entry("e1"))},
            "revocation_unknown_step": {
                "revocation_inventory":
                    _inventory(_entry("e1", step="unknown"))},
            "revocation_stale": {
                "revocation_inventory":
                    _inventory(_entry("e1", reviewed="2026-01-01"))},
            "backup_old": {"restore_record":
                           _fresh_record("2026-09-01")},
            "both_unreadable": {"restore_record": {},
                                "revocation_inventory": {}},
            "both": {"restore_record": _fresh_record("2026-09-01"),
                     "revocation_inventory":
                         _inventory(_entry("e1", step="unknown"))},
        }
        seen = set()
        complete = 0
        for lang in ("ja", "en"):
            for limit in (1, 2, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                for fname, rows in findings.items():
                    for mname, kwargs in maintenance.items():
                        key = (lang, limit, fname, mname)
                        payload = orina_notify.build_draft(
                            rows, now=NOW, lang=lang, limit=limit,
                            **kwargs)
                        pending, boundary, deny, unknown, shown = \
                            self._assert_pending_counts(
                                payload, lang, limit, key)
                        if not pending:
                            seen.add("empty")
                        if boundary and not deny:
                            seen.add("boundary_only")
                        if deny and not boundary:
                            seen.add("deny_only")
                        if boundary and deny:
                            seen.add("both")
                        if shown < pending:
                            seen.add("truncated")
                        if pending and shown == pending:
                            seen.add("all_shown")
                        if shown == limit < pending:
                            seen.add("at_limit")
                        if (shown < pending
                                and payload["maintenance"]
                                ["needs_attention"]
                                and payload["playbook"]["scenes"]):
                            complete += 1
        # 空・片方だけ・両方・省略・全件表示・上限ちょうどと、
        # 保守・案内・省略がそろう形を実際に通している。
        self.assertEqual(seen, {"empty", "boundary_only",
                                "deny_only", "both", "truncated",
                                "all_shown", "at_limit"})
        self.assertGreater(complete, 0)

    def test_pending_counts_invariant_at_maximum_input(self):
        # 集約・判定の反転・反応済み・allow は内訳へ二重に
        # 数えず、保守・案内・文字数上限を足しても
        # pending / boundary / deny 自体は変わらない。
        rows = [
            # 同じ所見が boundary から deny へ反転: deny 1件。
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p0",
                 {"subject": "host:0", "count": 1}),
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-SECRET-PERMS", "p1",
                 {"subject": "host:0", "count": 1}),
            # 同じ所見が deny から boundary へ反転: boundary 1件。
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-SECRET-PERMS", "p2",
                 {"subject": "host:1", "count": 1}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SECRET-PERMS", "p3",
                 {"subject": "host:1", "count": 1}),
            # 反応済みと allow は数えない。
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-SECRET-PERMS", "p4",
                 {"subject": "host:2", "count": 1}),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "p4", result="ok"),
            _row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN",
                 "g0", {"attempts": 1}),
        ]
        inventory = _inventory(*[_entry(f"e{i}", step="unknown")
                                 for i in range(200)])
        for lang in ("ja", "en"):
            for limit in (1, 2, orina_notify.MAX_LIMIT):
                for kwargs in ({}, {"restore_record":
                                    _fresh_record("2026-09-01"),
                                    "revocation_inventory":
                                        inventory}):
                    key = (lang, limit, bool(kwargs))
                    payload = orina_notify.build_draft(
                        rows, now=NOW, lang=lang, limit=limit,
                        **kwargs)
                    pending, boundary, deny, unknown, shown = \
                        self._assert_pending_counts(
                            payload, lang, limit, key)
                    self.assertEqual((pending, boundary, deny),
                                     (2, 1, 1), key)
                    # 保守・案内が文字数上限を圧迫する形では
                    # shown が0まで絞られても内訳は崩れない。
                    self.assertLessEqual(shown, min(limit, 2), key)
                    if not kwargs:
                        self.assertEqual(shown, min(limit, 2), key)
            # 所見50件 (boundary 25・deny 25) と保守200件で
            # 文字数上限に当たっても内訳は変わらず、shown だけ
            # が pending と上限の内側へ絞られる。
            many = [_row(orina_patrol.ACTION,
                         "deny" if i % 2 else "boundary",
                         "R-ORINA-SECRET-PERMS", f"q{i}",
                         {"subject": f"host:{i}", "count": 1})
                    for i in range(50)]
            plain = orina_notify.build_draft(
                many, now=NOW, lang=lang,
                limit=orina_notify.MAX_LIMIT)
            capped = orina_notify.build_draft(
                many, now=NOW, lang=lang,
                limit=orina_notify.MAX_LIMIT,
                restore_record=_fresh_record("2026-09-01"),
                revocation_inventory=inventory)
            for payload in (plain, capped):
                pending, boundary, deny, unknown, shown = \
                    self._assert_pending_counts(
                        payload, lang, orina_notify.MAX_LIMIT, lang)
                self.assertEqual((pending, boundary, deny),
                                 (50, 25, 25), lang)
                self.assertLess(shown, pending, lang)
            # 保守のみ・空入力では全件数0のまま。
            quiet = orina_notify.build_draft(
                [], now=NOW, lang=lang, limit=1,
                revocation_inventory=inventory)
            self.assertEqual(
                self._assert_pending_counts(
                    quiet, lang, 1, (lang, "maintenance_only")),
                (0, 0, 0, 0, 0), lang)
            self.assertTrue(quiet["draft"], lang)
            empty = orina_notify.build_draft(
                [], now=NOW, lang=lang, limit=1)
            self.assertEqual(
                self._assert_pending_counts(
                    empty, lang, 1, (lang, "empty")),
                (0, 0, 0, 0, 0), lang)
            self.assertEqual(empty["draft"], "", lang)

    def _assert_task_ids_shown_once(self, payload, expected, key):
        # 所見行の task_id は表示分だけが重複なく並び、下書き
        # 全体でも各1回だけ。省略分は1回も残らない。承認
        # フッターの <task_id> はプレースホルダで数えない。
        findings = self._finding_lines(payload["draft"])
        shown_ids = []
        for line in findings:
            found = re.findall(r"orina react (\S+) ok\|fix\|stop`$", line)
            self.assertEqual(len(found), 1, (key, line))
            shown_ids.append(found[0])
        self.assertEqual(
            shown_ids,
            [orina_notify.react_code(t)
             for t in expected[:payload["shown"]]], key)
        self.assertEqual(len(shown_ids), payload["shown"], key)
        self.assertEqual(len(set(shown_ids)), len(shown_ids), key)
        self.assertEqual(payload["draft"].count("orina react "),
                         payload["shown"], key)
        for task_id in shown_ids:
            self.assertEqual(
                payload["draft"].count(f"orina react {task_id} ok|fix|stop`"), 1, key)
        for task_id in expected[payload["shown"]:]:
            self.assertNotIn(
                f"orina react {orina_notify.react_code(task_id)} "
                "ok|fix|stop`", payload["draft"], key)
        return shown_ids

    def test_task_ids_unique_and_only_shown_all_combinations(self):
        # 日英・上限・保守・案内の有無の全組み合わせで、
        # task_id は表示分だけが重複なく出て省略分は残らない。
        def mixed(rule_id, count):
            return [_row(orina_patrol.ACTION,
                         "deny" if i % 3 == 0 else "boundary",
                         rule_id, f"item-{i:02d}",
                         {"subject": f"host:{i}", "count": 1})
                    for i in range(count)]

        def expected(rows):
            return ([row["task_id"] for row in rows
                     if row["decision"] == "deny"]
                    + [row["task_id"] for row in rows
                       if row["decision"] == "boundary"])

        findings = {
            "none": [],
            "one": mixed("R-ORINA-SECRET-PERMS", 1),
            "mixed": mixed("R-ORINA-SECRET-PERMS", 6),
            "no_guidance_many": mixed("R-ORINA-BACKUP-STALE", 20),
            "guidance_many": mixed("R-ORINA-SECRET-PERMS", 20),
        }
        maintenance = {
            "none": {},
            "ok": {"restore_record": _fresh_record(),
                   "revocation_inventory":
                       _inventory(_entry("e1"))},
            "revocation_unknown_step": {
                "revocation_inventory":
                    _inventory(_entry("e1", step="unknown"))},
            "backup_old": {"restore_record":
                           _fresh_record("2026-09-01")},
            "both_unreadable": {"restore_record": {},
                                "revocation_inventory": {}},
            "both": {"restore_record": _fresh_record("2026-09-01"),
                     "revocation_inventory":
                         _inventory(_entry("e1", step="unknown"))},
        }
        seen = set()
        complete = 0
        for lang in ("ja", "en"):
            for limit in (1, 2, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                for fname, rows in findings.items():
                    for mname, kwargs in maintenance.items():
                        key = (lang, limit, fname, mname)
                        payload = orina_notify.build_draft(
                            rows, now=NOW, lang=lang, limit=limit,
                            **kwargs)
                        self.assertEqual(payload["pending"],
                                         len(rows), key)
                        shown_ids = self._assert_task_ids_shown_once(
                            payload, expected(rows), key)
                        if not rows:
                            seen.add("empty")
                            self.assertEqual(shown_ids, [], key)
                        if 0 < payload["shown"] < payload["pending"]:
                            seen.add("truncated")
                        if payload["pending"] and \
                                payload["shown"] == payload["pending"]:
                            seen.add("all_shown")
                        if payload["pending"] and not shown_ids:
                            seen.add("none_shown")
                        if (payload["shown"] < payload["pending"]
                                and payload["maintenance"]
                                ["needs_attention"]
                                and payload["playbook"]["scenes"]):
                            complete += 1
        # 空・省略・全件表示・文字数で表示0件と、保守・案内・
        # 省略がそろう形を実際に通している。
        self.assertEqual(seen, {"empty", "truncated", "all_shown",
                                "none_shown"})
        self.assertGreater(complete, 0)

    def test_task_ids_grouped_latest_only_and_omitted_absent(self):
        # 集約された巡回所見は最新の task_id だけ、同じ
        # task_id の SSH 集計も1行だけ。反応済み・allow と
        # 上限・文字数で省略された分は下書きへ残らない。
        rows = []
        for rep in range(3):
            for subject in range(4):
                rows.append(_row(
                    orina_patrol.ACTION,
                    "deny" if subject % 2 else "boundary",
                    "R-ORINA-SECRET-PERMS",
                    f"patrol-{subject}-{rep}",
                    {"subject": f"host:{subject}", "count": 1}))
        rows += [
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "guard-00", {"attempts": 5}),
            _row(guardian.ACTION, "deny", "R-GUARDIAN-BURST",
                 "guard-00", {"attempts": 9}),
            _row(guardian.ACTION, "deny",
                 "R-GUARDIAN-UNKNOWN-SUCCESS", "reacted-00",
                 {"attempts": 1, "successes": 1, "failures": 0}),
            _row(feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                 "reacted-00", result="ok"),
            _row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN",
                 "allowed-00", {"attempts": 1}),
        ]
        # deny が先 (記録順)、次に boundary。集約分は最新だけ。
        expected = ["patrol-1-2", "patrol-3-2", "guard-00",
                    "patrol-0-2", "patrol-2-2"]
        stale = [f"patrol-{subject}-{rep}"
                 for subject in range(4) for rep in range(2)]
        inventory = _inventory(*[_entry(f"e{i}", step="unknown")
                                 for i in range(200)])
        for lang in ("ja", "en"):
            for limit in (1, 2, 5, orina_notify.MAX_LIMIT):
                for kwargs in ({}, {"restore_record":
                                    _fresh_record("2026-09-01"),
                                    "revocation_inventory":
                                        inventory}):
                    key = (lang, limit, bool(kwargs))
                    payload = orina_notify.build_draft(
                        rows, now=NOW, lang=lang, limit=limit,
                        **kwargs)
                    self.assertEqual(payload["pending"], 5, key)
                    self._assert_task_ids_shown_once(
                        payload, expected, key)
                    for task_id in stale + ["reacted-00",
                                            "allowed-00"]:
                        self.assertNotIn(f"orina react {task_id} ok|fix|stop`",
                                         payload["draft"], key)
            # 所見50件と保守200件で文字数上限に当たっても、
            # 表示分だけが重複なく残り省略分は混ざらない。
            many = [_row(orina_patrol.ACTION,
                         "deny" if i % 2 else "boundary",
                         "R-ORINA-SECRET-PERMS", f"many-{i:02d}",
                         {"subject": f"host:{i}", "count": 1})
                    for i in range(50)]
            many_expected = (
                [f"many-{i:02d}" for i in range(50) if i % 2]
                + [f"many-{i:02d}" for i in range(50)
                   if not i % 2])
            payload = orina_notify.build_draft(
                many, now=NOW, lang=lang,
                limit=orina_notify.MAX_LIMIT,
                restore_record=_fresh_record("2026-09-01"),
                revocation_inventory=inventory)
            self.assertLess(payload["shown"], payload["pending"],
                            lang)
            self._assert_task_ids_shown_once(
                payload, many_expected, (lang, "maximum"))

    def _assert_payload_shape(self, payload, lang, key):
        # payload のキー集合と並びは形によらず固定。sent は
        # 0 や空文字でなく bool の False、lang は指定どおり。
        self.assertEqual(
            list(payload),
            ["draft", "draft_sha256", "pending", "shown",
             "boundary", "deny", "unknown",
             "sent", "lang", "playbook", "maintenance",
             "renotify", "incident_drill"], key)
        self.assertIs(type(payload["draft"]), str, key)
        self.assertEqual(payload["draft_sha256"],
                         orina_notify.draft_digest(payload["draft"]),
                         key)
        for field in ("pending", "shown", "boundary", "deny",
                      "unknown"):
            self.assertIs(type(payload[field]), int, (key, field))
        self.assertIs(payload["sent"], False, key)
        self.assertEqual(payload["lang"], lang, key)
        self.assertEqual(list(payload["playbook"]),
                         ["doc", "scenes"], key)
        self.assertEqual(
            list(payload["maintenance"]),
            ["backup", "revocation", "needs_attention"], key)
        self.assertIs(
            type(payload["maintenance"]["needs_attention"]),
            bool, key)
        self.assertEqual(
            list(payload["incident_drill"]),
            ["synthetic", "executed", "scenarios", "passed",
             "mean_coverage", "by_scene", "violations"], key)
        self.assertIs(payload["incident_drill"]["synthetic"],
                      True, key)
        self.assertIs(payload["incident_drill"]["executed"],
                      False, key)
        # JSON へ出して読み戻してもキー・sent・lang は増減
        # せず、sent は false のまま真にならない。
        encoded = json.dumps(payload, ensure_ascii=False)
        self.assertEqual(encoded.count('"sent": false'), 1, key)
        self.assertNotIn('"sent": true', encoded, key)
        decoded = json.loads(encoded)
        self.assertEqual(list(decoded), list(payload), key)
        self.assertIs(decoded["sent"], False, key)
        self.assertEqual(decoded["lang"], lang, key)

    def test_payload_keys_sent_lang_all_combinations(self):
        # 日英・上限・所見・保守の全組み合わせで payload の
        # キーは増減せず sent=false・lang は指定どおり。
        def mixed(rule_id, count):
            return [_row(orina_patrol.ACTION,
                         "deny" if i % 3 == 0 else "boundary",
                         rule_id, f"item-{i:02d}",
                         {"subject": f"host:{i}", "count": 1})
                    for i in range(count)]

        findings = {
            "none": [],
            "one": mixed("R-ORINA-SECRET-PERMS", 1),
            "no_guidance_many": mixed("R-ORINA-BACKUP-STALE", 20),
            "guidance_many": mixed("R-ORINA-SECRET-PERMS", 20),
        }
        maintenance = {
            "none": {},
            "ok": {"restore_record": _fresh_record(),
                   "revocation_inventory":
                       _inventory(_entry("e1"))},
            "revocation_unknown_step": {
                "revocation_inventory":
                    _inventory(_entry("e1", step="unknown"))},
            "backup_old": {"restore_record":
                           _fresh_record("2026-09-01")},
            "both_unreadable": {"restore_record": {},
                                "revocation_inventory": {}},
            "both": {"restore_record": _fresh_record("2026-09-01"),
                     "revocation_inventory":
                         _inventory(_entry("e1", step="unknown"))},
        }
        seen = set()
        for lang in ("ja", "en"):
            for limit in (1, 2, orina_notify.DEFAULT_LIMIT,
                          orina_notify.MAX_LIMIT):
                for fname, rows in findings.items():
                    for mname, kwargs in maintenance.items():
                        key = (lang, limit, fname, mname)
                        payload = orina_notify.build_draft(
                            rows, now=NOW, lang=lang, limit=limit,
                            **kwargs)
                        self._assert_payload_shape(
                            payload, lang, key)
                        needs = payload["maintenance"][
                            "needs_attention"]
                        if not payload["draft"]:
                            seen.add("no_draft")
                            self.assertEqual(
                                (payload["pending"], needs),
                                (0, False), key)
                        elif not payload["pending"]:
                            seen.add("maintenance_only")
                            self.assertTrue(needs, key)
                        elif not needs:
                            seen.add("findings_only")
                        else:
                            seen.add("both")
        # 下書きなし・保守のみ・所見のみ・両方の4形を実際に
        # 通している。
        self.assertEqual(seen, {"no_draft", "maintenance_only",
                                "findings_only", "both"})

    def test_payload_keys_sent_lang_default_cli_and_maximum(self):
        # 既定は ja、CLI --json でも同じキー集合で sent は
        # false のまま。最大入力でもキーは増えない。
        default = orina_notify.build_draft([], now=NOW)
        self._assert_payload_shape(default, "ja", "default")
        self.assertEqual(default["draft"], "")
        inventory = _inventory(*[_entry(f"e{i}", step="unknown")
                                 for i in range(200)])
        many = [_row(orina_patrol.ACTION,
                     "deny" if i % 2 else "boundary",
                     "R-ORINA-SECRET-PERMS", f"many-{i:02d}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(50)]
        for lang in ("ja", "en"):
            payload = orina_notify.build_draft(
                many, now=NOW, lang=lang,
                limit=orina_notify.MAX_LIMIT,
                restore_record=_fresh_record("2026-09-01"),
                revocation_inventory=inventory)
            self._assert_payload_shape(payload, lang,
                                       (lang, "maximum"))
            self.assertTrue(payload["draft"], lang)
            # 反応済みだけなら下書きなしの形へ戻り、キーと
            # sent・lang は変わらない。
            reacted = many[:1] + [_row(
                feedback.FEEDBACK_ACTION, "allow", "R-FEEDBACK",
                "many-00", result="ok")]
            quiet = orina_notify.build_draft(
                reacted, now=NOW, lang=lang)
            self._assert_payload_shape(quiet, lang,
                                       (lang, "reacted"))
            self.assertEqual(quiet["draft"], "", lang)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            for lang, extra in (("ja", []),
                                ("en", ["--lang", "en"])):
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--ledger", path, "notify-draft", "--json"]
                    + extra, out=out, err=err)
                self.assertEqual(code, 0, err.getvalue())
                # CLI は経路別 ready (delivery) を併記する分だけ
                # sent:false が1つ増える。どちらも送信していない
                self.assertEqual(
                    out.getvalue().count('"sent": false'), 2, lang)
                self.assertNotIn('"sent": true',
                                 out.getvalue(), lang)
                payload = json.loads(out.getvalue())
                delivery = payload.pop("delivery")
                # ready でなければ待つ形は null で併記される
                self.assertIsNone(
                    payload.pop("waiting_for_boundary"), lang)
                # 置き場つき react は下書きが無ければ空で併記される
                self.assertEqual(
                    payload.pop("local_react_commands"), [], lang)
                self.assertIs(delivery["sent"], False, lang)
                self.assertEqual(list(delivery["channels"]),
                                 ["discord", "line"], lang)
                self._assert_payload_shape(payload, lang,
                                           (lang, "cli"))
                self.assertEqual(payload["draft"], "", lang)
            self.assertFalse(os.path.exists(path))

    def _assert_scene_shape(self, payload, lang, key):
        # scenes の各要素は由来によらず同じキー集合・並びで、
        # source は findings / maintenance のどちらか、
        # findings は bool でない正の int。
        doc = (orina_notify.PLAYBOOK_DOC_EN if lang == "en"
               else orina_notify.PLAYBOOK_DOC)
        other = (orina_notify.PLAYBOOK_DOC if lang == "en"
                 else orina_notify.PLAYBOOK_DOC_EN)
        titles = (orina_notify.PLAYBOOK_SCENES_EN if lang == "en"
                  else orina_notify.PLAYBOOK_SCENES)
        playbook = payload["playbook"]
        self.assertEqual(list(playbook), ["doc", "scenes"], key)
        self.assertEqual(playbook["doc"], doc, key)
        self.assertIs(type(playbook["scenes"]), list, key)
        seen = []
        for scene in playbook["scenes"]:
            self.assertEqual(
                list(scene),
                ["scene", "title", "findings", "rules",
                 "source", "doc"], key)
            self.assertIn(scene["scene"], titles, key)
            self.assertEqual(scene["title"],
                             titles[scene["scene"]], key)
            self.assertIs(type(scene["findings"]), int, key)
            self.assertGreater(scene["findings"], 0, key)
            self.assertIs(type(scene["rules"]), list, key)
            self.assertTrue(scene["rules"], key)
            self.assertTrue(all(type(rule) is str and rule
                                for rule in scene["rules"]), key)
            self.assertEqual(scene["rules"],
                             sorted(set(scene["rules"])), key)
            # 場面5だけが保守由来で、他はすべて所見由来。
            self.assertEqual(
                scene["source"],
                "maintenance"
                if scene["scene"]
                == "revocation_procedure_unknown"
                else "findings", key)
            self.assertEqual(scene["doc"], doc, key)
            seen.append(scene["scene"])
        # 並びは場面表の順で、同じ場面は繰り返さない。
        self.assertEqual(
            seen, [name for name in titles if name in seen], key)
        self.assertEqual(len(seen), len(set(seen)), key)
        # JSON 化して読み戻してもキー・型・由来は増減しない。
        decoded = json.loads(json.dumps(payload,
                                        ensure_ascii=False))
        self.assertEqual(
            [(list(s), s["scene"], type(s["findings"]).__name__,
              s["source"], s["doc"])
             for s in decoded["playbook"]["scenes"]],
            [(list(s), s["scene"], "int", s["source"], s["doc"])
             for s in playbook["scenes"]], key)
        self.assertNotIn(other, json.dumps(payload), key)
        return [(s["scene"], s["findings"], tuple(s["rules"]),
                 s["source"]) for s in playbook["scenes"]]

    def test_playbook_scene_shape_by_form_and_language(self):
        # 事故のみ・場面5のみ・両方・案内なしで scenes 要素の
        # キー集合と source・findings の型が増減しない。
        incident = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-LEDGER-BROKEN", "p1",
                 {"subject": "ledger:a", "count": 1}),
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-SECRET-PERMS", "p2",
                 {"subject": "secret:a", "count": 1}),
            _row(orina_patrol.ACTION, "deny",
                 "R-ORINA-SECRET-PERMS", "p3",
                 {"subject": "secret:b", "count": 1}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-TAILNET-NEW", "p4",
                 {"subject": "host:a", "count": 1}),
        ]
        no_guidance = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-BACKUP-STALE", "p5",
                 {"subject": "backup:a", "count": 1}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-PUBLIC-PORT", "p6",
                 {"subject": "port:a", "count": 1}),
        ]
        inventory = _inventory(
            _entry("e1", step="unknown"),
            _entry("e2", step="unknown"),
            _entry("e3"))
        forms = {
            "incident_only": (incident, {}),
            "scene5_only": ([], {"revocation_inventory":
                                 inventory}),
            "both": (incident, {"revocation_inventory":
                                inventory}),
            "no_guidance": (no_guidance, {}),
            "empty": ([], {}),
            # 保守が要対応でも手順不明でなければ場面5は出ない。
            "maintenance_no_scene5": (
                no_guidance,
                {"restore_record": _fresh_record("2026-09-01"),
                 "revocation_inventory": _inventory(_entry("e1"))}),
            "unreadable_inventory": (
                incident, {"revocation_inventory": {}}),
        }
        expected = {
            "incident_only": [
                ("common_initial", 1,
                 ("R-ORINA-LEDGER-BROKEN",), "findings"),
                ("key_leak", 2,
                 ("R-ORINA-SECRET-PERMS",), "findings"),
                ("account_compromise", 1,
                 ("R-ORINA-TAILNET-NEW",), "findings")],
            "scene5_only": [
                ("revocation_procedure_unknown", 2,
                 ("maintenance:revocation-unknown-step",),
                 "maintenance")],
            "no_guidance": [],
            "empty": [],
            "maintenance_no_scene5": [],
        }
        expected["both"] = (expected["incident_only"]
                            + expected["scene5_only"])
        expected["unreadable_inventory"] = \
            expected["incident_only"]
        normalized = {}
        for lang in ("ja", "en"):
            for name, (rows, kwargs) in forms.items():
                for limit in (1, orina_notify.DEFAULT_LIMIT,
                              orina_notify.MAX_LIMIT):
                    key = (lang, name, limit)
                    payload = orina_notify.build_draft(
                        rows, now=NOW, lang=lang, limit=limit,
                        **kwargs)
                    got = self._assert_scene_shape(payload, lang,
                                                   key)
                    self.assertEqual(got, expected[name], key)
                    normalized.setdefault(name, {})[lang] = got
        # 日英で違うのは title と doc だけで、場面・件数・
        # ルール・由来は一致する。
        for name, by_lang in normalized.items():
            self.assertEqual(by_lang["ja"], by_lang["en"], name)

    def test_playbook_scene_shape_maximum_and_bad_counts(self):
        # 最大入力でも要素の形は増えず、件数は集約後の所見数と
        # 手順不明の実数だけを数える。読めない・0・bool・
        # 文字列の手順不明件数では場面5を作らない。
        inventory = _inventory(*[_entry(f"e{i}", step="unknown")
                                 for i in range(200)])
        many = [_row(orina_patrol.ACTION,
                     "deny" if i % 2 else "boundary",
                     "R-ORINA-SECRET-PERMS", f"many-{i:02d}",
                     {"subject": f"host:{i}", "count": 1})
                for i in range(50)]
        # 同じ所見の繰り返しは集約され、findings を水増ししない。
        repeated = many[:1] * 60
        for lang in ("ja", "en"):
            payload = orina_notify.build_draft(
                many, now=NOW, lang=lang,
                limit=orina_notify.MAX_LIMIT,
                revocation_inventory=inventory)
            self.assertEqual(
                self._assert_scene_shape(payload, lang,
                                         (lang, "maximum")),
                [("key_leak", 50, ("R-ORINA-SECRET-PERMS",),
                  "findings"),
                 ("revocation_procedure_unknown", 200,
                  ("maintenance:revocation-unknown-step",),
                  "maintenance")], lang)
            payload = orina_notify.build_draft(
                repeated, now=NOW, lang=lang)
            self.assertEqual(
                self._assert_scene_shape(payload, lang,
                                         (lang, "repeated")),
                [("key_leak", 1, ("R-ORINA-SECRET-PERMS",),
                  "findings")], lang)
            for bad in (0, -1, None, True, "2", 2.0):
                summary = orina_notify.playbook_summary(
                    [], lang,
                    {"revocation":
                     {"unknown_revoke_step": bad}})
                self.assertEqual(summary["scenes"], [],
                                 (lang, bad))
            for good in (1, 200):
                summary = orina_notify.playbook_summary(
                    [], lang,
                    {"revocation":
                     {"unknown_revoke_step": good}})
                self.assertEqual(len(summary["scenes"]), 1,
                                 (lang, good))
                scene = summary["scenes"][0]
                self.assertEqual(
                    list(scene),
                    ["scene", "title", "findings", "rules",
                     "source", "doc"], (lang, good))
                self.assertIs(type(scene["findings"]), int,
                              (lang, good))
                self.assertEqual(scene["findings"], good,
                                 (lang, good))
                self.assertEqual(scene["source"], "maintenance",
                                 (lang, good))



class OrinaNotifyDeliveryTest(unittest.TestCase):
    """Discord webhook 実配達。合成 opener だけで測り実送信しない。"""

    URL = ("https://discord.com/api/webhooks/123456789012345678/"
           "synthetic-token_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

    def _response(self, status, body=b"{}"):
        import urllib.response
        return urllib.response.addinfourl(
            io.BytesIO(body), {}, self.URL, status)

    def _http_error(self, status, body=b"{}"):
        import urllib.error
        return urllib.error.HTTPError(
            self.URL, status, "synthetic", {}, io.BytesIO(body))

    def test_send_success_payload_and_no_secret_leak(self):
        seen = []

        def opener(request, timeout):
            seen.append((request.full_url, request.data,
                         request.headers.get("Content-type"), timeout))
            return self._response(200, b'{"id": "1"}')

        result = orina_notify.send_discord_webhook(
            "Orina: test @everyone", self.URL, opener=opener,
            sleeper=lambda _: self.fail("no retry expected"))
        self.assertEqual(result, {"sent": True, "status": 200,
                                  "attempts": 1, "chars": 21})
        url, data, ctype, timeout = seen[0]
        self.assertEqual(url, self.URL + "?wait=true")
        self.assertEqual(ctype, "application/json")
        self.assertEqual(timeout, orina_notify.WEBHOOK_TIMEOUT_SECONDS)
        payload = json.loads(data.decode("utf-8"))
        self.assertEqual(payload, {
            "content": "Orina: test @everyone",
            "allowed_mentions": {"parse": []}})
        self.assertNotIn("synthetic-token", json.dumps(result))

    def test_webhook_url_validation_rejects_non_discord(self):
        bad = [
            "", None, 123,
            "http://discord.com/api/webhooks/123456789012345678/"
            "synthetic-token_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            "https://evil.example/api/webhooks/123456789012345678/"
            "synthetic-token_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            "https://discord.com.evil.example/api/webhooks/"
            "123456789012345678/"
            "synthetic-token_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            self.URL + "?x=1", self.URL + "#frag",
            "https://discord.com/api/webhooks/123/short",
            "https://user:pass@discord.com/api/webhooks/"
            "123456789012345678/"
            "synthetic-token_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        ]
        for url in bad:
            with self.assertRaises(
                    orina_notify.NotifyDeliveryError) as caught:
                orina_notify.validate_webhook_url(url)
            self.assertNotIn("synthetic-token", str(caught.exception))
        self.assertEqual(
            orina_notify.validate_webhook_url(self.URL), self.URL)

    def test_retry_429_and_5xx_but_not_other_4xx(self):
        waits = []
        outcomes = [self._http_error(
                        429, b'{"retry_after": 0.5}'),
                    self._http_error(503), self._response(204)]

        def opener(request, timeout):
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        result = orina_notify.send_discord_webhook(
            "x", self.URL, opener=opener, sleeper=waits.append)
        self.assertEqual((result["status"], result["attempts"]),
                         (204, 3))
        self.assertEqual(waits, [0.5, 2.0])

        calls = []

        def unauthorized(request, timeout):
            calls.append(1)
            raise self._http_error(401, b'{"message": "secret-body"}')

        with self.assertRaises(
                orina_notify.NotifyDeliveryError) as caught:
            orina_notify.send_discord_webhook(
                "x", self.URL, opener=unauthorized,
                sleeper=lambda _: self.fail("no retry expected"))
        self.assertEqual(len(calls), 1)
        self.assertIn("HTTP 401", str(caught.exception))
        self.assertNotIn("secret-body", str(caught.exception))
        self.assertNotIn("synthetic-token", str(caught.exception))

    def test_network_failure_retries_then_raises_type_only(self):
        import urllib.error
        waits = []

        def opener(request, timeout):
            raise urllib.error.URLError("synthetic-token leaked?")

        with self.assertRaises(
                orina_notify.NotifyDeliveryError) as caught:
            orina_notify.send_discord_webhook(
                "x", self.URL, opener=opener, sleeper=waits.append)
        self.assertEqual(waits, [1.0, 2.0])
        self.assertIn("URLError", str(caught.exception))
        self.assertNotIn("synthetic-token", str(caught.exception))

    def test_delivery_failure_classification_and_retryable(self):
        # 即止め系: 認証・送信先不明・不正要求・リダイレクトは
        # 直すまで再試行しない
        cases = [(401, "auth"), (403, "auth"),
                 (404, "destination_unknown"),
                 (410, "destination_unknown"),
                 (400, "invalid_request"),
                 (302, "unexpected_response")]
        for status, kind in cases:
            calls = []

            def opener(request, timeout, status=status):
                calls.append(1)
                raise self._http_error(
                    status, b'{"message": "secret-body"}')

            with self.assertRaises(
                    orina_notify.NotifyDeliveryError) as caught:
                orina_notify.send_discord_webhook(
                    "x", self.URL, opener=opener,
                    sleeper=lambda _: self.fail("no retry expected"))
            exc = caught.exception
            self.assertEqual(
                (exc.kind, exc.retryable, exc.status, exc.attempts),
                (kind, False, status, 1))
            self.assertEqual(len(calls), 1)
            self.assertIn(f"分類: {kind}", str(exc))
            self.assertIn("直すまで再試行しない", str(exc))
            self.assertIn(exc.next_step, str(exc))
            self.assertNotIn("secret-body", str(exc))
            self.assertNotIn("synthetic-token", str(exc))

        # 再試行系が上限まで失敗: レート制限 (待ち時間つき)・
        # サーバー側・通信失敗は時間を置いて再試行してよい
        def rate_limited(request, timeout):
            raise self._http_error(429, b'{"retry_after": 12}')

        with self.assertRaises(
                orina_notify.NotifyDeliveryError) as caught:
            orina_notify.send_discord_webhook(
                "x", self.URL, opener=rate_limited,
                sleeper=lambda _: None)
        exc = caught.exception
        self.assertEqual((exc.kind, exc.retryable, exc.status,
                          exc.attempts, exc.retry_after_seconds),
                         ("rate_limited", True, 429, 3, 12.0))
        self.assertIn("待ち時間の目安 12秒", str(exc))

        def server_error(request, timeout):
            raise self._http_error(503)

        with self.assertRaises(
                orina_notify.NotifyDeliveryError) as caught:
            orina_notify.send_discord_webhook(
                "x", self.URL, opener=server_error,
                sleeper=lambda _: None)
        self.assertEqual(
            (caught.exception.kind, caught.exception.retryable,
             caught.exception.attempts),
            ("server_error", True, 3))

        import urllib.error

        def network(request, timeout):
            raise urllib.error.URLError("synthetic-token leaked?")

        with self.assertRaises(
                orina_notify.NotifyDeliveryError) as caught:
            orina_notify.send_discord_webhook(
                "x", self.URL, opener=network,
                sleeper=lambda _: None)
        exc = caught.exception
        self.assertEqual((exc.kind, exc.retryable, exc.status),
                         ("network", True, None))
        self.assertIn("届いた可能性", exc.next_step)
        self.assertNotIn("synthetic-token", str(exc))

    def test_configuration_and_invalid_draft_classification(self):
        for validate, value in (
                (orina_notify.validate_webhook_url, ""),
                (orina_notify.validate_line_token, "short"),
                (orina_notify.validate_line_to, "U123")):
            with self.assertRaises(
                    orina_notify.NotifyDeliveryError) as caught:
                validate(value)
            self.assertEqual(
                (caught.exception.kind, caught.exception.retryable),
                ("configuration", False))
            self.assertIn("notify-check",
                          caught.exception.next_step)
        with self.assertRaises(
                orina_notify.NotifyDeliveryError) as caught:
            orina_notify.send_discord_webhook(
                "", self.URL,
                opener=lambda *a, **k: self.fail("must not send"))
        self.assertEqual(
            (caught.exception.kind, caught.exception.retryable),
            ("invalid_draft", False))

    def test_cli_notify_send_failure_records_classification(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=decision, input_text="canonical",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0})
            config_path = os.path.join(tmp, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({"discord_webhook_url": self.URL}, f)
            payload = orina_notify.draft_from_ledger(ledger_path)
            original = orina_notify.send_discord_webhook

            def failing(draft, url):
                raise orina_notify.NotifyDeliveryError(
                    "Discord webhook 送信失敗 (HTTP 401)",
                    kind="auth", status=401, attempts=1)

            orina_notify.send_discord_webhook = failing
            try:
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path, "--ledger", ledger_path,
                     "notify-send", "--confirm-send",
                     "--draft-sha256", payload["draft_sha256"]],
                    out=out, err=err)
            finally:
                orina_notify.send_discord_webhook = original
            self.assertEqual(code, 1)
            self.assertIn("分類: auth", err.getvalue())
            self.assertIn("再発行", err.getvalue())
            self.assertNotIn("synthetic-token", err.getvalue())
            with open(ledger_path, encoding="utf-8") as f:
                rows = [json.loads(line) for line in f]
            failed = [r for r in rows if r["result"] == "failed"]
            self.assertEqual(len(failed), 1)
            # 実作用配線後は gate の承認対応付けが detail を占め、
            # 失敗分類は台帳でなく stderr へ出す (上で確認済み)
            self.assertNotIn("failure_kind", failed[0]["detail"])
            self.assertTrue(failed[0]["detail"]["approval_id"])
            self.assertTrue(
                failed[0]["detail"]["approval_execution"])
            self.assertEqual(
                failed[0]["detail"]["draft_sha256"],
                payload["draft_sha256"])
            cards_path = os.path.join(tmp, "approval_cards.json")
            with open(cards_path, encoding="utf-8") as f:
                cards = json.load(f)
            self.assertEqual([c["status"] for c in cards],
                             ["consumed"])
            self.assertEqual(cards[0]["id"],
                             failed[0]["detail"]["approval_id"])
            self.assertNotIn("synthetic-token",
                             json.dumps(failed[0]))

    def test_cli_notify_send_handler_failure_reconcile_failed(self):
        # 実作用配線53: 送信handler失敗でカード消費済み・台帳
        # intent+failed・reconcile分類 failed が一致し、新カード
        # 承認なしの再送では handler が増えない
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=decision, input_text="canonical",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0})
            config_path = os.path.join(tmp, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({"discord_webhook_url": self.URL}, f)
            payload = orina_notify.draft_from_ledger(ledger_path)
            cards_path = os.path.join(tmp, "approval_cards.json")
            calls = []
            original = orina_notify.send_discord_webhook

            def failing(draft, url):
                calls.append(draft)
                raise orina_notify.NotifyDeliveryError(
                    "Discord webhook 送信失敗 (HTTP 503) "
                    "secret-handler-boom",
                    kind="server_error", status=503, attempts=1)

            def send(*extra):
                out, err = io.StringIO(), io.StringIO()
                return orina_cli.main(
                    ["--config", config_path, "--ledger", ledger_path,
                     "notify-send", *extra], out=out, err=err)

            orina_notify.send_discord_webhook = failing
            try:
                self.assertEqual(send(
                    "--confirm-send", "--draft-sha256",
                    payload["draft_sha256"]), 1)
                self.assertEqual(len(calls), 1)
                with open(cards_path, encoding="utf-8") as f:
                    cards = json.load(f)
                self.assertEqual([c["status"] for c in cards],
                                 ["consumed"])
                self.assertNotEqual(cards[0].get("effect_state"),
                                    "effect_uncertain")
                rows = ledger.read_all(ledger_path)
                sends = [r for r in rows
                         if r["action"] == "external_send"]
                self.assertEqual([r["result"] for r in sends],
                                 ["intent", "failed"])
                self.assertTrue(all(
                    r["detail"]["approval_id"] == cards[0]["id"]
                    for r in sends))
                with open(ledger_path, encoding="utf-8") as f:
                    self.assertNotIn("secret-handler-boom", f.read())

                def reconcile_row():
                    store = approval_cards.ApprovalCards(cards_path)
                    return {r["card_id"]: r for r in
                            store.reconcile_consumed(
                                ledger_path)}[cards[0]["id"]]

                row = reconcile_row()
                self.assertEqual(row["state"], "failed")
                self.assertEqual(row["results"],
                                 ["intent", "failed"])
                self.assertFalse(row["needs_attention"])
                self.assertFalse(row["safe_to_retry"])
                # 新カード承認なし (確認なし・digest不一致) では
                # 再送できず handler・カードは増えない
                self.assertEqual(send(
                    "--draft-sha256", payload["draft_sha256"]), 0)
                self.assertEqual(send(
                    "--confirm-send", "--draft-sha256",
                    "0" * 64), 2)
                self.assertEqual(len(calls), 1)
                with open(cards_path, encoding="utf-8") as f:
                    self.assertEqual(len(json.load(f)), 1)
                row = reconcile_row()
                self.assertEqual(row["state"], "failed")
                self.assertEqual(row["results"],
                                 ["intent", "failed"])
                self.assertFalse(row["needs_attention"])
                self.assertFalse(row["safe_to_retry"])
                self.assertTrue(ledger.verify(ledger_path)["ok"])
            finally:
                orina_notify.send_discord_webhook = original

    def test_cli_notify_send_card_single_use_and_retry_new_card(self):
        # 実作用配線: digest 不一致ではカードを作らず送らない。
        # 失敗で消費済みになったカードは再送で再利用されず、
        # 新しいカードが作られて承認・消費される
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=decision, input_text="canonical",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0})
            config_path = os.path.join(tmp, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({"discord_webhook_url": self.URL}, f)
            payload = orina_notify.draft_from_ledger(ledger_path)
            cards_path = os.path.join(tmp, "approval_cards.json")
            calls = []
            original = orina_notify.send_discord_webhook

            def flaky(draft, url):
                calls.append(draft)
                if len(calls) == 1:
                    raise orina_notify.NotifyDeliveryError(
                        "Discord webhook 送信失敗 (HTTP 503)",
                        kind="server_error", status=503, attempts=1)
                return {"sent": True, "status": 200, "attempts": 1,
                        "chars": len(draft)}

            orina_notify.send_discord_webhook = flaky
            try:
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path, "--ledger", ledger_path,
                     "notify-send", "--confirm-send",
                     "--draft-sha256", "0" * 64], out=out, err=err)
                self.assertEqual(code, 2)
                self.assertEqual(calls, [])
                self.assertFalse(os.path.exists(cards_path))
                for expected in (1, 0):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path, "notify-send",
                         "--confirm-send", "--draft-sha256",
                         payload["draft_sha256"]], out=out, err=err)
                    self.assertEqual(code, expected)
            finally:
                orina_notify.send_discord_webhook = original
            self.assertEqual(len(calls), 2)
            with open(cards_path, encoding="utf-8") as f:
                cards = json.load(f)
            self.assertEqual([c["status"] for c in cards],
                             ["consumed", "consumed"])
            self.assertNotEqual(cards[0]["id"], cards[1]["id"])
            rows = ledger.read_all(ledger_path)
            sends = [r for r in rows
                     if r["action"] == "external_send"]
            self.assertEqual([r["result"] for r in sends],
                             ["intent", "failed", "intent", "done"])
            self.assertEqual(
                {r["detail"]["approval_id"] for r in sends},
                {c["id"] for c in cards})

    def test_cli_notify_send_retry_binding_after_failure(self):
        # 実作用配線42: 失敗で消費済みのカードは再送に使えず、
        # 再送は --confirm-send と現在の draft_sha256 による
        # 新カード発行が要る。本文が変われば旧 draft_sha256 では
        # 送れず、台帳 detail の draft_sha256 / approval_digest と
        # カードの evidence / effect_digest が食い違わない
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            detail = {"attempts": 1, "successes": 0,
                      "failures": 1, "invalid_users": 0}
            ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=decision, input_text="canonical",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION, detail=detail)
            config_path = os.path.join(tmp, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({"discord_webhook_url": self.URL}, f)
            cards_path = os.path.join(tmp, "approval_cards.json")
            calls = []
            original = orina_notify.send_discord_webhook

            def flaky(draft, url):
                calls.append(draft)
                if len(calls) == 1:
                    raise orina_notify.NotifyDeliveryError(
                        "Discord webhook 送信失敗 (HTTP 503)",
                        kind="server_error", status=503, attempts=1)
                return {"sent": True, "status": 200, "attempts": 1,
                        "chars": len(draft)}

            def send(*extra):
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path, "--ledger", ledger_path,
                     "notify-send", *extra], out=out, err=err)
                return code

            def load_cards():
                with open(cards_path, encoding="utf-8") as f:
                    return json.load(f)

            orina_notify.send_discord_webhook = flaky
            try:
                payload = orina_notify.draft_from_ledger(ledger_path)
                self.assertEqual(send(
                    "--confirm-send", "--draft-sha256",
                    payload["draft_sha256"]), 1)
                cards = load_cards()
                self.assertEqual([c["status"] for c in cards],
                                 ["consumed"])
                self.assertEqual(cards[0]["evidence"],
                                 [payload["draft_sha256"]])
                op = gate.Operation(
                    action="external_send",
                    scope=orina_notify.webhook_fingerprint(self.URL),
                    target="discord-webhook",
                    payload_text=payload["draft"])
                self.assertEqual(cards[0]["effect_digest"],
                                 op.effect_digest())
                rows = ledger.read_all(ledger_path)
                failed = [r for r in rows
                          if r["result"] == "failed"][0]
                self.assertEqual(
                    failed["detail"]["draft_sha256"],
                    payload["draft_sha256"])
                self.assertEqual(
                    failed["detail"]["approval_digest"],
                    cards[0]["effect_digest"])
                self.assertEqual(failed["detail"]["approval_id"],
                                 cards[0]["id"])
                # 新カード発行なし (確認なし) では再送できない
                self.assertEqual(send(
                    "--draft-sha256", payload["draft_sha256"]), 0)
                self.assertEqual(len(calls), 1)
                self.assertEqual(len(load_cards()), 1)
                # 消費済みカードを直接渡しても handler は動かない
                direct_calls = []
                with self.assertRaises(gate.GateBlocked):
                    gate.execute_with_approved(
                        op,
                        gate.EffectExecutor(
                            name="orina-notify",
                            action="external_send",
                            handler=lambda o: direct_calls.append(o)),
                        approval_cards=approval_cards.ApprovalCards(
                            cards_path),
                        card_id=cards[0]["id"],
                        consumer="orina-notify", tier="light",
                        source="orina:notify", actor="orina",
                        ledger_path=os.path.join(tmp, "direct.jsonl"))
                self.assertEqual(direct_calls, [])
                # 本文が変わったら旧 draft_sha256 では送れない
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="fedcba9876543210", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail=detail)
                payload2 = orina_notify.draft_from_ledger(ledger_path)
                self.assertNotEqual(payload2["draft_sha256"],
                                    payload["draft_sha256"])
                self.assertEqual(send(
                    "--confirm-send", "--draft-sha256",
                    payload["draft_sha256"]), 2)
                self.assertEqual(len(calls), 1)
                self.assertEqual(len(load_cards()), 1)
                # 現在の本文で再承認したときだけ新カードで送れる
                self.assertEqual(send(
                    "--confirm-send", "--draft-sha256",
                    payload2["draft_sha256"]), 0)
            finally:
                orina_notify.send_discord_webhook = original
            self.assertEqual(calls[1], payload2["draft"])
            cards = load_cards()
            self.assertEqual([c["status"] for c in cards],
                             ["consumed", "consumed"])
            self.assertNotEqual(cards[0]["id"], cards[1]["id"])
            self.assertEqual(cards[1]["evidence"],
                             [payload2["draft_sha256"]])
            op2 = gate.Operation(
                action="external_send",
                scope=orina_notify.webhook_fingerprint(self.URL),
                target="discord-webhook",
                payload_text=payload2["draft"])
            self.assertEqual(cards[1]["effect_digest"],
                             op2.effect_digest())
            rows = ledger.read_all(ledger_path)
            done = [r for r in rows if r["result"] == "done"][0]
            self.assertEqual(done["detail"]["draft_sha256"],
                             payload2["draft_sha256"])
            self.assertEqual(done["detail"]["approval_digest"],
                             cards[1]["effect_digest"])
            self.assertEqual(done["detail"]["approval_id"],
                             cards[1]["id"])

    def test_cli_notify_send_after_rejected_or_expired_card(self):
        # 実作用配線76: 同じ下書き・送信先の却下/期限切れカードが
        # ある状態で notify-send を再実行しても旧カードでは送れず、
        # 新規カードが1件だけ作られて確認つき再送が1回だけ通る
        for mode in ("rejected", "expired"):
            with self.subTest(mode=mode), \
                    tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                payload = orina_notify.draft_from_ledger(ledger_path)
                cards_path = os.path.join(
                    tmp, "approval_cards.json")
                op = gate.Operation(
                    action="external_send",
                    scope=orina_notify.webhook_fingerprint(self.URL),
                    target="discord-webhook",
                    payload_text=payload["draft"])
                store = approval_cards.ApprovalCards(cards_path)
                old = store.request(
                    op, summary="Discordへ通知を送る",
                    reason="discord webhook notification approved "
                           "by draft digest",
                    requested_by="orina",
                    evidence=[payload["draft_sha256"]],
                    ttl_seconds=3600)
                if mode == "rejected":
                    store.reject(old.id, approver="owner",
                                 reason="送らない")
                else:
                    with open(cards_path, encoding="utf-8") as f:
                        rows = json.load(f)
                    rows[0]["expires_at"] = \
                        "2020-01-01T00:00:00+09:00"
                    with open(cards_path, "w",
                              encoding="utf-8") as f:
                        json.dump(rows, f)
                # 旧カードを直接渡しても handler は動かない
                direct_calls = []
                with self.assertRaises(gate.GateBlocked):
                    gate.execute_with_approved(
                        op,
                        gate.EffectExecutor(
                            name="orina-notify",
                            action="external_send",
                            handler=lambda o:
                                direct_calls.append(o)),
                        approval_cards=approval_cards.ApprovalCards(
                            cards_path),
                        card_id=old.id, consumer="orina-notify",
                        tier="light", source="orina:notify",
                        actor="orina",
                        ledger_path=os.path.join(
                            tmp, "direct.jsonl"))
                self.assertEqual(direct_calls, [])
                calls = []
                original = orina_notify.send_discord_webhook

                def sender(draft, url):
                    calls.append(draft)
                    return {"sent": True, "status": 200,
                            "attempts": 1, "chars": len(draft)}

                def send(*extra):
                    out, err = io.StringIO(), io.StringIO()
                    return orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path,
                         "notify-send", *extra], out=out, err=err)

                orina_notify.send_discord_webhook = sender
                try:
                    # 確認なしでは新カードも送信も作らない
                    self.assertEqual(send(
                        "--draft-sha256",
                        payload["draft_sha256"]), 0)
                    self.assertEqual(calls, [])
                    with open(cards_path, encoding="utf-8") as f:
                        self.assertEqual(len(json.load(f)), 1)
                    # 確認つき再送は新規カード1件で1回だけ通る
                    self.assertEqual(send(
                        "--confirm-send", "--draft-sha256",
                        payload["draft_sha256"]), 0)
                    self.assertEqual(calls, [payload["draft"]])
                    # 同じ確認の繰り返しでは増えない
                    # (再通知間隔でも止まる)
                    self.assertEqual(send(
                        "--confirm-send", "--draft-sha256",
                        payload["draft_sha256"]), 2)
                    self.assertEqual(len(calls), 1)
                finally:
                    orina_notify.send_discord_webhook = original
                with open(cards_path, encoding="utf-8") as f:
                    cards = json.load(f)
                self.assertEqual(len(cards), 2)
                self.assertEqual(cards[0]["id"], old.id)
                self.assertEqual(cards[0]["status"], mode)
                self.assertNotEqual(cards[1]["id"], old.id)
                self.assertEqual(cards[1]["status"], "consumed")
                self.assertEqual(cards[1]["effect_digest"],
                                 cards[0]["effect_digest"])
                self.assertEqual(cards[1]["evidence"],
                                 [payload["draft_sha256"]])
                rows = ledger.read_all(ledger_path)
                sends = [r for r in rows
                         if r["action"] == "external_send"]
                self.assertEqual([r["result"] for r in sends],
                                 ["intent", "done"])
                self.assertEqual(
                    {r["detail"]["approval_id"] for r in sends},
                    {cards[1]["id"]})

    def test_cli_notify_send_after_consumed_card(self):
        # 実作用配線80: 同じ下書き・送信先の消費済みカードが
        # ある状態で notify-send を再実行しても旧カードでは
        # 送れず、新規カードが1件だけ作られて確認つき再送
        # (間隔内は --force-renotify 明示) が1回だけ通る
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=decision, input_text="canonical",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0})
            config_path = os.path.join(tmp, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({"discord_webhook_url": self.URL}, f)
            cards_path = os.path.join(tmp, "approval_cards.json")
            calls = []
            original = orina_notify.send_discord_webhook

            def sender(draft, url):
                calls.append(draft)
                return {"sent": True, "status": 200,
                        "attempts": 1, "chars": len(draft)}

            def send(*extra):
                payload = orina_notify.draft_from_ledger(
                    ledger_path)
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path,
                     "--ledger", ledger_path, "notify-send",
                     "--draft-sha256", payload["draft_sha256"],
                     *extra], out=out, err=err)
                return code, payload

            def load_cards():
                with open(cards_path, encoding="utf-8") as f:
                    return json.load(f)

            orina_notify.send_discord_webhook = sender
            try:
                code, payload = send("--confirm-send")
                self.assertEqual((code, len(calls)), (0, 1))
                cards = load_cards()
                self.assertEqual([c["status"] for c in cards],
                                 ["consumed"])
                old_id = cards[0]["id"]
                # 旧consumedカードを直接渡しても handler 0
                op = gate.Operation(
                    action="external_send",
                    scope=orina_notify.webhook_fingerprint(
                        self.URL),
                    target="discord-webhook",
                    payload_text=payload["draft"])
                direct_calls = []
                with self.assertRaises(gate.GateBlocked):
                    gate.execute_with_approved(
                        op,
                        gate.EffectExecutor(
                            name="orina-notify",
                            action="external_send",
                            handler=lambda o:
                                direct_calls.append(o)),
                        approval_cards=approval_cards
                        .ApprovalCards(cards_path),
                        card_id=old_id, consumer="orina-notify",
                        tier="light", source="orina:notify",
                        actor="orina",
                        ledger_path=os.path.join(
                            tmp, "direct.jsonl"))
                self.assertEqual(direct_calls, [])
                # 確認なし・間隔内の確認つきでは新カードも
                # 送信も増えない
                self.assertEqual(send()[0], 0)
                self.assertEqual(send("--confirm-send")[0], 2)
                self.assertEqual(len(calls), 1)
                self.assertEqual(len(load_cards()), 1)
                # 明示の force つき確認で新規カード1件・1回だけ
                code, payload2 = send("--confirm-send",
                                      "--force-renotify")
                self.assertEqual((code, len(calls)), (0, 2))
                # 同じ確認の繰り返し (force なし) では増えない
                self.assertEqual(send("--confirm-send")[0], 2)
                self.assertEqual(len(calls), 2)
            finally:
                orina_notify.send_discord_webhook = original
            cards = load_cards()
            self.assertEqual(len(cards), 2)
            self.assertEqual(cards[0]["id"], old_id)
            self.assertEqual(
                [c["status"] for c in cards],
                ["consumed", "consumed"])
            self.assertNotEqual(cards[1]["id"], old_id)
            # 再送時の本文 (再通知回数入り) へ束縛され直す
            self.assertNotEqual(payload2["draft_sha256"],
                                payload["draft_sha256"])
            op2 = gate.Operation(
                action="external_send",
                scope=orina_notify.webhook_fingerprint(self.URL),
                target="discord-webhook",
                payload_text=payload2["draft"])
            self.assertEqual(cards[1]["effect_digest"],
                             op2.effect_digest())
            self.assertEqual(cards[1]["evidence"],
                             [payload2["draft_sha256"]])
            rows = ledger.read_all(ledger_path)
            sends = [r for r in rows
                     if r["action"] == "external_send"]
            self.assertEqual([r["result"] for r in sends],
                             ["intent", "done"] * 2)
            self.assertEqual(
                [r["detail"]["approval_id"] for r in sends],
                [old_id, old_id, cards[1]["id"],
                 cards[1]["id"]])

    def test_cli_notify_send_renotify_gate_before_card(self):
        # 実作用配線45: renotify 間隔内・上限到達では、承認
        # カードの発行・既存承認済みカードの消費より前に止まり、
        # 新カード0・送信0・台帳への intent 追加0になる。
        # --force-renotify は間隔だけを越え、上限は越えない
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=decision, input_text="canonical",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0})
            config_path = os.path.join(tmp, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({"discord_webhook_url": self.URL}, f)
            cards_path = os.path.join(tmp, "approval_cards.json")
            calls = []
            original = orina_notify.send_discord_webhook
            orina_notify.send_discord_webhook = (
                lambda draft, url: calls.append(draft) or
                {"sent": True, "status": 200, "attempts": 1,
                 "chars": len(draft)})

            def send(*extra):
                payload = orina_notify.draft_from_ledger(ledger_path)
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path, "--ledger", ledger_path,
                     "notify-send", "--confirm-send",
                     "--draft-sha256", payload["draft_sha256"],
                     *extra], out=out, err=err)
                return code, payload, err.getvalue()

            def snapshot():
                with open(cards_path, encoding="utf-8") as f:
                    cards = json.load(f)
                rows = ledger.read_all(ledger_path)
                sends = [r for r in rows
                         if r["action"] == "external_send"]
                return ([(c["id"], c["status"]) for c in cards],
                        len(calls), len(sends))

            try:
                code, _, _ = send()
                self.assertEqual((code, len(calls)), (0, 1))
                # 次回本文へ承認済みカードを先に置いても、間隔内
                # の試行はそれを消費せず新カードも作らない
                payload = orina_notify.draft_from_ledger(ledger_path)
                self.assertFalse(payload["renotify"]["eligible"])
                self.assertFalse(payload["renotify"]["exhausted"])
                op = gate.Operation(
                    action="external_send",
                    scope=orina_notify.webhook_fingerprint(self.URL),
                    target="discord-webhook",
                    payload_text=payload["draft"])
                store = approval_cards.ApprovalCards(cards_path)
                pre = store.request(
                    op, summary="先行承認", reason="配線45合成",
                    requested_by="orina",
                    evidence=[payload["draft_sha256"]],
                    ttl_seconds=3600)
                store.approve(pre.id, approver="local:synthetic",
                              reason="合成")
                before = snapshot()
                code, _, err = send()
                self.assertEqual(code, 2)
                self.assertIn("間隔内", err)
                self.assertEqual(snapshot(), before)
                self.assertEqual(
                    approval_cards.ApprovalCards(cards_path)
                    .get(pre.id).status, "approved")
                # force は間隔を越えて1回だけ送る (上限3回まで)
                for expected_calls in (2, 3):
                    code, _, _ = send("--force-renotify")
                    self.assertEqual(
                        (code, len(calls)), (0, expected_calls))
                payload = orina_notify.draft_from_ledger(ledger_path)
                self.assertTrue(payload["renotify"]["exhausted"])
                self.assertEqual(payload["renotify"]["sent_count"], 3)
                # 上限到達後は force でもカード発行・消費・送信の
                # 前に止まる
                before = snapshot()
                code, _, err = send("--force-renotify")
                self.assertEqual(code, 2)
                self.assertIn("上限", err)
                self.assertEqual(snapshot(), before)
            finally:
                orina_notify.send_discord_webhook = original

    def test_cli_notify_send_verdict_turns_allow_or_deny(self):
        # 実作用配線66: 承認後に判定が allow/deny へ変わっても
        # 送信回数・カード消費が判定と食い違わない。allow 化は
        # カード未消費で1回送信し旧 draft_sha256 では再送できず、
        # deny 化は2回とも送信0・カード未消費で、boundary へ
        # 戻れば新カードを作らず同じ承認で1回だけ送信する
        for verdict in (policy.ALLOW, policy.DENY):
            with self.subTest(verdict=verdict), \
                    tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                cards_path = os.path.join(tmp, "approval_cards.json")
                calls = []
                original_send = orina_notify.send_discord_webhook
                original_evaluate = policy.evaluate
                orina_notify.send_discord_webhook = (
                    lambda draft, url: calls.append(draft) or
                    {"sent": True, "status": 200, "attempts": 1,
                     "chars": len(draft)})

                def send(flip=None, skip=0, sha=None):
                    # flip: カード発行 (skip 回目の判定) の後で
                    # external_send の判定を flip へ変える合成
                    seen = [0]

                    def evaluate(action, tier="light", **kwargs):
                        if flip and action == "external_send":
                            seen[0] += 1
                            if seen[0] > skip:
                                return policy.Decision(
                                    flip, "R-EXTERNAL",
                                    "対外送信は人の承認を必要とする",
                                    "判定変化を模す")
                        return original_evaluate(
                            action, tier, **kwargs)

                    payload = orina_notify.draft_from_ledger(
                        ledger_path)
                    policy.evaluate = evaluate
                    try:
                        out, err = io.StringIO(), io.StringIO()
                        return orina_cli.main(
                            ["--config", config_path,
                             "--ledger", ledger_path, "notify-send",
                             "--confirm-send", "--draft-sha256",
                             sha or payload["draft_sha256"]],
                            out=out, err=err), payload
                    finally:
                        policy.evaluate = original_evaluate

                def load_cards():
                    with open(cards_path, encoding="utf-8") as f:
                        return json.load(f)

                try:
                    code, payload = send(flip=verdict, skip=1)
                    cards = load_cards()
                    self.assertEqual(len(cards), 1)
                    self.assertEqual(cards[0]["status"], "approved")
                    rows = [r for r in ledger.read_all(ledger_path)
                            if r["action"] == "external_send"]
                    if verdict == policy.ALLOW:
                        self.assertEqual((code, len(calls)), (0, 1))
                        self.assertEqual(
                            [(r["result"], r["decision"])
                             for r in rows],
                            [("intent", "allow"), ("done", "allow")])
                        # 送信後は下書きが変わり、未消費カードが
                        # 残っていても旧承認では再送できない
                        code, _ = send(sha=payload["draft_sha256"])
                        self.assertEqual((code, len(calls)), (2, 1))
                        self.assertEqual(len(load_cards()), 1)
                    else:
                        self.assertEqual((code, len(calls)), (1, 0))
                        self.assertEqual(
                            [(r["result"], r["decision"])
                             for r in rows],
                            [("blocked", "deny")])
                        # deny のまま再試行しても送信・消費・
                        # 新カード発行のどれも起きない
                        code, _ = send(flip=verdict)
                        self.assertEqual((code, len(calls)), (1, 0))
                        cards = load_cards()
                        self.assertEqual(
                            [c["status"] for c in cards],
                            ["approved"])
                        # boundary へ戻れば同じ承認で1回だけ送る
                        code, _ = send()
                        self.assertEqual((code, len(calls)), (0, 1))
                        cards = load_cards()
                        self.assertEqual(
                            [c["status"] for c in cards],
                            ["consumed"])
                        rows = [r for r in ledger.read_all(
                            ledger_path)
                            if r["action"] == "external_send"]
                        self.assertEqual(
                            [(r["result"], r["decision"])
                             for r in rows[-2:]],
                            [("intent", "boundary"),
                             ("done", "boundary")])
                        self.assertEqual(
                            rows[-1]["detail"]["approval_id"],
                            cards[0]["id"])
                finally:
                    orina_notify.send_discord_webhook = original_send
                    policy.evaluate = original_evaluate

    def test_cli_notify_send_local_mock_end_to_end(self):
        # ローカルモック送信先で実HTTPを通す: notify-send の
        # 承認カード単回消費から、モック到達・台帳の完了記録・
        # 到着確認表示まで。送信先検証は本番のまま (合成の
        # Discord webhook URL) で、接続先だけをテスト側で
        # 127.0.0.1 のモックへ差し替える。実送信はしない
        import threading
        import urllib.parse
        import urllib.request
        from http.server import (BaseHTTPRequestHandler,
                                 ThreadingHTTPServer)
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(
                    int(self.headers.get("Content-Length", 0)))
                seen.append({
                    "method": self.command, "path": self.path,
                    "content_type":
                        self.headers.get("Content-Type"),
                    "body": body})
                data = b'{"id": "1"}'
                self.send_response(200)
                self.send_header("Content-Type",
                                 "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        original = orina_notify._default_opener

        def local_opener(request, timeout):
            # 本番経路が組み立てたURL・本文・ヘッダはそのままに、
            # 接続先ホストだけモックへ向ける (プロキシは通さない)
            self.assertEqual(request.full_url,
                             self.URL + "?wait=true")
            parts = urllib.parse.urlsplit(request.full_url)
            local = urllib.request.Request(
                f"http://127.0.0.1:{port}{parts.path}"
                f"?{parts.query}",
                data=request.data, method=request.get_method(),
                headers=dict(request.headers))
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                orina_notify._NoRedirect)
            return opener.open(local, timeout=timeout)

        orina_notify._default_opener = local_opener
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                cards_path = os.path.join(
                    tmp, "approval_cards.json")

                def send(digest, *extra):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path, "notify-send",
                         "--confirm-send", "--draft-sha256", digest,
                         *extra], out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                payload = orina_notify.draft_from_ledger(ledger_path)
                code, out, err = send(payload["draft_sha256"])
                self.assertEqual(code, 0, err)
                self.assertIn("Discordだけへ送信した (HTTP 200", out)
                self.assertIn("到着確認: Discord で届いたか", out)
                self.assertNotIn("synthetic-token", out + err)
                # モックへ実HTTPで1回だけ、確認した本文そのまま
                self.assertEqual(len(seen), 1)
                self.assertEqual(seen[0]["method"], "POST")
                self.assertTrue(seen[0]["path"].endswith(
                    "?wait=true"))
                self.assertEqual(seen[0]["content_type"],
                                 "application/json")
                body = json.loads(seen[0]["body"].decode("utf-8"))
                self.assertEqual(body, {
                    "content": payload["draft"],
                    "allowed_mentions": {"parse": []}})
                # 承認カードは1枚だけ消費され、台帳の
                # intent→done (到達の完了記録) と対応付く
                with open(cards_path, encoding="utf-8") as f:
                    cards = json.load(f)
                self.assertEqual([c["status"] for c in cards],
                                 ["consumed"])
                rows = ledger.read_all(ledger_path)
                sends = [r for r in rows
                         if r["action"] == "external_send"]
                self.assertEqual([r["result"] for r in sends],
                                 ["intent", "done"])
                self.assertEqual(
                    {r["detail"]["approval_id"] for r in sends},
                    {cards[0]["id"]})
                self.assertEqual(
                    sends[-1]["detail"]["draft_sha256"],
                    payload["draft_sha256"])
                with open(ledger_path, encoding="utf-8") as f:
                    self.assertNotIn("synthetic-token", f.read())
                # 同じ承認 (古い digest) の再送はモックへ届かず、
                # カードも増えない
                code, out, err = send(payload["draft_sha256"])
                self.assertEqual(code, 2)
                self.assertEqual(len(seen), 1)
                with open(cards_path, encoding="utf-8") as f:
                    self.assertEqual(len(json.load(f)), 1)
                # 再通知は新しい下書き確認と新しいカードでだけ。
                # 消費済みカードは再利用されない
                payload2 = orina_notify.draft_from_ledger(
                    ledger_path)
                code, out, err = send(payload2["draft_sha256"],
                                      "--force-renotify")
                self.assertEqual(code, 0, err)
                self.assertEqual(len(seen), 2)
                body2 = json.loads(seen[1]["body"].decode("utf-8"))
                self.assertEqual(body2["content"],
                                 payload2["draft"])
                with open(cards_path, encoding="utf-8") as f:
                    cards = json.load(f)
                self.assertEqual([c["status"] for c in cards],
                                 ["consumed", "consumed"])
                self.assertNotEqual(cards[0]["id"], cards[1]["id"])
                rows = ledger.read_all(ledger_path)
                sends = [r for r in rows
                         if r["action"] == "external_send"]
                self.assertEqual(
                    [r["result"] for r in sends],
                    ["intent", "done", "intent", "done"])
                self.assertEqual(
                    {r["detail"]["approval_id"] for r in sends},
                    {c["id"] for c in cards})
        finally:
            orina_notify._default_opener = original
            server.shutdown()
            server.server_close()
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_cli_notify_send_retry_guidance_only_when_retryable(self):
        # 再試行してよい分類だけ、同じ経路・同じ draft-sha256 で
        # 1回だけ再送する手順とそのまま打てるコマンドを添える。
        # 直すまで再試行しない分類にはコマンドを出さない
        saved = {key: os.environ.pop(key, None) for key in (
            "ORINA_DISCORD_WEBHOOK_URL",
            "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                spaced = os.path.join(tmp, "置き 場")
                os.makedirs(spaced)
                ledger_path = os.path.join(spaced, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION, decision=decision,
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                config_path = os.path.join(spaced, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                payload = orina_notify.draft_from_ledger(
                    ledger_path, limit=5)
                digest = payload["draft_sha256"]
                original = orina_notify.send_discord_webhook
                cases = [
                    ("rate_limited", 429, 12.0, True),
                    ("server_error", 503, None, True),
                    ("network", None, None, True),
                    ("auth", 401, None, False),
                    ("destination_unknown", 404, None, False),
                ]
                try:
                    for kind, status, wait, retryable in cases:
                        def failing(draft, url, kind=kind,
                                    status=status, wait=wait):
                            raise orina_notify.NotifyDeliveryError(
                                "Discord webhook 送信失敗",
                                kind=kind, status=status, attempts=3,
                                retry_after_seconds=wait)
                        orina_notify.send_discord_webhook = failing
                        out, err = io.StringIO(), io.StringIO()
                        code = orina_cli.main(
                            ["--config", config_path,
                             "--ledger", ledger_path, "notify-send",
                             "--limit", "5", "--force-renotify",
                             "--confirm-send",
                             "--draft-sha256", digest],
                            out=out, err=err)
                        self.assertEqual(code, 1, kind)
                        text = err.getvalue()
                        self.assertNotIn("synthetic-token", text)
                        if retryable:
                            self.assertIn("再送手順", text, kind)
                            self.assertIn(
                                f"--draft-sha256 {digest}", text)
                            self.assertIn("--channel discord", text)
                            self.assertIn("--confirm-send", text)
                            self.assertIn("--limit 5", text)
                            self.assertIn("--force-renotify", text)
                            self.assertIn(
                                shlex.join(["--config", config_path]),
                                text)
                            self.assertIn(
                                shlex.join(["--ledger", ledger_path]),
                                text)
                            self.assertIn("古い draft-sha256 を"
                                          "新しい本文へ流用しない",
                                          text)
                        else:
                            self.assertNotIn("再送手順", text, kind)
                            self.assertNotIn("--draft-sha256", text,
                                             kind)
                        if kind == "rate_limited":
                            self.assertIn("待ち時間は12秒以上", text)
                        if kind == "network":
                            self.assertIn("送信先を", text)
                            self.assertIn("確認してから再試行", text)
                finally:
                    orina_notify.send_discord_webhook = original
                # 英語・LINE でも同じ経路・同じダイジェストで出す
                line_token = "synthetic-line-token-" + "x" * 40
                line_to = "U" + "0123456789abcdef" * 2
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(
                        {"line_channel_access_token": line_token,
                         "line_to": line_to}, f)
                payload_en = orina_notify.draft_from_ledger(
                    ledger_path, lang="en")
                original_line = orina_notify.send_line_push

                def failing_line(draft, token, to):
                    raise orina_notify.NotifyDeliveryError(
                        "LINE push 送信失敗", kind="network",
                        attempts=3)
                orina_notify.send_line_push = failing_line
                try:
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path, "notify-send",
                         "--channel", "line", "--lang", "en",
                         "--confirm-send", "--draft-sha256",
                         payload_en["draft_sha256"]],
                        out=out, err=err)
                finally:
                    orina_notify.send_line_push = original_line
                self.assertEqual(code, 1)
                text = err.getvalue()
                self.assertIn("Retry procedure", text)
                self.assertIn("--channel line", text)
                self.assertIn("--lang en", text)
                self.assertIn(
                    f"--draft-sha256 {payload_en['draft_sha256']}",
                    text)
                self.assertIn("confirm at the destination", text)
                self.assertNotIn(line_token, text)
                self.assertNotIn(line_to, text)
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_empty_or_oversize_draft_never_calls_opener(self):
        for draft in ("", "  ", None,
                      "x" * (orina_notify.DISCORD_MAX_CHARS + 1)):
            with self.assertRaises(orina_notify.NotifyDeliveryError):
                orina_notify.send_discord_webhook(
                    draft, self.URL,
                    opener=lambda *a, **k: self.fail("must not send"))

    def test_cli_notify_send_requires_confirm_and_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=decision, input_text="canonical",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0})
            config_path = os.path.join(tmp, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({"discord_webhook_url": self.URL}, f)
            sent = []
            original = orina_notify.send_discord_webhook
            orina_notify.send_discord_webhook = (
                lambda draft, url: sent.append((draft, url)) or
                {"sent": True, "status": 200, "attempts": 1,
                 "chars": len(draft)})
            try:
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path, "--ledger", ledger_path,
                     "notify-send"], out=out, err=err)
                self.assertEqual(code, 0)
                self.assertEqual(sent, [])
                self.assertIn("送信していない", out.getvalue())
                self.assertNotIn("synthetic-token", out.getvalue())

                # ダイジェスト無しの confirm では送らない
                # (確認した本文への束縛が無い承認を流用させない)
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path, "--ledger", ledger_path,
                     "notify-send", "--confirm-send"],
                    out=out, err=err)
                self.assertEqual(code, 2)
                self.assertEqual(sent, [])
                self.assertIn("一致しない", err.getvalue())

                payload = orina_notify.draft_from_ledger(ledger_path)
                self.assertEqual(
                    payload["draft_sha256"],
                    orina_notify.draft_digest(payload["draft"]))
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path, "--ledger", ledger_path,
                     "notify-send", "--confirm-send",
                     "--draft-sha256", payload["draft_sha256"]],
                    out=out, err=err)
                self.assertEqual(code, 0)
                self.assertEqual(len(sent), 1)
                self.assertEqual(sent[0][1], self.URL)
                self.assertIn("未反応の観測が1件", sent[0][0])
                self.assertIn("Discordだけへ送信した", out.getvalue())
                self.assertIn("LINEへは送っていない", out.getvalue())
                self.assertNotIn("synthetic-token", out.getvalue())
                # 送信は台帳へ intent/done で残り、本文・URL・
                # トークンは残らない (ハッシュと指紋だけ)
                rows = ledger.read_all(ledger_path)
                sends = [r for r in rows
                         if r["action"] == "external_send"]
                self.assertEqual([r["result"] for r in sends],
                                 ["intent", "done"])
                self.assertEqual(sends[0]["task_id"],
                                 sends[1]["task_id"])
                self.assertEqual(
                    sends[0]["detail"]["draft_sha256"],
                    payload["draft_sha256"])
                # 送信先指紋は scope 欄。detail は承認対応付けと
                # channel / draft_sha256 / pending_fingerprint
                self.assertEqual(
                    sends[0]["scope"],
                    orina_notify.webhook_fingerprint(self.URL))
                self.assertTrue(sends[0]["detail"]["approval_id"])
                self.assertEqual(
                    sends[0]["detail"]["approval_id"],
                    sends[1]["detail"]["approval_id"])
                with open(ledger_path, encoding="utf-8") as f:
                    raw = f.read()
                self.assertNotIn("synthetic-token", raw)
                self.assertNotIn("未反応の観測が1件", raw)
            finally:
                orina_notify.send_discord_webhook = original

            # 送信先未設定では confirm があっても送らない。
            # 送信後は下書きが再通知表示へ変わるため取り直し、
            # 間隔内は --force-renotify で明示して先へ進む
            payload = orina_notify.draft_from_ledger(ledger_path)
            empty_config = os.path.join(tmp, "empty.json")
            with open(empty_config, "w", encoding="utf-8") as f:
                json.dump({}, f)
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--config", empty_config, "--ledger", ledger_path,
                 "notify-send", "--confirm-send",
                 "--force-renotify",
                 "--draft-sha256", payload["draft_sha256"]],
                out=out, err=err)
            self.assertEqual(code, 2)
            self.assertIn("送信先が未設定", err.getvalue())

            # 形の違う webhook は設定読込で止まり値を出さない
            bad_config = os.path.join(tmp, "bad.json")
            with open(bad_config, "w", encoding="utf-8") as f:
                json.dump({"discord_webhook_url":
                           "https://evil.example/synthetic-token"}, f)
            with self.assertRaises(orina_cli.ConfigError) as caught:
                orina_cli.load_config(bad_config)
            self.assertNotIn("synthetic-token", str(caught.exception))


    def test_cli_notify_send_shows_single_channel_scope(self):
        # 確認なし表示と送信結果で、送る/送った経路だけを
        # 明示し、もう一方へは送らないと分かるようにする。
        # LINE指定時の案内が既定Discordへ寄らないことも固定
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(
                        {"discord_webhook_url": self.URL,
                         "line_channel_access_token": self.LINE_TOKEN,
                         "line_to": self.LINE_TO}, f)
                sent = []
                orig_discord = orina_notify.send_discord_webhook
                orig_line = orina_notify.send_line_push
                orina_notify.send_discord_webhook = (
                    lambda draft, url: sent.append("discord") or
                    {"sent": True, "status": 200, "attempts": 1,
                     "chars": len(draft)})
                orina_notify.send_line_push = (
                    lambda draft, token, to: sent.append("line") or
                    {"sent": True, "status": 200, "attempts": 1,
                     "chars": len(draft)})
                try:
                    def run(*extra):
                        out, err = io.StringIO(), io.StringIO()
                        code = orina_cli.main(
                            ["--config", config_path,
                             "--ledger", ledger_path,
                             "notify-send", *extra],
                            out=out, err=err)
                        return code, out.getvalue(), err.getvalue()

                    code, out, _ = run()
                    self.assertEqual((code, sent), (0, []))
                    self.assertIn("送るのはDiscordだけで", out)
                    self.assertIn("LINEへは送らない", out)
                    self.assertIn("--channel discord --confirm-send",
                                  out)
                    code, out, _ = run("--channel", "line",
                                       "--lang", "en")
                    self.assertEqual((code, sent), (0, []))
                    self.assertIn("sends only to LINE", out)
                    self.assertIn("Discord receives nothing", out)
                    self.assertIn("--channel line --confirm-send",
                                  out)
                    payload = orina_notify.draft_from_ledger(
                        ledger_path)
                    code, out, _ = run(
                        "--channel", "line", "--confirm-send",
                        "--draft-sha256", payload["draft_sha256"])
                    self.assertEqual((code, sent), (0, ["line"]))
                    self.assertIn("LINEだけへ送信した", out)
                    self.assertIn("Discordへは送っていない", out)
                    self.assertNotIn("synthetic", out)
                    # 失敗時も試行した経路だけを示す
                    def failing(draft, url):
                        raise orina_notify.NotifyDeliveryError(
                            "Discord webhook 送信失敗 (HTTP 401)",
                            kind="auth", status=401, attempts=1)
                    orina_notify.send_discord_webhook = failing
                    payload = orina_notify.draft_from_ledger(
                        ledger_path)
                    code, out, err = run(
                        "--confirm-send", "--force-renotify",
                        "--draft-sha256", payload["draft_sha256"])
                    self.assertEqual(code, 1)
                    self.assertIn("試行したのはDiscordだけで", err)
                    self.assertIn("LINEへは送っていない", err)
                    # 下書きが無いときはどちらへも送っていない
                    out_io, err_io = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", os.path.join(tmp, "none.jsonl"),
                         "notify-send"], out=out_io, err=err_io)
                    self.assertEqual(code, 0)
                    self.assertIn("DiscordにもLINEにも送信していない",
                                  out_io.getvalue())
                finally:
                    orina_notify.send_discord_webhook = orig_discord
                    orina_notify.send_line_push = orig_line
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_cli_notify_send_success_shows_next_renotify(self):
        # 成功表示に、反応が無ければ次回再通知がいつかと残り
        # 回数を添える。上限到達・保守のみ・旧送信の留保も分ける
        sent_at = datetime(2026, 12, 11, 15, 0, tzinfo=JST)
        payload = {"pending": 1, "renotify": {
            "sent_count": 0, "max_notifications": 3,
            "interval_hours": 24,
            "legacy_sends_without_fingerprint": 2}}
        note = orina_cli._notify_success_renotify_note(
            "ja", payload, sent_at=sent_at)
        # 次回は間隔24時間＋時計ずれ許容5分 (遅れた時計の補正で
        # 実時間より早く開かない)
        self.assertIn("2026-12-12T15:05:00+09:00 以降", note)
        self.assertIn("1/3回送信、残り2回", note)
        self.assertIn("次回も承認が要る", note)
        self.assertIn("旧送信2件", note)
        self.assertIn("残りは実際より少ない可能性", note)
        note_en = orina_cli._notify_success_renotify_note(
            "en", {"pending": 0, "renotify": {}}, sent_at=sent_at)
        self.assertIn("no reminder is scheduled", note_en)
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                original = orina_notify.send_discord_webhook
                orina_notify.send_discord_webhook = (
                    lambda draft, url:
                    {"sent": True, "status": 200, "attempts": 1,
                     "chars": len(draft)})
                try:
                    def run(lang="ja"):
                        payload = orina_notify.draft_from_ledger(
                            ledger_path, lang=lang)
                        out, err = io.StringIO(), io.StringIO()
                        before = datetime.now(JST)
                        code = orina_cli.main(
                            ["--config", config_path,
                             "--ledger", ledger_path, "notify-send",
                             "--lang", lang, "--force-renotify",
                             "--confirm-send", "--draft-sha256",
                             payload["draft_sha256"]],
                            out=out, err=err)
                        return code, out.getvalue(), before
                    code, out, before = run()
                    self.assertEqual(code, 0)
                    self.assertIn("1/3回送信、残り2回", out)
                    match = re.search(
                        r"次回再通知は (\S+) 以降", out)
                    self.assertIsNotNone(match)
                    next_at = datetime.fromisoformat(match.group(1))
                    self.assertGreaterEqual(
                        next_at, before + timedelta(hours=24))
                    # 間隔＋時計ずれ許容5分が上限の目安
                    self.assertLess(
                        next_at,
                        before + timedelta(hours=24, minutes=6))
                    self.assertNotIn("synthetic", out)
                    code, out, _ = run("en")
                    self.assertEqual(code, 0)
                    self.assertIn("2/3 sent, 1 remaining", out)
                    self.assertIn("next reminder can be sent after",
                                  out)
                    code, out, _ = run()
                    self.assertEqual(code, 0)
                    self.assertIn("3/3回送信", out)
                    self.assertIn("残り0回", out)
                    self.assertIn("打ち切り", out)
                    self.assertIn("集合が変わるまで通知は来ない", out)
                    self.assertNotIn("次回再通知は", out)
                finally:
                    orina_notify.send_discord_webhook = original
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_cli_notify_send_success_shows_arrival_and_react(self):
        # 成功表示に到着確認と、通知本文の8字コードで react
        # する打ち方 (ok/fix/stop、fix は --fix-kind) を添える。
        # 載らなかった分・保守のみ・英語・置き場の引き継ぎも分ける
        import types
        args = types.SimpleNamespace(
            lang="ja", config="/tmp/my config.json",
            ledger="/tmp/my ledger.jsonl")
        note = orina_cli._notify_success_react_note(
            args, {"pending": 3, "shown": 1}, "Discord")
        self.assertIn("到着確認: Discord で届いたか確かめる", note)
        prefix = shlex.join(
            ["orina", "--config", "/tmp/my config.json",
             "--ledger", "/tmp/my ledger.jsonl"])
        self.assertIn(
            f"{prefix} react <8字コード> ok|fix|stop", note)
        self.assertIn("--fix-kind judgment|wording", note)
        self.assertIn("ok/stop には付けない", note)
        self.assertIn(f"{prefix} notify-draft で未反応が減ったか",
                      note)
        self.assertIn("残り2件は本文にコードが無い", note)
        self.assertIn("この通知では反応できない", note)
        # 全件載れば残りの案内は出さない
        note = orina_cli._notify_success_react_note(
            args, {"pending": 1, "shown": 1}, "LINE")
        self.assertIn("到着確認: LINE で", note)
        self.assertNotIn("反応できない", note)
        # 保守のみは反応コードが無く react 不要 (英語)
        args_en = types.SimpleNamespace(lang="en", config="",
                                        ledger="")
        note_en = orina_cli._notify_success_react_note(
            args_en, {"pending": 0, "shown": 0}, "Discord")
        self.assertIn("Arrival check: confirm it arrived on "
                      "Discord", note_en)
        self.assertIn("no react is needed", note_en)
        self.assertNotIn("react <", note_en)
        note_en = orina_cli._notify_success_react_note(
            args_en, {"pending": 2, "shown": 2}, "LINE")
        self.assertIn("orina react <8-character-code> "
                      "ok|fix|stop", note_en)
        self.assertIn("for fix, also add --fix-kind", note_en)
        # CLI 成功表示にも出て、値・送信先は出ない
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                original = orina_notify.send_discord_webhook
                orina_notify.send_discord_webhook = (
                    lambda draft, url:
                    {"sent": True, "status": 200, "attempts": 1,
                     "chars": len(draft)})
                try:
                    payload = orina_notify.draft_from_ledger(
                        ledger_path)
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path, "notify-send",
                         "--confirm-send", "--draft-sha256",
                         payload["draft_sha256"]],
                        out=out, err=err)
                    self.assertEqual(code, 0)
                    text = out.getvalue()
                    self.assertIn("Discordだけへ送信した", text)
                    self.assertIn("到着確認: Discord で届いたか",
                                  text)
                    self.assertIn(
                        f"orina --config {config_path} "
                        f"--ledger {ledger_path} react "
                        "<8字コード> ok|fix|stop", text)
                    self.assertNotIn("synthetic", text)
                    # 確認なし表示には到着確認を出さない
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path, "notify-send"],
                        out=out, err=err)
                    self.assertEqual(code, 0)
                    self.assertNotIn("到着確認", out.getvalue())
                finally:
                    orina_notify.send_discord_webhook = original
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_check_diagnoses_without_sending_or_leaking(self):
        # 形の違う環境変数が正しい設定を隠し、LINEは片方だけ。
        # 診断は不足を出し、値・長さ・指紋は出さない
        line_token = "synthetic-line-token-" + "A" * 40
        payload = orina_notify.diagnose_delivery(
            {"discord_webhook_url": self.URL,
             "line_channel_access_token": line_token},
            {"ORINA_DISCORD_WEBHOOK_URL":
             "https://evil.example/synthetic-token"})
        self.assertFalse(payload["sent"])
        self.assertFalse(payload["ready"])
        self.assertEqual(payload["ready_channels"], [])
        discord = payload["channels"]["discord"]["fields"][
            "discord_webhook_url"]
        self.assertEqual(
            (discord["status"], discord["source"],
             discord["shadowed_config"]),
            ("invalid_shape", "environment", True))
        line = payload["channels"]["line"]["fields"]
        self.assertEqual(line["line_channel_access_token"]["status"],
                         "ok")
        self.assertEqual(line["line_to"]["status"], "missing")
        self.assertIn("line_to_missing", payload["blockers"])
        self.assertIn("env_shadows_config:discord_webhook_url",
                      payload["warnings"])
        for lang in ("ja", "en"):
            rendered = orina_notify.render_delivery_diagnosis(
                payload, lang=lang)
            self.assertNotIn("synthetic-token", rendered)
            self.assertNotIn(line_token, rendered)
        self.assertNotIn("synthetic", json.dumps(payload))

        # どちらか1経路がそろえば ready。選択した経路だけでも判定
        payload = orina_notify.diagnose_delivery(
            {"discord_webhook_url": self.URL}, {},
            channel="line")
        self.assertFalse(payload["ready"])
        payload = orina_notify.diagnose_delivery(
            {"discord_webhook_url": self.URL}, {},
            channel="discord")
        self.assertTrue(payload["ready"])
        self.assertIn("first_send_requires_owner_approval",
                      payload["next_actions"])

    def test_notify_check_both_ready_says_single_channel_only(self):
        # 両方送れる形でも1回の送信は指定した1経路だけ。
        # 既定 discord で、もう一方へは送らないと分かる表示にする
        config = {"discord_webhook_url": self.URL,
                  "line_channel_access_token": self.LINE_TOKEN,
                  "line_to": self.LINE_TO}
        for channel in ("all", "discord", "line"):
            payload = orina_notify.diagnose_delivery(
                config, {}, channel=channel)
            self.assertTrue(payload["both_channels_ready"])
            self.assertEqual(payload["send_scope"],
                             "single_channel")
            self.assertEqual(payload["default_send_channel"],
                             "discord")
            ja = orina_notify.render_delivery_diagnosis(payload)
            self.assertIn("指定した1経路だけ", ja)
            self.assertIn("もう一方へは送らない", ja)
            en = orina_notify.render_delivery_diagnosis(
                payload, lang="en")
            self.assertIn("only to the single channel", en)
            self.assertIn("other channel receives nothing", en)
            self.assertNotIn("synthetic", ja + en)
        # 片方だけなら両方への注意は出さない
        payload = orina_notify.diagnose_delivery(
            {"discord_webhook_url": self.URL}, {})
        self.assertFalse(payload["both_channels_ready"])
        self.assertNotIn(
            "もう一方へは送らない",
            orina_notify.render_delivery_diagnosis(payload))

    def test_notify_check_both_vs_one_missing_cli(self):
        # 両経路そろえば不足なし。片方だけ欠けても ready な
        # 1経路で送れるため、不足は blockers と経路表示で
        # 区別しつつ、もう一方の設定を次の一手にはしない
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None) for key in env_keys}
        both = {"discord_webhook_url": self.URL,
                "line_channel_access_token": self.LINE_TOKEN,
                "line_to": self.LINE_TO}
        cases = [
            ("both", both, ["discord", "line"], True, []),
            ("discord_only", {"discord_webhook_url": self.URL},
             ["discord"], False,
             ["line_channel_access_token_missing",
              "line_to_missing"]),
            ("line_only",
             {"line_channel_access_token": self.LINE_TOKEN,
              "line_to": self.LINE_TO},
             ["line"], False, ["discord_webhook_url_missing"]),
        ]
        try:
            for name, config, ready, both_ready, blockers in cases:
                with tempfile.TemporaryDirectory() as tmp:
                    config_path = os.path.join(tmp, "config.json")
                    ledger_path = os.path.join(tmp, "ledger.jsonl")
                    with open(config_path, "w",
                              encoding="utf-8") as f:
                        json.dump(config, f)
                    os.chmod(config_path, 0o600)
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path,
                         "notify-check", "--json"],
                        out=out, err=err)
                    self.assertEqual(code, 0, name)
                    body = json.loads(out.getvalue())
                    self.assertTrue(body["ready"], name)
                    self.assertEqual(body["ready_channels"], ready,
                                     name)
                    self.assertEqual(body["both_channels_ready"],
                                     both_ready, name)
                    self.assertEqual(body["blockers"], blockers,
                                     name)
                    self.assertFalse(body["sent"], name)
                    self.assertFalse(
                        any(action.startswith("set_or_fix:")
                            for action in body["next_actions"]),
                        name)
                    self.assertNotIn("synthetic-token",
                                     out.getvalue(), name)
                    self.assertNotIn(self.LINE_TOKEN,
                                     out.getvalue(), name)
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path, "notify-check"],
                        out=out, err=err)
                    self.assertEqual(code, 0, name)
                    self.assertNotIn("を設定するか形を直す",
                                     out.getvalue(), name)
                    if both_ready:
                        self.assertIn("Discord: 送れる形",
                                      out.getvalue())
                        self.assertIn("LINE: 送れる形",
                                      out.getvalue())
                    else:
                        self.assertIn("まだ送れない",
                                      out.getvalue(), name)
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_check_broken_ledger_not_sendable(self):
        # 合成のみ。台帳 verify が失敗する導入先では、両経路の
        # 設定がそろっていても notify-check は設定のそろいだけを
        # 出し、送信可能・初回送信手順・下書き確認へ進ませない。
        # 次は verify だけで、未反応件数は不明のまま
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None) for key in env_keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                config_path = os.path.join(tmp, "config.json")
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(
                        {"discord_webhook_url": self.URL,
                         "line_channel_access_token": self.LINE_TOKEN,
                         "line_to": self.LINE_TO}, f)
                os.chmod(config_path, 0o600)
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                argv = ["--config", config_path,
                        "--ledger", ledger_path]
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-check", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 0, err.getvalue())
                body = json.loads(out.getvalue())
                self.assertTrue(body["ready"])
                self.assertEqual(body["pending"]["count"], 1)
                self.assertIsNotNone(body["first_send_procedure"])

                # 末尾1行だけ書き換えてチェーンを切る
                with open(ledger_path, encoding="utf-8") as f:
                    lines = f.readlines()
                row = json.loads(lines[-1])
                row["result"] = "tampered"
                lines[-1] = json.dumps(
                    row, ensure_ascii=False) + "\n"
                with open(ledger_path, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                self.assertFalse(ledger.verify(ledger_path)["ok"])

                for lang_args in ([], ["--lang", "en"]):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        argv + ["notify-check", "--json"]
                        + lang_args, out=out, err=err)
                    self.assertEqual(code, 1, lang_args)
                    body = json.loads(out.getvalue())
                    # 設定のそろいは経路ごとに残すが、全体は
                    # 送信可能にしない
                    self.assertTrue(
                        body["channels"]["discord"]["ready"])
                    self.assertTrue(body["channels"]["line"]["ready"])
                    self.assertFalse(body["ready"])
                    self.assertFalse(body["sent"])
                    self.assertFalse(body["pending"]["known"])
                    self.assertIsNone(body["pending"]["count"])
                    self.assertIsNone(body["first_send_procedure"])
                    self.assertIsNone(
                        body["first_channel_setup_presentation"])
                    self.assertIsNone(body["waiting_for_boundary"])
                    self.assertIsNone(body["pending_review"])
                    self.assertEqual(body["next_actions"],
                                     ["inspect_ledger"])
                    self.assertIn("ledger_broken", body["blockers"])
                    self.assertFalse(body["ledger"]["ok"])
                    self.assertIn("verify",
                                  body["ledger"]["verify_command"])
                    self.assertNotIn("notify-send", out.getvalue())
                    self.assertNotIn("notify-draft", out.getvalue())
                    self.assertNotIn(self.LINE_TOKEN, out.getvalue())

                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        argv + ["notify-check"] + lang_args,
                        out=out, err=err)
                    self.assertEqual(code, 1, lang_args)
                    text = out.getvalue()
                    self.assertIn("verify", text)
                    self.assertNotIn("notify-send", text)
                    self.assertNotIn("notify-draft", text)
                    if lang_args:
                        self.assertNotIn("ready to send", text)
                    else:
                        self.assertNotIn("送れる形", text)
                        self.assertIn("設定はそろっている", text)
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_check_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常で両経路の設定がそろっていても
        # notify-check は送信可能と出さず verify を先に出す
        # (相対指定・明示設定の形でも同じ)
        env_keys = ("ORINA_HOME", "ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None) for key in env_keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "home")
                os.makedirs(home)
                os.environ["ORINA_HOME"] = home
                default_ledger = os.path.join(home, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    default_ledger, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION, decision=decision,
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                custom = os.path.join(tmp, "custom", "ledger.jsonl")
                os.makedirs(os.path.dirname(custom))
                with open(default_ledger, "rb") as f:
                    ledger_bytes = f.read()
                with open(custom, "wb") as f:
                    f.write(ledger_bytes)
                config = {"discord_webhook_url": self.URL,
                          "line_channel_access_token":
                              self.LINE_TOKEN,
                          "line_to": self.LINE_TO,
                          "ledger": custom}
                config_path = os.path.join(home, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f)
                os.chmod(config_path, 0o600)

                def run(argv):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(argv, out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                # 指定先が正常なら送信可能・未反応1件へ進む
                code, out, err = run(["notify-check", "--json"])
                self.assertEqual(code, 0, err)
                body = json.loads(out)
                self.assertTrue(body["ready"])
                self.assertEqual(body["pending"]["count"], 1)
                self.assertIsNotNone(body["first_send_procedure"])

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

                for argv in (["notify-check", "--json"],
                             ["notify-check", "--json",
                              "--lang", "en"],
                             ["--config", config_path,
                              "notify-check", "--json"]):
                    code, out, _err = run(argv)
                    self.assertEqual(code, 1, argv)
                    body = json.loads(out)
                    self.assertTrue(
                        body["channels"]["discord"]["ready"])
                    self.assertTrue(body["channels"]["line"]["ready"])
                    self.assertFalse(body["ready"])
                    self.assertFalse(body["sent"])
                    self.assertFalse(body["pending"]["known"])
                    self.assertIsNone(body["pending"]["count"])
                    self.assertIsNone(body["first_send_procedure"])
                    self.assertIsNone(
                        body["first_channel_setup_presentation"])
                    self.assertIsNone(body["waiting_for_boundary"])
                    self.assertIsNone(body["pending_review"])
                    self.assertEqual(body["next_actions"],
                                     ["inspect_ledger"])
                    self.assertIn("ledger_broken", body["blockers"])
                    self.assertFalse(body["ledger"]["ok"])
                    self.assertTrue(
                        body["ledger"]["verify_command"].endswith(
                            " verify"),
                        body["ledger"]["verify_command"])
                    self.assertNotIn("notify-send", out)
                    self.assertNotIn("notify-draft", out)
                    self.assertNotIn(self.LINE_TOKEN, out)
                for argv in (["notify-check"],
                             ["notify-check", "--lang", "en"]):
                    code, out, _err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertIn("verify", out)
                    self.assertNotIn("notify-send", out)
                    self.assertNotIn("notify-draft", out)
                    if "--lang" in argv:
                        self.assertNotIn("ready to send", out)
                    else:
                        self.assertNotIn("送れる形", out)
                        self.assertIn("設定はそろっている", out)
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
                    json.dump(dict(config, ledger="led.jsonl"), f)
                os.chmod(rel_config, 0o600)
                code, out, _err = run(
                    ["--config", rel_config,
                     "notify-check", "--json"])
                self.assertEqual(code, 1)
                body = json.loads(out)
                self.assertFalse(body["ready"])
                self.assertFalse(body["ledger"]["ok"])
                self.assertEqual(body["next_actions"],
                                 ["inspect_ledger"])
                self.assertIn(f"--config {rel_config}",
                              body["ledger"]["verify_command"])
                self.assertTrue(
                    body["ledger"]["verify_command"].endswith(
                        " verify"))
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_notify_draft_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常で両経路の設定がそろっていても
        # notify-draft は下書き・初回送信承認提示を作らず
        # verify を先に出す (相対指定・明示設定の形でも同じ)
        env_keys = ("ORINA_HOME", "ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None) for key in env_keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "home")
                os.makedirs(home)
                os.environ["ORINA_HOME"] = home
                default_ledger = os.path.join(home, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    default_ledger, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION, decision=decision,
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                custom = os.path.join(tmp, "custom", "ledger.jsonl")
                os.makedirs(os.path.dirname(custom))
                with open(default_ledger, "rb") as f:
                    ledger_bytes = f.read()
                with open(custom, "wb") as f:
                    f.write(ledger_bytes)
                config = {"discord_webhook_url": self.URL,
                          "line_channel_access_token":
                              self.LINE_TOKEN,
                          "line_to": self.LINE_TO,
                          "ledger": custom}
                config_path = os.path.join(home, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f)
                os.chmod(config_path, 0o600)

                def run(argv):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(argv, out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                # 指定先が正常なら下書き・承認提示へ進む
                code, out, err = run(["notify-draft", "--json"])
                self.assertEqual(code, 0, err)
                body = json.loads(out)
                self.assertEqual(body["pending"], 1)
                self.assertTrue(body["draft"])
                self.assertTrue(body["draft_sha256"])
                self.assertEqual(
                    list(body["delivery"]
                         ["approved_send_commands"]),
                    ["discord", "line"])
                reviewed_sha = body["draft_sha256"]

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

                for argv, verify_tail in (
                        (["notify-draft", "--json"], "orina verify"),
                        (["notify-draft"], "orina verify"),
                        (["notify-draft", "--lang", "en"],
                         "orina verify"),
                        (["--config", config_path, "notify-draft",
                          "--json"],
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom, "notify-draft",
                          "--json"],
                         f"orina --ledger {custom} verify")):
                    code, out, err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    for word in ("notify-send", "draft_sha256",
                                 reviewed_sha, "初回送信",
                                 self.LINE_TOKEN):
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
                    json.dump(dict(config, ledger="led.jsonl"), f)
                os.chmod(rel_config, 0o600)
                code, out, err = run(
                    ["--config", rel_config,
                     "notify-draft", "--json"])
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
                with open(os.path.join(sub, "led.jsonl"), "rb") as f:
                    self.assertEqual(f.read(), before[custom])
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_notify_send_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常で両経路の設定がそろっていても
        # notify-send は既定台帳の未反応で送信・送信承認提示へ
        # 進まず verify を先に出す (合成 sender のみ・実送信なし)
        env_keys = ("ORINA_HOME", "ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None) for key in env_keys}
        orig_discord = orina_notify.send_discord_webhook
        orig_line = orina_notify.send_line_push
        sent = []
        orina_notify.send_discord_webhook = (
            lambda draft, url: sent.append("discord") or
            {"status": 204, "attempts": 1, "chars": len(draft)})
        orina_notify.send_line_push = (
            lambda draft, token, to: sent.append("line") or
            {"status": 200, "attempts": 1, "chars": len(draft)})
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "home")
                os.makedirs(home)
                os.environ["ORINA_HOME"] = home
                default_ledger = os.path.join(home, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    default_ledger, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION, decision=decision,
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                custom = os.path.join(tmp, "custom", "ledger.jsonl")
                os.makedirs(os.path.dirname(custom))
                with open(default_ledger, "rb") as f:
                    ledger_bytes = f.read()
                with open(custom, "wb") as f:
                    f.write(ledger_bytes)
                config = {"discord_webhook_url": self.URL,
                          "line_channel_access_token":
                              self.LINE_TOKEN,
                          "line_to": self.LINE_TO,
                          "ledger": custom}
                config_path = os.path.join(home, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f)
                os.chmod(config_path, 0o600)

                def run(argv):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(argv, out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                # 指定先が正常なら承認提示へ進み、承認つきでは
                # 合成 sender で1経路だけ送れる
                code, out, err = run(["notify-draft", "--json"])
                self.assertEqual(code, 0, err)
                reviewed_sha = json.loads(out)["draft_sha256"]
                code, out, err = run(["notify-send"])
                self.assertEqual(code, 0, err)
                self.assertIn("--confirm-send", out)
                self.assertEqual(sent, [])
                code, out, err = run(
                    ["notify-send", "--channel", "discord",
                     "--confirm-send",
                     "--draft-sha256", reviewed_sha])
                self.assertEqual(code, 0, err)
                self.assertEqual(sent, ["discord"])
                cards = os.path.join(
                    os.path.dirname(custom), "approval_cards.json")
                self.assertTrue(os.path.exists(cards))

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
                             cards):
                    with open(path, "rb") as f:
                        before[path] = f.read()
                sent.clear()

                for argv, verify_tail in (
                        (["notify-send"], "orina verify"),
                        (["notify-send", "--channel", "discord",
                          "--confirm-send",
                          "--draft-sha256", reviewed_sha],
                         "orina verify"),
                        (["notify-send", "--channel", "line",
                          "--confirm-send",
                          "--draft-sha256", reviewed_sha],
                         "orina verify"),
                        (["notify-send", "--lang", "en"],
                         "orina verify"),
                        (["--config", config_path, "notify-send",
                          "--confirm-send",
                          "--draft-sha256", reviewed_sha],
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom, "notify-send",
                          "--confirm-send",
                          "--draft-sha256", reviewed_sha],
                         f"orina --ledger {custom} verify")):
                    code, out, err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    for word in ("--confirm-send", "draft_sha256",
                                 reviewed_sha, self.LINE_TOKEN):
                        self.assertNotIn(word, err, argv)
                self.assertEqual(sent, [])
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
                    json.dump(dict(config, ledger="led.jsonl"), f)
                os.chmod(rel_config, 0o600)
                code, out, err = run(
                    ["--config", rel_config, "notify-send",
                     "--confirm-send",
                     "--draft-sha256", reviewed_sha])
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
                self.assertEqual(sent, [])
                with open(os.path.join(sub, "led.jsonl"), "rb") as f:
                    self.assertEqual(f.read(), before[custom])
        finally:
            orina_notify.send_discord_webhook = orig_discord
            orina_notify.send_line_push = orig_line
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_notify_check_ready_shows_first_send_procedure(self):
        # ready のときだけ、下書き確認→承認→1経路送信→反応確認
        # の順で手順を出す。ready でない経路の送信コマンドは出さず、
        # 値も出さない。実送信はしない
        both = {"discord_webhook_url": self.URL,
                "line_channel_access_token": self.LINE_TOKEN,
                "line_to": self.LINE_TO}
        payload = orina_notify.diagnose_delivery(both, {})
        payload["first_send_procedure"] = \
            orina_notify.first_send_procedure(payload)
        proc = payload["first_send_procedure"]
        self.assertFalse(proc["sent"])
        self.assertTrue(proc["requires_owner_approval"])
        self.assertEqual(
            [step["action"] for step in proc["steps"]],
            ["review_draft", "approve_draft_sha256",
             "send_one_channel", "confirm_reaction"])
        self.assertEqual([step["order"] for step in proc["steps"]],
                         [1, 2, 3, 4])
        self.assertEqual(proc["steps"][0]["command"],
                         "orina notify-draft")
        self.assertIsNone(proc["steps"][1]["command"])
        self.assertEqual(
            proc["steps"][2]["commands"],
            {"discord": "orina notify-send --channel discord "
                        "--confirm-send --draft-sha256 "
                        "<draft_sha256>",
             "line": "orina notify-send --channel line "
                     "--confirm-send --draft-sha256 "
                     "<draft_sha256>"})
        self.assertIn("react <code> ok|fix|stop",
                      proc["steps"][3]["command"])
        ja = orina_notify.render_delivery_diagnosis(payload)
        self.assertIn("初回送信の手順", ja)
        self.assertLess(ja.index("1. 下書き本文"),
                        ja.index("2. 確認した本文"))
        self.assertLess(ja.index("2. 確認した本文"),
                        ja.index("3. 承認後"))
        self.assertLess(ja.index("3. 承認後"),
                        ja.index("4. 届いたこと"))
        en_payload = orina_notify.diagnose_delivery(both, {})
        en_payload["first_send_procedure"] = \
            orina_notify.first_send_procedure(
                en_payload, lang="en")
        en = orina_notify.render_delivery_diagnosis(
            en_payload, lang="en")
        self.assertIn("First-send procedure", en)
        self.assertIn("notify-draft --lang en", en)
        self.assertIn("--channel line --lang en --confirm-send", en)
        self.assertNotIn("synthetic", ja + en + json.dumps(proc))

        # 片方だけ ready / channel 指定では、その経路だけ出す
        payload = orina_notify.diagnose_delivery(
            {"discord_webhook_url": self.URL}, {}, channel="discord")
        proc = orina_notify.first_send_procedure(payload)
        self.assertEqual(list(proc["steps"][2]["commands"]),
                         ["discord"])
        # ready でなければ手順自体を出さない
        payload = orina_notify.diagnose_delivery({}, {})
        self.assertIsNone(
            orina_notify.first_send_procedure(payload))
        payload["first_send_procedure"] = None
        self.assertNotIn(
            "初回送信の手順",
            orina_notify.render_delivery_diagnosis(payload))

        # CLI: 明示した置き場 (空白入り) と権限 chmod が先頭に
        # 来て、JSON と本文の両方に手順が入る。権限は変えない
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None) for key in env_keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "orina home")
                os.mkdir(home)
                config_path = os.path.join(home, "config.json")
                ledger_path = os.path.join(home, "ledger.jsonl")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                os.chmod(config_path, 0o644)
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path, "--ledger", ledger_path,
                     "notify-check", "--json"], out=out, err=err)
                self.assertEqual(code, 0)
                proc = json.loads(out.getvalue())[
                    "first_send_procedure"]
                self.assertEqual(
                    [step["action"] for step in proc["steps"]],
                    ["chmod_config_600", "review_draft",
                     "approve_draft_sha256", "send_one_channel",
                     "confirm_reaction"])
                prefix = shlex.join(
                    ["orina", "--config", config_path,
                     "--ledger", ledger_path])
                self.assertEqual(proc["steps"][1]["command"],
                                 prefix + " notify-draft")
                self.assertEqual(
                    proc["steps"][3]["commands"]["discord"],
                    prefix + " notify-send --channel discord "
                             "--confirm-send --draft-sha256 "
                             "<draft_sha256>")
                self.assertNotIn("synthetic-token", out.getvalue())
                self.assertEqual(
                    os.stat(config_path).st_mode & 0o777, 0o644)
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_check_no_ready_presents_one_setup_channel(self):
        # ready 経路が無ければ、設定する1経路 (既定 discord)
        # だけを提示し、もう一方は設定の承認に含めない。設定の
        # 承認は初回送信の承認ではなく、ready 経路があれば出さない
        payload = orina_notify.diagnose_delivery({}, {})
        setup = orina_notify.first_channel_setup_presentation(payload)
        self.assertFalse(setup["sent"])
        self.assertEqual(setup["setup_channel"], "discord")
        self.assertEqual(setup["other_channel"], "line")
        self.assertFalse(
            setup["other_channel_included_in_setup_approval"])
        self.assertEqual(
            [f["key"] for f in setup["fields_to_set"]],
            ["discord_webhook_url"])
        self.assertTrue(setup["setup_requires_owner_approval"])
        self.assertTrue(setup["value_entered_by_owner_only"])
        self.assertFalse(setup["values_shown"])
        self.assertFalse(
            setup["first_send_included_in_setup_approval"])
        self.assertEqual(setup["verify_command"],
                         "orina notify-check --channel discord")
        payload["first_channel_setup_presentation"] = setup
        ja = orina_notify.render_delivery_diagnosis(payload)
        self.assertIn("まず設定するのは Discord の1経路だけ", ja)
        self.assertIn("設定の承認は初回送信の承認ではなく", ja)
        # LINE 指定では LINE の2項目だけ、英語でも同じ
        payload = orina_notify.diagnose_delivery(
            {}, {}, channel="line")
        setup = orina_notify.first_channel_setup_presentation(
            payload, lang="en")
        self.assertEqual(setup["setup_channel"], "line")
        self.assertEqual(
            [f["key"] for f in setup["fields_to_set"]],
            ["line_channel_access_token", "line_to"])
        payload["first_channel_setup_presentation"] = setup
        en = orina_notify.render_delivery_diagnosis(
            payload, lang="en")
        self.assertIn("Set up only one channel first: LINE", en)
        self.assertIn("notify-check --channel line --lang en", en)
        # ready 経路があれば提示しない。設定が読めなければ
        # 直すことが先で提示しない
        payload = orina_notify.diagnose_delivery(
            {"discord_webhook_url": self.URL}, {})
        self.assertIsNone(
            orina_notify.first_channel_setup_presentation(payload))
        payload = orina_notify.diagnose_delivery(
            None, {}, config_loadable=False,
            config_error="config_invalid_json")
        self.assertIsNone(
            orina_notify.first_channel_setup_presentation(payload))
        self.assertNotIn("synthetic", ja + en + json.dumps(setup))

    def test_notify_check_ready_no_pending_waits_for_boundary(self):
        # ready でも未反応0件なら合成・テスト送信はせず、実
        # boundary が check で記録されるまで待つ形と check への
        # 案内を出す。件数不明・未反応あり・ready でなければ出さない
        payload = orina_notify.diagnose_delivery(
            {"discord_webhook_url": self.URL}, {})
        waiting = orina_notify.waiting_for_boundary(payload, 0)
        self.assertFalse(waiting["sent"])
        self.assertFalse(waiting["synthetic_test_send"])
        self.assertTrue(waiting["requires_owner_approval"])
        self.assertEqual(waiting["check_command"], "orina check")
        self.assertEqual(waiting["draft_command"],
                         "orina notify-draft")
        self.assertIsNone(
            orina_notify.waiting_for_boundary(payload, 1))
        self.assertIsNone(
            orina_notify.waiting_for_boundary(payload, None))
        self.assertIsNone(orina_notify.waiting_for_boundary(
            orina_notify.diagnose_delivery({}, {}), 0))

        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None) for key in env_keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "orina home")
                os.mkdir(home)
                config_path = os.path.join(home, "config.json")
                ledger_path = os.path.join(home, "ledger.jsonl")
                state_path = os.path.join(home, "state file.json")
                baseline_path = os.path.join(
                    home, "baseline file.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                os.chmod(config_path, 0o600)
                argv = ["--config", config_path,
                        "--ledger", ledger_path,
                        "--state", state_path,
                        "--baseline", baseline_path]
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-check", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                body = json.loads(out.getvalue())
                self.assertEqual(
                    body["pending"],
                    {"count": 0, "boundary": 0, "deny": 0,
                     "unknown": 0,
                     "known": True, "reason": None})
                waiting = body["waiting_for_boundary"]
                self.assertFalse(waiting["synthetic_test_send"])
                self.assertEqual(
                    waiting["check_command"],
                    shlex.join(["orina"] + argv + ["check"]))
                self.assertEqual(
                    waiting["draft_command"],
                    shlex.join(["orina", "--config", config_path,
                                "--ledger", ledger_path,
                                "notify-draft"]))
                self.assertIn("wait_for_boundary",
                              body["next_actions"])
                self.assertNotIn("run_notify_draft",
                                 body["next_actions"])
                self.assertNotIn("synthetic-token", out.getvalue())
                # 案内だけで check は実行せず、台帳も作らない
                self.assertFalse(os.path.exists(ledger_path))

                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-check", "--lang", "en"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                self.assertIn("No unreacted boundary / deny / unknown",
                              out.getvalue())
                self.assertIn("Do not send a synthetic or test",
                              out.getvalue())
                self.assertIn(waiting["check_command"],
                              out.getvalue())
                self.assertIn("notify-draft --lang en",
                              out.getvalue())

                # 未反応が1件あれば待つ形は出さず下書き確認へ
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-check", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                body = json.loads(out.getvalue())
                self.assertEqual(body["pending"]["count"], 1)
                self.assertEqual(body["pending"]["boundary"], 1)
                self.assertIsNone(body["waiting_for_boundary"])
                self.assertIn("run_notify_draft",
                              body["next_actions"])

                # 壊れた台帳では0件とは言わず、待つ形も出さない。
                # 設定がそろっていても送信可能にはせず終了コード1
                with open(ledger_path, "w", encoding="utf-8") as f:
                    f.write("not json\n")
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-check", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 1)
                body = json.loads(out.getvalue())
                self.assertFalse(body["pending"]["known"])
                self.assertIsNone(body["pending"]["count"])
                self.assertIsNone(body["waiting_for_boundary"])
                out, err = io.StringIO(), io.StringIO()
                orina_cli.main(argv + ["notify-check"],
                               out=out, err=err)
                self.assertNotIn("未反応の boundary / deny / unknown は0件",
                                 out.getvalue())
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_check_ready_pending_shows_draft_command(self):
        # ready かつ未反応ありなら、明示した置き場を全て
        # 引き継ぐ notify-draft の1コマンドを出す。未反応0件・
        # 件数不明・ready でなければ出さず、値・送信先は出さない
        payload = orina_notify.diagnose_delivery(
            {"discord_webhook_url": self.URL}, {})
        review = orina_notify.pending_review(payload, 2)
        self.assertFalse(review["sent"])
        self.assertTrue(review["requires_owner_approval"])
        self.assertEqual(review["pending_count"], 2)
        self.assertEqual(review["draft_command"],
                         "orina notify-draft")
        self.assertIsNone(orina_notify.pending_review(payload, 0))
        self.assertIsNone(orina_notify.pending_review(payload, None))
        self.assertIsNone(orina_notify.pending_review(
            orina_notify.diagnose_delivery({}, {}), 2))

        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None) for key in env_keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "orina home")
                os.mkdir(home)
                config_path = os.path.join(home, "config.json")
                ledger_path = os.path.join(home, "ledger.jsonl")
                state_path = os.path.join(home, "state file.json")
                baseline_path = os.path.join(
                    home, "baseline file.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                os.chmod(config_path, 0o600)
                argv = ["--config", config_path,
                        "--ledger", ledger_path,
                        "--state", state_path,
                        "--baseline", baseline_path]
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-check", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                body = json.loads(out.getvalue())
                review = body["pending_review"]
                self.assertEqual(review["pending_count"], 1)
                self.assertFalse(review["sent"])
                self.assertEqual(
                    review["draft_command"],
                    shlex.join(["orina"] + argv + ["notify-draft"]))
                self.assertIsNone(body["waiting_for_boundary"])
                self.assertNotIn("synthetic-token", out.getvalue())

                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-check"], out=out, err=err)
                self.assertEqual(code, 0)
                self.assertIn("未反応の boundary / deny / unknown が 1 件",
                              out.getvalue())
                self.assertIn(review["draft_command"],
                              out.getvalue())
                self.assertIn("実送信は本人の承認後",
                              out.getvalue())

                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-check", "--lang", "en"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                self.assertIn("1 unreacted boundary / deny / unknown",
                              out.getvalue())
                self.assertIn("notify-draft --lang en",
                              out.getvalue())

                # 案内どおり打つと未反応の下書きが見える
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-draft", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                self.assertEqual(
                    json.loads(out.getvalue())["pending"], 1)

                # ready でなければ未反応ありでも出さない
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({}, f)
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-check", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 1)
                body = json.loads(out.getvalue())
                self.assertEqual(body["pending"]["count"], 1)
                self.assertIsNone(body["pending_review"])
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_check_maintenance_only_first_send_choice(self):
        # ready・未反応0件・保守要対応だけの下書きは、初回送信へ
        # 自動では含めず、含める/待つの選択を分けて出す。
        # 未反応あり・件数不明・ready でない・要対応なし・
        # 保守未測定では出さず、値・記録パスは出さない
        payload = orina_notify.diagnose_delivery(
            {"discord_webhook_url": self.URL}, {})
        maintenance = orina_notify.maintenance_summary(
            _fresh_record("2026-09-01"), None, as_of=NOW.date())
        self.assertTrue(maintenance["needs_attention"])
        review = orina_notify.maintenance_only_review(
            payload, 0, maintenance)
        self.assertFalse(review["sent"])
        self.assertFalse(
            review["included_in_first_send_by_default"])
        self.assertTrue(review["owner_decision_required"])
        self.assertEqual(review["attention_categories"], ["backup"])
        self.assertEqual(review["unmeasured_categories"],
                         ["revocation"])
        choices = {o["choice"]: o for o in review["options"]}
        self.assertEqual(
            choices["include_as_first_send"]["draft_command"],
            "orina notify-draft")
        self.assertFalse(
            choices["include_as_first_send"]["reaction_code"])
        self.assertFalse(
            choices["include_as_first_send"]["renotify_scheduled"])
        self.assertFalse(
            choices["wait_for_boundary"]["synthetic_test_send"])
        self.assertIsNone(orina_notify.maintenance_only_review(
            payload, 1, maintenance))
        self.assertIsNone(orina_notify.maintenance_only_review(
            payload, None, maintenance))
        self.assertIsNone(orina_notify.maintenance_only_review(
            orina_notify.diagnose_delivery({}, {}), 0, maintenance))
        fresh = orina_notify.maintenance_summary(
            _fresh_record(), _inventory(_entry("e1")),
            as_of=NOW.date())
        self.assertIsNone(orina_notify.maintenance_only_review(
            payload, 0, fresh))
        unmeasured = orina_notify.maintenance_summary(
            None, None, as_of=NOW.date())
        self.assertIsNone(orina_notify.maintenance_only_review(
            payload, 0, unmeasured))

        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None) for key in env_keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "orina home")
                os.mkdir(home)
                config_path = os.path.join(home, "config.json")
                ledger_path = os.path.join(home, "ledger.jsonl")
                record_path = os.path.join(
                    home, "restore record.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                os.chmod(config_path, 0o600)
                with open(record_path, "w", encoding="utf-8") as f:
                    json.dump(_fresh_record("2026-09-01"), f)
                argv = ["--config", config_path,
                        "--ledger", ledger_path]
                check_argv = argv + ["notify-check",
                                     "--restore-record",
                                     record_path]
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(check_argv + ["--json"],
                                      out=out, err=err)
                self.assertEqual(code, 0, err.getvalue())
                body = json.loads(out.getvalue())
                self.assertEqual(body["pending"]["count"], 0)
                self.assertIsNone(body["waiting_for_boundary"])
                self.assertIsNone(body["pending_review"])
                review = body["maintenance_only_review"]
                self.assertEqual(review["attention_categories"],
                                 ["backup"])
                draft_command = review["options"][0][
                    "draft_command"]
                self.assertEqual(draft_command, shlex.join(
                    ["orina"] + argv + ["notify-draft",
                                        "--restore-record",
                                        record_path]))
                # 初回送信手順の下書き確認も同じ記録を引き継ぐ
                steps = body["first_send_procedure"]["steps"]
                self.assertIn(draft_command,
                              [step.get("command") for step in steps])
                self.assertNotIn("synthetic-token", out.getvalue())

                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(check_argv, out=out, err=err)
                self.assertEqual(code, 0)
                self.assertIn("保守要対応だけの下書き", out.getvalue())
                self.assertIn("自動では含めない", out.getvalue())
                self.assertIn("react 不要", out.getvalue())
                self.assertIn("未測定の保守分類: revocation",
                              out.getvalue())
                self.assertNotIn("送る下書きは無い", out.getvalue())

                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    check_argv + ["--lang", "en"], out=out, err=err)
                self.assertEqual(code, 0)
                self.assertIn("maintenance-only draft",
                              out.getvalue())
                self.assertIn("not included in the first send "
                              "automatically", out.getvalue())
                self.assertIn("--restore-record", out.getvalue())
                self.assertIn("--lang en", out.getvalue())

                # 案内どおり打つと保守のみの下書きが見える
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-draft", "--json",
                            "--restore-record", record_path],
                    out=out, err=err)
                self.assertEqual(code, 0)
                draft = json.loads(out.getvalue())
                self.assertEqual(draft["pending"], 0)
                self.assertTrue(draft["draft"])

                # 記録を渡さなければ保守は未測定で、従来どおり
                # 実 boundary 待ち (要対応なしとは言わない)
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-check", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                body = json.loads(out.getvalue())
                self.assertIsNone(body["maintenance_only_review"])
                self.assertIsNotNone(body["waiting_for_boundary"])
                self.assertIsNone(body["maintenance"]["backup"])
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_draft_maintenance_only_approved_send(self):
        # 保守要対応だけの下書きでも、ready な経路ごとに
        # draft_sha256 つきの承認後 notify-send を出す。
        # 反応コード・再通知予定なしを明記し、実送信はしない
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN",
                    "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None)
                 for key in env_keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "orina home")
                os.mkdir(home)
                config_path = os.path.join(home, "config.json")
                ledger_path = os.path.join(home, "ledger.jsonl")
                record_path = os.path.join(
                    home, "restore record.json")
                with open(record_path, "w", encoding="utf-8") as f:
                    json.dump(_fresh_record("2026-09-01"), f)
                both = {"discord_webhook_url": self.URL,
                        "line_channel_access_token":
                            self.LINE_TOKEN,
                        "line_to": self.LINE_TO}

                def run(config, *extra):
                    with open(config_path, "w",
                              encoding="utf-8") as f:
                        json.dump(config, f)
                    os.chmod(config_path, 0o600)
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path,
                         "notify-draft", "--restore-record",
                         record_path, *extra],
                        out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                code, out, err = run(both, "--json")
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertEqual(payload["pending"], 0)
                self.assertTrue(payload["draft"])
                delivery = payload["delivery"]
                self.assertTrue(
                    delivery["approved_send_maintenance_only"])
                self.assertFalse(
                    delivery["approved_send_reaction_code"])
                self.assertFalse(
                    delivery["approved_send_renotify_scheduled"])
                self.assertIsNone(
                    delivery["approved_send_blocked_reason"])
                for channel in ("discord", "line"):
                    command = shlex.join(
                        ["orina", "--config", config_path,
                         "--ledger", ledger_path, "notify-send",
                         "--channel", channel, "--limit", "10",
                         "--restore-record", record_path,
                         "--confirm-send", "--draft-sha256",
                         payload["draft_sha256"]])
                    self.assertEqual(
                        delivery["approved_send_commands"][channel],
                        command)
                self.assertFalse(payload["sent"])
                self.assertNotIn("synthetic-token", out)
                self.assertNotIn(self.LINE_TO, out)

                code, out, _ = run(both)
                self.assertEqual(code, 0)
                self.assertIn("承認後に使う送信コマンド", out)
                self.assertIn("反応コードは無く react 不要", out)
                self.assertIn("再通知の予定も無い", out)
                code, out, _ = run(both, "--lang", "en")
                self.assertEqual(code, 0)
                self.assertTrue(out.isascii(), out)
                self.assertIn("no reaction code", out)
                self.assertIn("no reminder is scheduled", out)
                self.assertIn("--lang en --confirm-send", out)

                # ready な経路が無ければコマンドは出さず、
                # notify-check へ案内する
                code, out, _ = run({}, "--json")
                delivery = json.loads(out)["delivery"]
                self.assertEqual(
                    delivery["approved_send_commands"], {})
                self.assertEqual(
                    delivery["approved_send_blocked_reason"],
                    "no_ready_channel")
                self.assertIn("notify-check",
                              delivery["notify_check_command"])
                code, out, _ = run({})
                self.assertNotIn("notify-send", out)
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_draft_ready_no_pending_waits_for_boundary(self):
        # ready でも未反応0件で下書きも無ければ、合成・テスト
        # 送信はせず実 boundary 待ちと check 継続を明示する
        # (notify-check / doctor と揃える)。未反応あり・ready
        # でない・保守要対応の下書きがあるときは出さない
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None) for key in env_keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "orina home")
                os.mkdir(home)
                config_path = os.path.join(home, "config.json")
                ledger_path = os.path.join(home, "ledger.jsonl")
                state_path = os.path.join(home, "state file.json")
                baseline_path = os.path.join(
                    home, "baseline file.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                os.chmod(config_path, 0o600)
                argv = ["--config", config_path,
                        "--ledger", ledger_path,
                        "--state", state_path,
                        "--baseline", baseline_path]

                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-draft", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                body = json.loads(out.getvalue())
                self.assertEqual(body["pending"], 0)
                waiting = body["waiting_for_boundary"]
                self.assertFalse(waiting["sent"])
                self.assertFalse(waiting["synthetic_test_send"])
                self.assertTrue(
                    waiting["requires_owner_approval"])
                self.assertEqual(
                    waiting["check_command"],
                    shlex.join(["orina"] + argv + ["check"]))
                self.assertEqual(
                    waiting["draft_command"],
                    shlex.join(["orina"] + argv
                               + ["notify-draft"]))
                self.assertNotIn("synthetic-token", out.getvalue())
                self.assertNotIn("notify-send", out.getvalue())
                # 案内だけで check は実行せず、台帳も作らない
                self.assertFalse(os.path.exists(ledger_path))

                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-draft"], out=out, err=err)
                self.assertEqual(code, 0)
                self.assertIn("合成・テスト送信はせず",
                              out.getvalue())
                self.assertIn("check の定期実行を続ける",
                              out.getvalue())
                self.assertIn(waiting["check_command"],
                              out.getvalue())
                self.assertIn("本人の承認後に送る",
                              out.getvalue())

                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-draft", "--lang", "en"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                self.assertIn("Do not send a synthetic or test",
                              out.getvalue())
                self.assertIn("Keep running check regularly",
                              out.getvalue())
                self.assertIn("notify-draft --lang en",
                              out.getvalue())

                # 保守要対応の下書きがあれば送るものがあるため
                # 待つ形は出さない (未反応は0件のまま)
                record_path = os.path.join(home, "restore.json")
                with open(record_path, "w", encoding="utf-8") as f:
                    json.dump(_fresh_record("2026-09-01"), f)
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-draft", "--json",
                            "--restore-record", record_path],
                    out=out, err=err)
                self.assertEqual(code, 0)
                body = json.loads(out.getvalue())
                self.assertEqual(body["pending"], 0)
                self.assertTrue(body["draft"])
                self.assertIsNone(body["waiting_for_boundary"])

                # 未反応が1件あれば待つ形は出さない
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-draft", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                body = json.loads(out.getvalue())
                self.assertEqual(body["pending"], 1)
                self.assertIsNone(body["waiting_for_boundary"])

                # ready でなければ未反応0件でも待つ形は出さない
                os.remove(ledger_path)
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({}, f)
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-draft", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                body = json.loads(out.getvalue())
                self.assertEqual(body["pending"], 0)
                self.assertIsNone(body["waiting_for_boundary"])
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_draft_shows_per_channel_readiness(self):
        # 承認前に送れる経路が分かるよう、notify-draft の表示と
        # JSON へ経路ごとの ready を併記する。値は出さず、
        # 下書き本文と draft_sha256 は変えない
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                config_path = os.path.join(tmp, "config.json")

                def run(config, *extra):
                    with open(config_path, "w", encoding="utf-8") as f:
                        json.dump(config, f)
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path,
                         "notify-draft", *extra],
                        out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                # Discord だけ送れる形。LINE は片方不足を項目で出す
                code, out, _ = run(
                    {"discord_webhook_url": self.URL,
                     "line_channel_access_token": self.LINE_TOKEN})
                self.assertEqual(code, 0)
                self.assertIn("送信経路: Discord: 送れる形 / "
                              "LINE: まだ送れない "
                              "(line_to: 未設定)", out)
                self.assertIn("初回送信は本人の承認後", out)
                self.assertNotIn("もう一方へは送らない", out)
                self.assertNotIn("synthetic-token", out)
                self.assertNotIn("synthetic-line-token", out)
                # 明示した置き場は承認後コマンドへ引き継ぐ
                self.assertIn(shlex.quote(config_path), out)
                code, out, _ = run(
                    {"discord_webhook_url": self.URL,
                     "line_channel_access_token": self.LINE_TOKEN},
                    "--json")
                payload = json.loads(out)
                delivery = payload["delivery"]
                self.assertEqual(delivery["ready_channels"],
                                 ["discord"])
                self.assertFalse(delivery["both_channels_ready"])
                self.assertEqual(
                    delivery["channels"]["line"]["fields"],
                    {"line_channel_access_token": "ok",
                     "line_to": "missing"})
                self.assertFalse(delivery["sent"])
                self.assertFalse(payload["sent"])
                # ready 併記で下書きと承認ダイジェストは変わらない
                plain = orina_notify.draft_from_ledger(ledger_path)
                self.assertEqual(payload["draft"], plain["draft"])
                self.assertEqual(payload["draft_sha256"],
                                 plain["draft_sha256"])
                self.assertNotIn("synthetic-token", out)
                self.assertNotIn("synthetic-line-token", out)

                # 両方送れる形では1経路だけ送る注意も併記する
                code, out, _ = run(
                    {"discord_webhook_url": self.URL,
                     "line_channel_access_token": self.LINE_TOKEN,
                     "line_to": self.LINE_TO}, "--lang", "en")
                self.assertEqual(code, 0)
                self.assertTrue(out.isascii(), out)
                self.assertIn("Delivery channels: Discord: ready "
                              "to send / LINE: ready to send", out)
                self.assertIn("only to the single channel", out)
                self.assertNotIn("synthetic-token", out)
                self.assertNotIn("synthetic-line-token", out)

                # どちらも送れない形では notify-check へ案内する
                code, out, _ = run({})
                self.assertEqual(code, 0)
                self.assertIn("Discord: まだ送れない", out)
                self.assertIn("送れる経路はない", out)
                self.assertIn("orina notify-check", out)

                # 形の違う環境変数が正しい設定を隠せば ready にしない
                os.environ["ORINA_DISCORD_WEBHOOK_URL"] = (
                    "https://evil.example/synthetic-token")
                try:
                    code, out, _ = run(
                        {"discord_webhook_url": self.URL}, "--json")
                finally:
                    os.environ.pop("ORINA_DISCORD_WEBHOOK_URL", None)
                delivery = json.loads(out)["delivery"]
                self.assertEqual(delivery["ready_channels"], [])
                self.assertEqual(
                    delivery["channels"]["discord"]["fields"]
                    ["discord_webhook_url"], "invalid_shape")
                self.assertNotIn("synthetic-token", out)
                self.assertNotIn("synthetic-line-token", out)
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_draft_approved_send_commands(self):
        # 未反応があり ready な経路があるときだけ、承認後に
        # 使う notify-send を経路ごとに draft_sha256 つきで
        # 出す。確認・承認なしでは送れないと明記し、表示
        # 自体は送信しない。ready でない経路・未反応なし・
        # 打ち切り済みではコマンドを出さない
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "orina home")
                os.makedirs(home)
                ledger_path = os.path.join(home, "ledger.jsonl")
                config_path = os.path.join(home, "config.json")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})

                def run(config, *extra):
                    with open(config_path, "w", encoding="utf-8") as f:
                        json.dump(config, f)
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path,
                         "notify-draft", *extra],
                        out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                both = {"discord_webhook_url": self.URL,
                        "line_channel_access_token": self.LINE_TOKEN,
                        "line_to": self.LINE_TO}
                code, out, _ = run(both, "--limit", "3")
                self.assertEqual(code, 0)
                self.assertIn("承認後に使う送信コマンド", out)
                self.assertIn("承認するまでは打たない", out)
                self.assertIn("確認・承認なしでは送れない", out)
                self.assertIn("初回送信は ready な2経路のどちらか"
                              "1経路だけに絞る", out)
                plain = orina_notify.draft_from_ledger(
                    ledger_path, limit=3)
                for channel, label in (("discord", "Discord"),
                                       ("line", "LINE")):
                    command = shlex.join(
                        ["orina", "--config", config_path,
                         "--ledger", ledger_path, "notify-send",
                         "--channel", channel, "--limit", "3",
                         "--confirm-send", "--draft-sha256",
                         plain["draft_sha256"]])
                    self.assertIn(f"  {label}: {command}", out)
                self.assertNotIn("synthetic-token", out)
                self.assertNotIn("synthetic-line-token", out)
                self.assertNotIn(self.LINE_TO, out)

                code, out, _ = run(both, "--limit", "3", "--json")
                payload = json.loads(out)
                delivery = payload["delivery"]
                self.assertEqual(
                    list(delivery["approved_send_commands"]),
                    ["discord", "line"])
                self.assertTrue(
                    delivery["approved_send_requires_approval"])
                self.assertIsNone(
                    delivery["approved_send_blocked_reason"])
                self.assertFalse(delivery["sent"])
                self.assertFalse(payload["sent"])
                # コマンド併記で下書きと承認ダイジェストは不変
                self.assertEqual(payload["draft_sha256"],
                                 plain["draft_sha256"])

                # 片方だけ ready ならその経路だけ。英語でも同じ
                code, out, _ = run(
                    {"line_channel_access_token": self.LINE_TOKEN,
                     "line_to": self.LINE_TO}, "--lang", "en")
                self.assertEqual(code, 0)
                self.assertTrue(out.isascii(), out)
                self.assertIn("only after approval", out)
                self.assertIn("  LINE: orina", out)
                self.assertNotIn("  Discord: orina", out)
                self.assertIn("--lang en --confirm-send", out)

                # ready な経路が無ければコマンドは出さない
                code, out, _ = run({}, "--json")
                delivery = json.loads(out)["delivery"]
                self.assertEqual(delivery["approved_send_commands"],
                                 {})
                self.assertEqual(
                    delivery["approved_send_blocked_reason"],
                    "no_ready_channel")
                code, out, _ = run({})
                self.assertNotIn("notify-send", out)

                # 未反応が無ければ ready でも出さない
                empty = os.path.join(home, "empty.jsonl")
                out_io, err_io = io.StringIO(), io.StringIO()
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(both, f)
                code = orina_cli.main(
                    ["--config", config_path, "--ledger", empty,
                     "notify-draft", "--json"],
                    out=out_io, err=err_io)
                self.assertEqual(code, 0, err_io.getvalue())
                delivery = json.loads(
                    out_io.getvalue())["delivery"]
                self.assertEqual(delivery["approved_send_commands"],
                                 {})
                self.assertEqual(
                    delivery["approved_send_blocked_reason"],
                    "no_pending")

                # 打ち切り済みは打っても送れないので出さず、
                # 間隔内は時刻を添えて --force は付けない
                class Args:
                    config = config_path
                    ledger = ledger_path
                    limit = 10
                    restore_record = ""
                    revocation_inventory = ""
                    lang = "ja"
                base = {"pending": 1, "draft": "x",
                        "draft_sha256": "a" * 64,
                        "delivery": {"ready_channels": ["discord"]}}
                exhausted = dict(base, renotify={
                    "exhausted": True, "eligible": False})
                commands, blocked = \
                    orina_cli._notify_draft_approved_send(
                        Args(), exhausted)
                self.assertEqual((commands, blocked),
                                 ({}, "renotify_exhausted"))
                exhausted["delivery"] = {
                    "approved_send_commands": {},
                    "approved_send_blocked_reason": blocked}
                rendered = \
                    orina_cli._render_notify_draft_approved_send(
                        Args(), exhausted)
                self.assertIn("送信コマンドは出さない", rendered)
                self.assertNotIn("notify-send", rendered)
                waiting = dict(base, renotify={
                    "exhausted": False, "eligible": False,
                    "next_eligible_at": "2026-12-12T00:00:00+09:00"})
                commands, blocked = \
                    orina_cli._notify_draft_approved_send(
                        Args(), waiting)
                self.assertIsNone(blocked)
                self.assertNotIn("--force-renotify",
                                 commands["discord"])
                waiting["delivery"] = {
                    "approved_send_commands": commands,
                    "approved_send_blocked_reason": None}
                rendered = \
                    orina_cli._render_notify_draft_approved_send(
                        Args(), waiting)
                self.assertIn("2026-12-12T00:00:00+09:00", rendered)
                self.assertIn("送らず止まる", rendered)
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_draft_first_send_one_channel_only(self):
        # ready が2経路あるとき、初回送信はどちらか1経路
        # だけに絞る提示を出す。両経路への同時送信は初回に
        # 含めず、もう一方は初回の承認に含めない。1経路だけ
        # なら提示自体を出さない。実送信は承認後で値は出さない
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                config_path = os.path.join(tmp, "config.json")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})

                def run(config, *extra):
                    with open(config_path, "w", encoding="utf-8") as f:
                        json.dump(config, f)
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path,
                         "notify-draft", *extra],
                        out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                both = {"discord_webhook_url": self.URL,
                        "line_channel_access_token": self.LINE_TOKEN,
                        "line_to": self.LINE_TO}
                code, out, _ = run(both)
                self.assertEqual(code, 0)
                self.assertIn("どちらか1経路だけに絞る", out)
                self.assertIn("両経路への同時送信は初回に含めず", out)
                self.assertIn("もう一方は初回の承認に含めない", out)
                self.assertIn("届いたことを確かめてから", out)
                self.assertIn("改めて承認する", out)
                self.assertNotIn("synthetic-token", out)
                self.assertNotIn(self.LINE_TO, out)

                code, out, _ = run(both, "--json")
                delivery = json.loads(out)["delivery"]
                selection = delivery[
                    "approved_send_first_send_selection"]
                self.assertEqual(selection["ready_channels"],
                                 ["discord", "line"])
                self.assertEqual(
                    selection["first_send_channel_limit"], 1)
                self.assertTrue(selection["choose_one_channel_only"])
                self.assertFalse(
                    selection["both_channels_in_first_send"])
                self.assertFalse(selection[
                    "other_channel_included_in_first_approval"])
                self.assertTrue(selection[
                    "confirm_delivery_before_other_channel"])
                self.assertTrue(
                    selection["requires_owner_approval"])
                self.assertFalse(selection["sent"])
                self.assertFalse(delivery["sent"])

                # 英語でも同じで、ASCII のみ
                code, out, _ = run(both, "--lang", "en")
                self.assertEqual(code, 0)
                self.assertTrue(out.isascii(), out)
                self.assertIn("choose only one of the two", out)
                self.assertIn("Sending to both at once is not "
                              "part of the first send", out)
                self.assertIn("not included in the first approval",
                              out)

                # 1経路だけなら絞る提示は出ない
                code, out, _ = run(
                    {"discord_webhook_url": self.URL}, "--json")
                delivery = json.loads(out)["delivery"]
                self.assertIsNone(delivery[
                    "approved_send_first_send_selection"])
                code, out, _ = run({"discord_webhook_url": self.URL})
                self.assertNotIn("どちらか1経路だけに絞る", out)

                # ready が無ければ提示もコマンドも出ない
                code, out, _ = run({}, "--json")
                delivery = json.loads(out)["delivery"]
                self.assertIsNone(delivery[
                    "approved_send_first_send_selection"])
                self.assertEqual(
                    delivery["approved_send_commands"], {})
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_draft_single_ready_channel_other_excluded(self):
        # ready が1経路だけのとき、もう一方は初回送信にも
        # 初回の承認にも含めず、設定後に改めて承認する提示を
        # 出す。2経路・0経路では出さない。実送信は承認後
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                config_path = os.path.join(tmp, "config.json")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})

                def run(config, *extra):
                    with open(config_path, "w", encoding="utf-8") as f:
                        json.dump(config, f)
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path,
                         "notify-draft", *extra],
                        out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                # Discord だけ ready
                code, out, _ = run(
                    {"discord_webhook_url": self.URL})
                self.assertEqual(code, 0)
                self.assertIn("ready なのは Discord だけ", out)
                self.assertIn("もう一方の LINE は初回送信にも"
                              "初回の承認にも含めず", out)
                self.assertIn("設定した後に改めて承認してから送る",
                              out)
                self.assertNotIn("どちらか1経路だけに絞る", out)
                self.assertNotIn("synthetic-token", out)

                code, out, _ = run(
                    {"discord_webhook_url": self.URL}, "--json")
                delivery = json.loads(out)["delivery"]
                single = delivery[
                    "approved_send_single_ready_channel"]
                self.assertEqual(single["ready_channel"], "discord")
                self.assertEqual(single["other_channel"], "line")
                self.assertFalse(single["other_channel_ready"])
                self.assertFalse(single[
                    "other_channel_included_in_first_send"])
                self.assertFalse(single[
                    "other_channel_included_in_first_approval"])
                self.assertTrue(single[
                    "approve_other_channel_afresh_after_setup"])
                self.assertTrue(single["requires_owner_approval"])
                self.assertFalse(single["sent"])
                self.assertIsNone(delivery[
                    "approved_send_first_send_selection"])
                self.assertEqual(
                    list(delivery["approved_send_commands"]),
                    ["discord"])

                # LINE だけ ready、英語でも同じで ASCII のみ
                line_only = {
                    "line_channel_access_token": self.LINE_TOKEN,
                    "line_to": self.LINE_TO}
                code, out, _ = run(line_only, "--lang", "en")
                self.assertEqual(code, 0)
                self.assertTrue(out.isascii(), out)
                self.assertIn("Only LINE is ready", out)
                self.assertIn("The other channel (Discord) is "
                              "not included in the first send or "
                              "the first approval", out)
                self.assertIn("after setting it up, approve it "
                              "afresh", out)
                self.assertNotIn("synthetic-line-token", out)
                self.assertNotIn(self.LINE_TO, out)
                code, out, _ = run(line_only, "--json")
                single = json.loads(out)["delivery"][
                    "approved_send_single_ready_channel"]
                self.assertEqual(single["ready_channel"], "line")
                self.assertEqual(single["other_channel"], "discord")

                # 2経路では1経路選択の提示に譲り、0経路では出ない
                both = {"discord_webhook_url": self.URL,
                        "line_channel_access_token": self.LINE_TOKEN,
                        "line_to": self.LINE_TO}
                for config in (both, {}):
                    code, out, _ = run(config, "--json")
                    self.assertEqual(code, 0)
                    self.assertIsNone(json.loads(out)["delivery"][
                        "approved_send_single_ready_channel"])
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_draft_delivery_confirmation_after_send(self):
        # 初回送信の提示には、送信後に届いたことを確かめる
        # 確認欄と、届かない場合に再送せず設定確認へ戻る
        # 条件を添える。ready が無い・下書きが無いときは
        # 出さない。実送信・再送は承認後で値は出さない
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "orina home")
                os.makedirs(home)
                ledger_path = os.path.join(home, "ledger.jsonl")
                config_path = os.path.join(home, "config.json")
                state_path = os.path.join(home, "state.json")
                baseline_path = os.path.join(home, "baseline.json")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})

                def run(config, *extra):
                    with open(config_path, "w", encoding="utf-8") as f:
                        json.dump(config, f)
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path,
                         "--state", state_path,
                         "--baseline", baseline_path,
                         "notify-draft", *extra],
                        out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                # 1経路でも2経路でも確認欄が出る
                for config in (
                        {"discord_webhook_url": self.URL},
                        {"discord_webhook_url": self.URL,
                         "line_channel_access_token": self.LINE_TOKEN,
                         "line_to": self.LINE_TO}):
                    code, out, _ = run(config)
                    self.assertEqual(code, 0)
                    self.assertIn("送信後の確認欄: 送った経路 ___ / "
                                  "届いたか (はい・いいえ) ___ / "
                                  "確認時刻 ___", out)
                    self.assertIn("届いたと記録した場合はその経路"
                                  "だけを初回完了とし、もう一方は"
                                  "初回完了にも初回の承認にも"
                                  "含めず、必要なら改めて承認して"
                                  "から送る。その改めての承認提示は"
                                  "もう一方の1経路だけに出し、届いた"
                                  "経路は含めない", out)
                    self.assertIn("届いていなければ再送せず、"
                                  "設定確認へ戻る", out)
                    self.assertIn("設定を直した後の再送は初回の"
                                  "承認に含めず、改めて承認する", out)
                    self.assertNotIn("synthetic-token", out)
                    self.assertNotIn(self.LINE_TO, out)

                code, out, _ = run(
                    {"discord_webhook_url": self.URL}, "--json")
                delivery = json.loads(out)["delivery"]
                confirmation = delivery[
                    "approved_send_delivery_confirmation"]
                self.assertEqual(confirmation["ready_channels"],
                                 ["discord"])
                self.assertTrue(confirmation["confirm_after_send"])
                self.assertEqual(
                    confirmation["confirmation_record"],
                    {"sent_channel": None, "arrived": None,
                     "checked_at": None})
                self.assertEqual(
                    confirmation["arrival_outcome"],
                    {"when_arrived": {
                        "arrived_channel_first_send_complete": True,
                        "only_arrived_channel_first_send_complete":
                            True,
                        "other_channel_first_send_complete": False,
                        "other_channel_included_in_first_approval":
                            False,
                        "approve_other_channel_afresh": True,
                        "other_channel_send_requires_owner_approval":
                            True,
                        "other_channel_reapproval_presentation": {
                            "present_only_other_channel": True,
                            "by_arrived_channel": {"discord": {
                                "arrived_channel": "discord",
                                "present_channel": "line",
                                "presented_channels": ["line"],
                                "arrived_channel_included": False,
                                "other_channel_ready": False,
                                "present_after_setup_if_not_ready":
                                    True,
                                "requires_fresh_owner_approval":
                                    True,
                                "sent": False}}}},
                     "when_not_arrived": {
                         "any_channel_first_send_complete": False,
                         "other_channel_reapproval_presented": False},
                     "recording_sends_nothing": True})
                # 2経路とも ready なら、届いた経路ごとに提示は
                # もう一方の1経路だけ (届いた経路は含めない)
                code, out, _ = run(
                    {"discord_webhook_url": self.URL,
                     "line_channel_access_token": self.LINE_TOKEN,
                     "line_to": self.LINE_TO}, "--json")
                presentation = json.loads(out)["delivery"][
                    "approved_send_delivery_confirmation"][
                    "arrival_outcome"]["when_arrived"][
                    "other_channel_reapproval_presentation"]
                self.assertTrue(
                    presentation["present_only_other_channel"])
                self.assertEqual(
                    {k: (v["present_channel"],
                         v["presented_channels"],
                         v["arrived_channel_included"],
                         v["other_channel_ready"],
                         v["present_after_setup_if_not_ready"],
                         v["sent"])
                     for k, v in
                     presentation["by_arrived_channel"].items()},
                    {"discord": ("line", ["line"], False, True,
                                 False, False),
                     "line": ("discord", ["discord"], False, True,
                              False, False)})
                self.assertNotIn("synthetic-token", out)
                self.assertNotIn(self.LINE_TO, out)
                self.assertTrue(
                    confirmation["do_not_resend_if_not_arrived"])
                self.assertTrue(confirmation[
                    "return_to_setup_check_if_not_arrived"])
                self.assertFalse(confirmation[
                    "resend_included_in_first_approval"])
                self.assertTrue(
                    confirmation["reapprove_before_any_resend"])
                self.assertTrue(
                    confirmation["requires_owner_approval"])
                self.assertFalse(confirmation["sent"])
                self.assertFalse(delivery["sent"])
                # 設定確認は明示した置き場 (空白入り) を引き継ぐ
                self.assertEqual(
                    shlex.split(confirmation["setup_check_command"]),
                    ["orina", "--config", config_path,
                     "--ledger", ledger_path,
                     "--state", state_path,
                     "--baseline", baseline_path, "notify-check"])

                # 英語でも同じで、ASCII のみ・言語も引き継ぐ
                code, out, _ = run(
                    {"discord_webhook_url": self.URL}, "--lang", "en")
                self.assertEqual(code, 0)
                self.assertTrue(out.isascii(), out)
                self.assertIn("fill in the delivery confirmation",
                              out)
                self.assertIn("only that channel counts as "
                              "first-send complete; the other "
                              "channel is neither first-send "
                              "complete nor included in the "
                              "first approval, so approve it "
                              "afresh", out)
                self.assertIn("That fresh-approval presentation "
                              "covers only the other channel and "
                              "does not include the channel that "
                              "arrived", out)
                self.assertIn("If it did not arrive, do not "
                              "resend; go back to checking the "
                              "setup", out)
                self.assertIn("needs fresh approval", out)
                code, out, _ = run(
                    {"discord_webhook_url": self.URL},
                    "--lang", "en", "--json")
                confirmation = json.loads(out)["delivery"][
                    "approved_send_delivery_confirmation"]
                self.assertEqual(
                    shlex.split(confirmation["setup_check_command"])[-2:],
                    ["--lang", "en"])

                # ready が無ければ確認欄も出ない
                code, out, _ = run({}, "--json")
                self.assertIsNone(json.loads(out)["delivery"][
                    "approved_send_delivery_confirmation"])
                code, out, _ = run({})
                self.assertNotIn("送信後の確認欄", out)
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_both_ready_discord_send_line_stays_first_send_incomplete(self):
        # 両経路readyでDiscordへ合成送信してもLINE側へは
        # 届かず、到着を記録してもLINEは初回未完了で、
        # 別承認提示はLINEの1経路だけになる。設定・実送信は
        # 承認後で、合成openerだけで測る
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        calls = []

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _size=-1):
                return b'{"id": "1"}'

        def synthetic_opener(request, timeout):
            calls.append(request.full_url)
            return Response()

        original = orina_notify._default_opener
        orina_notify._default_opener = synthetic_opener
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(
                        {"discord_webhook_url": self.URL,
                         "line_channel_access_token":
                             self.LINE_TOKEN,
                         "line_to": self.LINE_TO}, f)
                os.chmod(config_path, 0o600)
                ledger.append(
                    ledger_path, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY,
                        "R-GUARDIAN-FIRST-SEEN",
                        "初出の接続元は境界扱いで記録し、"
                        "遮断はしない", "attempts=1"),
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                argv = ["--config", config_path,
                        "--ledger", ledger_path]

                def draft():
                    out, err = io.StringIO(), io.StringIO()
                    self.assertEqual(orina_cli.main(
                        argv + ["notify-draft", "--json"],
                        out=out, err=err), 0, err.getvalue())
                    return json.loads(out.getvalue())

                payload = draft()
                delivery = payload["delivery"]
                self.assertEqual(delivery["ready_channels"],
                                 ["discord", "line"])
                self.assertEqual(
                    list(delivery["approved_send_commands"]),
                    ["discord", "line"])

                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    argv + ["notify-send", "--channel", "discord",
                            "--confirm-send", "--draft-sha256",
                            payload["draft_sha256"]],
                    out=out, err=err)
                self.assertEqual(code, 0, err.getvalue())
                # 合成openerへはDiscordの1回だけで、LINEの
                # 送信先URLへは届いていない
                self.assertEqual(calls, [self.URL + "?wait=true"])
                self.assertIn("Discordだけへ送信した",
                              out.getvalue())
                self.assertNotIn("synthetic", out.getvalue()
                                 + err.getvalue())
                self.assertNotIn(self.LINE_TO,
                                 out.getvalue() + err.getvalue())
                sends = [r for r in ledger.read_all(ledger_path)
                         if r["action"] == "external_send"]
                self.assertEqual(
                    [(r["result"], r["detail"]["channel"])
                     for r in sends],
                    [("intent", "discord_webhook"),
                     ("done", "discord_webhook")])

                # 到着記録後もLINEは初回未完了で、別承認提示は
                # LINEの1経路だけ (届いたDiscordは含めない)
                confirmation = draft()["delivery"][
                    "approved_send_delivery_confirmation"]
                outcome = confirmation["arrival_outcome"][
                    "when_arrived"]
                self.assertTrue(
                    outcome["arrived_channel_first_send_complete"])
                self.assertTrue(outcome[
                    "only_arrived_channel_first_send_complete"])
                self.assertFalse(
                    outcome["other_channel_first_send_complete"])
                self.assertFalse(outcome[
                    "other_channel_included_in_first_approval"])
                self.assertTrue(
                    outcome["approve_other_channel_afresh"])
                presentation = outcome[
                    "other_channel_reapproval_presentation"][
                        "by_arrived_channel"]["discord"]
                self.assertEqual(
                    presentation["presented_channels"], ["line"])
                self.assertFalse(
                    presentation["arrived_channel_included"])
                self.assertTrue(presentation["other_channel_ready"])
                self.assertTrue(
                    presentation["requires_fresh_owner_approval"])
                self.assertFalse(presentation["sent"])
                self.assertEqual(len(calls), 1)
        finally:
            orina_notify._default_opener = original
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_both_ready_approval_card_cannot_send_other_channel(self):
        # 両経路readyでも初回送信の承認提示は経路ごとに分かれ、
        # 片方 (Discord) の承認カードでは他方 (LINE) へ送れない。
        # 同じ本文でも送信先指紋・target が違えば束縛が一致せず、
        # handler は呼ばれない。設定・実送信は承認後で合成のみ
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(
                        {"discord_webhook_url": self.URL,
                         "line_channel_access_token":
                             self.LINE_TOKEN,
                         "line_to": self.LINE_TO}, f)
                os.chmod(config_path, 0o600)
                ledger.append(
                    ledger_path, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY,
                        "R-GUARDIAN-FIRST-SEEN",
                        "初出の接続元は境界扱いで記録し、"
                        "遮断はしない", "attempts=1"),
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(orina_cli.main(
                    ["--config", config_path,
                     "--ledger", ledger_path,
                     "notify-draft", "--json"],
                    out=out, err=err), 0, err.getvalue())
                payload = json.loads(out.getvalue())
                delivery = payload["delivery"]
                self.assertEqual(delivery["ready_channels"],
                                 ["discord", "line"])
                selection = delivery[
                    "approved_send_first_send_selection"]
                self.assertTrue(selection["choose_one_channel_only"])
                self.assertFalse(
                    selection["both_channels_in_first_send"])
                self.assertFalse(selection[
                    "other_channel_included_in_first_approval"])
                commands = delivery["approved_send_commands"]
                self.assertEqual(list(commands), ["discord", "line"])
                for chan, other in (("discord", "line"),
                                    ("line", "discord")):
                    self.assertIn("--channel " + chan,
                                  commands[chan])
                    self.assertNotIn("--channel " + other,
                                     commands[chan])
                    self.assertIn(payload["draft_sha256"],
                                  commands[chan])

                # Discord だけを承認したカードで LINE 操作を
                # 実行しようとしても束縛不一致で止まり、
                # handler は呼ばれずカードも消費されない
                cards = approval_cards.ApprovalCards(
                    os.path.join(tmp, "approval_cards.json"))
                discord_op = gate.Operation(
                    action="external_send",
                    scope=orina_notify.webhook_fingerprint(self.URL),
                    target="discord-webhook",
                    payload_text=payload["draft"])
                line_op = gate.Operation(
                    action="external_send",
                    scope=orina_notify.line_fingerprint(
                        self.LINE_TOKEN, self.LINE_TO),
                    target="line-push",
                    payload_text=payload["draft"])
                card = cards.request(
                    discord_op, summary="Discordへ通知を送る",
                    reason="synthetic", requested_by="orina",
                    evidence=[payload["draft_sha256"]],
                    ttl_seconds=3600)
                card = cards.approve(
                    card.id, approver="local:synthetic",
                    reason="synthetic approval for discord only")
                sent = []
                effect = gate.EffectExecutor(
                    name="orina-notify", action="external_send",
                    handler=lambda op: sent.append(op.target))
                with self.assertRaises(gate.GateBlocked):
                    gate.execute_with_approved(
                        line_op, effect, approval_cards=cards,
                        card_id=card.id, consumer="orina-notify",
                        tier="light", source="orina:notify",
                        actor="orina", ledger_path=ledger_path)
                self.assertEqual(sent, [])
                # 承認した Discord 側は1回だけ通り、再利用は止まる
                gate.execute_with_approved(
                    discord_op, effect, approval_cards=cards,
                    card_id=card.id, consumer="orina-notify",
                    tier="light", source="orina:notify",
                    actor="orina", ledger_path=ledger_path)
                self.assertEqual(sent, ["discord-webhook"])
                with self.assertRaises(gate.GateBlocked):
                    gate.execute_with_approved(
                        line_op, effect, approval_cards=cards,
                        card_id=card.id, consumer="orina-notify",
                        tier="light", source="orina:notify",
                        actor="orina", ledger_path=ledger_path)
                self.assertEqual(sent, ["discord-webhook"])
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_draft_setup_check_command(self):
        # 未反応があるのに ready な経路が無いときだけ、明示
        # した置き場を引き継ぐ notify-check の1コマンドを出す
        # (値・送信先は出さず、設定と初回送信は承認後)
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "orina home")
                os.makedirs(home)
                ledger_path = os.path.join(home, "ledger.jsonl")
                config_path = os.path.join(home, "config.json")
                state_path = os.path.join(home, "state.json")
                baseline_path = os.path.join(home, "baseline.json")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                places = ["--config", config_path,
                          "--ledger", ledger_path,
                          "--state", state_path,
                          "--baseline", baseline_path]

                def run(config, *extra, ledger_file=None):
                    with open(config_path, "w", encoding="utf-8") as f:
                        json.dump(config, f)
                    argv = list(places)
                    if ledger_file is not None:
                        argv[3] = ledger_file
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        argv + ["notify-draft", *extra],
                        out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                # LINE の送信先だけでは ready にならない。
                # その値自体は表示へ出さない
                bad = {"line_to": self.LINE_TO}
                command = shlex.join(
                    ["orina"] + places + ["notify-check"])
                code, out, _ = run(bad)
                self.assertEqual(code, 0)
                self.assertIn("まだ送れない。不足を確認する", out)
                self.assertIn(command, out)
                self.assertIn("送信先設定と初回送信は本人の承認後", out)
                self.assertNotIn("notify-send", out)
                self.assertNotIn(self.LINE_TO, out)

                code, out, _ = run(bad, "--json")
                payload = json.loads(out)
                self.assertEqual(
                    payload["delivery"]["notify_check_command"],
                    command)
                self.assertFalse(payload["delivery"]["sent"])
                plain = orina_notify.draft_from_ledger(ledger_path)
                self.assertEqual(payload["draft_sha256"],
                                 plain["draft_sha256"])

                # 英語では言語も引き継ぐ
                code, out, _ = run(bad, "--lang", "en")
                self.assertEqual(code, 0)
                self.assertTrue(out.isascii(), out)
                self.assertIn(command + " --lang en", out)
                self.assertIn("wait for the owner's approval", out)

                # 案内どおり打つと不足が見え、送信はしない
                out_io, err_io = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    places + ["notify-check"],
                    out=out_io, err=err_io)
                self.assertEqual(code, 1)
                self.assertIn("discord_webhook_url",
                              out_io.getvalue())
                self.assertNotIn(self.LINE_TO, out_io.getvalue())

                # ready な経路があれば出さない
                code, out, _ = run(
                    {"discord_webhook_url": self.URL}, "--json")
                self.assertIsNone(json.loads(out)["delivery"]
                                  ["notify_check_command"])
                code, out, _ = run({"discord_webhook_url": self.URL})
                self.assertNotIn("不足を確認する", out)

                # 未反応が無ければ、ready でなくても出さない
                empty = os.path.join(home, "empty.jsonl")
                code, out, _ = run({}, "--json", ledger_file=empty)
                self.assertIsNone(json.loads(out)["delivery"]
                                  ["notify_check_command"])
                code, out, _ = run({}, ledger_file=empty)
                self.assertNotIn("不足を確認する", out)
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_notify_check_chmod_command_copyable(self):
        # 権限が広いときは doctor と同じく、そのまま打てる
        # chmod 600 <設定パス> を添える (実行は本人が行う)
        config = {"discord_webhook_url": self.URL}
        path = "/tmp/orina home/config.json"
        payload = orina_notify.diagnose_delivery(
            config, {}, config_too_open=True,
            config_permissions="0o644", config_path=path)
        command = shlex.join(["chmod", "600", path])
        self.assertEqual(payload["chmod_command"], command)
        ja = orina_notify.render_delivery_diagnosis(payload)
        self.assertIn(f"権限を0600にする ({command})", ja)
        en = orina_notify.render_delivery_diagnosis(
            payload, lang="en")
        self.assertIn(f"permissions to 0600 ({command})", en)
        self.assertNotIn("synthetic", ja + en)
        # パスが分からない診断では置き換え先を明示する
        payload = orina_notify.diagnose_delivery(
            config, {}, config_too_open=True)
        self.assertIsNone(payload["chmod_command"])
        self.assertIn(
            "chmod 600 <設定ファイルのパス>",
            orina_notify.render_delivery_diagnosis(payload))
        self.assertIn(
            "chmod 600 <config file path>",
            orina_notify.render_delivery_diagnosis(
                payload, lang="en"))
        # 権限が正常ならコマンドも案内も出さない
        payload = orina_notify.diagnose_delivery(
            config, {}, config_path=path)
        self.assertIsNone(payload["chmod_command"])
        self.assertNotIn(
            "chmod",
            orina_notify.render_delivery_diagnosis(payload))

        # CLI 経由でも実際の置き場で出し、権限は変えない
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.get(key) for key in env_keys}
        try:
            for key in env_keys:
                os.environ.pop(key, None)
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "orina home")
                os.mkdir(home)
                config_path = os.path.join(home, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f)
                os.chmod(config_path, 0o644)
                command = shlex.join(["chmod", "600", config_path])
                for extra, needle in (
                        ([], command), (["--json"], command),
                        (["--lang", "en"], command)):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path, "notify-check"]
                        + extra, out=out, err=err)
                    self.assertEqual(code, 0)
                    self.assertIn(needle, out.getvalue())
                    self.assertNotIn("synthetic-token",
                                     out.getvalue())
                self.assertEqual(
                    os.stat(config_path).st_mode & 0o777, 0o644)
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_cli_notify_check_config_permissions_and_broken_config(self):
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.get(key) for key in env_keys}
        try:
            for key in env_keys:
                os.environ.pop(key, None)
            with tempfile.TemporaryDirectory() as tmp:
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": self.URL}, f)
                os.chmod(config_path, 0o644)
                # 空の環境変数は無視され、設定ファイルの値で ready。
                # 権限が広いことは警告として出す (変更はしない)
                os.environ["ORINA_DISCORD_WEBHOOK_URL"] = ""
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path, "notify-check",
                     "--channel", "discord", "--json"],
                    out=out, err=err)
                self.assertEqual(code, 0)
                payload = json.loads(out.getvalue())
                self.assertTrue(payload["ready"])
                self.assertTrue(payload["config"]["too_open"])
                self.assertIn("config_permissions_too_open",
                              payload["warnings"])
                self.assertIn("chmod_config_600",
                              payload["next_actions"])
                self.assertNotIn("synthetic-token", out.getvalue())
                self.assertEqual(
                    os.stat(config_path).st_mode & 0o777, 0o644)

                # 設定が形違いでも診断は止まらず不足を出す。
                # 環境変数のLINEがそろっていても、設定読込で
                # notify-send が止まるため ready にはしない
                os.environ.pop("ORINA_DISCORD_WEBHOOK_URL", None)
                os.environ["ORINA_LINE_CHANNEL_ACCESS_TOKEN"] = (
                    "synthetic-line-token-" + "A" * 40)
                os.environ["ORINA_LINE_TO"] = "U" + "0" * 32
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url":
                               "https://evil.example/"
                               "synthetic-token"}, f)
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path, "notify-check",
                     "--json"], out=out, err=err)
                self.assertEqual(code, 1)
                payload = json.loads(out.getvalue())
                self.assertFalse(payload["ready"])
                self.assertFalse(payload["config"]["loadable"])
                self.assertEqual(
                    payload["channels"]["line"]["fields"][
                        "line_to"]["status"], "ok")
                self.assertFalse(
                    payload["channels"]["line"]["ready"])
                self.assertNotIn("synthetic", out.getvalue())

                # 明示した設定が無い場合も診断として出す
                for key in env_keys:
                    os.environ.pop(key, None)
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", os.path.join(tmp, "missing.json"),
                     "notify-check"], out=out, err=err)
                self.assertEqual(code, 1)
                self.assertIn("config_missing", out.getvalue())
                self.assertIn("送信していない", out.getvalue())
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    LINE_TOKEN = ("synthetic-line-token_"
                  "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
    LINE_TO = "U" + "0123456789abcdef" * 2

    def test_line_send_success_payload_and_no_secret_leak(self):
        seen = []

        def opener(request, timeout):
            seen.append(request)
            return self._response(200, b"{}")

        result = orina_notify.send_line_push(
            "Orina: test", self.LINE_TOKEN, self.LINE_TO,
            opener=opener,
            sleeper=lambda _: self.fail("no retry expected"))
        self.assertEqual(result, {"sent": True, "status": 200,
                                  "attempts": 1, "chars": 11})
        request = seen[0]
        self.assertEqual(request.full_url,
                         "https://api.line.me/v2/bot/message/push")
        self.assertEqual(request.headers.get("Authorization"),
                         "Bearer " + self.LINE_TOKEN)
        self.assertRegex(request.headers.get("X-line-retry-key"),
                         r"^[0-9a-f-]{36}$")
        self.assertEqual(json.loads(request.data.decode("utf-8")), {
            "to": self.LINE_TO,
            "messages": [{"type": "text", "text": "Orina: test"}]})
        self.assertNotIn("synthetic-line-token", json.dumps(result))

    def test_line_validation_and_retry_key_stable_on_429(self):
        for token, to in (("", self.LINE_TO), (None, self.LINE_TO),
                          ("short", self.LINE_TO),
                          ("has space token 0123456789", self.LINE_TO),
                          (self.LINE_TOKEN, ""),
                          (self.LINE_TOKEN, "U123"),
                          (self.LINE_TOKEN, "X" + "0" * 32),
                          (self.LINE_TOKEN,
                           "U" + "0123456789ABCDEF" * 2)):
            with self.assertRaises(
                    orina_notify.NotifyDeliveryError) as caught:
                orina_notify.send_line_push(
                    "x", token, to,
                    opener=lambda *a, **k: self.fail("must not send"))
            self.assertNotIn("synthetic-line-token",
                             str(caught.exception))
        # 429 は Retry-After を上限つきで待ち、再試行でも同じ
        # retry-key を使う (二重配達防止)
        import urllib.error
        waits, keys = [], []
        outcomes = [
            urllib.error.HTTPError(
                orina_notify.LINE_PUSH_URL, 429, "synthetic",
                {"Retry-After": "120"}, io.BytesIO(b"{}")),
            self._response(200)]

        def opener(request, timeout):
            keys.append(request.headers.get("X-line-retry-key"))
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        result = orina_notify.send_line_push(
            "x", self.LINE_TOKEN, self.LINE_TO, opener=opener,
            sleeper=waits.append)
        self.assertEqual((result["status"], result["attempts"]),
                         (200, 2))
        self.assertEqual(waits, [30.0])
        self.assertEqual(keys[0], keys[1])
        # 401 は即止め、応答本文・トークンは出さない
        def unauthorized(request, timeout):
            raise self._http_error(401, b'{"message": "secret-body"}')

        with self.assertRaises(
                orina_notify.NotifyDeliveryError) as caught:
            orina_notify.send_line_push(
                "x", self.LINE_TOKEN, self.LINE_TO,
                opener=unauthorized,
                sleeper=lambda _: self.fail("no retry expected"))
        self.assertIn("HTTP 401", str(caught.exception))
        self.assertNotIn("secret-body", str(caught.exception))
        self.assertNotIn("synthetic-line-token",
                         str(caught.exception))

    def test_cli_notify_send_line_channel_digest_and_ledger(self):
        saved = {k: os.environ.pop(k, None) for k in
                 ("ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(
                        {"line_channel_access_token": self.LINE_TOKEN,
                         "line_to": self.LINE_TO}, f)
                sent = []
                original = orina_notify.send_line_push
                orina_notify.send_line_push = (
                    lambda draft, token, to:
                    sent.append((draft, token, to)) or
                    {"sent": True, "status": 200, "attempts": 1,
                     "chars": len(draft)})
                try:
                    payload = orina_notify.draft_from_ledger(
                        ledger_path)
                    # ダイジェスト無しの confirm では送らない
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path, "--ledger",
                         ledger_path, "notify-send",
                         "--channel", "line", "--confirm-send"],
                        out=out, err=err)
                    self.assertEqual(code, 2)
                    self.assertEqual(sent, [])
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path, "--ledger",
                         ledger_path, "notify-send",
                         "--channel", "line", "--confirm-send",
                         "--draft-sha256",
                         payload["draft_sha256"]],
                        out=out, err=err)
                finally:
                    orina_notify.send_line_push = original
                self.assertEqual(code, 0)
                self.assertEqual(len(sent), 1)
                self.assertEqual(sent[0][1:], (self.LINE_TOKEN,
                                               self.LINE_TO))
                self.assertIn("LINEだけへ送信した", out.getvalue())
                self.assertIn("Discordへは送っていない", out.getvalue())
                self.assertNotIn("synthetic-line-token",
                                 out.getvalue())
                self.assertNotIn(self.LINE_TO, out.getvalue())
                rows = ledger.read_all(ledger_path)
                sends = [r for r in rows
                         if r["action"] == "external_send"]
                self.assertEqual([r["result"] for r in sends],
                                 ["intent", "done"])
                self.assertEqual(sends[0]["detail"]["channel"],
                                 "line_push")
                self.assertEqual(
                    sends[0]["scope"],
                    orina_notify.line_fingerprint(
                        self.LINE_TOKEN, self.LINE_TO))
                self.assertTrue(sends[0]["detail"]["approval_id"])
                with open(ledger_path, encoding="utf-8") as f:
                    raw = f.read()
                self.assertNotIn("synthetic-line-token", raw)
                self.assertNotIn(self.LINE_TO, raw)
                # 送信先未設定・形違いは送らず値を出さない
                payload = orina_notify.draft_from_ledger(ledger_path)
                empty_config = os.path.join(tmp, "empty.json")
                with open(empty_config, "w", encoding="utf-8") as f:
                    json.dump({}, f)
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", empty_config, "--ledger",
                     ledger_path, "notify-send", "--channel", "line",
                     "--confirm-send", "--force-renotify",
                     "--draft-sha256",
                     payload["draft_sha256"]], out=out, err=err)
                self.assertEqual(code, 2)
                self.assertIn("送信先が未設定", err.getvalue())
                bad_config = os.path.join(tmp, "bad.json")
                with open(bad_config, "w", encoding="utf-8") as f:
                    json.dump({"line_to": "synthetic-line-token"}, f)
                with self.assertRaises(
                        orina_cli.ConfigError) as caught:
                    orina_cli.load_config(bad_config)
                self.assertNotIn("synthetic-line-token",
                                 str(caught.exception))
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_cli_notify_send_line_local_mock_end_to_end(self):
        # LINE経路もローカルモックへ実HTTPを通す。送信先URLは
        # 本番固定 (api.line.me) のまま接続先だけ127.0.0.1へ
        # 差し替え、初回429→再試行200でも同じretry-key・
        # 承認カード1枚の単回消費・資格情報の非記録を確かめる
        import threading
        import urllib.parse
        import urllib.request
        from http.server import (BaseHTTPRequestHandler,
                                 ThreadingHTTPServer)
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(
                    int(self.headers.get("Content-Length", 0)))
                seen.append({
                    "method": self.command, "path": self.path,
                    "authorization":
                        self.headers.get("Authorization"),
                    "retry_key":
                        self.headers.get("X-Line-Retry-Key"),
                    "body": body})
                if len(seen) == 1:
                    data = b'{"retry_after": 0}'
                    self.send_response(429)
                else:
                    data = b'{}'
                    self.send_response(200)
                self.send_header("Content-Type",
                                 "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever,
                         daemon=True).start()
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        original = orina_notify._default_opener

        def local_opener(request, timeout):
            self.assertEqual(request.full_url,
                             orina_notify.LINE_PUSH_URL)
            parts = urllib.parse.urlsplit(request.full_url)
            local = urllib.request.Request(
                f"http://127.0.0.1:{port}{parts.path}",
                data=request.data, method=request.get_method(),
                headers=dict(request.headers))
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                orina_notify._NoRedirect)
            return opener.open(local, timeout=timeout)

        orina_notify._default_opener = local_opener
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                decision = policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                    "初出の接続元は境界扱いで記録し、遮断はしない",
                    "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(
                        {"line_channel_access_token": self.LINE_TOKEN,
                         "line_to": self.LINE_TO}, f)
                cards_path = os.path.join(
                    tmp, "approval_cards.json")

                def send(digest, *extra):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        ["--config", config_path,
                         "--ledger", ledger_path, "notify-send",
                         "--channel", "line", "--confirm-send",
                         "--draft-sha256", digest, *extra],
                        out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                payload = orina_notify.draft_from_ledger(
                    ledger_path)
                code, out, err = send(payload["draft_sha256"])
                self.assertEqual(code, 0, err)
                self.assertIn("LINEだけへ送信した (HTTP 200", out)
                self.assertIn("到着確認: LINE で届いたか", out)
                # 429→200の2到達とも同じretry-key・同じ本文で、
                # 認証ヘッダはモックへだけ渡る
                self.assertEqual(len(seen), 2)
                self.assertEqual(
                    [s["path"] for s in seen],
                    ["/v2/bot/message/push"] * 2)
                self.assertRegex(seen[0]["retry_key"],
                                 r"^[0-9a-f-]{36}$")
                self.assertEqual(seen[0]["retry_key"],
                                 seen[1]["retry_key"])
                self.assertEqual(
                    [s["authorization"] for s in seen],
                    ["Bearer " + self.LINE_TOKEN] * 2)
                for entry in seen:
                    self.assertEqual(
                        json.loads(entry["body"].decode("utf-8")),
                        {"to": self.LINE_TO,
                         "messages": [{"type": "text",
                                       "text": payload["draft"]}]})
                # 再試行しても承認カードは1枚だけ消費され、
                # 台帳intent→doneと対応し資格情報は残らない
                with open(cards_path, encoding="utf-8") as f:
                    cards_raw = f.read()
                cards = json.loads(cards_raw)
                self.assertEqual([c["status"] for c in cards],
                                 ["consumed"])
                rows = ledger.read_all(ledger_path)
                sends = [r for r in rows
                         if r["action"] == "external_send"]
                self.assertEqual([r["result"] for r in sends],
                                 ["intent", "done"])
                self.assertEqual(
                    {r["detail"]["approval_id"] for r in sends},
                    {cards[0]["id"]})
                with open(ledger_path, encoding="utf-8") as f:
                    ledger_raw = f.read()
                for raw in (out + err, cards_raw, ledger_raw):
                    self.assertNotIn("synthetic-line-token", raw)
                    self.assertNotIn(self.LINE_TO, raw)
                # 古いdigestの再送はモックへ届かずカードも増えない
                code, out, err = send(payload["draft_sha256"])
                self.assertEqual(code, 2)
                self.assertEqual(len(seen), 2)
                with open(cards_path, encoding="utf-8") as f:
                    self.assertEqual(len(json.load(f)), 1)
                # 再通知は新しいカードと新しいretry-keyでだけ
                payload2 = orina_notify.draft_from_ledger(
                    ledger_path)
                code, out, err = send(payload2["draft_sha256"],
                                      "--force-renotify")
                self.assertEqual(code, 0, err)
                self.assertEqual(len(seen), 3)
                self.assertNotEqual(seen[2]["retry_key"],
                                    seen[0]["retry_key"])
                with open(cards_path, encoding="utf-8") as f:
                    cards = json.load(f)
                self.assertEqual([c["status"] for c in cards],
                                 ["consumed", "consumed"])
                self.assertNotEqual(cards[0]["id"], cards[1]["id"])
        finally:
            orina_notify._default_opener = original
            server.shutdown()
            server.server_close()
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_cli_notify_send_rejects_stale_digest_after_ledger_grows(self):
        # 確認後に新しい所見が増えて下書きが変わったら、
        # 古い draft_sha256 の承認では送らない (TOCTOU)
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            for target in ("0123456789abcdef", "fedcba9876543210"):
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target=target, result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                if target.startswith("0"):
                    reviewed = orina_notify.draft_from_ledger(
                        ledger_path)
            config_path = os.path.join(tmp, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({"discord_webhook_url": self.URL}, f)
            sent = []
            original = orina_notify.send_discord_webhook
            orina_notify.send_discord_webhook = (
                lambda draft, url: sent.append(draft) or
                {"sent": True, "status": 200, "attempts": 1,
                 "chars": len(draft)})
            try:
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(
                    ["--config", config_path, "--ledger", ledger_path,
                     "notify-send", "--confirm-send",
                     "--draft-sha256", reviewed["draft_sha256"]],
                    out=out, err=err)
            finally:
                orina_notify.send_discord_webhook = original
            self.assertEqual(code, 2)
            self.assertEqual(sent, [])
            # 現在のダイジェストを本文なしで渡さない
            current = orina_notify.draft_from_ledger(ledger_path)
            self.assertNotEqual(current["draft_sha256"],
                                reviewed["draft_sha256"])
            self.assertNotIn(current["draft_sha256"],
                             out.getvalue() + err.getvalue())
            rows = ledger.read_all(ledger_path)
            self.assertEqual(
                [r for r in rows if r["action"] == "external_send"],
                [])

    def test_broken_ledger_blocks_draft_approval_and_send(self):
        # 合成のみ。未反応 boundary があっても台帳チェーンが
        # 切れていれば notify-draft・初回送信承認提示は出ず、
        # 改変前に確認した draft_sha256 でも合成送信は止まる。
        # 設定・実送信は承認後で、合成 opener だけで測る
        keys = ("ORINA_DISCORD_WEBHOOK_URL",
                "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {k: os.environ.pop(k, None) for k in keys}
        calls = []

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _size=-1):
                return b'{"id": "1"}'

        def synthetic_opener(request, timeout):
            calls.append(request.full_url)
            return Response()

        original = orina_notify._default_opener
        orina_notify._default_opener = synthetic_opener
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                config_path = os.path.join(tmp, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(
                        {"discord_webhook_url": self.URL,
                         "line_channel_access_token":
                             self.LINE_TOKEN,
                         "line_to": self.LINE_TO}, f)
                os.chmod(config_path, 0o600)
                ledger.append(
                    ledger_path, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY,
                        "R-GUARDIAN-FIRST-SEEN",
                        "初出の接続元は境界扱いで記録し、"
                        "遮断はしない", "attempts=1"),
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1, "successes": 0,
                            "failures": 1, "invalid_users": 0})
                argv = ["--config", config_path,
                        "--ledger", ledger_path]
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(orina_cli.main(
                    argv + ["notify-draft", "--json"],
                    out=out, err=err), 0, err.getvalue())
                payload = json.loads(out.getvalue())
                self.assertEqual(payload["pending"], 1)
                self.assertEqual(
                    payload["delivery"]["ready_channels"],
                    ["discord", "line"])
                self.assertEqual(
                    list(payload["delivery"]
                         ["approved_send_commands"]),
                    ["discord", "line"])
                self.assertIsNotNone(payload["delivery"][
                    "approved_send_first_send_selection"])
                reviewed_sha = payload["draft_sha256"]
                self.assertTrue(ledger.verify(ledger_path)["ok"])

                # 1行だけ書き換えてチェーンを切る
                with open(ledger_path, encoding="utf-8") as f:
                    lines = f.readlines()
                row = json.loads(lines[0])
                row["result"] = "tampered"
                lines[0] = json.dumps(
                    row, ensure_ascii=False) + "\n"
                with open(ledger_path, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                self.assertFalse(ledger.verify(ledger_path)["ok"])
                with self.assertRaises(
                        orina_notify.NotifyDraftError):
                    orina_notify.draft_from_ledger(ledger_path)

                for extra in (["notify-draft", "--json"],
                              ["notify-draft"]):
                    out, err = io.StringIO(), io.StringIO()
                    rc = orina_cli.main(
                        argv + extra, out=out, err=err)
                    self.assertEqual(rc, 1)
                    self.assertEqual(out.getvalue(), "")
                    shown = out.getvalue() + err.getvalue()
                    self.assertIn("下書きを作らない", shown)
                    for word in ("notify-send", "draft_sha256",
                                 reviewed_sha, "初回送信"):
                        self.assertNotIn(word, shown)

                # 改変前の承認 (sha) でも両経路とも送れない
                for channel in ("discord", "line"):
                    out, err = io.StringIO(), io.StringIO()
                    rc = orina_cli.main(
                        argv + ["notify-send", "--channel",
                                channel, "--confirm-send",
                                "--draft-sha256", reviewed_sha,
                                "--force-renotify"],
                        out=out, err=err)
                    self.assertEqual(rc, 1)
                    self.assertEqual(out.getvalue(), "")
                    self.assertIn("送信せず", err.getvalue())
                    self.assertTrue(err.getvalue().rstrip().endswith(
                        f"orina --config {config_path} "
                        f"--ledger {ledger_path} verify"),
                        err.getvalue())
                self.assertEqual(calls, [])
                with open(ledger_path, encoding="utf-8") as f:
                    rows = [json.loads(line) for line in f
                            if line.strip()]
                self.assertEqual(
                    [r for r in rows
                     if r["action"] == "external_send"], [])
                self.assertEqual(len(rows), 1)
        finally:
            orina_notify._default_opener = original
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value


class OrinaReactRenotifyTest(unittest.TestCase):
    def test_react_code_resolves_unique_and_rejects_ambiguous(self):
        rows = [
            _row(guardian.ACTION, "boundary", "R-GUARDIAN-BURST",
                 "abcd1234" + "0" * 24, {"attempts": 9}),
            _row(guardian.ACTION, "deny",
                 "R-GUARDIAN-UNKNOWN-SUCCESS",
                 "abcd9999" + "0" * 24, {"attempts": 1}),
            _row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN",
                 "eeee1234" + "0" * 24, {"attempts": 1}),
        ]
        self.assertEqual(
            orina_notify.resolve_react_code(rows, "abcd1234"),
            "abcd1234" + "0" * 24)
        self.assertEqual(
            orina_notify.resolve_react_code(
                rows, "abcd9999" + "0" * 24),
            "abcd9999" + "0" * 24)
        for bad in ("abcd", "zzzz1234", "abc", "eeee1234"):
            with self.assertRaises(orina_notify.NotifyDraftError):
                orina_notify.resolve_react_code(rows, bad)
        payload = orina_notify.build_draft(rows, now=NOW)
        self.assertIn("`orina react abcd1234 ok|fix|stop`",
                      payload["draft"])
        self.assertNotIn("abcd1234" + "0" * 24, payload["draft"])

    def test_unknown_only_pending_react_code_records_and_clears(self):
        # 判定不明だけが未反応でも、下書きのコードで反応でき、
        # 反応後は未反応から消える (allow は候補に入らない)
        rows = [
            _row(guardian.ACTION, "not-a-verdict", "R-X",
                 "abcd1234" + "0" * 24, {"attempts": 1}),
            _row(guardian.ACTION, "allow", "R-GUARDIAN-KNOWN",
                 "eeee1234" + "0" * 24, {"attempts": 1}),
        ]
        items = orina_notify.pending_findings(rows)
        self.assertEqual([(i["verdict"], i["react_code"])
                          for i in items],
                         [("unknown", "abcd1234")])
        payload = orina_notify.build_draft(rows, now=NOW)
        self.assertIn("`orina react abcd1234 ok|fix|stop`",
                      payload["draft"])
        self.assertEqual(
            orina_notify.resolve_react_code(rows, "abcd1234"),
            "abcd1234" + "0" * 24)
        with self.assertRaises(orina_notify.NotifyDraftError):
            orina_notify.resolve_react_code(rows, "eeee1234")
        reacted = rows + [_row(feedback.FEEDBACK_ACTION, "allow",
                               "R-FEEDBACK", "abcd1234" + "0" * 24,
                               result="ok")]
        self.assertEqual(orina_notify.pending_findings(reacted), [])
        # 判定不明と boundary で前方一致が重なれば曖昧として止める
        ambiguous = rows + [
            _row(guardian.ACTION, "boundary", "R-Y",
                 "abcd9999" + "0" * 24, {"attempts": 1})]
        with self.assertRaises(orina_notify.NotifyDraftError):
            orina_notify.resolve_react_code(ambiguous, "abcd")

    def test_grouped_reaction_clears_repeats_then_resurfaces(self):
        base = [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SSH-PASSWORD", "p1",
                 {"subject": "host:main", "count": 1}),
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SSH-PASSWORD", "p2",
                 {"subject": "host:main", "count": 1}),
        ]
        reacted = base + [_row(feedback.FEEDBACK_ACTION, "allow",
                               "R-FEEDBACK", "p2", result="ok")]
        self.assertEqual(orina_notify.pending_findings(reacted), [])
        again = reacted + [
            _row(orina_patrol.ACTION, "boundary",
                 "R-ORINA-SSH-PASSWORD", "p3",
                 {"subject": "host:main", "count": 1})]
        items = orina_notify.pending_findings(again)
        self.assertEqual([i["task_id"] for i in items], ["p3"])
        self.assertEqual(items[0]["repeats"], 1)

    def test_notify_check_draft_unknown_pending_labels(self):
        # 判定不明だけが未反応でも notify-check の件数は
        # boundary/deny だけのラベルで数えず、未反応0件の
        # 待機 (notify-check / notify-draft、日英) も unknown を
        # 含む同じ物差しで出す
        url = ("https://discord.com/api/webhooks/"
               "123456789012345678/synthetic-token_"
               "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None) for key in env_keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                config_path = os.path.join(tmp, "config.json")
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": url}, f)
                os.chmod(config_path, 0o600)
                argv = ["--config", config_path,
                        "--ledger", ledger_path]
                for lang, waiting in (
                        ([], "未反応の boundary / deny / unknown は0件"),
                        (["--lang", "en"],
                         "boundary / deny / unknown")):
                    for command in ("notify-check", "notify-draft"):
                        out, err = io.StringIO(), io.StringIO()
                        self.assertEqual(orina_cli.main(
                            argv + [command] + lang,
                            out=out, err=err), 0)
                        self.assertIn(waiting, out.getvalue())
                        self.assertNotIn("synthetic-token",
                                         out.getvalue())
                decision = policy.Decision(
                    "not-a-verdict", "R-X", "判定不明", "attempts=1")
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1})
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(orina_cli.main(
                    argv + ["notify-check", "--json"],
                    out=out, err=err), 0)
                body = json.loads(out.getvalue())
                self.assertEqual(body["pending"]["unknown"], 1)
                self.assertEqual(body["pending"]["boundary"], 0)
                self.assertEqual(
                    body["pending_review"]["pending_count"], 1)
                self.assertIsNone(body["waiting_for_boundary"])
                for lang, label in (
                        ([], "未反応の boundary / deny / unknown が 1 件"),
                        (["--lang", "en"],
                         "1 unreacted boundary / deny / unknown")):
                    out, err = io.StringIO(), io.StringIO()
                    self.assertEqual(orina_cli.main(
                        argv + ["notify-check"] + lang,
                        out=out, err=err), 0)
                    self.assertIn(label, out.getvalue())
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_unknown_only_approved_send_and_renotify_schedule(self):
        # 判定不明だけが未反応でも boundary と同じ集合として
        # 承認後送信コマンドと再通知予定が出て、合成openerで
        # 送った後も間隔・打ち切りが同じ物差しで効く。
        # 打ち切り後は再通知予定ありとは言わない
        url = ("https://discord.com/api/webhooks/"
               "123456789012345678/synthetic-token_"
               "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN",
                    "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None)
                 for key in env_keys}
        calls = []

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _size=-1):
                return b'{"id": "1"}'

        def synthetic_opener(request, timeout):
            calls.append(json.loads(
                request.data.decode("utf-8"))["content"])
            return Response()

        original = orina_notify._default_opener
        orina_notify._default_opener = synthetic_opener
        try:
            with tempfile.TemporaryDirectory() as tmp:
                config_path = os.path.join(tmp, "config.json")
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": url}, f)
                os.chmod(config_path, 0o600)
                ledger.append(
                    ledger_path, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        "not-a-verdict", "R-X", "判定不明",
                        "attempts=1"),
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1})
                argv = ["--config", config_path,
                        "--ledger", ledger_path]

                def draft():
                    out, err = io.StringIO(), io.StringIO()
                    self.assertEqual(orina_cli.main(
                        argv + ["notify-draft", "--json"],
                        out=out, err=err), 0, err.getvalue())
                    return json.loads(out.getvalue())

                def send(digest, *extra):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(
                        argv + ["notify-send", "--channel",
                                "discord", "--confirm-send",
                                "--draft-sha256", digest, *extra],
                        out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                payload = draft()
                delivery = payload["delivery"]
                self.assertEqual(
                    (payload["pending"], payload["boundary"],
                     payload["unknown"]), (1, 0, 1))
                self.assertIn("再通知は24時間間隔で最大3回まで",
                              payload["draft"])
                self.assertEqual(
                    list(delivery["approved_send_commands"]),
                    ["discord"])
                self.assertIn(
                    "--confirm-send --draft-sha256 "
                    + payload["draft_sha256"],
                    delivery["approved_send_commands"]["discord"])
                self.assertTrue(
                    delivery["approved_send_reaction_code"])
                self.assertTrue(
                    delivery["approved_send_renotify_scheduled"])
                self.assertTrue(payload["renotify"]["eligible"])
                self.assertFalse(payload["sent"])

                code, out, err = send(payload["draft_sha256"])
                self.assertEqual(code, 0, err)
                self.assertEqual(calls, [payload["draft"]])
                self.assertIn("次回再通知は", out)
                self.assertIn("(1/3回送信、残り2回", out)
                self.assertNotIn("synthetic-token", out + err)

                # 間隔内はコマンドが出ても force は付かず、
                # 打っても合成openerへ届かない
                payload = draft()
                delivery = payload["delivery"]
                self.assertEqual(payload["renotify"]["sent_count"],
                                 1)
                self.assertFalse(payload["renotify"]["eligible"])
                self.assertIsNotNone(
                    payload["renotify"]["next_eligible_at"])
                self.assertTrue(
                    delivery["approved_send_renotify_scheduled"])
                self.assertNotIn(
                    "--force-renotify",
                    delivery["approved_send_commands"]["discord"])
                code, _out, err = send(payload["draft_sha256"])
                self.assertEqual(code, 2)
                self.assertIn("間隔内", err)
                self.assertEqual(len(calls), 1)

                for expected in (2, 3):
                    code, out, err = send(
                        payload["draft_sha256"],
                        "--force-renotify")
                    self.assertEqual(code, 0, err)
                    self.assertEqual(len(calls), expected)
                    payload = draft()
                self.assertIn("打ち切り (3/3回送信、残り0回)", out)
                delivery = payload["delivery"]
                self.assertTrue(payload["renotify"]["exhausted"])
                self.assertEqual(
                    delivery["approved_send_commands"], {})
                self.assertEqual(
                    delivery["approved_send_blocked_reason"],
                    "renotify_exhausted")
                self.assertFalse(
                    delivery["approved_send_renotify_scheduled"])
                self.assertIn("再通知は打ち切り", payload["draft"])
                code, _out, err = send(
                    payload["draft_sha256"], "--force-renotify")
                self.assertEqual(code, 2)
                self.assertIn("打ち切る", err)
                self.assertEqual(len(calls), 3)
        finally:
            orina_notify._default_opener = original
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_unknown_reacted_stops_renotify_and_draft(self):
        # 判定不明へ反応済みのときは、送信済みでも再通知予定が
        # 止まり、notify-draft に承認後コマンドが残らない
        url = ("https://discord.com/api/webhooks/"
               "123456789012345678/synthetic-token_"
               "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN",
                    "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None)
                 for key in env_keys}
        calls = []

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _size=-1):
                return b'{"id": "1"}'

        def synthetic_opener(request, timeout):
            calls.append(request.data)
            return Response()

        original = orina_notify._default_opener
        orina_notify._default_opener = synthetic_opener
        try:
            with tempfile.TemporaryDirectory() as tmp:
                config_path = os.path.join(tmp, "config.json")
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": url}, f)
                os.chmod(config_path, 0o600)
                codes = []
                for index in range(3):
                    row = ledger.append(
                        ledger_path, tier="light",
                        source=guardian.SOURCE,
                        actor=guardian.ACTOR,
                        action=guardian.ACTION,
                        decision=policy.Decision(
                            "not-a-verdict", "R-X", "判定不明",
                            "attempts=1"),
                        input_text="canonical",
                        target=f"{index:016x}",
                        result="observed",
                        policy_version=policy.POLICY_VERSION,
                        detail={"attempts": 1})
                    codes.append(
                        orina_notify.react_code(row["task_id"]))
                argv = ["--config", config_path,
                        "--ledger", ledger_path]

                def draft():
                    out, err = io.StringIO(), io.StringIO()
                    self.assertEqual(orina_cli.main(
                        argv + ["notify-draft", "--json"],
                        out=out, err=err), 0, err.getvalue())
                    return json.loads(out.getvalue())

                payload = draft()
                self.assertEqual(
                    (payload["pending"], payload["unknown"]),
                    (3, 3))
                self.assertTrue(payload["delivery"][
                    "approved_send_renotify_scheduled"])
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(orina_cli.main(
                    argv + ["notify-send", "--channel", "discord",
                            "--confirm-send", "--draft-sha256",
                            payload["draft_sha256"]],
                    out=out, err=err), 0, err.getvalue())
                self.assertEqual(len(calls), 1)
                old_digest = payload["draft_sha256"]

                for code, reaction in zip(
                        codes, ("ok", "fix", "stop")):
                    out, err = io.StringIO(), io.StringIO()
                    self.assertEqual(orina_cli.main(
                        argv + ["react", code, reaction],
                        out=out, err=err), 0, err.getvalue())

                payload = draft()
                delivery = payload["delivery"]
                self.assertEqual(
                    (payload["pending"], payload["unknown"]),
                    (0, 0))
                self.assertEqual(payload["draft"], "")
                self.assertEqual(
                    delivery["approved_send_commands"], {})
                self.assertFalse(
                    delivery["approved_send_reaction_code"])
                self.assertFalse(
                    delivery["approved_send_renotify_scheduled"])
                self.assertFalse(payload["sent"])
                # 古い下書きの digest でも再通知は送れない
                # (送るものが無い旨を出して正常終了し、合成
                # opener へは届かない)
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(orina_cli.main(
                    argv + ["notify-send", "--channel", "discord",
                            "--confirm-send", "--draft-sha256",
                            old_digest, "--force-renotify"],
                    out=out, err=err), 0, err.getvalue())
                self.assertIn("送信していない", out.getvalue())
                self.assertEqual(len(calls), 1)
        finally:
            orina_notify._default_opener = original
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_unknown_only_line_send_react_stops_renotify(self):
        # LINE経路でも判定不明のみの下書きから合成送信→反応→
        # 再通知停止まで通り、トークン・送信先IDは出ない
        line_token = "synthetic-line-token-" + "x" * 40
        line_to = "U" + "0123456789abcdef" * 2
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN",
                    "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None)
                 for key in env_keys}
        calls = []

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _size=-1):
                return b"{}"

        def synthetic_opener(request, timeout):
            calls.append((request.full_url,
                          json.loads(request.data.decode("utf-8"))))
            return Response()

        original = orina_notify._default_opener
        orina_notify._default_opener = synthetic_opener
        try:
            with tempfile.TemporaryDirectory() as tmp:
                config_path = os.path.join(tmp, "config.json")
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(
                        {"line_channel_access_token": line_token,
                         "line_to": line_to}, f)
                os.chmod(config_path, 0o600)
                codes = []
                for index in range(2):
                    row = ledger.append(
                        ledger_path, tier="light",
                        source=guardian.SOURCE,
                        actor=guardian.ACTOR,
                        action=guardian.ACTION,
                        decision=policy.Decision(
                            "not-a-verdict", "R-X", "判定不明",
                            "attempts=1"),
                        input_text="canonical",
                        target=f"{index:016x}",
                        result="observed",
                        policy_version=policy.POLICY_VERSION,
                        detail={"attempts": 1})
                    codes.append(
                        orina_notify.react_code(row["task_id"]))
                argv = ["--config", config_path,
                        "--ledger", ledger_path]

                def draft():
                    out, err = io.StringIO(), io.StringIO()
                    self.assertEqual(orina_cli.main(
                        argv + ["notify-draft", "--json"],
                        out=out, err=err), 0, err.getvalue())
                    return json.loads(out.getvalue())

                payload = draft()
                self.assertEqual(
                    (payload["pending"], payload["boundary"],
                     payload["unknown"]), (2, 0, 2))
                self.assertEqual(
                    list(payload["delivery"]
                         ["approved_send_commands"]), ["line"])
                self.assertTrue(payload["delivery"][
                    "approved_send_renotify_scheduled"])
                old_digest = payload["draft_sha256"]
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(orina_cli.main(
                    argv + ["notify-send", "--channel", "line",
                            "--confirm-send", "--draft-sha256",
                            old_digest],
                    out=out, err=err), 0, err.getvalue())
                self.assertEqual(len(calls), 1)
                self.assertEqual(
                    calls[0][0], orina_notify.LINE_PUSH_URL)
                self.assertEqual(calls[0][1]["to"], line_to)
                self.assertEqual(
                    calls[0][1]["messages"],
                    [{"type": "text", "text": payload["draft"]}])
                self.assertNotIn(line_token,
                                 out.getvalue() + err.getvalue())
                self.assertNotIn(line_to,
                                 out.getvalue() + err.getvalue())

                for code, reaction in zip(codes, ("ok", "stop")):
                    out, err = io.StringIO(), io.StringIO()
                    self.assertEqual(orina_cli.main(
                        argv + ["react", code, reaction],
                        out=out, err=err), 0, err.getvalue())

                payload = draft()
                delivery = payload["delivery"]
                self.assertEqual(
                    (payload["pending"], payload["unknown"]),
                    (0, 0))
                self.assertEqual(payload["draft"], "")
                self.assertEqual(
                    delivery["approved_send_commands"], {})
                self.assertFalse(
                    delivery["approved_send_renotify_scheduled"])
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(orina_cli.main(
                    argv + ["notify-send", "--channel", "line",
                            "--confirm-send", "--draft-sha256",
                            old_digest, "--force-renotify"],
                    out=out, err=err), 0, err.getvalue())
                self.assertIn("送信していない", out.getvalue())
                self.assertEqual(len(calls), 1)
        finally:
            orina_notify._default_opener = original
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_unknown_only_discord_send_react_stops_renotify(self):
        # Discord経路でも判定不明のみの下書きから合成送信→反応→
        # 再通知停止まで通り、webhook URLは出ない
        webhook = ("https://discord.com/api/webhooks/"
                   "123456789012345678/synthetic-token-"
                   + "x" * 40)
        env_keys = ("ORINA_DISCORD_WEBHOOK_URL",
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN",
                    "ORINA_LINE_TO")
        saved = {key: os.environ.pop(key, None)
                 for key in env_keys}
        calls = []

        class Response:
            status = 204

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _size=-1):
                return b""

        def synthetic_opener(request, timeout):
            calls.append((request.full_url,
                          json.loads(request.data.decode("utf-8"))))
            return Response()

        original = orina_notify._default_opener
        orina_notify._default_opener = synthetic_opener
        try:
            with tempfile.TemporaryDirectory() as tmp:
                config_path = os.path.join(tmp, "config.json")
                ledger_path = os.path.join(tmp, "ledger.jsonl")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"discord_webhook_url": webhook}, f)
                os.chmod(config_path, 0o600)
                codes = []
                for index in range(2):
                    row = ledger.append(
                        ledger_path, tier="light",
                        source=guardian.SOURCE,
                        actor=guardian.ACTOR,
                        action=guardian.ACTION,
                        decision=policy.Decision(
                            "not-a-verdict", "R-X", "判定不明",
                            "attempts=1"),
                        input_text="canonical",
                        target=f"{index:016x}",
                        result="observed",
                        policy_version=policy.POLICY_VERSION,
                        detail={"attempts": 1})
                    codes.append(
                        orina_notify.react_code(row["task_id"]))
                argv = ["--config", config_path,
                        "--ledger", ledger_path]

                def draft():
                    out, err = io.StringIO(), io.StringIO()
                    self.assertEqual(orina_cli.main(
                        argv + ["notify-draft", "--json"],
                        out=out, err=err), 0, err.getvalue())
                    return json.loads(out.getvalue())

                payload = draft()
                self.assertEqual(
                    (payload["pending"], payload["boundary"],
                     payload["unknown"]), (2, 0, 2))
                self.assertEqual(
                    list(payload["delivery"]
                         ["approved_send_commands"]), ["discord"])
                self.assertTrue(payload["delivery"][
                    "approved_send_renotify_scheduled"])
                old_digest = payload["draft_sha256"]
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(orina_cli.main(
                    argv + ["notify-send", "--channel", "discord",
                            "--confirm-send", "--draft-sha256",
                            old_digest],
                    out=out, err=err), 0, err.getvalue())
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][0],
                                 webhook + "?wait=true")
                self.assertEqual(calls[0][1]["content"],
                                 payload["draft"])
                self.assertNotIn(webhook,
                                 out.getvalue() + err.getvalue())

                for code, reaction in zip(codes, ("ok", "stop")):
                    out, err = io.StringIO(), io.StringIO()
                    self.assertEqual(orina_cli.main(
                        argv + ["react", code, reaction],
                        out=out, err=err), 0, err.getvalue())

                payload = draft()
                delivery = payload["delivery"]
                self.assertEqual(
                    (payload["pending"], payload["unknown"]),
                    (0, 0))
                self.assertEqual(payload["draft"], "")
                self.assertEqual(
                    delivery["approved_send_commands"], {})
                self.assertFalse(
                    delivery["approved_send_renotify_scheduled"])
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(orina_cli.main(
                    argv + ["notify-send", "--channel", "discord",
                            "--confirm-send", "--draft-sha256",
                            old_digest, "--force-renotify"],
                    out=out, err=err), 0, err.getvalue())
                self.assertIn("送信していない", out.getvalue())
                self.assertEqual(len(calls), 1)
        finally:
            orina_notify._default_opener = original
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_renotify_interval_and_cutoff(self):
        rows = [_row(guardian.ACTION, "boundary",
                     "R-GUARDIAN-BURST", "abcd1234" + "0" * 24,
                     {"attempts": 9})]
        items = orina_notify.pending_findings(rows)
        fingerprint = orina_notify.pending_fingerprint(items)

        def sent(hours_ago, fp=fingerprint):
            ts = (NOW - timedelta(hours=hours_ago)).isoformat()
            return {"action": "external_send", "result": "done",
                    "ts": ts,
                    "detail": {"pending_fingerprint": fp}}

        status = orina_notify.renotify_status(rows, items, now=NOW)
        self.assertTrue(status["eligible"])
        self.assertEqual(status["sent_count"], 0)
        # 間隔内は送れず、24時間後は再通知できる
        status = orina_notify.renotify_status(
            rows + [sent(1)], items, now=NOW)
        self.assertFalse(status["eligible"])
        self.assertFalse(status["exhausted"])
        status = orina_notify.renotify_status(
            rows + [sent(25)], items, now=NOW)
        self.assertTrue(status["eligible"])
        # 3回で打ち切り。集合が変われば別通知として送れる
        three = rows + [sent(72), sent(48), sent(25)]
        status = orina_notify.renotify_status(three, items, now=NOW)
        self.assertTrue(status["exhausted"])
        self.assertFalse(status["eligible"])
        payload = orina_notify.build_draft(three, now=NOW)
        self.assertIn("打ち切り", payload["draft"])
        other = orina_notify.renotify_status(
            rows + [sent(1, fp="0" * 64)], items, now=NOW)
        self.assertTrue(other["eligible"])
        self.assertEqual(other["sent_count"], 0)
        # 指紋の無い旧送信は数えず未測定として区別する
        legacy = orina_notify.renotify_status(
            rows + [{"action": "external_send", "result": "done",
                     "ts": NOW.isoformat(), "detail": {}}],
            items, now=NOW)
        self.assertEqual(
            legacy["legacy_sends_without_fingerprint"], 1)
        self.assertTrue(legacy["eligible"])

    def test_renotify_clock_delay_within_tolerance(self):
        # 合成: 送信時に時計が3分遅れ (許容5分内)、後で補正。
        # 実経過23時間57分では開かず、許容分を足した時刻で開く。
        # 打ち切りは回数だけで決まり補正で再び開かない。
        rows = [_row(guardian.ACTION, "boundary",
                     "R-GUARDIAN-BURST", "abcd1234" + "0" * 24,
                     {"attempts": 9})]
        items = orina_notify.pending_findings(rows)
        fingerprint = orina_notify.pending_fingerprint(items)
        recorded = NOW - timedelta(hours=24)  # 実送信は3分後

        def sent(ts):
            return {"action": "external_send", "result": "done",
                    "ts": ts.isoformat(),
                    "detail": {"pending_fingerprint": fingerprint}}

        status = orina_notify.renotify_status(
            rows + [sent(recorded)], items, now=NOW)
        self.assertFalse(status["eligible"])
        self.assertEqual(
            status["next_eligible_at"],
            (recorded + timedelta(
                hours=24,
                seconds=ledger.CLOCK_SKEW_TOLERANCE_SECONDS)
             ).isoformat())
        # 実経過24時間 (記録から24時間3分) でもまだ開かず、
        # 記録から24時間5分 (実経過24時間2分) で開く
        status = orina_notify.renotify_status(
            rows + [sent(recorded)], items,
            now=NOW + timedelta(minutes=3))
        self.assertFalse(status["eligible"])
        status = orina_notify.renotify_status(
            rows + [sent(recorded)], items,
            now=NOW + timedelta(minutes=5))
        self.assertTrue(status["eligible"])
        # 許容いっぱい5分遅れでも実経過24時間未満では開かない
        status = orina_notify.renotify_status(
            rows + [sent(NOW - timedelta(hours=24, minutes=2))],
            items, now=NOW + timedelta(minutes=2))
        self.assertFalse(status["eligible"])
        # 3回送信済みは補正後 (十分後) でも打ち切りのまま
        three = rows + [sent(recorded - timedelta(hours=48)),
                        sent(recorded - timedelta(hours=24)),
                        sent(recorded)]
        status = orina_notify.renotify_status(
            three, items, now=NOW + timedelta(days=30))
        self.assertTrue(status["exhausted"])
        self.assertFalse(status["eligible"])
        self.assertIsNone(status["next_eligible_at"])

    def test_broken_ledger_blocks_react_and_correction(self):
        # 合成のみ。未反応 boundary が残っていても台帳 verify
        # が失敗する導入先では、react (ok/fix/stop) も既存反応
        # への訂正 (--correct) も記録できず、台帳行は増えない。
        # 合成を実反応に数えない
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            codes = []
            task_ids = []
            for target in ("0123456789abcdef",
                           "fedcba9876543210"):
                row = ledger.append(
                    ledger_path, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION, decision=decision,
                    input_text="canonical", target=target,
                    result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1})
                codes.append(
                    orina_notify.react_code(row["task_id"]))
                task_ids.append(row["task_id"])
            # 改変前は未反応2件で、1件へは反応を記録できる
            self.assertEqual(
                orina_notify.draft_from_ledger(
                    ledger_path)["pending"], 2)
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(orina_cli.main(
                ["--ledger", ledger_path, "react", codes[0],
                 "ok"], out=out, err=err), 0, err.getvalue())
            self.assertEqual(
                orina_notify.draft_from_ledger(
                    ledger_path)["pending"], 1)
            self.assertTrue(ledger.verify(ledger_path)["ok"])

            # 末尾1行 (反応行) だけ書き換えてチェーンを切る
            with open(ledger_path, encoding="utf-8") as f:
                lines = f.readlines()
            self.assertEqual(len(lines), 3)
            row = json.loads(lines[-1])
            row["result"] = "tampered"
            lines[-1] = json.dumps(
                row, ensure_ascii=False) + "\n"
            with open(ledger_path, "w", encoding="utf-8") as f:
                f.writelines(lines)
            self.assertFalse(ledger.verify(ledger_path)["ok"])
            with open(ledger_path, "rb") as f:
                before = f.read()

            attempts = (
                ["react", codes[1], "ok"],
                ["react", codes[1], "fix",
                 "--fix-kind", "judgment"],
                ["react", codes[1], "stop"],
                ["react", codes[0], "fix", "--correct"],
            )
            for extra in attempts:
                out, err = io.StringIO(), io.StringIO()
                rc = orina_cli.main(
                    ["--ledger", ledger_path] + extra,
                    out=out, err=err)
                self.assertEqual(rc, 1, extra)
                self.assertEqual(out.getvalue(), "", extra)
                self.assertIn("記録しない", err.getvalue())
                with open(ledger_path, "rb") as f:
                    self.assertEqual(f.read(), before, extra)

            # 直接の記録経路でも同じく追記しない
            with self.assertRaises(feedback.BrokenChainError):
                feedback.record_reaction(
                    ledger_path, task_id=task_ids[1],
                    reaction="ok")
            with open(ledger_path, "rb") as f:
                self.assertEqual(f.read(), before)
            with open(ledger_path, encoding="utf-8") as f:
                rows = [json.loads(line) for line in f
                        if line.strip()]
            self.assertEqual(len(rows), 3)
            self.assertEqual(
                [r for r in rows
                 if r["action"] == feedback.FEEDBACK_ACTION],
                [rows[-1]])

    def test_cli_react_short_code_and_unknown_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            row = ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=decision, input_text="canonical",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1})
            code = orina_notify.react_code(row["task_id"])
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                orina_cli.main(
                    ["--ledger", ledger_path, "react", "zzzz9999",
                     "ok"], out=out, err=err), 2)
            self.assertEqual(
                orina_notify.draft_from_ledger(
                    ledger_path)["pending"], 1)
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                orina_cli.main(
                    ["--ledger", ledger_path, "react", code, "ok"],
                    out=out, err=err), 0)
            self.assertIn(code, out.getvalue())
            self.assertEqual(
                orina_notify.draft_from_ledger(
                    ledger_path)["pending"], 0)

    def test_cli_react_fix_kind_and_misuse_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            row = ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=decision, input_text="canonical",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1})
            code = orina_notify.react_code(row["task_id"])
            out, err = io.StringIO(), io.StringIO()
            # ok への --fix-kind は記録せず止める
            self.assertEqual(
                orina_cli.main(
                    ["--ledger", ledger_path, "react", code, "ok",
                     "--fix-kind", "judgment"], out=out, err=err), 2)
            self.assertEqual(
                orina_notify.draft_from_ledger(
                    ledger_path)["pending"], 1)
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                orina_cli.main(
                    ["--ledger", ledger_path, "react", code, "fix",
                     "--fix-kind", "judgment"], out=out, err=err), 0)
            self.assertIn("fix (judgment)", out.getvalue())
            self.assertEqual(
                guardian.report(ledger_path)["fix_kinds"],
                {"judgment": 1, "wording": 0, "unspecified": 0})
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                orina_cli.main(["--ledger", ledger_path, "report"],
                               out=out, err=err), 0)
            self.assertIn("fix の内訳: 判定 1 件 / 文面 0 件 / "
                          "未分類 0 件", out.getvalue())



    def test_cli_react_success_shows_pending_drop_and_draft_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 空白入り置き場でも確認コマンドをそのまま打てる形にする
            ledger_path = os.path.join(tmp, "my ledger.jsonl")
            config_path = os.path.join(tmp, "my config.json")
            with open(config_path, "w", encoding="utf-8") as fh:
                fh.write("{}")
            decision = policy.Decision(
                policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                "初出の接続元は境界扱いで記録し、遮断はしない",
                "attempts=1")
            codes = []
            for target in ("0123456789abcdef", "fedcba9876543210"):
                row = ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=decision, input_text="canonical",
                    target=target, result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1})
                codes.append(orina_notify.react_code(row["task_id"]))
            base = ["--config", config_path, "--ledger", ledger_path]
            check = ("orina --config " + shlex.quote(config_path)
                     + " --ledger " + shlex.quote(ledger_path)
                     + " notify-draft")
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                orina_cli.main(base + ["react", codes[0], "ok"],
                               out=out, err=err), 0)
            self.assertIn("未反応は 2 件 → 1 件", out.getvalue())
            self.assertIn(check, out.getvalue())
            self.assertIn("送信していない", out.getvalue())
            # 訂正 (反応済みへの再記録) では減ったと言わない。
            # 重複は --correct の明示なしでは追記しない
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                orina_cli.main(base + ["react", codes[0], "fix"],
                               out=out, err=err), 1)
            self.assertIn("既存の反応あり", err.getvalue())
            self.assertIn("--correct", err.getvalue())
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                orina_cli.main(base + ["react", codes[0], "fix",
                                       "--correct"],
                               out=out, err=err), 0)
            self.assertIn("未反応は 1 件のまま", out.getvalue())
            self.assertNotIn("→", out.getvalue())
            self.assertIn(check, out.getvalue())
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                orina_cli.main(base + ["react", codes[1], "stop"],
                               out=out, err=err), 0)
            self.assertIn("未反応は 1 件 → 0 件", out.getvalue())
            self.assertEqual(
                orina_notify.draft_from_ledger(
                    ledger_path)["pending"], 0)

    def test_notify_draft_local_react_carries_explicit_places(self):
        # design partner 初日: 明示した置き場で init→patrol 相当の
        # boundary を記録し notify-draft を見たとき、本文の素の
        # react は既定台帳を見て止まる。ローカル表示・JSON に
        # 置き場つき react が出て、そのまま打てば反応できる。
        # 下書き本文と digest は送信用に素の形のまま変えない
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "my ledger.jsonl")
            config_path = os.path.join(tmp, "my config.json")
            with open(config_path, "w", encoding="utf-8") as fh:
                fh.write("{}")
            decision = policy.Decision(
                policy.BOUNDARY, "R-ORINA-SECRET-PERMS",
                "秘密情報ファイルの権限が開いている",
                "count=1")
            row = ledger.append(
                ledger_path, tier="light",
                source=orina_patrol.SOURCE,
                actor=orina_patrol.ACTOR,
                action=orina_patrol.ACTION, decision=decision,
                input_text="canonical", target="0123456789abcdef",
                result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"count": 1, "subject": "secret:specified"})
            code = orina_notify.react_code(row["task_id"])
            base = ["--config", config_path,
                    "--ledger", ledger_path]
            expected = shlex.join(
                ["orina"] + base + ["react", code, "ok|fix|stop"])
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                orina_cli.main(base + ["notify-draft"],
                               out=out, err=err), 0, err.getvalue())
            self.assertIn(f"`orina react {code} ok|fix|stop`",
                          out.getvalue())
            self.assertIn(expected, out.getvalue())
            self.assertIn("送信しない", out.getvalue())
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                orina_cli.main(base + ["notify-draft", "--json"],
                               out=out, err=err), 0, err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["local_react_commands"],
                             [expected])
            self.assertNotIn(config_path, payload["draft"])
            self.assertEqual(
                payload["draft_sha256"],
                orina_notify.draft_from_ledger(
                    ledger_path)["draft_sha256"])
            self.assertFalse(payload["sent"])
            # 併記コマンドの置き場部分をそのまま使って反応できる
            argv = shlex.split(expected)[1:-1] + ["ok"]
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                orina_cli.main(argv, out=out, err=err), 0,
                err.getvalue())
            self.assertIn("未反応は 1 件 → 0 件", out.getvalue())
            self.assertEqual(
                orina_notify.draft_from_ledger(
                    ledger_path)["pending"], 0)


if __name__ == "__main__":
    unittest.main()
