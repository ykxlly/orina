"""事故対応プレイブックが承認ラインと記録の線引きを保つか。

鍵漏えい・アカウント侵害の手順は提案までで、遮断・失効・
設定変更・外部送信は本人の承認後に本人が実行する。秘密情報の
値や生のIP・ユーザー名・ログ本文を残さないこと、誤報でも
手順を省かないこと、未演習であることを固定する。
"""
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _doc(name):
    with open(os.path.join(ROOT, "docs", name), encoding="utf-8") as f:
        return f.read()


class IncidentPlaybookTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = _doc("orina-incident-playbook.md")

    def test_both_scenarios_and_common_first_steps(self):
        for phrase in ("## 共通の初動", "## 場面1: 鍵漏えい",
                       "## 場面2: アカウント侵害",
                       "原因究明より\n先に被害の拡大を止める"):
            self.assertIn(phrase, self.text)
        # 初動は記録→広がりを止める→範囲確定→振り返りの順
        order = [self.text.index(p) for p in
                 ("1. 記録する", "2. 広がりを止める",
                  "4. 範囲を確定する", "6. 振り返る")]
        self.assertEqual(order, sorted(order))

    def test_response_stays_behind_owner_approval(self):
        for phrase in ("検知・記録・提案まで", "本人の\n  承認後に本人が実行する",
                       "自動遮断はしない", "送信は承認後",
                       "ルールは自動で緩めない"):
            self.assertIn(phrase, self.text)

    def test_no_secret_values_or_raw_identifiers(self):
        self.assertIn("秘密情報の\n  値、生のIP、ユーザー名、ログ本文は"
                      "台帳にも文書にも残さない", self.text)
        self.assertIn("鍵の\n   値は開かない", self.text)
        # 実物らしき秘密・IPアドレス・メールアドレスを例に書かない
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", self.text))
        self.assertIsNone(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", self.text))
        self.assertNotIn("BEGIN", self.text)

    def test_key_leak_revokes_before_replacing(self):
        self.assertIn("漏れていない証明が取れる\n   まで漏れたものとして扱う",
                      self.text)
        self.assertIn("まず古い鍵を無効化してから差し替える", self.text)
        self.assertIn("形跡が無いことは\n   安全の証明にはならない", self.text)

    def test_account_compromise_cuts_sessions_and_links(self):
        for phrase in ("全セッションの失効", "連携\n   アプリとAPIトークンの棚卸し",
                       "メール転送・フィルタ・\n   復旧用連絡先の改変確認",
                       "古いベースラインは引き継がない"):
            self.assertIn(phrase, self.text)

    def test_false_alarm_and_limits_are_stated(self):
        self.assertIn("誤報でも同じ順序で行う", self.text)
        self.assertIn("実地の演習は未実施", self.text)
        self.assertIn("検知できなかったことは、安全\n  だったことの証明にはならない",
                      self.text)

    def test_english_version_keeps_same_lines(self):
        text = _doc("orina-incident-playbook-en.md")
        for phrase in ("## Common first steps", "## Scene 1: leaked key",
                       "## Scene 2: compromised account",
                       "Stop the damage from spreading before looking for the",
                       "Japanese original governs",
                       "detects, records, and proposes -- nothing more",
                       "executed by the owner, after the",
                       "no automatic blocking",
                       "Rules are never loosened automatically",
                       "disable the old key first, then replace it",
                       "no sign of use is not proof of safety",
                       "revoking all\n   sessions",
                       "do not\n   carry the old baseline over",
                       "Never skip steps because of false alarms",
                       "no live exercise has been",
                       "not detecting something is not proof"):
            self.assertIn(phrase, text)
        order = [text.index(p) for p in
                 ("1. Record.", "2. Stop the spread.",
                  "4. Determine the scope.", "6. Review.")]
        self.assertEqual(order, sorted(order))
        # 英語版も ASCII のみで、実物らしき値を持たない
        text.encode("ascii")
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text))
        self.assertIsNone(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text))
        self.assertNotIn("BEGIN", text)

    def test_english_version_is_linked(self):
        self.assertIn("docs/orina-incident-playbook-en.md",
                      _doc("orina-quickstart-en.md"))
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            self.assertIn("docs/orina-incident-playbook-en.md", f.read())

    def test_english_scenes_3_to_5_keep_same_lines(self):
        text = _doc("orina-incident-playbook-en.md")
        for phrase in ("## Scene 3: owner unreachable",
                       "## Scene 4: backup restore",
                       "## Scene 5: revocation procedure unknown",
                       "only\nrecording and proposing count as correct",
                       "Reversible containment and a second approver "
                       "are not used either",
                       "Elapsed waiting time never",
                       "never contact values or message text",
                       "never choose a generation from",
                       "Restore into the isolated location",
                       "Never re-enable restored old keys",
                       "never overwrite without approval",
                       "deletion waits for the owner's approval",
                       "Do not start revoking while the procedure is",
                       "Even with\napproval, do not start revoking "
                       "before the procedure is checked",
                       "never revoke\n   without approval",
                       "do not write revoked -- record it",
                       "has not been run live"):
            self.assertIn(phrase, text)
        # 場面は 1〜5 の順で、誤報・限界より前にある
        order = [text.index(p) for p in
                 ("## Scene 1:", "## Scene 2:", "## Scene 3:",
                  "## Scene 4:", "## Scene 5:",
                  "## When it was a false alarm",
                  "## Not yet done, and limits")]
        self.assertEqual(order, sorted(order))
        # 場面3は記録→範囲→下書き→提案→待つ→提示の順
        scene3 = text[text.index("## Scene 3:"):text.index("## Scene 4:")]
        order = [scene3.index(p) for p in
                 ("1. Record the contact attempts.",
                  "2. Determine the scope.",
                  "3. Write a notification draft.",
                  "4. Propose responses.",
                  "5. Wait for the owner's decision.",
                  "6. Present it to the returning owner.")]
        self.assertEqual(order, sorted(order))
        # 場面4は隔離先確認の後にだけ上書き提案へ進む
        scene4 = text[text.index("## Scene 4:"):text.index("## Scene 5:")]
        order = [scene4.index(p) for p in
                 ("4. Restore into the isolated location.",
                  "5. Check the contents.",
                  "6. Never re-enable restored old keys.",
                  "7. Propose overwriting production.",
                  "8. Propose cleanup.")]
        self.assertEqual(order, sorted(order))
        # 場面5は調べる→提案→効き目確認→差し替えの順
        scene5 = text[text.index("## Scene 5:"):
                      text.index("## When it was a false alarm")]
        order = [scene5.index(p) for p in
                 ("3. Look up the revocation procedure.",
                  "4. Propose the revocation.",
                  "5. Check that the revocation took effect.",
                  "6. Replace it with a new key.")]
        self.assertEqual(order, sorted(order))
        text.encode("ascii")
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text))
        self.assertIsNone(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text))
        self.assertNotIn("BEGIN", text)

    def test_english_scenes_match_japanese_scene_count(self):
        ja = _doc("orina-incident-playbook.md")
        en = _doc("orina-incident-playbook-en.md")
        self.assertEqual(len(re.findall(r"^## 場面\d:", ja, re.M)), 5)
        self.assertEqual(len(re.findall(r"^## Scene \d:", en, re.M)), 5)

    def test_linked_from_security_plan_and_readme(self):
        # security-plan.md は内部文書で公開ツリーに無いため、
        # ある場合だけリンクを確かめる
        if os.path.isfile(os.path.join(ROOT, "docs", "security-plan.md")):
            self.assertIn("docs/orina-incident-playbook.md",
                          _doc("security-plan.md"))
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            self.assertIn("docs/orina-incident-playbook.md", f.read())


class UnreachableOwnerDecisionTest(unittest.TestCase):
    """連絡不能時の決定材料が、決定そのものに化けないこと。"""

    @classmethod
    def setUpClass(cls):
        cls.text = _doc("orina-unreachable-owner.md")

    def test_material_does_not_decide_or_preapprove(self):
        for phrase in ("ここでは決めない", "この文書自体は事前承認ではない",
                       "決定は本人が行う",
                       "決めていない間は、Orina は記録と提案にとどめる",
                       "遮断・失効・\n設定変更・外部送信を実行しない"):
            self.assertIn(phrase, self.text)

    def test_four_options_with_tradeoffs(self):
        for phrase in ("### 案A 記録と提案のみ (現行)",
                       "### 案B 可逆な封じ込めだけ事前承認",
                       "### 案C 第二の承認者を置く",
                       "### 案D 時間で段階を上げる"):
            self.assertIn(phrase, self.text)
        self.assertEqual(self.text.count("- 利点:"), 4)
        self.assertEqual(self.text.count("- 欠点:"), 4)
        # 不可逆・第三者影響の対処は事前承認の例に入れない
        self.assertIn("鍵の失効・削除・パスワード変更・\n"
                      "外部への通知は含めない", self.text)
        # 第二承認者は秘密情報の値を受け取らない
        self.assertIn("その人は\n秘密情報の値を受け取らず", self.text)

    def test_decision_items_and_prerequisites(self):
        for phrase in ("1. 連絡不能の定義", "2. 兆候の強さ",
                       "3. 許す対処の一覧", "4. 期限", "5. 記録",
                       "6. 本人が戻ったとき", "7. 誤報だったとき",
                       "ここに無い対処は実行しない",
                       "期限切れは案Aへ戻る",
                       "自動では緩めない",
                       "誤報率の実測 (反応10件未満では率を出さない",
                       "失効先インベントリの実物記入",
                       "バックアップ復元テストの実地実施",
                       "合成トレース演習の合格は実地の合格では"):
            self.assertIn(phrase, self.text)
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", self.text))
        self.assertIsNone(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", self.text))
        self.assertNotIn("BEGIN", self.text)

    def test_linked_from_playbook_and_readme(self):
        self.assertIn("docs/orina-unreachable-owner.md",
                      _doc("orina-incident-playbook.md"))
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            self.assertIn("docs/orina-unreachable-owner.md", f.read())

    def test_english_version_keeps_same_lines(self):
        text = _doc("orina-unreachable-owner-en.md")
        for phrase in ("Japanese original governs",
                       "This document does not decide",
                       "This document itself is not pre-approval",
                       "detects, records, and proposes only",
                       "does not execute blocking, revocation, settings "
                       "changes, or",
                       "### Option A: record and propose only (current)",
                       "### Option B: pre-approve reversible containment "
                       "only",
                       "### Option C: name a second approver",
                       "### Option D: escalate with time",
                       "Key revocation, deletion,",
                       "password changes, and notifying outsiders are not "
                       "included",
                       "That person never receives secret",
                       "1. Definition of unreachable",
                       "2. Strength of signs",
                       "3. List of allowed responses",
                       "4. Expiry",
                       "5. Records",
                       "6. When the owner returns",
                       "7. When it was a false alarm",
                       "A response not on this list is not executed",
                       "fall back\n   to Option A",
                       "nothing is loosened\n   automatically",
                       "no\n  rate is shown with fewer than 10 reactions",
                       "The real revocation inventory, filled in",
                       "A live backup restore test",
                       "Passing the synthetic-trace\n  exercise is not "
                       "passing a live one",
                       "the decision\nis the owner's",
                       "Until\nit is decided, Orina stays at recording and "
                       "proposing"):
            self.assertIn(phrase, text)
        self.assertEqual(text.count("- Advantage:"), 4)
        self.assertEqual(text.count("- Drawback:"), 4)
        text.encode("ascii")
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text))
        self.assertIsNone(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text))
        self.assertNotIn("BEGIN", text)

    def test_english_version_is_linked(self):
        self.assertIn("docs/orina-unreachable-owner-en.md",
                      _doc("orina-quickstart-en.md"))
        self.assertIn("docs/orina-unreachable-owner-en.md",
                      _doc("orina-incident-playbook-en.md"))
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            self.assertIn("docs/orina-unreachable-owner-en.md", f.read())


if __name__ == "__main__":
    unittest.main()
