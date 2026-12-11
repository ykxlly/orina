"""バックアップ復元テスト手順が承認ラインを保つか。

テストは隔離先への復元と記録までで、本番への上書き・
バックアップの削除・鍵の変更は本人の承認後に本人が行う。
秘密情報の値や生の識別子を残さないこと、未確認を合格に
数えないこと、実地未実施であることを固定する。
"""
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _doc(name):
    with open(os.path.join(ROOT, "docs", name), encoding="utf-8") as f:
        return f.read()


class BackupRestoreTestDocTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = _doc("orina-backup-restore-test.md")

    def test_restore_never_overwrites_production(self):
        for phrase in ("隔離した場所へ復元", "本番の場所へは\n  書き戻さない",
                       "本人の承認後に本人が実行する",
                       "削除は本人の承認後に行い"):
            self.assertIn(phrase, self.text)
        order = [self.text.index(p) for p in
                 ("1. 世代を選ぶ", "3. 隔離先へ復元する",
                  "4. 中身を確かめる", "6. 片付けを提案する")]
        self.assertEqual(order, sorted(order))

    def test_cadence_and_freshness_match_security_plan(self):
        self.assertIn("四半期\nごとの復元テスト", self.text)
        self.assertIn("最終成功から24時間以内", self.text)
        self.assertIn("24時間を超えていれば", self.text)

    def test_unconfirmed_is_not_a_pass(self):
        for phrase in ("合格にも不合格にも数えず",
                       "成功したことにしない",
                       "推定で埋めず、未測定と書く",
                       "1つの対象で戻せたことは、他の対象や他の世代も戻せる\n  証明にはならない"):
            self.assertIn(phrase, self.text)

    def test_no_secret_values_or_raw_identifiers(self):
        self.assertIn("秘密情報の値、生のIP、ユーザー名、ログ本文", self.text)
        self.assertIn("復号鍵の値は\n  開かず", self.text)
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", self.text))
        self.assertIsNone(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", self.text))
        self.assertNotIn("BEGIN", self.text)

    def test_limits_and_old_keys_are_stated(self):
        self.assertIn("復元テストの実地実施は未実施", self.text)
        self.assertIn("「復旧できる」とは言わない", self.text)
        self.assertIn("古い鍵・トークンが含まれて", self.text)

    def test_english_version_keeps_same_lines(self):
        text = _doc("orina-backup-restore-test-en.md")
        self.assertTrue(text.isascii())
        for phrase in ("the\nJapanese original governs",
                       "every quarter",
                       "within 24 hours",
                       "more than 24 hours have passed",
                       "nothing is\n  written back to the production location",
                       "executed by the\n  owner, after the owner's approval",
                       "Deletion\n   happens after the owner's approval",
                       "never as a success",
                       "counts as\n  neither a pass nor a fail",
                       "do not fill it with an\n   estimate",
                       "proves nothing about other targets",
                       "no restore test has been run",
                       'do not claim "we can recover"',
                       "do not activate old keys or tokens",
                       "Secret values, raw"):
            self.assertIn(phrase, text)
        order = [text.index(p) for p in
                 ("1. Pick a generation", "3. Restore into the isolated target",
                  "4. Check the contents", "6. Propose cleanup")]
        self.assertEqual(order, sorted(order))
        self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text))
        self.assertIsNone(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text))
        self.assertNotIn("BEGIN", text)

    def test_english_version_is_linked(self):
        self.assertIn("docs/orina-backup-restore-test-en.md",
                      _doc("orina-quickstart-en.md"))
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            self.assertIn("docs/orina-backup-restore-test-en.md", f.read())

    def test_linked_from_plan_playbook_and_readme(self):
        # security-plan.md は内部文書で公開ツリーに無いため、
        # ある場合だけリンクを確かめる
        if os.path.isfile(os.path.join(ROOT, "docs", "security-plan.md")):
            self.assertIn("docs/orina-backup-restore-test.md",
                          _doc("security-plan.md"))
        self.assertIn("docs/orina-backup-restore-test.md",
                      _doc("orina-incident-playbook.md"))
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            self.assertIn("docs/orina-backup-restore-test.md", f.read())


if __name__ == "__main__":
    unittest.main()
