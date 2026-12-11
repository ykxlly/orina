"""集計特徴量の CSV 書き出し (Colab 実データ測定用)。

列がノートブックの特徴量と合うこと、生IP・ユーザー名・自由文を
含まないこと、反応ラベルの物差し (ok=0 / fix・stop=1 / 無反応と
allow は未ラベル)、形の崩れた行と壊れた台帳では部分的な CSV を
作らないことを固定する。
"""
import csv
import io
import os
import stat
import tempfile
import unittest

from rusuban import feedback, guardian, ledger, orina_cli, orina_export


def _obs(task_id, verdict, rule_id, detail, target="0123456789abcdef"):
    return {"action": guardian.ACTION, "decision": verdict,
            "rule_id": rule_id, "task_id": task_id,
            "ts": "2026-12-11T02:00:00+09:00", "target": target,
            "detail": detail}


def _detail(**over):
    detail = {"attempts": 12, "successes": 1, "failures": 10,
              "invalid_users": 1, "users": 3, "hosts": 1,
              "known": False, "success_hour_mask": (1 << 3) | (1 << 23)}
    detail.update(over)
    return detail


def _reaction(task_id, result):
    return {"action": feedback.FEEDBACK_ACTION, "task_id": task_id,
            "result": result}


class OrinaExportTest(unittest.TestCase):
    def test_columns_match_notebook_features_and_labels(self):
        rows = [
            _obs("g1", "boundary", "R-GUARDIAN-BURST", _detail()),
            _reaction("g1", "ok"),
            _reaction("g1", "stop"),  # 最後の申告が正
            _obs("g2", "boundary", "R-GUARDIAN-FIRST-SEEN",
                 _detail(attempts=2, successes=0, failures=2,
                         invalid_users=0, success_hour_mask=0),
                 target="fedcba9876543210"),
            _reaction("g2", "ok"),
            _obs("g3", "allow", "R-GUARDIAN-KNOWN",
                 _detail(attempts=1, successes=1, failures=0,
                         invalid_users=0, known=True,
                         success_hour_mask=1 << 9),
                 target="aaaaaaaaaaaaaaaa"),
        ]
        parsed = list(csv.DictReader(
            io.StringIO(orina_export.render_csv(rows))))
        self.assertEqual(len(parsed), 3)
        for feature in ("known", "successes", "failures",
                        "invalid_users", "users", "attempts",
                        "failure_ratio", "success_hour",
                        "label_anomaly"):
            self.assertIn(feature, parsed[0])
        self.assertEqual(parsed[0]["label_anomaly"], "1")
        self.assertEqual(parsed[0]["failure_ratio"], "0.916667")
        self.assertEqual(parsed[0]["success_hour"], "3")
        self.assertEqual(parsed[0]["success_hours_count"], "2")
        self.assertEqual(parsed[0]["observed_date"], "2026-12-11")
        self.assertEqual(parsed[1]["label_anomaly"], "0")
        self.assertEqual(parsed[1]["success_hour"], "")
        # allow と無反応は未ラベル。正常として数えない
        self.assertEqual(parsed[2]["label_anomaly"], "")
        self.assertEqual(parsed[2]["known"], "1")

    def test_no_raw_values_or_free_text(self):
        detail = _detail()
        detail["note"] = "203.0.113.9 alice /home/alice/.ssh"
        text = orina_export.render_csv(
            [_obs("g1", "boundary", "R-GUARDIAN-BURST", detail)])
        for raw in ("203.0.113.9", "alice", "/home/"):
            self.assertNotIn(raw, text)

    def test_malformed_rows_refuse_export(self):
        cases = [
            _obs("g1", "boundary", "R-GUARDIAN-BURST",
                 _detail(attempts=99)),          # 件数が合わない
            _obs("g1", "boundary", "R-GUARDIAN-BURST",
                 _detail(failures=-1, attempts=1)),
            _obs("g1", "boundary", "R-GUARDIAN-BURST",
                 _detail(known="yes")),
            _obs("g1", "boundary", "R-GUARDIAN-BURST",
                 _detail(success_hour_mask=1 << 24)),
            _obs("g1", "boundary", "free text rule", _detail()),
            _obs("g1", "deny", "R-GUARDIAN-BURST", _detail()),
            _obs("g1", "boundary", "R-GUARDIAN-BURST", _detail(),
                 target="203.0.113.9"),          # 生IPは通さない
        ]
        for row in cases:
            with self.assertRaises(orina_export.ExportError):
                orina_export.render_csv([row])

    def test_ledger_round_trip_and_broken_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            state_path = os.path.join(tmp, "state.json")
            events = guardian.parse_lines([
                "Dec 11 03:00:01 host sshd[1]: Accepted publickey "
                "for alice from 203.0.113.9 port 22 ssh2",
            ])
            payload = guardian.record_shadow(
                events, ledger_path=ledger_path,
                state_path=state_path)
            feedback.record_reaction(
                ledger_path, task_id=payload["rows"][0]["task_id"],
                reaction="fix")
            text, count = orina_export.export_from_ledger(ledger_path)
            self.assertEqual(count, 1)
            self.assertNotIn("203.0.113.9", text)
            self.assertNotIn("alice", text)
            row = list(csv.DictReader(io.StringIO(text)))[0]
            self.assertEqual(row["success_hour"], "3")
            self.assertEqual(row["label_anomaly"], "1")
            with open(ledger_path, "a", encoding="utf-8") as f:
                f.write('{"broken": true}\n')
            with self.assertRaises(orina_export.ExportError):
                orina_export.export_from_ledger(ledger_path)

    def test_cli_stdout_and_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            state_path = os.path.join(tmp, "state.json")
            guardian.record_shadow(
                guardian.parse_lines([
                    "Dec 11 09:00:01 host sshd[1]: Accepted "
                    "publickey for alice from 100.64.0.1 port 22 ssh2",
                ]),
                ledger_path=ledger_path, state_path=state_path,
                known_sources=("100.64.0.1",))
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "export-csv"],
                out=out, err=err)
            self.assertEqual(code, 0)
            self.assertTrue(out.getvalue().startswith("source_hash,"))
            dest = os.path.join(tmp, "aggregates.csv")
            out = io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "export-csv",
                 "--out", dest], out=out, err=err)
            self.assertEqual(code, 0)
            self.assertEqual(
                stat.S_IMODE(os.stat(dest).st_mode), 0o600)
            code = orina_cli.main(
                ["--ledger", ledger_path, "export-csv",
                 "--out", dest], out=io.StringIO(), err=err)
            self.assertEqual(code, 2)  # 上書きしない

    def test_empty_ledger_exports_header_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            text, count = orina_export.export_from_ledger(
                os.path.join(tmp, "none.jsonl"))
            self.assertEqual(count, 0)
            self.assertEqual(text.count("\n"), 1)


if __name__ == "__main__":
    unittest.main()
