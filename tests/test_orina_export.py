"""集計特徴量の CSV 書き出し (Colab 実データ測定用)。

列がノートブックの特徴量と合うこと、生IP・ユーザー名・自由文を
含まないこと、反応ラベルの物差し (ok=0 / fix・stop=1 / 無反応と
allow は未ラベル)、形の崩れた行と壊れた台帳では部分的な CSV を
作らないことを固定する。
"""
import csv
import io
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

from rusuban import (feedback, guardian, ledger, orina_cli,
                    orina_export, policy)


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

    def test_deny_and_unknown_stop_whole_export_with_counts(self):
        # deny / 判定不明が混ざったら一部だけ落とさず全体を止め、
        # 分類と件数だけを出す。生の判定文字列は出さない
        rows = [
            _obs("g1", "allow", "R-GUARDIAN-KNOWN", _detail()),
            _obs("g2", "deny", "R-GUARDIAN-BURST", _detail()),
            _obs("g3", "???", "R-GUARDIAN-BURST", _detail()),
            _obs("g4", None, "R-GUARDIAN-BURST", _detail()),
        ]
        with self.assertRaises(orina_export.ExportError) as ctx:
            orina_export.render_csv(rows)
        self.assertIn("deny 1 件", str(ctx.exception))
        self.assertIn("判定不明 2 件", str(ctx.exception))
        self.assertNotIn("???", str(ctx.exception))
        # CLI でも部分CSVファイルを作らず、標準出力にも出さない
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            for verdict in ("allow", "deny", "???"):
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        verdict, "R-GUARDIAN-BURST", "synthetic",
                        "synthetic"),
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail=_detail())
            dest = os.path.join(tmp, "aggregates.csv")
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", ledger_path, "export-csv",
                 "--out", dest], out=out, err=err)
            self.assertEqual(code, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertFalse(os.path.exists(dest))
            self.assertIn("deny 1 件", err.getvalue())
            self.assertIn("判定不明 1 件", err.getvalue())
            self.assertNotIn("???", err.getvalue())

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

    def test_tampered_last_line_exports_no_partial_csv(self):
        # verify が失敗する台帳では、壊れた行より前の観測だけを
        # 正常な集計として出さない (標準出力・ファイルとも)
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            for i in range(3):
                ledger.append(
                    ledger_path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        "boundary", "R-GUARDIAN-BURST", "synthetic",
                        "synthetic"),
                    input_text=f"canonical{i}",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail=_detail())
            self.assertEqual(
                orina_export.export_from_ledger(ledger_path)[1], 3)
            with open(ledger_path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            row = json.loads(lines[-1])
            row["result"] = "tampered"
            lines[-1] = json.dumps(row, ensure_ascii=False)
            with open(ledger_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            self.assertFalse(ledger.verified_rows(ledger_path)[0])
            with open(ledger_path, "rb") as f:
                before = f.read()
            dest = os.path.join(tmp, "aggregates.csv")
            for argv in (["--ledger", ledger_path, "export-csv"],
                         ["--ledger", ledger_path, "export-csv",
                          "--out", dest]):
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(argv, out=out, err=err)
                self.assertEqual(code, 1)
                self.assertEqual(out.getvalue(), "")
                self.assertIn("台帳チェーンが壊れている",
                              err.getvalue())
            self.assertFalse(os.path.exists(dest))
            with open(ledger_path, "rb") as f:
                self.assertEqual(f.read(), before)

    def test_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でもその観測を正常な集計として出さず
        # verify を先に出す (相対指定・明示設定の形でも同じ)
        saved = os.environ.pop("ORINA_HOME", None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "home")
                os.makedirs(home)
                os.environ["ORINA_HOME"] = home
                default_ledger = os.path.join(home, "ledger.jsonl")
                for i in range(3):
                    ledger.append(
                        default_ledger, tier="light",
                        source=guardian.SOURCE, actor=guardian.ACTOR,
                        action=guardian.ACTION,
                        decision=policy.Decision(
                            "boundary", "R-GUARDIAN-BURST",
                            "synthetic", "synthetic"),
                        input_text=f"canonical{i}",
                        target="0123456789abcdef", result="observed",
                        policy_version=policy.POLICY_VERSION,
                        detail=_detail())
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

                # 指定先が正常なら観測3件を書き出す
                code, out, err = run(["export-csv"])
                self.assertEqual(code, 0, err)
                self.assertEqual(out.count("\n"), 4)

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
                dest = os.path.join(tmp, "aggregates.csv")
                for argv, verify_tail in (
                        (["export-csv"], "orina verify"),
                        (["export-csv", "--out", dest],
                         "orina verify"),
                        (["--config", config_path, "export-csv"],
                         f"orina --config {config_path} verify")):
                    code, out, err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "")
                    self.assertIn("台帳チェーンが壊れている", err)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                self.assertFalse(os.path.exists(dest))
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
                    ["--config", rel_config, "export-csv"])
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved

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

    def test_write_csv_fsyncs_file_then_parent_dir(self):
        # 本体 fsync だけでは新規ファイルのディレクトリ登録が
        # クラッシュで消えうる。親固定の失敗は成功にしない
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.csv")
            events, real = [], os.fsync
            def recording(fd):
                kind = ("dir" if stat.S_ISDIR(os.fstat(fd).st_mode)
                        else "file")
                events.append(f"fsync:{kind}")
                return real(fd)
            with mock.patch.object(os, "fsync", recording):
                orina_export.write_csv(path, "a,b\n1,2\n")
            self.assertEqual(events, ["fsync:file", "fsync:dir"])
            self.assertEqual(
                stat.S_IMODE(os.stat(path).st_mode), 0o600)
            path2 = os.path.join(d, "b.csv")
            calls = [0]
            def failing_dir(fd):
                calls[0] += 1
                if calls[0] == 2:
                    raise OSError("boom " + path2)
                return real(fd)
            with mock.patch.object(os, "fsync", failing_dir):
                with self.assertRaises(OSError) as ctx:
                    orina_export.write_csv(path2, "a,b\n")
            self.assertNotIn(path2, str(ctx.exception))
            self.assertTrue(os.path.exists(path2))


if __name__ == "__main__":
    unittest.main()
