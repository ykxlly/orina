"""Guardian 第一段 (SSH ログ収集・接続元集計・影モード) のテスト。"""
import base64
import gzip
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from rusuban import feedback, guardian, ledger, orina_cli, policy

KNOWN = ("Dec 11 01:00:00 vm sshd[101]: Accepted publickey for hatch "
         "from 100.64.0.2 port 51234 ssh2: RSA SHA256:AAAAbbbb")
UNKNOWN_OK = ("Dec 11 03:00:00 vm sshd[102]: Accepted password for "
              "hatch from 203.0.113.9 port 40000 ssh2")
FAILED = ("Dec 11 01:0{i}:00 vm sshd[103]: Failed password for "
          "invalid user admin from 198.51.100.7 port 22 ssh2")
INVALID = ("2026-12-11T01:05:00+09:00 vm sshd[104]: Invalid user "
           "root from 198.51.100.7 port 22")


class ParseTest(unittest.TestCase):
    def test_accepted_publickey(self):
        event = guardian.parse_line(KNOWN)
        self.assertEqual(event.result, "success")
        self.assertEqual(event.user, "hatch")
        self.assertEqual(event.source_ip, "100.64.0.2")
        self.assertEqual(event.method, "publickey")
        self.assertEqual(event.fingerprint, "SHA256:AAAAbbbb")
        self.assertEqual(event.hour, 1)
        self.assertEqual(event.host, "vm")

    def test_failed_invalid_user_and_iso_head(self):
        event = guardian.parse_line(FAILED.format(i=1))
        self.assertEqual((event.result, event.user),
                         ("failure", "admin"))
        event = guardian.parse_line(INVALID)
        self.assertEqual((event.result, event.hour),
                         ("invalid_user", 1))

    def test_injected_accepted_in_username_is_not_success(self):
        # 試行ユーザー名に偽の成功行を混ぜても、本物の判定語
        # (Invalid user / Failed) と実接続元で読む
        event = guardian.parse_line(
            "Dec 13 16:00:00 vm sshd[1]: Invalid user Accepted "
            "publickey for root from 203.0.113.9 port 22 "
            "from 198.51.100.7 port 22")
        self.assertEqual(event.result, "invalid_user")
        self.assertEqual(event.source_ip, "198.51.100.7")
        event = guardian.parse_line(
            "Dec 13 16:00:00 vm sshd[1]: Failed password for "
            "invalid user Accepted publickey for root from "
            "203.0.113.9 port 22 from 198.51.100.7 port 22 ssh2")
        self.assertEqual(event.result, "failure")
        self.assertEqual(event.source_ip, "198.51.100.7")
        # パスワード成功行のユーザー名に混ぜた指紋文字列は
        # 既知鍵の成功として読まない
        event = guardian.parse_line(
            "Dec 13 16:00:00 vm sshd[1]: Accepted password for "
            "SHA256:AAAAbbbb from 203.0.113.9 port 22 ssh2")
        self.assertEqual(event.result, "success")
        self.assertEqual(event.fingerprint, "")

    def test_unrelated_lines_are_ignored(self):
        self.assertIsNone(guardian.parse_line(
            "Dec 11 01:00:00 vm sshd[1]: Server listening on 0.0.0.0"))
        self.assertIsNone(guardian.parse_line(""))
        self.assertIsNone(guardian.parse_line(None))


class JudgeTest(unittest.TestCase):
    def _agg(self, lines):
        return guardian.aggregate(guardian.parse_lines(lines))[0]

    def test_known_source_is_allow(self):
        agg = self._agg([KNOWN])
        decision = guardian.judge(agg, known_sources=["100.64.0.2"])
        self.assertEqual(decision.verdict, policy.ALLOW)
        self.assertEqual(decision.rule_id, "R-GUARDIAN-KNOWN")

    def test_known_fingerprint_is_allow_even_if_ip_changed(self):
        agg = self._agg([KNOWN])
        decision = guardian.judge(
            agg, known_fingerprints=["SHA256:AAAAbbbb"])
        self.assertEqual(decision.verdict, policy.ALLOW)

    def test_failed_known_fingerprint_does_not_make_known(self):
        # 失敗行の指紋は公開鍵を提示しただけでも残る。未知
        # 接続元が既知鍵の指紋を提示してからパスワードで
        # 成功しても、既知扱いで allow にしない
        agg = self._agg([
            "Jan  1 10:00:00 host sshd[1]: Failed publickey for "
            "user from 203.0.113.9 port 22 ssh2: RSA "
            "SHA256:AAAAbbbb",
            UNKNOWN_OK])
        decision = guardian.judge(
            agg, known_sources=["100.64.0.2"],
            known_fingerprints=["SHA256:AAAAbbbb"])
        self.assertEqual(decision.verdict, policy.BOUNDARY)
        self.assertEqual(decision.rule_id,
                         "R-GUARDIAN-UNKNOWN-SUCCESS")
        # 成功した既知鍵なら従来どおり既知として扱う
        agg = self._agg([KNOWN.replace("100.64.0.2",
                                       "203.0.113.9")])
        decision = guardian.judge(
            agg, known_fingerprints=["SHA256:AAAAbbbb"])
        self.assertEqual(decision.verdict, policy.ALLOW)

    def test_unknown_success_is_boundary(self):
        agg = self._agg([UNKNOWN_OK])
        decision = guardian.judge(agg, known_sources=["100.64.0.2"])
        self.assertEqual(decision.verdict, policy.BOUNDARY)
        self.assertEqual(decision.rule_id,
                         "R-GUARDIAN-UNKNOWN-SUCCESS")

    def test_failure_burst_is_boundary_even_if_known(self):
        agg = self._agg([FAILED.format(i=1)])
        agg.failures = guardian.FAILURE_BURST
        decision = guardian.judge(agg,
                                  known_sources=["198.51.100.7"])
        self.assertEqual(decision.rule_id, "R-GUARDIAN-BURST")

    def test_profile_deviation_reasons(self):
        known = {"known_sources": ["100.64.0.2"],
                 "known_fingerprints": ["SHA256:AAAAbbbb"]}
        # 既知鍵だが接続元が既知でない (盗用鍵と同形)
        agg = self._agg([KNOWN.replace("100.64.0.2", "198.51.100.7")])
        self.assertEqual(guardian.profile_deviation(agg, **known),
                         "key-source-mismatch")
        decision = guardian.judge(agg, **known)
        self.assertEqual(decision.rule_id, "R-GUARDIAN-PROFILE")
        # 接続元の登録が無ければ不一致とは言わない (測れない)
        self.assertEqual(guardian.profile_deviation(
            agg, known_fingerprints=["SHA256:AAAAbbbb"]), "")
        # 既知接続元からのパスワード成功 (方式の格下げ)
        agg = self._agg([UNKNOWN_OK.replace("203.0.113.9",
                                            "100.64.0.2")])
        self.assertEqual(guardian.profile_deviation(agg, **known),
                         "password-on-known-source")
        # 鍵の登録が無ければ格下げとは言わない
        self.assertEqual(guardian.profile_deviation(
            agg, known_sources=["100.64.0.2"]), "")
        # 成功に解消されない失敗が残る (低速試行)
        fails = [FAILED.format(i=i).replace("198.51.100.7",
                                            "100.64.0.2")
                 for i in (1, 2, 3)]
        agg = self._agg(fails)
        self.assertEqual(agg.trailing_failures, 3)
        self.assertEqual(guardian.profile_deviation(agg, **known),
                         "unresolved-failures")
        # 成功が後続すれば解消され、不一致にならない
        agg = self._agg(fails + [KNOWN])
        self.assertEqual(agg.trailing_failures, 0)
        self.assertEqual(guardian.profile_deviation(agg, **known), "")
        # 2件までなら不一致にしない (しきい値の境界)
        agg = self._agg(fails[:2])
        self.assertEqual(guardian.profile_deviation(agg, **known), "")

    def test_keyboard_interactive_success_is_password_downgrade(self):
        # UsePAM 経由のパスワード認証は成功行が
        # keyboard-interactive/pam になる。password だけを
        # 見ると、鍵登録済みの既知接続元からの格下げ成功が
        # allow になって通知が消える
        known = {"known_sources": ["100.64.0.2"],
                 "known_fingerprints": ["SHA256:AAAAbbbb"]}
        for method in ("keyboard-interactive/pam",
                       "keyboard-interactive"):
            agg = self._agg([UNKNOWN_OK.replace(
                "password", method).replace("203.0.113.9",
                                            "100.64.0.2")])
            self.assertEqual(
                guardian.profile_deviation(agg, **known),
                "password-on-known-source")
            decision = guardian.judge(agg, **known)
            self.assertEqual(decision.verdict, policy.BOUNDARY)
            self.assertEqual(decision.rule_id, "R-GUARDIAN-PROFILE")
        # 鍵の登録が無ければ格下げとは言わない
        agg = self._agg([UNKNOWN_OK.replace(
            "password", "keyboard-interactive/pam").replace(
                "203.0.113.9", "100.64.0.2")])
        self.assertEqual(guardian.profile_deviation(
            agg, known_sources=["100.64.0.2"]), "")

    def test_none_success_is_password_downgrade(self):
        # PermitEmptyPasswords 有効で空パスワードのアカウントは
        # 資格情報なしの "Accepted none" で成功する。password
        # 相当として見ないと、鍵登録済みの既知接続元からの
        # 無認証成功が allow になって通知が消える
        known = {"known_sources": ["100.64.0.2"],
                 "known_fingerprints": ["SHA256:AAAAbbbb"]}
        agg = self._agg([UNKNOWN_OK.replace(
            "password", "none").replace("203.0.113.9",
                                        "100.64.0.2")])
        self.assertEqual(guardian.profile_deviation(agg, **known),
                         "password-on-known-source")
        decision = guardian.judge(agg, **known)
        self.assertEqual(decision.verdict, policy.BOUNDARY)
        self.assertEqual(decision.rule_id, "R-GUARDIAN-PROFILE")
        # 鍵の登録が無ければ格下げとは言わない
        self.assertEqual(guardian.profile_deviation(
            agg, known_sources=["100.64.0.2"]), "")
        # 既知鍵の成功は allow のまま
        agg = self._agg([KNOWN])
        self.assertEqual(guardian.judge(agg, **known).verdict,
                         policy.ALLOW)

    def test_hostbased_success_is_downgrade(self):
        # hostbased は利用者本人の鍵ではなく接続元ホストの
        # 信頼だけで成功する。格下げとして見ないと、鍵登録
        # 済みの既知接続元からの成功が allow になって
        # 通知が消える
        known = {"known_sources": ["100.64.0.2"],
                 "known_fingerprints": ["SHA256:AAAAbbbb"]}
        agg = self._agg([UNKNOWN_OK.replace(
            "password", "hostbased").replace("203.0.113.9",
                                             "100.64.0.2")])
        self.assertEqual(guardian.profile_deviation(agg, **known),
                         "password-on-known-source")
        decision = guardian.judge(agg, **known)
        self.assertEqual(decision.verdict, policy.BOUNDARY)
        self.assertEqual(decision.rule_id, "R-GUARDIAN-PROFILE")
        # 鍵の登録が無ければ格下げとは言わない
        self.assertEqual(guardian.profile_deviation(
            agg, known_sources=["100.64.0.2"]), "")
        # 既知鍵の成功は allow のまま
        agg = self._agg([KNOWN])
        self.assertEqual(guardian.judge(agg, **known).verdict,
                         policy.ALLOW)

    def test_unregistered_key_on_known_source_is_boundary(self):
        # 既知接続元からでも、登録されていない鍵での成功は
        # authorized_keys へ知らない鍵が足された形。接続元が
        # 既知というだけで allow にすると通知が消える
        known = {"known_sources": ["100.64.0.2"],
                 "known_fingerprints": ["SHA256:AAAAbbbb"]}
        agg = self._agg([KNOWN.replace("SHA256:AAAAbbbb",
                                       "SHA256:CCCCdddd")])
        self.assertEqual(guardian.profile_deviation(agg, **known),
                         "unregistered-key-on-known-source")
        decision = guardian.judge(agg, **known)
        self.assertEqual(decision.verdict, policy.BOUNDARY)
        self.assertEqual(decision.rule_id, "R-GUARDIAN-PROFILE")
        # 既知鍵と未登録鍵の両方で成功していても見逃さない
        agg = self._agg([KNOWN, KNOWN.replace(
            "SHA256:AAAAbbbb", "SHA256:CCCCdddd")])
        self.assertEqual(guardian.profile_deviation(agg, **known),
                         "unregistered-key-on-known-source")
        # 鍵の登録が無ければ未登録とは言わない (測れない)
        agg = self._agg([KNOWN.replace("SHA256:AAAAbbbb",
                                       "SHA256:CCCCdddd")])
        self.assertEqual(guardian.profile_deviation(
            agg, known_sources=["100.64.0.2"]), "")
        # 既知鍵だけの成功は allow のまま
        agg = self._agg([KNOWN])
        self.assertEqual(guardian.judge(agg, **known).verdict,
                         policy.ALLOW)

    def test_off_hours_success_is_boundary(self):
        agg = self._agg([KNOWN])
        decision = guardian.judge(agg, known_sources=["100.64.0.2"],
                                  off_hours=(1,))
        self.assertEqual(decision.rule_id, "R-GUARDIAN-OFF-HOURS")


class RecordShadowTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = os.path.join(self.tmp.name, "ledger.jsonl")
        self.state = os.path.join(self.tmp.name, "state.json")

    def tearDown(self):
        self.tmp.cleanup()

    def _record(self, lines, **kw):
        return guardian.record_shadow(
            guardian.parse_lines(lines), ledger_path=self.ledger,
            state_path=self.state, **kw)

    def test_records_aggregate_without_raw_values(self):
        result = self._record([KNOWN, UNKNOWN_OK, INVALID],
                              known_sources=["100.64.0.2"])
        self.assertEqual(result["new_events"], 3)
        self.assertEqual(result["sources"], 3)
        self.assertEqual(result["allow"], 1)
        self.assertEqual(result["boundary"], 2)
        with open(self.ledger, encoding="utf-8") as f:
            raw = f.read()
        # 生の IP・ユーザー名・ログ本文は台帳に残らない
        for secret in ("100.64.0.2", "203.0.113.9", "hatch", "root"):
            self.assertNotIn(secret, raw)
        self.assertTrue(ledger.verify(self.ledger)["ok"])

    def test_second_run_does_not_double_count(self):
        self._record([KNOWN], known_sources=["100.64.0.2"])
        result = self._record([KNOWN], known_sources=["100.64.0.2"])
        self.assertEqual(result["new_events"], 0)
        self.assertEqual(result["sources"], 0)
        self.assertEqual(ledger.verify(self.ledger)["rows"], 1)

    def test_ledger_failure_does_not_advance_state(self):
        broken = os.path.join(self.tmp.name, "nope", "ledger.jsonl")
        os.makedirs(os.path.dirname(broken))
        with open(broken, "w", encoding="utf-8") as f:
            f.write("not json\n")
        with self.assertRaises(Exception):
            guardian.record_shadow(
                guardian.parse_lines([KNOWN]), ledger_path=broken,
                state_path=self.state)
        self.assertFalse(os.path.exists(self.state))

    def test_false_positive_rate_from_owner_reactions(self):
        result = self._record([UNKNOWN_OK])
        task_id = result["rows"][0]["task_id"]
        report = guardian.report(self.ledger)
        self.assertEqual(report["boundary"], 1)
        self.assertIsNone(report["false_positive_rate"])
        feedback.record_reaction(self.ledger, task_id=task_id,
                                 reaction="ok")
        report = guardian.report(self.ledger)
        self.assertEqual(report["false_positives"], 1)
        self.assertEqual(report["reacted"], 1)
        # 標本不足の間は率を出さない (feedback と同じ物差し)
        self.assertIsNone(report["false_positive_rate"])
        self.assertTrue(report["chain_ok"])

    def test_fix_kind_recorded_and_aggregated(self):
        result = self._record([UNKNOWN_OK])
        task_id = result["rows"][0]["task_id"]
        with self.assertRaises(ValueError):
            feedback.record_reaction(self.ledger, task_id=task_id,
                                     reaction="ok",
                                     fix_kind="judgment")
        with self.assertRaises(ValueError):
            feedback.record_reaction(self.ledger, task_id=task_id,
                                     reaction="fix", fix_kind="bogus")
        feedback.record_reaction(self.ledger, task_id=task_id,
                                 reaction="fix", fix_kind="wording")
        report = guardian.report(self.ledger)
        self.assertEqual(report["fix_kinds"],
                         {"judgment": 0, "wording": 1,
                          "unspecified": 0})
        # 分類なし fix へ訂正すると未分類へ移る
        feedback.record_reaction(self.ledger, task_id=task_id,
                                 reaction="fix", correct_existing=True)
        report = guardian.report(self.ledger)
        self.assertEqual(report["fix_kinds"],
                         {"judgment": 0, "wording": 0,
                          "unspecified": 1})


class CollectTest(unittest.TestCase):
    def test_collect_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "auth.log")
            with open(path, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\nnoise\n" + UNKNOWN_OK + "\n")
            events = guardian.collect_files([path])
            self.assertEqual(len(events), 2)

    def test_collect_files_reads_gzipped_rotated_log(self):
        # logrotate 済みの auth.log.1.gz を渡すと、圧縮バイト列を
        # テキストとして読み認証行0件で沈黙していた
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "auth.log.1.gz")
            with gzip.open(path, "wt", encoding="utf-8") as f:
                f.write(KNOWN + "\nnoise\n" + UNKNOWN_OK + "\n")
            events = guardian.collect_files([path])
            self.assertEqual(
                [e.result for e in events], ["success", "success"])
            # 壊れた圧縮ファイルは0件で沈黙せず止める
            broken = os.path.join(tmp, "auth.log.2.gz")
            with open(broken, "wb") as f:
                f.write(b"not gzip")
            with self.assertRaises((OSError, EOFError)):
                guardian.collect_files([broken])

    def test_collect_files_reads_xz_bz2_and_stops_on_zst(self):
        # logrotate の compressext を .xz/.bz2 に変えた環境では
        # 圧縮バイト列をテキストとして読み認証行0件で沈黙していた。
        # .zst 等読めない圧縮形式も0件で沈黙せず止める
        import bz2
        import lzma
        with tempfile.TemporaryDirectory() as tmp:
            for ext, opener in (("xz", lzma.open),
                                ("bz2", bz2.open)):
                path = os.path.join(tmp, f"auth.log.1.{ext}")
                with opener(path, "wt", encoding="utf-8") as f:
                    f.write(KNOWN + "\nnoise\n")
                events = guardian.collect_files([path])
                self.assertEqual(
                    [e.result for e in events], ["success"], ext)
            for name in ("auth.log.1.zst", "auth.log.1.tgz"):
                path = os.path.join(tmp, name)
                with open(path, "wb") as f:
                    f.write(b"compressed bytes")
                with self.assertRaises(OSError, msg=name):
                    guardian.collect_files([path])

    def test_collect_files_reads_utf16_exported_log(self):
        # Windows の PowerShell 5.1 で書き出したログは既定で
        # UTF-16 (BOM付き) になり、UTF-8として読むと認証行
        # 0件で沈黙していた。BOMのある形はその文字コードで読む
        with tempfile.TemporaryDirectory() as tmp:
            for encoding in ("utf-16", "utf-32", "utf-8-sig"):
                path = os.path.join(tmp, "auth.log")
                with open(path, "wb") as f:
                    f.write((KNOWN + "\nnoise\n").encode(encoding))
                events = guardian.collect_files([path])
                self.assertEqual(
                    [e.result for e in events], ["success"], encoding)

    def test_build_baseline_dedupes_overlapping_logs(self):
        # 同じログを重ねて渡す・--log と journald が重なると
        # 同じ認証行が2回入り、失敗5件が10件になって
        # FAILURE_BURST で本人の接続元まで既知から外れていた
        lines = [
            f"Dec 13 10:00:0{i} vm sshd[1]: Failed password for "
            "user1 from 192.0.2.1 port 22 ssh2" for i in range(5)]
        lines.append(
            "Dec 13 10:01:00 vm sshd[1]: Accepted publickey for "
            "user1 from 192.0.2.1 port 22 ssh2: RSA "
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "auth.log")
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            events = guardian.collect_files([path, path])
            baseline, summary = guardian.build_baseline(events)
            self.assertEqual(summary["events"], 6)
            self.assertEqual(summary["successes"], 1)
            self.assertEqual(summary["excluded_sources"], 0)
            self.assertEqual(baseline["known_sources"],
                             ["192.0.2.1"])

    def test_collect_journal_matches_split_openssh_names(self):
        # OpenSSH 9.8+ は認証行を sshd-session、10.0+ は
        # sshd-auth の名前で記録する。_COMM=sshd だけだと
        # 新しい機体で認証行を取りこぼして沈黙する
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            return subprocess.CompletedProcess(
                cmd, 0,
                stdout=("2026-12-13T15:00:00+09:00 host "
                        "sshd-session[1]: Accepted publickey for "
                        "synthetic from 192.0.2.10 port 51234 "
                        "ssh2\n"),
                stderr="")

        events = guardian.collect_journal("1 hour ago",
                                          runner=fake_run)
        self.assertEqual(
            [arg for arg in captured["cmd"]
             if arg.startswith("_COMM=")],
            ["_COMM=sshd", "_COMM=sshd-session",
             "_COMM=sshd-auth"])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].result, "success")

    def test_collect_journal_system_scope_and_permission_hint(self):
        # sshd はシステム側ジャーナル。--system なしだと権限の
        # 無い一般ユーザーで自分のジャーナルだけが対象になり、
        # 終了コード0・0件で沈黙して失敗急増を見逃す
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            return subprocess.CompletedProcess(
                cmd, 0, stdout="-- No entries --\n", stderr="")

        self.assertEqual(
            guardian.collect_journal(runner=fake_run), [])
        self.assertIn("--system", captured["cmd"])

        def hint_run(cmd, **kwargs):
            return subprocess.CompletedProcess(
                cmd, 0, stdout="-- No entries --\n",
                stderr=("Hint: You are currently not seeing "
                        "messages from other users and the "
                        "system.\n"))

        with self.assertRaises(OSError):
            guardian.collect_journal(runner=hint_run)

    def test_collect_journal_output_cap(self):
        # capture_output は出力全体をメモリへ溜める。攻撃で
        # 認証行が膨れた機体では巡回自体がメモリを食い潰すため、
        # 上限を超えたら一部だけ読んで「異常なし」にせず止める
        def big_run(cmd, **kwargs):
            return subprocess.CompletedProcess(
                cmd, 0,
                stdout="x" * (guardian._JOURNAL_MAX_BYTES + 1),
                stderr="")

        with self.assertRaises(OSError):
            guardian.collect_journal(runner=big_run)
        # 既定 runner は上限で止めて子を回収する (合成の偽
        # journalctl が上限超えを出し続ける形)
        with self.assertRaises(OSError):
            guardian._run_journal_capped(
                [sys.executable, "-c",
                 "import sys; sys.stdout.write('x' * (9 << 20))"],
                timeout=30)
        proc = guardian._run_journal_capped(
            [sys.executable, "-c", "print('ok')"], timeout=30)
        self.assertEqual(proc.stdout, "ok\n")
        self.assertEqual(proc.returncode, 0)

    def test_crontab_output_cap_and_shape(self):
        # 既定経路の capture_output は上限確認の前に全出力を
        # 溜め、形崩れの runner 戻り値は AttributeError で
        # 巡回側の UNKNOWN 処理を抜けていた
        for out, err, rc in ((b"x", "", 0), ("x", 123, 1),
                             ("x", "", True)):
            with self.assertRaises(OSError):
                guardian.crontab_hashes(
                    runner=lambda *a, **k: subprocess.CompletedProcess(
                        a[0], rc, out, err))
        with tempfile.TemporaryDirectory() as tmp:
            fake = os.path.join(tmp, "crontab")
            with open(fake, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\nexec %s -c \"import sys; "
                        "sys.stdout.write('x' * (8 << 20))\"\n"
                        % sys.executable)
            os.chmod(fake, 0o755)
            with mock.patch.dict(
                    os.environ,
                    {"PATH": tmp + os.pathsep + os.environ["PATH"]}):
                with self.assertRaises(ValueError):
                    guardian.crontab_hashes()
                with open(fake, "w", encoding="utf-8") as f:
                    f.write("#!/bin/sh\nprintf '0 3 * * * /bin/true\\n'\n")
                self.assertEqual(len(guardian.crontab_hashes()), 1)

    def test_state_file_is_owner_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state.json")
            guardian.record_shadow(
                guardian.parse_lines([KNOWN]),
                ledger_path=os.path.join(tmp, "ledger.jsonl"),
                state_path=state)
            self.assertEqual(os.stat(state).st_mode & 0o777, 0o600)
            with open(state, encoding="utf-8") as f:
                self.assertEqual(len(json.load(f)["seen_event_hashes"]),
                                 1)

    def test_save_state_fsyncs_parent_dir_after_replace(self):
        # 本体 fsync + os.replace だけでは差し替え登録がクラッシュで
        # 戻り、既読イベントが未読へ戻って再通知されうる。親
        # ディレクトリも固定してから返し、固定失敗は成功にしない。
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state.json")
            events = []
            real_fsync, real_replace = os.fsync, os.replace

            def recording_fsync(fd):
                kind = "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) \
                    else "file"
                events.append(f"fsync:{kind}")
                return real_fsync(fd)

            def recording_replace(src, dst):
                events.append("replace")
                return real_replace(src, dst)

            with mock.patch.object(guardian.os, "fsync",
                                   recording_fsync), \
                    mock.patch.object(guardian.os, "replace",
                                      recording_replace):
                guardian._save_state(state, {"a" * 64})
            self.assertEqual(events,
                             ["fsync:file", "replace", "fsync:dir"])
            self.assertEqual(os.stat(state).st_mode & 0o777, 0o600)
            self.assertEqual(os.listdir(tmp), ["state.json"])

            def failing_dir_fsync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("synthetic")
                return real_fsync(fd)

            with mock.patch.object(guardian.os, "fsync",
                                   failing_dir_fsync):
                with self.assertRaises(OSError) as ctx:
                    guardian._save_state(state, {"b" * 64})
            self.assertNotIn(state, str(ctx.exception))
            # 差し替え済みの既読は戻らず、tmp も残らない
            self.assertEqual(guardian._load_state(state), {"b" * 64})
            self.assertEqual(os.stat(state).st_mode & 0o777, 0o600)
            self.assertEqual(os.listdir(tmp), ["state.json"])


    def test_save_tmp_symlink_does_not_overwrite_other_file(self):
        # 固定名 tmp へ先置きされた symlink を辿ると、台帳等の
        # 別ファイルが状態JSONで上書きされ、置き場自体も
        # symlink に化けていた。baseline 差し替えも固定名の
        # 先置きで止まっていた
        with tempfile.TemporaryDirectory() as tmp:
            victim = os.path.join(tmp, "ledger.jsonl")
            with open(victim, "w", encoding="utf-8") as f:
                f.write("ORIGINAL\n")
            state = os.path.join(tmp, "state.json")
            os.symlink(victim, state + ".tmp")
            guardian._save_state(state, {"a" * 64})
            with open(victim, encoding="utf-8") as f:
                self.assertEqual(f.read(), "ORIGINAL\n")
            self.assertFalse(os.path.islink(state))
            self.assertEqual(guardian._load_state(state), {"a" * 64})

            baseline = os.path.join(tmp, "guardian-baseline.json")
            with open(baseline, "w", encoding="utf-8") as f:
                f.write("{}\n")
            os.symlink(victim, os.path.join(
                tmp, ".guardian-baseline.json.tmp"))
            guardian.replace_baseline(baseline, {"x": 1})
            with open(victim, encoding="utf-8") as f:
                self.assertEqual(f.read(), "ORIGINAL\n")
            self.assertFalse(os.path.islink(baseline))
            with open(baseline, encoding="utf-8") as f:
                self.assertEqual(json.load(f), {"x": 1})


class WindowsAndBaselineTest(unittest.TestCase):
    def test_windows_event_line_parses(self):
        line = ("2026-12-11T01:42:03 sshd: Accepted publickey for "
                "lenovo from 100.64.0.10 port 42168 ssh2: ED25519 "
                "SHA256:AAAAbbbb")
        event = guardian.parse_line(line)
        self.assertEqual(event.result, "success")
        self.assertEqual(event.hour, 1)
        self.assertEqual(event.fingerprint, "SHA256:AAAAbbbb")

    def test_baseline_roundtrip_and_broken(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "baseline.json")
            self.assertEqual(guardian.load_baseline(path)["known_sources"],
                             [])
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": ["100.64.0.10"],
                           "known_fingerprints": ["SHA256:AAAA"],
                           "off_hours": [3]}, f)
            base = guardian.load_baseline(path)
            self.assertEqual(base["off_hours"], [3])
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"off_hours": [99]}, f)
            with self.assertRaises(ValueError):
                guardian.load_baseline(path)

    def test_state_and_baseline_load_reject_fifo_and_broken_link(self):
        # FIFO へ差し替えられると素の open は書き手待ちで止まり、
        # 壊れたリンクは「まだ無い」として既読・既知接続元が
        # 空に化ける。どちらも形の壊れとして止め、通常の
        # 読み戻しと「まだ無い」場合は従来どおり通す
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state.json")
            baseline = os.path.join(tmp, "baseline.json")
            self.assertEqual(guardian._load_state(state), set())
            self.assertEqual(
                guardian.load_baseline(baseline)["known_sources"], [])
            os.mkfifo(state)
            os.mkfifo(baseline)
            with self.assertRaises(ValueError):
                guardian._load_state(state)
            with self.assertRaises(ValueError):
                guardian.load_baseline(baseline)
            os.unlink(state)
            os.unlink(baseline)
            os.symlink(os.path.join(tmp, "nope"), state)
            os.symlink(os.path.join(tmp, "nope"), baseline)
            with self.assertRaises(ValueError):
                guardian._load_state(state)
            with self.assertRaises(ValueError):
                guardian.load_baseline(baseline)
            os.unlink(state)
            os.unlink(baseline)
            with open(state, "w", encoding="utf-8") as f:
                json.dump({"seen_event_hashes": ["a" * 64]}, f)
            with open(baseline, "w", encoding="utf-8") as f:
                json.dump({"known_sources": ["100.64.0.10"],
                           "known_fingerprints": [],
                           "off_hours": []}, f)
            self.assertEqual(guardian._load_state(state), {"a" * 64})
            self.assertEqual(
                guardian.load_baseline(baseline)["known_sources"],
                ["100.64.0.10"])
            # 深い入れ子も RecursionError を伝播させず形の壊れにする
            with open(baseline, "w", encoding="utf-8") as f:
                f.write("[" * 5000 + "]" * 5000)
            with self.assertRaises(ValueError):
                guardian.load_baseline(baseline)

    def test_init_upgrade_raw_baseline_read_rejects_fifo(self):
        # init --upgrade は形の検証 (load_baseline) の後に未知キー
        # 引き継ぎのため生JSONも読む。その生読みが素の open だと、
        # 検証と生読みの間に FIFO へ差し替えられた場合に書き手
        # 待ちで止まる。検証だけ通った状態を再現し、生読み側でも
        # 止まらず「読めない」で終わることを確かめる
        with tempfile.TemporaryDirectory() as tmp:
            baseline = os.path.join(tmp, "baseline.json")
            os.mkfifo(baseline)
            err = io.StringIO()
            with mock.patch.object(guardian, "load_baseline",
                                   return_value={}):
                code = orina_cli._init_upgrade(
                    None, io.StringIO(), err, baseline)
            self.assertEqual(code, 1)
            self.assertIn("ベースラインが読めない", err.getvalue())

    def test_write_baseline_fsyncs_file_then_parent_dir(self):
        # 本体 fsync だけでは新規 baseline のディレクトリ登録が
        # クラッシュで消え、既知接続元の基準が欠けたまま残りうる。
        # 親ディレクトリも固定してから返し、固定失敗は成功にしない。
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "baseline.json")
            events, real = [], os.fsync

            def recording(fd):
                kind = "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) \
                    else "file"
                events.append(f"fsync:{kind}")
                return real(fd)

            baseline = {"known_sources": ["100.64.0.10"],
                        "known_fingerprints": [], "off_hours": []}
            with mock.patch.object(guardian.os, "fsync", recording):
                guardian.write_baseline(path, baseline)
            self.assertEqual(events, ["fsync:file", "fsync:dir"])
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(guardian.load_baseline(path), baseline)

            path2 = os.path.join(tmp, "baseline2.json")

            def failing_dir(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("synthetic")
                return real(fd)

            with mock.patch.object(guardian.os, "fsync", failing_dir):
                with self.assertRaises(OSError) as ctx:
                    guardian.write_baseline(path2, baseline)
            self.assertNotIn(path2, str(ctx.exception))
            # 書き出し済みファイルは保持され、0600 も維持される
            self.assertEqual(guardian.load_baseline(path2), baseline)
            self.assertEqual(os.stat(path2).st_mode & 0o777, 0o600)

    def test_windows_ssh_rejects_bad_target(self):
        with self.assertRaises(ValueError):
            guardian.collect_windows_ssh("a; rm -rf /")

    def test_windows_event_log_newest_first_trailing(self):
        # 直近の成功より古い失敗3件は解消済み。新しい順のまま
        # 集計すると未解消3件として誤報になる
        class Proc:
            returncode = 0
            stdout = (
                "2026-12-13T10:03:00 Accepted publickey for "
                "alice from 192.0.2.10 port 51003 ssh2\n"
                "2026-12-13T10:02:00 Failed password for alice "
                "from 192.0.2.10 port 51002 ssh2\n"
                "2026-12-13T10:01:00 Failed password for alice "
                "from 192.0.2.10 port 51001 ssh2\n"
                "2026-12-13T10:00:00 Failed password for alice "
                "from 192.0.2.10 port 51000 ssh2\n")

        events = guardian.collect_windows_event_log(
            platform_name="nt", runner=lambda *a, **k: Proc())
        agg = guardian.aggregate(events)[0]
        self.assertEqual(agg.trailing_failures, 0)
        self.assertEqual(agg.hosts, set())

    def test_windows_event_log_limit_after_auth_filter(self):
        # 件数上限を認証行で絞る前に効かせると、接続・切断等の
        # 非認証イベントで枠が埋まり直近の成功・失敗を取りこぼす
        seen = {}

        class Proc:
            returncode = 0
            stdout = ""

        def runner(argv, **kwargs):
            seen["script"] = argv[4]
            return Proc()

        guardian.collect_windows_event_log(
            25, platform_name="nt", runner=runner)
        script = seen["script"]
        self.assertNotIn("-MaxEvents", script)
        self.assertLess(script.index("Where-Object"),
                        script.index("Select-Object -First 25"))

    def test_windows_event_log_local_synthetic(self):
        # Windows単体のローカル取得: 固定スクリプトだけを
        # powershell.exe へ渡し、合成出力 (成功/失敗/無効) を
        # 既存パーサで読む。Windows以外と取得失敗は空にせず止める
        seen = {}

        class Proc:
            returncode = 0
            # Get-WinEvent は新しい順に返す
            stdout = (
                "2026-12-12T01:03:00 Server listening on "
                "0.0.0.0 port 22.\n"
                "2026-12-12T01:02:00 Invalid user carol from "
                "192.0.2.12 port 51002\n"
                "2026-12-12T01:01:00 Failed password for bob "
                "from 192.0.2.11 port 51001 ssh2\n"
                "2026-12-12T01:00:00 Accepted publickey for "
                "alice from 192.0.2.10 port 51000 ssh2\n")

        def runner(argv, **kwargs):
            seen["argv"] = argv
            seen["kwargs"] = kwargs
            return Proc()

        events = guardian.collect_windows_event_log(
            500, platform_name="nt", runner=runner)
        self.assertEqual(
            [e.result for e in events],
            ["success", "failure", "invalid_user"])
        self.assertEqual(events[0].hour, 1)
        # 時刻直後の本文先頭語をホスト名にしない
        self.assertEqual([e.host for e in events], ["", "", ""])
        self.assertEqual(seen["argv"][:4],
                         ["powershell.exe", "-NoProfile",
                          "-NonInteractive", "-Command"])
        self.assertIn("OpenSSH/Operational", seen["argv"][4])
        self.assertIn("Select-Object -First 500", seen["argv"][4])
        self.assertNotIn("-MaxEvents", seen["argv"][4])
        self.assertNotIn("shell", seen["kwargs"])
        # リモート側のUTF-8出力を端末既定文字コードで読まない
        self.assertEqual(seen["kwargs"].get("encoding"), "utf-8")
        self.assertEqual(seen["kwargs"].get("errors"), "replace")

        with self.assertRaises(OSError):
            guardian.collect_windows_event_log(
                platform_name="posix", runner=runner)

        class Failed(Proc):
            returncode = 1
            stdout = ""

        with self.assertRaises(OSError):
            guardian.collect_windows_event_log(
                platform_name="nt",
                runner=lambda *a, **k: Failed())

        # schedule-draft: --windows-event-log は journal 既定に
        # ならず Windows 注意も出ない。journal 既定の注意は
        # この取得先へ案内する
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            with mock.patch.dict(os.environ,
                                 {"ORINA_HOME": home}):
                code, out, err = OrinaInitTest()._run(
                    ["schedule-draft", "--windows-event-log",
                     "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertEqual(payload["source"],
                                 "windows_event_log")
                self.assertIn("--windows-event-log",
                              payload["check_argv"])
                self.assertNotIn("--journal",
                                 payload["check_argv"])
                self.assertFalse(payload["windows"]
                                 ["journal_source_unavailable"
                                  "_on_windows"])
                code, out, err = OrinaInitTest()._run(
                    ["schedule-draft"])
                self.assertEqual(code, 0, err)
                self.assertIn("--windows-event-log", out)


class OrinaInitTest(unittest.TestCase):
    """導入5分化: orina init が baseline を自動生成する。"""

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = orina_cli.main(argv, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    @staticmethod
    def _authorized_key():
        key_type = b"ssh-ed25519"
        blob = (len(key_type).to_bytes(4, "big") + key_type
                + (32).to_bytes(4, "big") + bytes(range(32)))
        line = (f"ssh-ed25519 {base64.b64encode(blob).decode()} "
                "comment")
        fingerprint = "SHA256:" + base64.b64encode(
            hashlib.sha256(blob).digest()).decode().rstrip("=")
        return line, fingerprint

    def test_init_from_log_and_authorized_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "auth.log")
            burst = [FAILED.format(i=i % 10).replace(
                "198.51.100.7", "192.0.2.55") for i in range(10)]
            lines = [KNOWN,
                     UNKNOWN_OK.replace("203.0.113.9", "192.0.2.9"),
                     INVALID.replace("198.51.100.7", "192.0.2.9"),
                     UNKNOWN_OK.replace("203.0.113.9", "192.0.2.55"),
                     ] + burst + [FAILED.format(i=1)]
            with open(log, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            key_line, fingerprint = self._authorized_key()
            keys = os.path.join(tmp, "authorized_keys")
            with open(keys, "w", encoding="utf-8") as f:
                f.write(key_line + "\nnot a key line\n")
            config = os.path.join(tmp, "config.json")
            code, out, err = self._run(
                ["--config", config, "init", "--log", log,
                 "--authorized-keys", keys])
            self.assertEqual(code, 0, err)
            baseline_path = os.path.join(tmp, "guardian-baseline.json")
            baseline = guardian.load_baseline(baseline_path)
            # 成功した通常接続元だけ。無効ユーザー試行・失敗急増の
            # 接続元は成功していても既知に入らない
            self.assertEqual(baseline["known_sources"], ["100.64.0.2"])
            self.assertEqual(
                sorted(baseline["known_fingerprints"]),
                sorted(["SHA256:AAAAbbbb", fingerprint]))
            self.assertEqual(os.stat(baseline_path).st_mode & 0o777,
                             0o600)
            self.assertEqual(os.stat(config).st_mode & 0o777, 0o600)
            self.assertIn("既知接続元 1 件", out)
            self.assertIn("接続元 2 件", out)
            self.assertIn("形の崩れた公開鍵行 1 件", out)
            for raw in ("100.64.0.2", "192.0.2.9", "hatch",
                        "SHA256:AAAAbbbb", fingerprint):
                self.assertNotIn(raw, out + err)
            # 既存 baseline は上書きしない
            with open(baseline_path, encoding="utf-8") as f:
                before = f.read()
            code, _out, err = self._run(
                ["--config", config, "init", "--log", log,
                 "--authorized-keys", keys])
            self.assertEqual(code, 2)
            self.assertIn("上書きしない", err)
            with open(baseline_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), before)
            # 生成した baseline で普段のログインは allow になる
            code, out, _err = self._run(
                ["--config", config, "check", "--log", log])
            self.assertEqual(code, 0)
            self.assertIn("allow 1", out)

    def test_init_upgrade_adds_only_missing_registrations(self):
        # 旧 baseline (既知接続元・指紋・時間外だけ) へ、後から
        # 増えた入口の登録だけを足す。既存値と未知キーは不変、
        # --dry-run は書き込まず、取得失敗でも部分書き込みしない
        with tempfile.TemporaryDirectory() as tmp:
            config = os.path.join(tmp, "config.json")
            baseline_path = os.path.join(
                tmp, "guardian-baseline.json")
            old = {"known_sources": ["100.64.0.2"],
                   "known_fingerprints": ["SHA256:AAAAbbbb"],
                   "off_hours": [3],
                   "future_key": ["keep-me"],
                   "known_crontab": ["existing-hash"]}
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump(old, f)
            os.chmod(baseline_path, 0o600)
            collectors = {}
            for _key, _label, _no, name, _win in \
                    orina_cli._PERSISTENCE_REGISTRATIONS:
                collectors[name] = mock.patch.object(
                    guardian, name,
                    return_value=[f"hash-{name}"])
            patches = [p.start() for p in collectors.values()]
            try:
                # dry-run: 件数だけ出てファイルは変わらない
                code, out, err = self._run(
                    ["--config", config, "init", "--upgrade",
                     "--dry-run", "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                self.assertIn("書き込んでいない", out)
                self.assertNotIn("hash-", out + err)
                with open(baseline_path, encoding="utf-8") as f:
                    self.assertEqual(json.load(f), old)
                # 本実行: 不足キーだけ追加され既存は不変
                code, out, err = self._run(
                    ["--config", config, "init", "--upgrade",
                     "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                self.assertIn("登録を追加した", out)
                with open(baseline_path, encoding="utf-8") as f:
                    upgraded = json.load(f)
                for key, value in old.items():
                    self.assertEqual(upgraded[key], value)
                for key, _label, _no, name, windows_ok in \
                        orina_cli._PERSISTENCE_REGISTRATIONS:
                    if key == "known_crontab":
                        continue
                    if os.name == "nt" and not windows_ok:
                        self.assertNotIn(key, upgraded)
                    else:
                        self.assertEqual(upgraded[key],
                                         [f"hash-{name}"])
                self.assertEqual(
                    os.stat(baseline_path).st_mode & 0o777, 0o600)
                # 再実行は不足なしで書き込まない
                with open(baseline_path, encoding="utf-8") as f:
                    before = f.read()
                code, out, err = self._run(
                    ["--config", config, "init", "--upgrade",
                     "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                self.assertIn("不足している登録は無い", out)
                with open(baseline_path, encoding="utf-8") as f:
                    self.assertEqual(f.read(), before)
            finally:
                for patch in collectors.values():
                    patch.stop()
            # 取得失敗では部分書き込みしない
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump(old, f)
            with mock.patch.object(
                    guardian, "package_config_hashes",
                    side_effect=ValueError("broken")):
                for _key, _label, _no, name, _win in \
                        orina_cli._PERSISTENCE_REGISTRATIONS:
                    if name != "package_config_hashes":
                        collectors[name].start()
                try:
                    code, _out, err = self._run(
                        ["--config", config, "init", "--upgrade",
                         "--no-authorized-keys"])
                finally:
                    for name, patch in collectors.items():
                        if name != "package_config_hashes":
                            patch.stop()
            self.assertEqual(code, 1)
            self.assertIn("--no-package-config", err)
            with open(baseline_path, encoding="utf-8") as f:
                self.assertEqual(json.load(f), old)
            # baseline が無ければ作らず止める
            os.unlink(baseline_path)
            code, _out, err = self._run(
                ["--config", config, "init", "--upgrade"])
            self.assertEqual(code, 2)
            self.assertFalse(os.path.exists(baseline_path))
            # 壊れた baseline は上書きせず止める
            with open(baseline_path, "w", encoding="utf-8") as f:
                f.write("{broken")
            code, _out, _err = self._run(
                ["--config", config, "init", "--upgrade"])
            self.assertEqual(code, 1)
            with open(baseline_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), "{broken")

    def test_init_without_material_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(FAILED.format(i=1) + "\n")
            config = os.path.join(tmp, "config.json")
            code, _out, err = self._run(
                ["--config", config, "init", "--log", log,
                 "--no-authorized-keys"])
            self.assertEqual(code, 1)
            self.assertIn("材料が足りないため何も書いていない", err)
            self.assertIn("走査した認証イベント 1 件 (成功 0 件)", err)
            self.assertFalse(os.path.exists(config))
            self.assertFalse(os.path.exists(
                os.path.join(tmp, "guardian-baseline.json")))

    def test_init_without_material_shows_rerun_form(self):
        # 材料なしで止まらず、走査件数と --log /
        # --authorized-keys を付けた再実行の形まで出す。
        # 明示した置き場は引き継ぎ、空白入りは引用する
        with tempfile.TemporaryDirectory() as tmp:
            spaced = os.path.join(tmp, "my dir")
            os.makedirs(spaced)
            log = os.path.join(spaced, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                # 成功はあるが無効ユーザー試行のある接続元だけ
                f.write(UNKNOWN_OK + "\n"
                        + INVALID.replace("198.51.100.7",
                                          "203.0.113.9") + "\n")
            keys = os.path.join(spaced, "authorized_keys")
            with open(keys, "w", encoding="utf-8") as f:
                f.write("not a key line\n")
            config = os.path.join(spaced, "config.json")
            code, _out, err = self._run(
                ["--config", config, "init", "--log", log,
                 "--authorized-keys", keys])
            self.assertEqual(code, 1)
            self.assertIn("走査した認証イベント 2 件 (成功 1 件)", err)
            self.assertIn("有効な公開鍵 0 件 "
                          "(形の崩れた公開鍵行 1 件)", err)
            self.assertIn("既知に入れていない", err)
            self.assertIn("無理に既知にせず", err)
            self.assertIn(f"orina --config '{config}' init "
                          f"--log '{log}' --log AUTH_LOG "
                          f"--authorized-keys '{keys}' "
                          "--authorized-keys AUTHORIZED_KEYS", err)
            for raw in ("203.0.113.9", "hatch", "root"):
                self.assertNotIn(raw, err)
            self.assertFalse(os.path.exists(config))
            # --no-authorized-keys のときは再実行の形から外す
            empty = os.path.join(tmp, "empty.log")
            open(empty, "w").close()
            code, _out, err = self._run(
                ["--config", config, "init", "--log", empty,
                 "--no-authorized-keys"])
            self.assertEqual(code, 1)
            self.assertIn("走査した認証イベント 0 件 (成功 0 件)", err)
            self.assertIn("一度SSHでログインしてから再実行", err)
            self.assertIn("--no-authorized-keys は外した", err)
            rerun = err.split("): ", 1)[1]
            self.assertNotIn("--no-authorized-keys", rerun)
            self.assertIn("--log AUTH_LOG "
                          "--authorized-keys AUTHORIZED_KEYS", rerun)

    def test_init_from_authorized_keys_only_and_bad_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_line, fingerprint = self._authorized_key()
            keys = os.path.join(tmp, "authorized_keys")
            with open(keys, "w", encoding="utf-8") as f:
                # options 前置きでも公開鍵部分を拾う
                f.write('command="true" ' + key_line + "\n")
            log = os.path.join(tmp, "auth.log")
            open(log, "w").close()
            config = os.path.join(tmp, "config.json")
            code, out, err = self._run(
                ["--config", config, "init", "--log", log,
                 "--authorized-keys", keys])
            self.assertEqual(code, 0, err)
            baseline = guardian.load_baseline(
                os.path.join(tmp, "guardian-baseline.json"))
            self.assertEqual(baseline["known_sources"], [])
            self.assertEqual(baseline["known_fingerprints"],
                             [fingerprint])
            self.assertNotIn(fingerprint, out + err)
        with self.assertRaises(ValueError) as caught:
            guardian.build_baseline(
                [], authorized_fingerprints=["not-a-fingerprint"])
        self.assertNotIn("not-a-fingerprint", str(caught.exception))



class OrinaOnboardingTest(unittest.TestCase):
    """導入5分: init→check→notify-draft を選択なしで通せる。"""

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = orina_cli.main(argv, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def test_log_init_check_notify_draft_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n" + UNKNOWN_OK + "\n")
            config = os.path.join(tmp, "config.json")
            code, out, err = self._run(
                ["--config", config, "init", "--log", log,
                 "--no-authorized-keys"])
            self.assertEqual(code, 0, err)
            # ログ方式で初期化したら次の案内もログ方式にする
            self.assertIn(
                f"orina --config {config} check --log {log} → "
                f"orina --config {config} notify-draft", out)
            self.assertNotIn("check --journal", out)
            code, out, err = self._run(
                ["--config", config, "check", "--log", log])
            self.assertEqual(code, 0, err)
            self.assertIn("boundary 1 / allow 1", out)
            self.assertIn(
                f"次: boundary 1 件の未反応の下書きを確認する "
                f"(下書きのみ。送信はしない): "
                f"orina --config {config} notify-draft", out)
            code, out, err = self._run(
                ["--config", config, "notify-draft"])
            self.assertEqual(code, 0, err)
            self.assertIn("未反応の観測が1件", out)
            self.assertIn("draft_sha256=", out)
            for raw in ("100.64.0.2", "203.0.113.9", "hatch"):
                self.assertNotIn(raw, out + err)

    def test_broken_ledger_blocks_check_without_appending(self):
        # 合成のみ。台帳 verify が失敗する導入先では、新規
        # イベントがあっても check は観測を追記せず、例外で
        # 落ちずに止まる。状態も進めない
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n" + UNKNOWN_OK + "\n")
            config = os.path.join(tmp, "config.json")
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            state = os.path.join(tmp, "state.json")
            baseline = os.path.join(tmp, "baseline.json")
            prefix = [
                "--config", config, "--ledger", ledger_path,
                "--state", state, "--baseline", baseline]
            code, _out, err = self._run(
                prefix + ["init", "--log", log,
                          "--no-authorized-keys"])
            self.assertEqual(code, 0, err)
            code, _out, err = self._run(
                prefix + ["check", "--log", log])
            self.assertEqual(code, 0, err)
            self.assertTrue(ledger.verify(ledger_path)["ok"])

            # 末尾1行だけ書き換えてチェーンを切る
            with open(ledger_path, encoding="utf-8") as f:
                lines = f.readlines()
            self.assertEqual(len(lines), 2)
            row = json.loads(lines[-1])
            row["result"] = "tampered"
            lines[-1] = json.dumps(
                row, ensure_ascii=False) + "\n"
            with open(ledger_path, "w", encoding="utf-8") as f:
                f.writelines(lines)
            self.assertFalse(ledger.verify(ledger_path)["ok"])
            with open(ledger_path, "rb") as f:
                ledger_before = f.read()
            with open(state, "rb") as f:
                state_before = f.read()

            # 新規イベントのあるログでも追記せず止まる
            new_log = os.path.join(tmp, "new.log")
            with open(new_log, "w", encoding="utf-8") as f:
                f.write(FAILED.format(i=9) + "\n")
            for target in (new_log, log):
                code, out, err = self._run(
                    prefix + ["check", "--log", target])
                self.assertEqual(code, 1, target)
                self.assertEqual(out, "", target)
                self.assertIn("記録しない", err)
                with open(ledger_path, "rb") as f:
                    self.assertEqual(f.read(), ledger_before)
                with open(state, "rb") as f:
                    self.assertEqual(f.read(), state_before)

    def test_broken_ledger_blocks_init_without_rewriting(self):
        # 合成のみ。台帳 verify が失敗する導入先では、ベース
        # ラインや設定が消えていても init は既知接続元を登録
        # し直さず、台帳・設定を書き換えずに止まる
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            config = os.path.join(tmp, "config.json")
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            baseline = os.path.join(tmp, "guardian-baseline.json")
            code, _out, err = self._run(
                ["--config", config, "init", "--log", log,
                 "--no-authorized-keys"])
            self.assertEqual(code, 0, err)
            code, _out, err = self._run(
                ["--config", config, "check", "--log", log])
            self.assertEqual(code, 0, err)
            self.assertTrue(ledger.verify(ledger_path)["ok"])

            with open(ledger_path, encoding="utf-8") as f:
                lines = f.readlines()
            row = json.loads(lines[-1])
            row["result"] = "tampered"
            lines[-1] = json.dumps(
                row, ensure_ascii=False) + "\n"
            with open(ledger_path, "w", encoding="utf-8") as f:
                f.writelines(lines)
            self.assertFalse(ledger.verify(ledger_path)["ok"])
            with open(ledger_path, "rb") as f:
                ledger_before = f.read()
            with open(config, "rb") as f:
                config_before = f.read()

            # ベースラインだけ消えても登録し直さない
            os.remove(baseline)
            code, out, err = self._run(
                ["--config", config, "init", "--log", log,
                 "--no-authorized-keys"])
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn("初期化しない", err)
            self.assertFalse(os.path.exists(baseline))
            with open(ledger_path, "rb") as f:
                self.assertEqual(f.read(), ledger_before)
            with open(config, "rb") as f:
                self.assertEqual(f.read(), config_before)

            # 設定も消えていても、設定の置き場の台帳を見て止まり
            # 設定・ベースラインを作り直さない
            os.remove(config)
            code, out, err = self._run(
                ["--config", config, "init", "--log", log,
                 "--no-authorized-keys"])
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn("初期化しない", err)
            self.assertFalse(os.path.exists(config))
            self.assertFalse(os.path.exists(baseline))
            with open(ledger_path, "rb") as f:
                self.assertEqual(f.read(), ledger_before)

    def test_check_boundary_shows_notify_draft_command(self):
        # boundary があるとき、明示した置き場を引き継ぐ
        # notify-draft の1コマンドをそのまま打てる形で出す。
        # boundary が無ければ出さない。送信はしない
        with tempfile.TemporaryDirectory() as tmp:
            spaced = os.path.join(tmp, "my home")
            os.makedirs(spaced)
            log = os.path.join(spaced, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n" + UNKNOWN_OK + "\n")
            config = os.path.join(spaced, "config.json")
            ledger_path = os.path.join(spaced, "ledger.jsonl")
            state = os.path.join(spaced, "state.json")
            baseline = os.path.join(spaced, "baseline.json")
            prefix = [
                "--config", config, "--ledger", ledger_path,
                "--state", state, "--baseline", baseline]
            code, out, err = self._run(
                prefix + ["init", "--log", log,
                          "--no-authorized-keys"])
            self.assertEqual(code, 0, err)
            code, out, err = self._run(
                prefix + ["check", "--log", log])
            self.assertEqual(code, 0, err)
            self.assertIn("boundary 1 / allow 1", out)
            self.assertIn(
                "次: boundary 1 件の未反応の下書きを確認する "
                "(下書きのみ。送信はしない): "
                f"orina --config '{config}' --ledger "
                f"'{ledger_path}' --state '{state}' --baseline "
                f"'{baseline}' notify-draft", out)
            self.assertNotIn("notify-send", out)
            for raw in ("100.64.0.2", "203.0.113.9", "hatch"):
                self.assertNotIn(raw, out + err)
            # 案内のコマンドと同じ置き場で下書きが見える
            code, out, err = self._run(prefix + ["notify-draft"])
            self.assertEqual(code, 0, err)
            self.assertIn("未反応の観測が1件", out)
            # boundary が無い check では案内を出さない
            known_log = os.path.join(spaced, "known.log")
            with open(known_log, "w", encoding="utf-8") as f:
                f.write(KNOWN.replace("01:00:00", "02:00:00")
                        + "\n")
            code, out, err = self._run(
                prefix + ["check", "--log", known_log])
            self.assertEqual(code, 0, err)
            self.assertIn("boundary 0 / allow 1", out)
            self.assertNotIn("notify-draft", out)

    def test_check_no_boundary_ready_zero_pending_waits(self):
        # boundary が無く通知 ready・未反応0件の check では、
        # 合成・テスト送信はせず実 boundary 待ちと定期実行
        # 継続を明示する。ready でない・保守下書きがある・
        # 過去の未反応が残る場合は待つ形を出さない
        with tempfile.TemporaryDirectory() as tmp:
            spaced = os.path.join(tmp, "my home")
            os.makedirs(spaced)
            log = os.path.join(spaced, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            config = os.path.join(spaced, "config.json")
            ledger_path = os.path.join(spaced, "ledger.jsonl")
            state = os.path.join(spaced, "state.json")
            baseline = os.path.join(spaced, "baseline.json")
            prefix = [
                "--config", config, "--ledger", ledger_path,
                "--state", state, "--baseline", baseline]
            code, _out, err = self._run(
                prefix + ["init", "--log", log,
                          "--no-authorized-keys"])
            self.assertEqual(code, 0, err)
            # 送信先が無い間は待つ形を出さない
            code, out, err = self._run(
                prefix + ["check", "--log", log])
            self.assertEqual(code, 0, err)
            self.assertIn("boundary 0", out)
            self.assertNotIn("合成・テスト送信はせず", out)

            with open(config, encoding="utf-8") as f:
                data = json.load(f)
            data["discord_webhook_url"] = (
                "https://discord.com/api/webhooks/"
                "123456789012345678/synthetic-token_"
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
            with open(config, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.chmod(config, 0o600)
            known_log = os.path.join(spaced, "known.log")
            with open(known_log, "w", encoding="utf-8") as f:
                f.write(KNOWN.replace("01:00:00", "02:00:00")
                        + "\n")
            code, out, err = self._run(
                prefix + ["check", "--log", known_log])
            self.assertEqual(code, 0, err)
            self.assertIn("boundary 0", out)
            self.assertIn("通知は送れる形 (Discord)", out)
            self.assertIn("合成・テスト送信はせず", out)
            self.assertIn("実 boundary / deny / unknown が記録されるまで"
                          "初回送信は待つ", out)
            self.assertIn("check の定期実行を続ける", out)
            quoted = (
                f"orina --config '{config}' --ledger "
                f"'{ledger_path}' --state '{state}' "
                f"--baseline '{baseline}'")
            self.assertIn(f"{quoted} check", out)
            self.assertIn(f"{quoted} notify-draft", out)
            self.assertIn("本人の承認後に送る", out)
            self.assertNotIn("notify-send", out)
            self.assertNotIn("synthetic-token", out + err)
            for raw in ("100.64.0.2", "hatch"):
                self.assertNotIn(raw, out + err)

            # 保守要対応の下書きがある間は待つ形を出さない
            with mock.patch.object(
                    orina_cli.orina_notify, "draft_from_ledger",
                    return_value={"draft": "maintenance"}):
                code, out, err = self._run(
                    prefix + ["check", "--log", known_log])
            self.assertEqual(code, 0, err)
            self.assertNotIn("合成・テスト送信はせず", out)

            # 未反応が出たら待つ形は消え、次回 boundary が
            # 無くても未反応が残る間は出さない
            unknown_log = os.path.join(spaced, "unknown.log")
            with open(unknown_log, "w", encoding="utf-8") as f:
                f.write(UNKNOWN_OK + "\n")
            code, out, err = self._run(
                prefix + ["check", "--log", unknown_log])
            self.assertEqual(code, 0, err)
            self.assertIn("boundary 1", out)
            self.assertNotIn("合成・テスト送信はせず", out)
            code, out, err = self._run(
                prefix + ["check", "--log", known_log])
            self.assertEqual(code, 0, err)
            self.assertIn("boundary 0", out)
            self.assertNotIn("合成・テスト送信はせず", out)

    def test_init_success_shows_schedule_draft_and_doctor(self):
        # init 成功表示に、取得先を引き継ぐ schedule-draft の
        # 1コマンドと doctor 確認を添える (設置は本人が行う)
        with tempfile.TemporaryDirectory() as tmp:
            spaced = os.path.join(tmp, "my logs")
            os.makedirs(spaced)
            log = os.path.join(spaced, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            config = os.path.join(spaced, "config.json")
            ledger_path = os.path.join(spaced, "ledger.jsonl")
            state = os.path.join(spaced, "state.json")
            baseline = os.path.join(spaced, "baseline.json")
            code, out, err = self._run(
                ["--config", config, "--ledger", ledger_path,
                 "--state", state, "--baseline", baseline,
                 "init", "--log", log, "--since", "30 days ago",
                 "--no-authorized-keys"])
            self.assertEqual(code, 0, err)
            prefix = (
                f"orina --config '{config}' --ledger "
                f"'{ledger_path}' --state '{state}' --baseline "
                f"'{baseline}'")
            self.assertIn(
                f"次: {prefix} check --log '{log}' → "
                f"{prefix} notify-draft", out)
            schedule_line = next(
                line for line in out.splitlines()
                if "schedule-draft" in line)
            self.assertIn("設置は本人が行う。まだ設置していない",
                          schedule_line)
            self.assertIn(
                f"{prefix} schedule-draft --log '{log}'",
                schedule_line)
            # init の --since は遡り期間なので定期実行へ渡さない
            self.assertNotIn("--since", schedule_line)
            self.assertNotIn("--journal", schedule_line)
            notify_line = next(
                line for line in out.splitlines()
                if "notify-check" in line)
            self.assertIn(
                "送信先が未設定でも不足が見える", notify_line)
            self.assertIn(
                "設定と初回送信は本人の承認後。送信しない",
                notify_line)
            self.assertIn(f"{prefix} notify-check", notify_line)
            self.assertNotIn("notify-send", out)
            self.assertIn(f"導入状態の確認: {prefix} doctor", out)
            # 案内どおり打つと、雛形のままでは不足が見え、
            # 台帳は作られず送信もしない
            code, out, err = self._run(
                ["--config", config, "--ledger", ledger_path,
                 "--state", state, "--baseline", baseline,
                 "notify-check"])
            self.assertEqual(code, 1, err)
            self.assertIn("まだ送れない", out)
            self.assertIn("discord_webhook_url", out)
            self.assertFalse(os.path.exists(ledger_path))
            for raw in ("100.64.0.2", "hatch"):
                self.assertNotIn(raw, out + err)
            # journal 方式は明示する (windows_hosts 設定時の
            # schedule-draft 既定に寄らないため)
            home = os.path.join(tmp, "home")
            events = guardian.parse_lines([KNOWN])
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}), \
                    mock.patch.object(
                        guardian, "collect_journal",
                        return_value=events):
                code, out, err = self._run(
                    ["init", "--no-authorized-keys"])
            self.assertEqual(code, 0, err)
            self.assertIn(
                "次: orina check --journal → orina notify-draft",
                out)
            self.assertIn(
                "orina schedule-draft --journal", out)
            self.assertIn(
                "通知先の不足確認 (送信先が未設定でも不足が"
                "見える。設定と初回送信は本人の承認後。"
                "送信しない): orina notify-check", out)
            self.assertIn("導入状態の確認: orina doctor", out)

    def test_shortest_path_init_to_schedule_draft(self):
        # 導入5分化の最短経路は4コマンドだけ:
        # init → check → notify-check → schedule-draft。
        # 合成ログで通し、手順数と詰まる箇所を固定する。
        # 詰まりは notify-check の送信先未設定 (終了コード1)
        # だけで、設定と初回送信・定期実行の設置は本人の
        # 承認・操作後。それ以外は手書きJSONなしで通る
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            steps = [
                ["init", "--log", log, "--no-authorized-keys"],
                ["check", "--log", log],
                ["notify-check"],
                ["schedule-draft", "--log", log],
            ]
            results = []
            with mock.patch.dict(os.environ,
                                 {"ORINA_HOME": tmp}):
                for key in ("ORINA_DISCORD_WEBHOOK_URL",
                            "ORINA_LINE_CHANNEL_ACCESS_TOKEN",
                            "ORINA_LINE_TO"):
                    os.environ.pop(key, None)
                for argv in steps:
                    results.append(self._run(argv))
            self.assertEqual(len(steps), 4)
            self.assertEqual([r[0] for r in results],
                             [0, 0, 1, 0])
            init_out, check_out, notify_out, schedule_out = (
                r[1] for r in results)
            # init の成功表示だけで残り3コマンドが分かる
            for name in ("check", "notify-check",
                         "schedule-draft"):
                self.assertIn(name, init_out)
            self.assertIn("boundary 0 / allow 1", check_out)
            # 詰まりは送信先の空欄だけ。送信はしていない
            self.assertIn("まだ送れない", notify_out)
            self.assertIn("discord_webhook_url", notify_out)
            self.assertIn("送信していない", notify_out)
            # 下書きだけで設置はしない。既定は systemd
            self.assertIn("設置はしていない", schedule_out)
            self.assertIn("[systemd user timer]",
                          schedule_out)
            self.assertIn("手で1回回す", schedule_out)
            for code, out, err in results:
                self.assertNotIn("100.64.0.2", out + err)

    def test_check_without_source_defaults_to_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = guardian.parse_lines([KNOWN])
            with mock.patch.dict(os.environ, {"ORINA_HOME": tmp}), \
                    mock.patch.object(
                        guardian, "collect_journal",
                        return_value=events) as collect:
                code, out, err = self._run(["check"])
            self.assertEqual(code, 0, err)
            collect.assert_called_once()
            self.assertIn("boundary 1", out)
            # journal が使えない環境では traceback でなく
            # --log への案内を出して止まる
            with mock.patch.dict(os.environ, {"ORINA_HOME": tmp}), \
                    mock.patch.object(
                        guardian, "collect_journal",
                        side_effect=OSError("no journal")):
                code, _out, err = self._run(["check"])
            self.assertEqual(code, 1)
            self.assertIn("orina check --log", err)
            self.assertNotIn("no journal", err)

    def test_log_source_errors_name_the_source(self):
        # partner-kit の stuck 分類 (log_source_missing /
        # permission) へ対応付くよう、取得先ごとに案内を分ける
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "missing.log")
            with mock.patch.dict(os.environ, {"ORINA_HOME": tmp}):
                code, _out, err = self._run(
                    ["init", "--log", missing,
                     "--no-authorized-keys"])
                self.assertEqual(code, 1)
                self.assertIn("--log の認証ログが読めない", err)
                self.assertNotIn(missing, err)
                code, _out, err = self._run(
                    ["check", "--log", missing])
                self.assertEqual(code, 1)
                self.assertIn("--log の認証ログが読めない", err)
                self.assertNotIn("journald", err)
            with mock.patch.dict(os.environ, {"ORINA_HOME": tmp}), \
                    mock.patch.object(
                        guardian, "collect_journal",
                        side_effect=FileNotFoundError("journalctl")):
                code, _out, err = self._run(
                    ["init", "--no-authorized-keys"])
                self.assertEqual(code, 1)
                self.assertIn("orina init --log", err)
                self.assertNotIn("journalctl", err)
            self.assertFalse(os.path.exists(
                os.path.join(tmp, "config.json")))

    def test_before_init_guidance(self):
        # init 前の check / 観測前の notify-draft が、空・全件
        # boundary のまま理由なく終わらない
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            with mock.patch.dict(os.environ, {"ORINA_HOME": tmp}):
                code, out, _err = self._run(["notify-draft"])
                self.assertEqual(code, 0)
                self.assertIn("先に orina init", out)
                code, out, err = self._run(
                    ["check", "--log", log])
                self.assertEqual(code, 0)
                self.assertIn("ベースラインがまだ無い", err)
                self.assertIn("boundary 1", out)

    def _doctor(self, argv=()):
        # 通知先の環境変数が実環境から漏れない形で doctor を打つ
        with mock.patch.dict(os.environ):
            for key in ("ORINA_DISCORD_WEBHOOK_URL",
                        "ORINA_LINE_CHANNEL_ACCESS_TOKEN",
                        "ORINA_LINE_TO"):
                os.environ.pop(key, None)
            return self._run(list(argv))

    def test_doctor_fresh_home_to_ready_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, out, _err = self._doctor(["doctor", "--json"])
                self.assertEqual(code, 1)
                payload = json.loads(out)
                self.assertTrue(payload["read_only"])
                self.assertFalse(payload["sent"])
                self.assertFalse(payload["ready"])
                self.assertEqual(payload["next_action"], "run_init")
                self.assertEqual(payload["pending"]["count"], 0)
                # 読み取りのみ: 置き場自体も作らない
                self.assertFalse(os.path.exists(home))

                log = os.path.join(tmp, "auth.log")
                with open(log, "w", encoding="utf-8") as f:
                    f.write(KNOWN + "\n")
                code, _out, err = self._run(
                    ["init", "--log", log, "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                code, out, _err = self._doctor(["doctor", "--json"])
                self.assertEqual(json.loads(out)["next_action"],
                                 "run_check")
                code, _out, err = self._run(["check", "--log", log])
                self.assertEqual(code, 0, err)
                code, out, _err = self._doctor(["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(payload["next_action"],
                                 "setup_notify")
                self.assertEqual(payload["baseline"]["known_sources"],
                                 1)
                self.assertTrue(payload["ledger"]["ok"])
                self.assertNotIn("100.64.0.2", out)
                self.assertNotIn("SHA256:AAAAbbbb", out)

                # 送信先がそろえば ready。値は出さない
                config_path = os.path.join(home, "config.json")
                with open(config_path, encoding="utf-8") as f:
                    config = json.load(f)
                config["discord_webhook_url"] = (
                    "https://discord.com/api/webhooks/"
                    "123456789012345678/synthetic-token_"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f)
                os.chmod(config_path, 0o600)
                code, out, _err = self._doctor(
                    ["doctor", "--lang", "en"])
                self.assertEqual(code, 0)
                self.assertIn("unreacted: 0", out)
                self.assertIn("next: nothing to fix", out)
                self.assertNotIn("synthetic-token", out)

    def test_doctor_both_channels_ready_says_single_channel(self):
        # doctor でも、両方送れる形のときは送信が指定した
        # 1経路だけ (既定 discord) だと分かる表示にする
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({
                    "discord_webhook_url":
                        "https://discord.com/api/webhooks/"
                        "123456789012345678/synthetic-token_"
                        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                    "line_channel_access_token":
                        "synthetic-line-token_"
                        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                    "line_to": "U" + "0123456789abcdef" * 2,
                }, f)
            os.chmod(config_path, 0o600)
            base = ["--config", config_path,
                    "--baseline",
                    os.path.join(tmp, "baseline.json"),
                    "--ledger", os.path.join(tmp, "ledger.jsonl")]
            _code, out, _err = self._doctor(
                base + ["doctor", "--json"])
            notify = json.loads(out)["notify"]
            self.assertEqual(notify["ready_channels"],
                             ["discord", "line"])
            self.assertTrue(notify["both_channels_ready"])
            self.assertEqual(notify["send_scope"],
                             "single_channel")
            self.assertEqual(notify["default_send_channel"],
                             "discord")
            self.assertNotIn("synthetic", out)
            _code, out, _err = self._doctor(base + ["doctor"])
            self.assertIn("指定した1経路だけ", out)
            self.assertIn("もう一方へは送らない", out)
            _code, out, _err = self._doctor(
                base + ["doctor", "--lang", "en"])
            self.assertIn("only the channel", out)
            self.assertIn("other channel receives nothing", out)

    def test_doctor_ready_zero_pending_waits_for_boundary(self):
        # ready かつ未反応0件では、合成・テスト送信をせず実
        # boundary 待ちで check 継続を明示する (notify-check と
        # 揃える)。不足あり・未反応ありでは待つ形を出さない
        import shlex
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "my home")
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            unknown_log = os.path.join(tmp, "unknown.log")
            with open(unknown_log, "w", encoding="utf-8") as f:
                f.write(UNKNOWN_OK + "\n")
            places = []
            for flag, name in (("--config", "config.json"),
                               ("--ledger", "ledger.jsonl"),
                               ("--state", "guardian-state.json"),
                               ("--baseline",
                                "guardian-baseline.json")):
                places += [flag, os.path.join(home, name)]
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, _out, err = self._run(
                    ["init", "--log", log, "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                code, _out, err = self._run(["check", "--log", log])
                self.assertEqual(code, 0, err)
                # 送信先が無い間は待つ形を出さない
                _code, out, _err = self._doctor(
                    places + ["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(payload["next_action"],
                                 "setup_notify")
                self.assertIsNone(payload["waiting_for_boundary"])

                config_path = os.path.join(home, "config.json")
                with open(config_path, encoding="utf-8") as f:
                    config = json.load(f)
                config["discord_webhook_url"] = (
                    "https://discord.com/api/webhooks/"
                    "123456789012345678/synthetic-token_"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f)
                os.chmod(config_path, 0o600)
                code, out, _err = self._doctor(
                    places + ["doctor", "--json"])
                self.assertEqual(code, 0)
                payload = json.loads(out)
                self.assertTrue(payload["ready"])
                # ready では最短経路を出さず待機案内と競合させない
                self.assertIsNone(payload["shortest_path"])
                waiting = payload["waiting_for_boundary"]
                self.assertEqual(waiting["pending_count"], 0)
                self.assertFalse(waiting["synthetic_test_send"])
                self.assertFalse(waiting["sent"])
                self.assertTrue(
                    waiting["requires_owner_approval"])
                self.assertEqual(waiting["ready_channels"],
                                 ["discord"])
                self.assertEqual(
                    waiting["check_command"],
                    shlex.join(["orina"] + places + ["check"]))
                self.assertEqual(
                    waiting["draft_command"],
                    shlex.join(["orina"] + places[:4]
                               + ["notify-draft"]))
                self.assertNotIn("synthetic-token", out)
                self.assertNotIn("notify-send", out)

                code, out, _err = self._doctor(places + ["doctor"])
                self.assertEqual(code, 0)
                self.assertIn("合成・テスト送信はせず", out)
                self.assertIn("実 boundary / deny / unknown が記録される"
                              "まで初回送信は待つ", out)
                self.assertIn("check の定期実行を続ける", out)
                self.assertIn(waiting["check_command"], out)
                self.assertIn(waiting["draft_command"], out)
                self.assertIn("本人の承認後に送る", out)
                self.assertNotIn("synthetic-token", out)

                code, out, _err = self._doctor(
                    places + ["doctor", "--lang", "en"])
                self.assertEqual(code, 0)
                self.assertIn("Do not send a synthetic or test "
                              "message", out)
                self.assertIn("Keep running check regularly", out)
                self.assertIn("--lang en", out)
                self.assertNotIn("synthetic-token", out)

                # 未反応が出たら待つ形は消え、確認が先になる
                code, _out, err = self._run(
                    ["check", "--log", unknown_log])
                self.assertEqual(code, 0, err)
                _code, out, _err = self._doctor(
                    places + ["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(payload["next_action"],
                                 "review_pending")
                self.assertIsNone(payload["waiting_for_boundary"])
                with mock.patch.dict(
                        os.environ,
                        {"ORINA_DISCORD_WEBHOOK_URL":
                         "synthetic-bad-value"}):
                    _code, out, _err = self._run(
                        places + ["doctor"])
                self.assertNotIn("合成・テスト送信はせず", out)

    def test_doctor_ready_schedule_draft_only_if_not_installed(self):
        # ready でも doctor はタイマー / cron の設置を確かめ
        # ないため未設置と断定せず、未設置なら schedule-draft
        # の1コマンドだけを次の手として出す。不足がある間は
        # 出さず、案内先も下書きだけで設置・送信しない
        import shlex
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "my home")
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            places = []
            for flag, name in (("--config", "config.json"),
                               ("--ledger", "ledger.jsonl"),
                               ("--state", "guardian-state.json"),
                               ("--baseline",
                                "guardian-baseline.json")):
                places += [flag, os.path.join(home, name)]
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, _out, err = self._run(
                    ["init", "--log", log, "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                code, _out, err = self._run(["check", "--log", log])
                self.assertEqual(code, 0, err)
                # 送信先が無い間 (setup_notify) は出さない
                _code, out, _err = self._doctor(
                    places + ["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(payload["next_action"],
                                 "setup_notify")
                self.assertIsNone(payload["schedule_next_step"])

                config_path = os.path.join(home, "config.json")
                with open(config_path, encoding="utf-8") as f:
                    config = json.load(f)
                config["discord_webhook_url"] = (
                    "https://discord.com/api/webhooks/"
                    "123456789012345678/synthetic-token_"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f)
                os.chmod(config_path, 0o600)
                code, out, _err = self._doctor(
                    places + ["doctor", "--json"])
                self.assertEqual(code, 0)
                payload = json.loads(out)
                self.assertTrue(payload["ready"])
                schedule = payload["schedule_next_step"]
                self.assertEqual(schedule["installed"], "unknown")
                self.assertTrue(schedule["only_if_not_installed"])
                self.assertTrue(schedule["only_next_command"])
                self.assertEqual(
                    schedule["command"],
                    shlex.join(["orina"] + places
                               + ["schedule-draft"]))
                self.assertTrue(
                    schedule["install_requires_owner_approval"])
                self.assertFalse(
                    schedule["installed_by_this_command"])
                self.assertFalse(schedule["sent"])
                self.assertNotIn("synthetic-token", out)
                self.assertNotIn("notify-send", out)

                code, out, _err = self._doctor(places + ["doctor"])
                self.assertEqual(code, 0)
                self.assertIn("定期実行がまだ未設置なら", out)
                self.assertIn("設置自体は確かめない", out)
                self.assertIn("次の手はこの1コマンドだけ: "
                              + schedule["command"], out)
                self.assertEqual(out.count("schedule-draft"), 1)
                self.assertIn("設置は本人の承認後", out)
                self.assertNotIn("synthetic-token", out)

                code, out, _err = self._doctor(
                    places + ["doctor", "--lang", "en"])
                self.assertEqual(code, 0)
                self.assertIn("if regular runs are not installed "
                              "yet", out)
                self.assertIn("the only next command is: "
                              + schedule["command"]
                              + " --lang en", out)
                self.assertEqual(out.count("schedule-draft"), 1)
                self.assertNotIn("synthetic-token", out)

                # 案内どおり打っても下書きだけで設置しない
                code, out, err = self._run(
                    places + ["schedule-draft", "--json"])
                self.assertEqual(code, 0, err)
                self.assertFalse(json.loads(out)["installed"])

    def test_doctor_setup_notify_field_guide(self):
        # setup_notify のときだけ、入力欄の分類 (どちらか1経路、
        # discord 1欄 / line 2欄) と設定後の確認1コマンドを出す。
        # 値は出さず、入力と初回送信は承認後
        import shlex
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "my home")
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            places = []
            for flag, name in (("--config", "config.json"),
                               ("--ledger", "ledger.jsonl"),
                               ("--state", "guardian-state.json"),
                               ("--baseline",
                                "guardian-baseline.json")):
                places += [flag, os.path.join(home, name)]
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, _out, err = self._run(
                    ["init", "--log", log, "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                # 観測前 (run_check) では出さない
                _code, out, _err = self._doctor(
                    places + ["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(payload["next_action"], "run_check")
                self.assertIsNone(payload["setup_notify_guide"])
                code, _out, err = self._run(["check", "--log", log])
                self.assertEqual(code, 0, err)
                # 環境変数に形違いの値が入っていても値自体は
                # 出さない (設定ファイル側の形違いは fix_config が
                # 先になるため、ここでは環境変数側で確かめる)
                config_path = os.path.join(home, "config.json")
                with open(config_path, encoding="utf-8") as f:
                    config = json.load(f)
                os.chmod(config_path, 0o600)
                with mock.patch.dict(
                        os.environ,
                        {"ORINA_DISCORD_WEBHOOK_URL":
                         "synthetic-bad-value"}):
                    _code, out, _err = self._run(
                        places + ["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(payload["next_action"],
                                 "setup_notify")
                guide = payload["setup_notify_guide"]
                self.assertTrue(guide["choose_one_channel"])
                self.assertFalse(guide["values_shown"])
                self.assertFalse(guide["sent"])
                self.assertTrue(guide["requires_owner_approval"])
                self.assertTrue(guide["confirm_sends_nothing"])
                self.assertEqual(
                    guide["confirm_command"],
                    shlex.join(["orina"] + places
                               + ["notify-check"]))
                self.assertEqual(guide["confirm_command"],
                                 payload["next_command"])
                by_channel = {e["channel"]: e["required_fields"]
                              for e in guide["channels"]}
                self.assertEqual(
                    [(f["field"], f["kind"], f["status"],
                      f["source"])
                     for f in by_channel["discord"]],
                    [("discord_webhook_url",
                      "secret_destination_url", "invalid_shape",
                      "environment")])
                self.assertEqual(
                    [(f["field"], f["kind"], f["env_var"],
                      f["status"])
                     for f in by_channel["line"]],
                    [("line_channel_access_token", "secret_token",
                      "ORINA_LINE_CHANNEL_ACCESS_TOKEN",
                      "empty"),
                     ("line_to", "recipient_identifier",
                      "ORINA_LINE_TO", "empty")])
                self.assertNotIn("synthetic-bad-value", out)
                self.assertNotIn("notify-send", out)
                # 案内どおり確認すると不足が見え、送信はしない
                with mock.patch.dict(
                        os.environ,
                        {"ORINA_DISCORD_WEBHOOK_URL":
                         "synthetic-bad-value"}):
                    code, out, _err = self._run(
                        places + ["notify-check", "--json"])
                self.assertEqual(code, 1)
                self.assertIn("discord_webhook_url_invalid_shape",
                              out)
                self.assertFalse(json.loads(out)["sent"])
                _code, out, _err = self._doctor(places + ["doctor"])
                self.assertIn("どちらか1経路だけでよい", out)
                self.assertIn("秘密の送信先URL", out)
                self.assertIn("宛先識別子", out)
                self.assertIn("値の入力と初回送信は本人の承認後",
                              out)
                self.assertIn(guide["confirm_command"], out)
                self.assertIn("確認では送信しない", out)
                self.assertNotIn("synthetic-bad-value", out)
                with mock.patch.dict(
                        os.environ,
                        {"ORINA_DISCORD_WEBHOOK_URL":
                         "synthetic-bad-value"}):
                    _code, out, _err = self._run(
                        places + ["doctor", "--lang", "en"])
                self.assertIn("one channel is enough", out)
                self.assertIn("secret destination URL", out)
                self.assertIn("recipient identifier", out)
                self.assertIn("--lang en", out)
                self.assertNotIn("synthetic-bad-value", out)
                # そろえば案内は消える
                config["discord_webhook_url"] = (
                    "https://discord.com/api/webhooks/"
                    "123456789012345678/synthetic-token_"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f)
                os.chmod(config_path, 0o600)
                _code, out, _err = self._doctor(
                    places + ["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(payload["next_action"],
                                 "continue_checks")
                self.assertIsNone(payload["setup_notify_guide"])

    def test_doctor_run_check_source_note(self):
        # run_check の案内では、取得先が journal でなければ
        # init で使った --log 等を check へ付ける旨を明示する。
        # 置き場の引き継ぎは維持し、取得先の値は出さない
        import shlex
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "my home")
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            places = []
            for flag, name in (("--config", "config.json"),
                               ("--ledger", "ledger.jsonl"),
                               ("--state", "guardian-state.json"),
                               ("--baseline",
                                "guardian-baseline.json")):
                places += [flag, os.path.join(home, name)]
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, _out, err = self._run(
                    places + ["init", "--log", log,
                              "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                _code, out, _err = self._doctor(
                    places + ["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(payload["next_action"], "run_check")
                self.assertEqual(
                    payload["next_command"],
                    shlex.join(["orina"] + places + ["check"]))
                self.assertIn("journal でなければ",
                              payload["next_command_note"])
                self.assertIn("init で使った --log 等を check へ"
                              "付ける", payload["next_command_note"])
                self.assertIn("windows_hosts",
                              payload["next_command_note"])
                self.assertNotIn(log, out)
                _code, out, _err = self._doctor(places + ["doctor"])
                self.assertIn("取得先が journal でなければ", out)
                self.assertIn(payload["next_command"], out)
                self.assertNotIn(log, out)
                _code, out, _err = self._doctor(
                    places + ["doctor", "--lang", "en", "--json"])
                payload = json.loads(out)
                self.assertIn("not the journal",
                              payload["next_command_note"])
                self.assertIn("--log etc. used for init",
                              payload["next_command_note"])
                _code, out, _err = self._doctor(
                    places + ["doctor", "--lang", "en"])
                self.assertIn("if the source is not the journal",
                              out)
                # check 済みでは run_check の注意を出さない
                code, _out, err = self._run(
                    places + ["check", "--log", log])
                self.assertEqual(code, 0, err)
                _code, out, _err = self._doctor(
                    places + ["doctor", "--json"])
                payload = json.loads(out)
                self.assertNotEqual(payload["next_action"],
                                    "run_check")
                self.assertIsNone(payload["next_command_note"])
                _code, out, _err = self._doctor(places + ["doctor"])
                self.assertNotIn("init で使った --log 等", out)

    def test_doctor_pending_first_then_broken_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            known_log = os.path.join(tmp, "known.log")
            with open(known_log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            unknown_log = os.path.join(tmp, "unknown.log")
            with open(unknown_log, "w", encoding="utf-8") as f:
                f.write(UNKNOWN_OK + "\n")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, _out, err = self._run(
                    ["init", "--log", known_log,
                     "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                code, _out, err = self._run(
                    ["check", "--log", unknown_log])
                self.assertEqual(code, 0, err)
                # 通知先が無くても、未反応の確認が先
                code, out, _err = self._doctor(["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(code, 1)
                self.assertEqual(payload["pending"],
                                 {"count": 1, "deny": 0,
                                  "boundary": 1, "unknown": 0})
                self.assertEqual(payload["next_action"],
                                 "review_pending")
                self.assertNotIn("203.0.113.9", out)

                # 台帳が壊れたら未反応は不明として扱い、0件と偽らない
                with open(os.path.join(home, "ledger.jsonl"), "a",
                          encoding="utf-8") as f:
                    f.write("not json\n")
                code, out, _err = self._doctor(["doctor", "--json"])
                payload = json.loads(out)
                self.assertFalse(payload["ledger"]["ok"])
                self.assertIsNone(payload["pending"]["count"])
                self.assertEqual(payload["next_action"],
                                 "inspect_ledger")

    def test_doctor_broken_ledger_next_is_verify_before_reaction(self):
        # verify失敗時は、未反応boundary・送信先readyでも反応や
        # 対処承認へ進ませず、次の一手はverifyだけにする。
        # ベースライン欠け・設定破損が重なっても同じ
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            known_log = os.path.join(tmp, "known.log")
            with open(known_log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            unknown_log = os.path.join(tmp, "unknown.log")
            with open(unknown_log, "w", encoding="utf-8") as f:
                f.write(UNKNOWN_OK + "\n")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, _out, err = self._run(
                    ["init", "--log", known_log,
                     "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                code, _out, err = self._run(
                    ["check", "--log", unknown_log])
                self.assertEqual(code, 0, err)
                config_path = os.path.join(home, "config.json")
                with open(config_path, encoding="utf-8") as f:
                    config = json.load(f)
                config["discord_webhook_url"] = (
                    "https://discord.com/api/webhooks/"
                    "123456789012345678/synthetic-token_"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f)
                os.chmod(config_path, 0o600)
                code, out, _err = self._doctor(["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(payload["pending"]["boundary"], 1)
                self.assertTrue(payload["notify"]["ready"])
                self.assertEqual(payload["next_action"],
                                 "review_pending")

                ledger_path = os.path.join(home, "ledger.jsonl")
                with open(ledger_path, "a", encoding="utf-8") as f:
                    f.write("not json\n")
                for argv in (["doctor", "--json"],
                             ["doctor", "--lang", "en", "--json"]):
                    code, out, _err = self._doctor(argv)
                    payload = json.loads(out)
                    self.assertEqual(code, 1)
                    self.assertFalse(payload["ready"])
                    self.assertFalse(payload["ledger"]["ok"])
                    self.assertEqual(
                        payload["pending"],
                        {"count": None, "deny": None,
                         "boundary": None, "unknown": None})
                    self.assertEqual(payload["next_action"],
                                     "inspect_ledger")
                    self.assertTrue(
                        payload["next_command"].endswith(" verify"),
                        payload["next_command"])
                    self.assertEqual(
                        payload["shortest_path"]["command"],
                        payload["next_command"])
                    self.assertIsNone(
                        payload["waiting_for_boundary"])
                    self.assertIsNone(payload["setup_notify_guide"])
                    self.assertIsNone(payload["schedule_next_step"])
                    for forbidden in ("notify-draft", "notify-send",
                                      " react"):
                        self.assertNotIn(forbidden, out)
                for argv in (["doctor"],
                             ["doctor", "--lang", "en"]):
                    code, out, _err = self._doctor(argv)
                    self.assertEqual(code, 1)
                    self.assertIn(" verify", out)
                    for forbidden in ("notify-draft", "notify-send",
                                      " react"):
                        self.assertNotIn(forbidden, out)

                # ベースラインが消えていても、壊れた台帳の横で
                # initへ案内せずverifyを先に出す
                os.remove(os.path.join(
                    home, "guardian-baseline.json"))
                code, out, _err = self._doctor(["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(code, 1)
                self.assertEqual(payload["next_action"],
                                 "inspect_ledger")
                self.assertTrue(
                    payload["next_command"].endswith(" verify"))

                # 設定が読めなくても、明示した台帳が壊れている
                # ことが分かればverifyを先に出す
                with open(config_path, "w", encoding="utf-8") as f:
                    f.write("not json")
                code, out, _err = self._doctor(
                    ["--config", config_path,
                     "--ledger", ledger_path,
                     "doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(code, 1)
                self.assertFalse(payload["ledger"]["ok"])
                self.assertEqual(payload["next_action"],
                                 "inspect_ledger")
                self.assertTrue(
                    payload["next_command"].endswith(" verify"),
                    payload["next_command"])

    def test_doctor_config_ledger_broken_verify_first(self):
        # 設定内の ledger 指定先が壊れている導入先では、既定台帳が
        # 正常で未反応boundary・送信先readyでも、doctor は反応や
        # 対処の承認提示へ進ませず verify を先に出す
        # (相対指定・明示設定の形でも同じ)
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            known_log = os.path.join(tmp, "known.log")
            with open(known_log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            unknown_log = os.path.join(tmp, "unknown.log")
            with open(unknown_log, "w", encoding="utf-8") as f:
                f.write(UNKNOWN_OK + "\n")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, _out, err = self._run(
                    ["init", "--log", known_log,
                     "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                code, _out, err = self._run(
                    ["check", "--log", unknown_log])
                self.assertEqual(code, 0, err)
                default_ledger = os.path.join(home, "ledger.jsonl")
                custom = os.path.join(tmp, "custom", "ledger.jsonl")
                os.makedirs(os.path.dirname(custom))
                with open(default_ledger, "rb") as f:
                    ledger_bytes = f.read()
                with open(custom, "wb") as f:
                    f.write(ledger_bytes)
                config_path = os.path.join(home, "config.json")
                with open(config_path, encoding="utf-8") as f:
                    config = json.load(f)
                config["discord_webhook_url"] = (
                    "https://discord.com/api/webhooks/"
                    "123456789012345678/synthetic-token_"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                config["ledger"] = custom
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f)
                os.chmod(config_path, 0o600)
                # 指定先が正常なら未反応1件・反応提示へ進む
                code, out, _err = self._doctor(["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(payload["pending"]["boundary"], 1)
                self.assertTrue(payload["notify"]["ready"])
                self.assertEqual(payload["next_action"],
                                 "review_pending")

                with open(custom, encoding="utf-8") as f:
                    lines = f.read().splitlines()
                row = json.loads(lines[-1])
                row["result"] = "tampered"
                lines[-1] = json.dumps(row, ensure_ascii=False)
                with open(custom, "w", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(ledger.verify(default_ledger)["ok"])
                before = {}
                for path in (config_path, custom, default_ledger):
                    with open(path, "rb") as f:
                        before[path] = f.read()
                for argv in (["doctor", "--json"],
                             ["doctor", "--lang", "en", "--json"],
                             ["--config", config_path,
                              "doctor", "--json"]):
                    code, out, _err = self._doctor(argv)
                    payload = json.loads(out)
                    self.assertEqual(code, 1)
                    self.assertFalse(payload["ready"])
                    self.assertFalse(payload["ledger"]["ok"])
                    self.assertEqual(
                        payload["pending"],
                        {"count": None, "deny": None,
                         "boundary": None, "unknown": None})
                    self.assertEqual(payload["next_action"],
                                     "inspect_ledger")
                    self.assertTrue(
                        payload["next_command"].endswith(" verify"),
                        payload["next_command"])
                    self.assertEqual(
                        payload["shortest_path"]["command"],
                        payload["next_command"])
                    self.assertIsNone(payload["waiting_for_boundary"])
                    self.assertIsNone(payload["setup_notify_guide"])
                    self.assertIsNone(payload["schedule_next_step"])
                    for forbidden in ("notify-draft", "notify-send",
                                      " react"):
                        self.assertNotIn(forbidden, out)
                for argv in (["doctor"],
                             ["doctor", "--lang", "en"]):
                    code, out, _err = self._doctor(argv)
                    self.assertEqual(code, 1)
                    self.assertIn(" verify", out)
                    for forbidden in ("notify-draft", "notify-send",
                                      " react"):
                        self.assertNotIn(forbidden, out)
                for path, data in before.items():
                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), data)
                # 相対指定は設定ファイルの場所基準で同じく止まる
                sub = os.path.join(tmp, "sub")
                os.makedirs(sub)
                with open(os.path.join(sub, "led.jsonl"), "wb") as f:
                    f.write(before[custom])
                rel_config = os.path.join(sub, "config.json")
                rel = dict(config, ledger="led.jsonl")
                with open(rel_config, "w", encoding="utf-8") as f:
                    json.dump(rel, f)
                os.chmod(rel_config, 0o600)
                code, out, _err = self._doctor(
                    ["--config", rel_config, "doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(code, 1)
                self.assertFalse(payload["ledger"]["ok"])
                self.assertEqual(payload["next_action"],
                                 "inspect_ledger")
                self.assertIn(f"--config {rel_config}",
                              payload["next_command"])
                self.assertTrue(
                    payload["next_command"].endswith(" verify"))

    def test_doctor_pending_counts_unknown_verdict(self):
        # 判定不明の観測も未反応に数え、内訳合計=未反応数にする
        # (unknown を落とすと件数だけ増えて正常側へ寄って見える)
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            known_log = os.path.join(tmp, "known.log")
            with open(known_log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            unknown_log = os.path.join(tmp, "unknown.log")
            with open(unknown_log, "w", encoding="utf-8") as f:
                f.write(UNKNOWN_OK + "\n")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, _out, err = self._run(
                    ["init", "--log", known_log,
                     "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                code, _out, err = self._run(
                    ["check", "--log", unknown_log])
                self.assertEqual(code, 0, err)
                ledger.append(
                    os.path.join(home, "ledger.jsonl"),
                    tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        "???", "R-GUARDIAN-BURST", "synthetic",
                        "synthetic"),
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION)
                code, out, _err = self._doctor(["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(code, 1)
                self.assertEqual(payload["pending"],
                                 {"count": 2, "deny": 0,
                                  "boundary": 1, "unknown": 1})
                self.assertEqual(
                    payload["pending"]["deny"]
                    + payload["pending"]["boundary"]
                    + payload["pending"]["unknown"],
                    payload["pending"]["count"])
                self.assertEqual(payload["next_action"],
                                 "review_pending")
                _code, out, _err = self._doctor(["doctor"])
                self.assertIn("未反応: 2 件 (deny 0 / "
                              "boundary 1 / unknown 1)", out)
                _code, out, _err = self._doctor(
                    ["doctor", "--lang", "en"])
                self.assertIn("unreacted: 2 (deny 0 / "
                              "boundary 1 / unknown 1)", out)

    def test_doctor_broken_config_and_empty_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({"discord_webhook_url":
                           "https://evil.example/synthetic-token"}, f)
            code, out, _err = self._doctor(
                ["--config", config_path, "doctor", "--json"])
            payload = json.loads(out)
            self.assertEqual(code, 1)
            self.assertEqual(payload["next_action"], "fix_config")
            # 読めない設定の置き場は不明。既定を見て正常と言わない
            self.assertIsNone(payload["baseline"]["present"])
            self.assertIsNone(payload["ledger"]["ok"])
            self.assertIsNone(payload["pending"]["count"])
            self.assertNotIn("synthetic-token", out)

            # 空のベースラインが既にある場合は init へ案内しない
            # (init は上書きせず止まるため)
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({}, f)
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": [],
                           "known_fingerprints": []}, f)
            code, out, _err = self._doctor(
                ["--config", config_path,
                 "--baseline", baseline_path,
                 "--ledger", os.path.join(tmp, "ledger.jsonl"),
                 "doctor", "--json"])
            payload = json.loads(out)
            self.assertTrue(payload["baseline"]["empty"])
            self.assertEqual(payload["next_action"], "fix_baseline")
            # 手で直すしかない分は、打てるコマンド無しと明示する
            self.assertIsNone(payload["next_command"])

    def test_doctor_next_command_for_each_action(self):
        # next_action ごとに、そのまま打てるコマンドを1つ添える。
        # 送信系は下書き確認までで notify-send は出さない
        import shlex
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "my home")
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            unknown_log = os.path.join(tmp, "unknown.log")
            with open(unknown_log, "w", encoding="utf-8") as f:
                f.write(UNKNOWN_OK + "\n")

            def doctor(*argv):
                code, out, _err = self._doctor(
                    list(argv) or ["doctor", "--json"])
                return code, out

            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                _code, out = doctor()
                payload = json.loads(out)
                self.assertEqual(
                    (payload["next_action"],
                     payload["next_command"]),
                    ("run_init", "orina init"))
                code, _out, err = self._run(
                    ["init", "--log", log, "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                _code, out = doctor()
                payload = json.loads(out)
                self.assertEqual(
                    (payload["next_action"],
                     payload["next_command"]),
                    ("run_check", "orina check"))
                code, _out, err = self._run(
                    ["check", "--log", unknown_log])
                self.assertEqual(code, 0, err)
                _code, out = doctor("doctor")
                self.assertIn("最短経路 (次に打つ1コマンドだけ。"
                              "終わったら doctor を再実行): "
                              "orina notify-draft", out)
                self.assertNotIn("notify-send", out)
                # 台帳が壊れたら verify。明示した置き場は落とさない
                ledger_path = os.path.join(home, "ledger.jsonl")
                with open(ledger_path, "a", encoding="utf-8") as f:
                    f.write("not json\n")
                _code, out = doctor("--ledger", ledger_path,
                                    "doctor", "--json")
                payload = json.loads(out)
                self.assertEqual(payload["next_action"],
                                 "inspect_ledger")
                self.assertEqual(
                    payload["next_command"],
                    "orina --ledger "
                    + shlex.quote(ledger_path) + " verify")

            # 送信先未設定→notify-check、権限が広い→chmod、
            # そろえば check の定期実行
            home2 = os.path.join(tmp, "my home2")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home2}):
                code, _out, err = self._run(
                    ["init", "--log", log, "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                code, _out, err = self._run(["check", "--log", log])
                self.assertEqual(code, 0, err)
                _code, out = doctor()
                payload = json.loads(out)
                self.assertEqual(
                    (payload["next_action"],
                     payload["next_command"]),
                    ("setup_notify", "orina notify-check"))
                config_path = os.path.join(home2, "config.json")
                with open(config_path, encoding="utf-8") as f:
                    config = json.load(f)
                config["discord_webhook_url"] = (
                    "https://discord.com/api/webhooks/"
                    "123456789012345678/synthetic-token_"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(config, f)
                os.chmod(config_path, 0o644)
                _code, out = doctor()
                payload = json.loads(out)
                self.assertEqual(payload["next_action"],
                                 "chmod_config_600")
                self.assertEqual(
                    payload["next_command"],
                    "chmod 600 " + shlex.quote(config_path))
                os.chmod(config_path, 0o600)
                code, out = doctor("doctor", "--lang", "en")
                self.assertEqual(code, 0)
                self.assertIn("command: orina check", out)

            # 設定が読めない分も、明示した設定パスつきで出す
            config_path = os.path.join(tmp, "bad config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                f.write("not json")
            _code, out = doctor("--config", config_path,
                                "doctor", "--json")
            payload = json.loads(out)
            self.assertEqual(payload["next_action"], "fix_config")
            self.assertEqual(
                payload["next_command"],
                "orina --config " + shlex.quote(config_path)
                + " notify-check")

    def test_doctor_shortest_path_only_one_command_when_missing(self):
        # 不足が複数重なっても、doctor は次に打つ1コマンドだけを
        # 最短経路として出す。終わったら doctor 再実行で次を見る
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            unknown_log = os.path.join(tmp, "unknown.log")
            with open(unknown_log, "w", encoding="utf-8") as f:
                f.write(UNKNOWN_OK + "\n")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                # ベースライン無し・台帳0行・送信先無しが重なる
                code, out, _err = self._doctor(["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(code, 1)
                self.assertEqual(payload["next_action"], "run_init")
                self.assertEqual(payload["shortest_path"], {
                    "only_next_command": True,
                    "command": "orina init",
                    "rerun_doctor_after": True})
                code, out, _err = self._doctor(["doctor"])
                self.assertIn("最短経路 (次に打つ1コマンドだけ。"
                              "終わったら doctor を再実行): "
                              "orina init", out)
                for other in ("notify-check", "notify-draft",
                              "notify-send", "schedule-draft"):
                    self.assertNotIn(other, out)
                self.assertFalse(os.path.exists(home))

                code, _out, err = self._run(
                    ["init", "--log", log, "--no-authorized-keys"])
                self.assertEqual(code, 0, err)
                # 台帳0行と送信先無しが重なっても check だけ
                _code, out, _err = self._doctor(["doctor", "--json"])
                payload = json.loads(out)
                self.assertEqual(
                    (payload["next_action"],
                     payload["shortest_path"]["command"]),
                    ("run_check", "orina check"))
                code, _out, err = self._run(
                    ["check", "--log", unknown_log])
                self.assertEqual(code, 0, err)
                # 未反応と送信先無しが重なっても下書き確認だけ。
                # 英語では通知系コマンドへ表示言語を引き継ぐ
                _code, out, _err = self._doctor(
                    ["doctor", "--lang", "en", "--json"])
                payload = json.loads(out)
                self.assertEqual(payload["next_action"],
                                 "review_pending")
                self.assertEqual(payload["shortest_path"]["command"],
                                 "orina notify-draft --lang en")
                _code, out, _err = self._doctor(
                    ["doctor", "--lang", "en"])
                self.assertIn("shortest path (only the next "
                              "command; rerun doctor after): "
                              "orina notify-draft --lang en", out)
                self.assertNotIn("notify-send", out)
                self.assertNotIn("notify-check", out)

            # 打てるコマンドが無い不足も、最短経路として明示する
            config_path = os.path.join(tmp, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump({}, f)
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": [],
                           "known_fingerprints": []}, f)
            _code, out, _err = self._doctor(
                ["--config", config_path,
                 "--baseline", baseline_path,
                 "--ledger", os.path.join(tmp, "ledger.jsonl"),
                 "doctor", "--json"])
            payload = json.loads(out)
            self.assertEqual(payload["next_action"], "fix_baseline")
            self.assertIsNone(payload["shortest_path"]["command"])
            self.assertTrue(
                payload["shortest_path"]["only_next_command"])
            _code, out, _err = self._doctor(
                ["--config", config_path,
                 "--baseline", baseline_path,
                 "--ledger", os.path.join(tmp, "ledger.jsonl"),
                 "doctor"])
            self.assertIn("最短経路: 打てるコマンドはなし", out)
            self.assertIn("doctor を再実行", out)


class OrinaConfigTest(unittest.TestCase):
    """配布形: 設定は JSON 1枚。未知キー・型違いは止める。"""

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = orina_cli.main(argv, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def test_init_config_then_check_uses_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = os.path.join(tmp, "config.json")
            code, _out, _err = self._run(
                ["--config", config, "init-config"])
            self.assertEqual(code, 0)
            self.assertEqual(os.stat(config).st_mode & 0o777, 0o600)
            # 既存は上書きしない
            code, _out, err = self._run(
                ["--config", config, "init-config"])
            self.assertEqual(code, 2)
            self.assertIn("上書きしない", err)
            with open(config, encoding="utf-8") as f:
                data = json.load(f)
            data["known_sources"] = ["100.64.0.2"]
            with open(config, "w", encoding="utf-8") as f:
                json.dump(data, f)
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            code, out, _err = self._run(
                ["--config", config, "check", "--log", log])
            self.assertEqual(code, 0)
            self.assertIn("allow 1", out)
            # 相対パスは設定ファイルの場所基準で台帳ができている
            self.assertTrue(os.path.exists(
                os.path.join(tmp, "ledger.jsonl")))

    def test_init_config_broken_ledger_creates_no_template(self):
        # 合成のみ。台帳 verify が失敗する導入先では、設定だけ
        # 消えていても init-config は雛形を作り直さず、verify の
        # 1コマンドだけを出して止まる (明示した台帳でも同じで、
        # 置き場のディレクトリも作らない)
        with tempfile.TemporaryDirectory() as tmp:
            config = os.path.join(tmp, "config.json")
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=policy.Decision(
                    "boundary", "R-GUARDIAN-BURST", "synthetic",
                    "synthetic"),
                input_text="canonical0",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0,
                        "users": 1, "hosts": 1, "known": False,
                        "success_hour_mask": 1 << 3})
            # 正常な台帳の横では雛形を作れる
            code, _out, err = self._run(
                ["--config", config, "init-config"])
            self.assertEqual(code, 0, err)
            os.remove(config)

            with open(ledger_path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            row = json.loads(lines[-1])
            row["result"] = "tampered"
            lines[-1] = json.dumps(row, ensure_ascii=False)
            with open(ledger_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            self.assertFalse(ledger.verify(ledger_path)["ok"])
            with open(ledger_path, "rb") as f:
                before = f.read()

            code, out, err = self._run(
                ["--config", config, "init-config"])
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn("雛形を作らない", err)
            self.assertIn(f"--ledger {ledger_path} verify", err)
            self.assertFalse(os.path.exists(config))

            # 明示した台帳が壊れていれば、別の置き場でも作らない
            other = os.path.join(tmp, "sub", "config.json")
            code, out, err = self._run(
                ["--config", other, "--ledger", ledger_path,
                 "init-config"])
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertFalse(os.path.exists(other))
            self.assertFalse(os.path.exists(
                os.path.join(tmp, "sub")))
            with open(ledger_path, "rb") as f:
                self.assertEqual(f.read(), before)

    def test_init_config_config_ledger_broken_verify_first(self):
        # 設定内の ledger 指定先が壊れている導入先では、既定台帳が
        # 正常でも既存設定を上書きせず、verify を先に出す
        # (相対指定・既定設定の形でも同じ)
        def append(path):
            ledger.append(
                path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=policy.Decision(
                    "boundary", "R-GUARDIAN-BURST", "synthetic",
                    "synthetic"),
                input_text="canonical0",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0,
                        "users": 1, "hosts": 1, "known": False,
                        "success_hour_mask": 1 << 3})

        def tamper(path):
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            row = json.loads(lines[-1])
            row["result"] = "tampered"
            lines[-1] = json.dumps(row, ensure_ascii=False)
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            os.makedirs(home)
            default_ledger = os.path.join(home, "ledger.jsonl")
            append(default_ledger)
            custom = os.path.join(tmp, "custom", "ledger.jsonl")
            os.makedirs(os.path.dirname(custom))
            append(custom)
            config = os.path.join(tmp, "config.json")
            with open(config, "w", encoding="utf-8") as f:
                json.dump({"ledger": custom}, f)
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                # 指定先が正常なら既存設定の上書き拒否 (終了コード2)
                code, out, err = self._run(
                    ["--config", config, "init-config"])
                self.assertEqual((code, out), (2, ""))
                self.assertIn("上書きしない", err)
                tamper(custom)
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(ledger.verify(default_ledger)["ok"])
                with open(config, "rb") as f:
                    config_before = f.read()
                with open(custom, "rb") as f:
                    before = f.read()
                code, out, err = self._run(
                    ["--config", config, "init-config"])
                self.assertEqual((code, out), (1, ""))
                self.assertIn(f"--ledger {custom} verify", err)
                self.assertNotIn("上書きしない", err)
                with open(config, "rb") as f:
                    self.assertEqual(f.read(), config_before)
                with open(custom, "rb") as f:
                    self.assertEqual(f.read(), before)
                # 相対指定は設定ファイルの場所基準で同じく止まる
                sub = os.path.join(tmp, "sub")
                os.makedirs(sub)
                rel = os.path.join(sub, "led.jsonl")
                append(rel)
                tamper(rel)
                rel_config = os.path.join(sub, "config.json")
                with open(rel_config, "w", encoding="utf-8") as f:
                    json.dump({"ledger": "led.jsonl"}, f)
                code, out, err = self._run(
                    ["--config", rel_config, "init-config"])
                self.assertEqual((code, out), (1, ""))
                self.assertIn(f"--ledger {rel} verify", err)
                # 既定設定 (ORINA_HOME/config.json) 経由でも、
                # 既定台帳の正常さで上書き提示へ進まない
                with open(os.path.join(home, "config.json"), "w",
                          encoding="utf-8") as f:
                    json.dump({"ledger": custom}, f)
                code, out, err = self._run(["init-config"])
                self.assertEqual((code, out), (1, ""))
                self.assertIn(f"--ledger {custom} verify", err)

    def test_init_config_fsyncs_file_then_parent_dir(self):
        # 本体 fsync だけでは新規 config のディレクトリ登録が
        # クラッシュで消えうる。親固定の失敗は成功にしない
        with tempfile.TemporaryDirectory() as tmp:
            config = os.path.join(tmp, "config.json")
            events, real = [], os.fsync
            def recording(fd):
                kind = ("dir" if stat.S_ISDIR(os.fstat(fd).st_mode)
                        else "file")
                events.append(f"fsync:{kind}")
                return real(fd)
            with mock.patch.object(os, "fsync", recording):
                code, _out, _err = self._run(
                    ["--config", config, "init-config"])
            self.assertEqual(code, 0)
            self.assertEqual(events, ["fsync:file", "fsync:dir"])
            self.assertEqual(os.stat(config).st_mode & 0o777, 0o600)
            config2 = os.path.join(tmp, "config2.json")
            calls = [0]
            def failing_dir(fd):
                calls[0] += 1
                if calls[0] == 2:
                    raise OSError("boom " + config2)
                return real(fd)
            with mock.patch.object(os, "fsync", failing_dir):
                code, _out, err = self._run(
                    ["--config", config2, "init-config"])
            self.assertEqual(code, 1)
            self.assertNotIn(config2, err)
            self.assertTrue(os.path.exists(config2))

    def test_bad_config_stops_before_recording(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            for body in ('{"allow_all": true}',
                         '{"off_hours": [true]}',
                         '{"ledger": "a", "ledger": "b"}',
                         '{"known_sources": "100.64.0.2"}',
                         'not json'):
                config = os.path.join(tmp, "config.json")
                with open(config, "w", encoding="utf-8") as f:
                    f.write(body)
                code, _out, err = self._run(
                    ["--config", config, "check", "--log", log])
                self.assertEqual(code, 2, body)
                self.assertNotIn("100.64.0.2", err)
            # 明示した設定が無ければ既定へ黙って寄せない
            code, _out, _err = self._run(
                ["--config", os.path.join(tmp, "none.json"),
                 "check", "--log", log])
            self.assertEqual(code, 2)
            self.assertFalse(os.path.exists(
                os.path.join(tmp, "ledger.jsonl")))

    def test_config_fifo_and_broken_link_stop_without_hanging(self):
        # 合成のみ。設定の置き場が FIFO へ差し替えられると素の
        # open は書き手待ちで止まる (修正前は5秒で戻らないことを
        # 実測)。通常ファイルでなければ読めないとして即止まり、
        # 壊れたリンクも同じく止まる。通常設定は従来どおり読める
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "config.json")
            os.mkfifo(fifo)
            with self.assertRaises(orina_cli.ConfigError):
                orina_cli.load_config(fifo)
            broken = os.path.join(tmp, "broken.json")
            os.symlink(os.path.join(tmp, "none.json"), broken)
            with self.assertRaises(orina_cli.ConfigError):
                orina_cli.load_config(broken)
            normal = os.path.join(tmp, "normal.json")
            with open(normal, "w", encoding="utf-8") as f:
                json.dump({"known_sources": ["100.64.0.2"]}, f)
            loaded = orina_cli.load_config(normal)
            self.assertEqual(loaded["known_sources"], ["100.64.0.2"])

    def test_windows_hosts_config_and_offline_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = os.path.join(tmp, "config.json")
            with open(config, "w", encoding="utf-8") as f:
                json.dump({"ledger": "ledger.jsonl", "state": "state.json", "baseline": "baseline.json", "windows_hosts": [
                    {"label": "lenovo", "ssh": "host-a",
                     "known_hosts": "known_hosts_example"},
                    {"label": "fmv", "ssh": "host-b",
                     "expected_offline": True}]}, f)
            loaded = orina_cli.load_config(config)
            self.assertEqual([h.label for h in loaded["windows_hosts"]],
                             ["lenovo", "fmv"])
            self.assertTrue(loaded["windows_hosts"][0].known_hosts
                            .endswith("known_hosts_example"))
            # fmv は停止中想定で飛ばし、lenovo の取り込みは続く
            original = guardian.collect_windows_ssh
            def fake(target, **kwargs):
                if target == "host-b":
                    raise OSError("down")
                return guardian.parse_lines([KNOWN])
            guardian.collect_windows_ssh = fake
            try:
                code, out, err = self._run(
                    ["--config", config, "check"])
            finally:
                guardian.collect_windows_ssh = original
            self.assertEqual(code, 0)
            self.assertIn("fmv", out)
            self.assertNotIn("host-b", out + err)

    def test_windows_hosts_bad_config_and_unexpected_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = os.path.join(tmp, "config.json")
            for hosts in ([{"label": "fmv", "ssh": "host-a"},
                           {"label": "fmv", "ssh": "host-b"}],
                          [{"label": "fmv", "ssh": "host-a",
                            "allow_all": True}],
                          [{"label": "fmv", "ssh": "a;rm"}],
                          [{"label": "fmv", "ssh": "host-a",
                            "expected_offline": "yes"}]):
                with open(config, "w", encoding="utf-8") as f:
                    json.dump({"windows_hosts": hosts}, f)
                with self.assertRaises(orina_cli.ConfigError):
                    orina_cli.load_config(config)
            # 想定外の取得失敗は、他機体の記録後に失敗として返す
            with open(config, "w", encoding="utf-8") as f:
                json.dump({"ledger": "ledger.jsonl", "state": "state.json", "baseline": "baseline.json", "windows_hosts": [
                    {"label": "lenovo", "ssh": "host-a"},
                    {"label": "fmv", "ssh": "host-b"}]}, f)
            original = guardian.collect_windows_ssh
            def fake(target, **kwargs):
                if target == "host-b":
                    raise OSError("down")
                return guardian.parse_lines([KNOWN])
            guardian.collect_windows_ssh = fake
            try:
                code, out, err = self._run(
                    ["--config", config, "check"])
            finally:
                guardian.collect_windows_ssh = original
            self.assertEqual(code, 1)
            self.assertIn("fmv", err)
            self.assertNotIn("host-b", out + err)
            self.assertTrue(os.path.exists(
                os.path.join(tmp, "ledger.jsonl")))

    def test_schedule_draft_inherits_source_and_paths(self):
        # 定期実行の下書き: 取得先・置き場を引き継ぎ、設置はせず、
        # 設定内の接続先は出さない
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "orina home")
            log = os.path.join(tmp, "auth 100%.log")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, out, err = self._run(
                    ["--ledger", os.path.join(tmp, "ledger.jsonl"),
                     "schedule-draft", "--log", log, "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertFalse(payload["installed"])
                self.assertEqual(payload["source"], "log")
                self.assertIn("--log", payload["check_argv"])
                self.assertIn(log, payload["check_argv"])
                self.assertIn("OnCalendar=hourly",
                              payload["systemd"]["timer"])
                self.assertIn("100%%.log",
                              payload["systemd"]["service"])
                self.assertIn("ORINA_HOME=",
                              payload["systemd"]["service"])
                self.assertTrue(payload["cron"]["line"].startswith(
                    "7 * * * * ORINA_HOME="))
                self.assertIn("100\\%.log", payload["cron"]["line"])
                # 下書きだけ: 置き場も unit も作らない
                self.assertFalse(os.path.exists(home))

                # 取得先の指定が無ければ journal 既定で、間隔より
                # 少し長い --since を明示する
                code, out, err = self._run(
                    ["schedule-draft", "--interval", "daily",
                     "--lang", "en"])
                self.assertEqual(code, 0, err)
                self.assertIn("--journal --since \"25 hours ago\"",
                              out)
                self.assertIn("nothing was installed", out)
                self.assertIn("7 9 * * *", out)

                # 設定に windows_hosts があれば取得先未指定は
                # そちらだけ読む形になり、接続先は出さない
                os.makedirs(home)
                with open(os.path.join(home, "config.json"), "w",
                          encoding="utf-8") as f:
                    json.dump({"windows_hosts": [
                        {"label": "fmv",
                         "ssh": "someone@host-b"}]}, f)
                code, out, err = self._run(
                    ["schedule-draft", "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertEqual(payload["source"], "windows_hosts")
                self.assertEqual(
                    payload["windows_hosts_in_config"], 1)
                self.assertNotIn("--journal", payload["check_argv"])
                self.assertNotIn("host-b", out)
                self.assertNotIn("someone", out)

                # --since だけ・相対パスの実行ファイル・読めない
                # 設定では、止まる形の下書きを出さず止める
                code, _out, err = self._run(
                    ["schedule-draft", "--log", log,
                     "--since", "2 hours ago"])
                self.assertEqual(code, 2)
                self.assertIn("--since", err)
                code, _out, err = self._run(
                    ["schedule-draft", "--executable", "orina"])
                self.assertEqual(code, 2)
                self.assertIn("絶対パス", err)
                code, _out, err = self._run(
                    ["--config", os.path.join(tmp, "missing.json"),
                     "schedule-draft"])
                self.assertEqual(code, 2)
                self.assertIn("設定ファイルを読めない", err)

    def test_schedule_draft_broken_ledger_shows_verify_first(self):
        # verify が失敗する導入先では、設置しても check / patrol
        # が記録前に止まるため、設置承認提示へ進まず verify を
        # 先に出す (表示・JSON・英語・patrol 入りとも)
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "orina home")
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=policy.Decision(
                    "boundary", "R-GUARDIAN-BURST", "synthetic",
                    "synthetic"),
                input_text="canonical0",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0,
                        "users": 1, "hosts": 1, "known": False,
                        "success_hour_mask": 1 << 3})
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, out, err = self._run(
                    ["--ledger", ledger_path, "schedule-draft",
                     "--log", log])
                self.assertEqual(code, 0, err)
                self.assertIn("設置", out)
                with open(ledger_path, encoding="utf-8") as f:
                    lines = f.read().splitlines()
                row = json.loads(lines[-1])
                row["result"] = "tampered"
                lines[-1] = json.dumps(row, ensure_ascii=False)
                with open(ledger_path, "w", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
                self.assertFalse(ledger.verify(ledger_path)["ok"])
                with open(ledger_path, "rb") as f:
                    before = f.read()
                for extra in ([], ["--json"], ["--lang", "en"],
                              ["--patrol"]):
                    code, out, err = self._run(
                        ["--ledger", ledger_path, "schedule-draft",
                         "--log", log] + extra)
                    self.assertEqual(code, 1, extra)
                    self.assertEqual(out, "", extra)
                    self.assertIn("verify", err)
                    self.assertIn(
                        f"--ledger {ledger_path} verify", err)
                    for word in ("install_steps", "設置",
                                 "systemd", "cron"):
                        self.assertNotIn(word, err)
                # 台帳は書き換えず、置き場も作らない
                with open(ledger_path, "rb") as f:
                    self.assertEqual(f.read(), before)
                self.assertFalse(os.path.exists(home))


    def test_schedule_draft_config_ledger_broken_verify_first(self):
        # 設定内の ledger 指定先が壊れている導入先では、既定台帳が
        # 正常でも設置提示へ進まず、設定を引き継いだ verify を先に
        # 出す (相対指定・既定設定の形でも同じ)
        def append(path):
            ledger.append(
                path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=policy.Decision(
                    "boundary", "R-GUARDIAN-BURST", "synthetic",
                    "synthetic"),
                input_text="canonical0",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0,
                        "users": 1, "hosts": 1, "known": False,
                        "success_hour_mask": 1 << 3})

        def tamper(path):
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            row = json.loads(lines[-1])
            row["result"] = "tampered"
            lines[-1] = json.dumps(row, ensure_ascii=False)
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "orina home")
            os.makedirs(home)
            default_ledger = os.path.join(home, "ledger.jsonl")
            append(default_ledger)
            custom = os.path.join(tmp, "custom", "ledger.jsonl")
            os.makedirs(os.path.dirname(custom))
            append(custom)
            config = os.path.join(tmp, "config.json")
            with open(config, "w", encoding="utf-8") as f:
                json.dump({"ledger": custom}, f)
            log = os.path.join(tmp, "auth.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, out, err = self._run(
                    ["--config", config, "schedule-draft",
                     "--log", log])
                self.assertEqual(code, 0, err)
                self.assertIn("設置", out)
                tamper(custom)
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(ledger.verify(default_ledger)["ok"])
                with open(custom, "rb") as f:
                    before = f.read()
                for extra in ([], ["--json"], ["--lang", "en"],
                              ["--patrol"]):
                    code, out, err = self._run(
                        ["--config", config, "schedule-draft",
                         "--log", log] + extra)
                    self.assertEqual(code, 1, extra)
                    self.assertEqual(out, "", extra)
                    self.assertIn(f"--config {config} verify", err)
                    for word in ("install_steps", "設置",
                                 "systemd", "cron"):
                        self.assertNotIn(word, err)
                with open(custom, "rb") as f:
                    self.assertEqual(f.read(), before)
                # 相対指定は設定ファイルの場所基準で同じく止まる
                sub = os.path.join(tmp, "sub")
                os.makedirs(sub)
                rel = os.path.join(sub, "led.jsonl")
                append(rel)
                tamper(rel)
                rel_config = os.path.join(sub, "config.json")
                with open(rel_config, "w", encoding="utf-8") as f:
                    json.dump({"ledger": "led.jsonl"}, f)
                code, out, err = self._run(
                    ["--config", rel_config, "schedule-draft",
                     "--log", log])
                self.assertEqual((code, out), (1, ""))
                self.assertIn(f"--config {rel_config} verify", err)
                # 既定設定 (ORINA_HOME/config.json) 経由でも、
                # 既定台帳の正常さで進まない
                with open(os.path.join(home, "config.json"), "w",
                          encoding="utf-8") as f:
                    json.dump({"ledger": custom}, f)
                code, out, err = self._run(
                    ["schedule-draft", "--log", log])
                self.assertEqual((code, out), (1, ""))
                self.assertIn("orina verify", err)

    def test_schedule_draft_after_install_doctor_command(self):
        # 設置後の確認 doctor 1コマンドへ、実行ファイル・明示した
        # 置き場・ORINA_HOME・言語を引き継ぐ。タイマー自体の確認
        # ではないと明記し、下書き (service/cron) へは混ぜない
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "orina home")
            places = {flag: os.path.join(tmp, f"{flag} dir.json")
                      for flag in ("config", "ledger", "state",
                                   "baseline")}
            with open(places["config"], "w", encoding="utf-8") as f:
                json.dump({}, f)
            exe = os.path.join(tmp, "venv bin", "orina")
            argv = []
            for flag, value in places.items():
                argv += [f"--{flag}", value]
            argv += ["schedule-draft", "--executable", exe,
                     "--lang", "en"]
            with mock.patch.dict(os.environ,
                                 {"ORINA_HOME": home}):
                code, out, err = self._run(argv + ["--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                expected = (
                    f"ORINA_HOME='{home}' '{exe}' "
                    + " ".join(f"--{flag} '{value}'"
                               for flag, value in places.items())
                    + " doctor --lang en")
                self.assertEqual(
                    payload["after_install_doctor_command"],
                    expected)
                self.assertNotIn(
                    "doctor", payload["systemd"]["service"])
                self.assertNotIn("doctor", payload["cron"]["line"])
                self.assertFalse(os.path.exists(home))

                code, out, err = self._run(argv)
                self.assertEqual(code, 0, err)
                self.assertEqual(out.count(expected), 1)
                self.assertIn("After installing either one", out)
                self.assertIn("does not verify the timer itself",
                              out)

                # 既定 (ja・ORINA_HOME なし・置き場未指定) は
                # そのまま打てる短い形で、日本語でも同じ趣旨を出す
                with mock.patch.dict(os.environ):
                    os.environ.pop("ORINA_HOME", None)
                    code, out, err = self._run(["schedule-draft"])
                self.assertEqual(code, 0, err)
                self.assertIn(
                    "  " + os.path.expanduser(
                        "~/.orina-venv/bin/orina")
                    + " doctor\n", out)
                self.assertIn("タイマー自体の設置は確かめない",
                              out)

    def test_schedule_draft_before_install_check_command(self):
        # 設置前に手で1回回す check へ、タイマーと同じ取得先・
        # 置き場・実行ファイル・ORINA_HOME を引き継ぐ。cron 用の
        # % 逃がしは手打ちへ付けず、表示自体は check を実行しない
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "orina home")
            places = {flag: os.path.join(tmp, f"{flag} dir.json")
                      for flag in ("config", "ledger", "state",
                                   "baseline")}
            with open(places["config"], "w", encoding="utf-8") as f:
                json.dump({}, f)
            exe = os.path.join(tmp, "venv bin", "orina")
            log = os.path.join(tmp, "auth 100%.log")
            argv = []
            for flag, value in places.items():
                argv += [f"--{flag}", value]
            argv += ["schedule-draft", "--executable", exe,
                     "--log", log, "--lang", "en"]
            with mock.patch.dict(os.environ,
                                 {"ORINA_HOME": home}):
                code, out, err = self._run(argv + ["--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                expected = (
                    f"ORINA_HOME='{home}' '{exe}' "
                    + " ".join(f"--{flag} '{value}'"
                               for flag, value in places.items())
                    + f" check --log '{log}'")
                self.assertEqual(
                    payload["before_install_check_command"],
                    expected)
                self.assertNotIn("\\%", expected)
                self.assertIn("100\\%.log", payload["cron"]["line"])
                # 表示だけでは check を実行せず置き場も作らない
                self.assertFalse(os.path.exists(home))
                self.assertFalse(os.path.exists(places["ledger"]))

                code, out, err = self._run(argv)
                self.assertEqual(code, 0, err)
                self.assertEqual(out.count(expected), 1)
                self.assertLess(out.index(expected),
                                out.index("[systemd user timer]"))
                self.assertIn("Before installing either one", out)
                self.assertIn("records to the ledger/state", out)
                self.assertIn("does not send a notification", out)

                # journal 既定では --since まで同じ形で引き継ぐ
                code, out, err = self._run(
                    ["schedule-draft", "--interval", "daily",
                     "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertTrue(
                    payload["before_install_check_command"].endswith(
                        "check --journal --since '25 hours ago'"))

                # windows_hosts 形でも接続先は出さず、check だけ出す
                os.makedirs(home)
                with open(os.path.join(home, "config.json"), "w",
                          encoding="utf-8") as f:
                    json.dump({"windows_hosts": [
                        {"label": "fmv",
                         "ssh": "someone@host-b"}]}, f)
                code, out, err = self._run(["schedule-draft"])
                self.assertEqual(code, 0, err)
                self.assertIn("設置する前にも", out)
                self.assertIn("台帳・状態へ記録する", out)
                self.assertNotIn("host-b", out)
                self.assertNotIn("someone", out)

    def test_schedule_draft_with_patrol(self):
        # --patrol で巡回の定期実行下書きも出す。既定では出さず、
        # tailnet は明示指定時だけ (初回受け入れを明記)、
        # check と時刻をずらし、設置も実行もしない
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "orina home")
            secret = os.path.join(tmp, "secret 100%.key")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, out, err = self._run(
                    ["schedule-draft", "--json"])
                self.assertEqual(code, 0, err)
                self.assertIsNone(json.loads(out)["patrol"])

                code, out, err = self._run(
                    ["--ledger", os.path.join(tmp, "ledger.jsonl"),
                     "schedule-draft", "--patrol",
                     "--patrol-secret-path", secret, "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                patrol = payload["patrol"]
                self.assertIn("patrol", patrol["argv"])
                self.assertNotIn("--tailnet", patrol["argv"])
                self.assertFalse(
                    patrol["tailnet_first_run_accepts_baseline"])
                self.assertIn("OnCalendar=*:37:00",
                              patrol["systemd"]["timer"])
                self.assertTrue(patrol["cron"]["line"].startswith(
                    "37 * * * * ORINA_HOME="))
                self.assertIn("100\\%.key", patrol["cron"]["line"])
                self.assertIn("orina-patrol.timer",
                              patrol["systemd"]["timer_file"])
                self.assertFalse(os.path.exists(home))

                code, out, err = self._run(
                    ["schedule-draft", "--patrol",
                     "--patrol-tailnet", "--interval", "daily"])
                self.assertEqual(code, 0, err)
                self.assertIn("patrol --tailnet", out)
                self.assertIn("ベースラインになる", out)
                self.assertIn("37 9 * * *", out)

                # --patrol なしの --patrol-* は止める
                code, _out, err = self._run(
                    ["schedule-draft", "--patrol-tailnet"])
                self.assertEqual(code, 2)
                self.assertIn("--patrol", err)

    def test_schedule_draft_launchd(self):
        # macOS launchd 下書き: check/patrol 両方の plist が
        # パースでき、argv・ORINA_HOME・時刻 (:07/:37) を引き継ぐ。
        # journal 取得先は macOS に無い旨を明示し、設置はしない
        import plistlib
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "orina home")
            log = os.path.join(tmp, "auth 100%.log")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, out, err = self._run(
                    ["schedule-draft", "--log", log,
                     "--patrol", "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                launchd = payload["launchd"]
                self.assertEqual(launchd["label"],
                                 "local.orina.check")
                self.assertFalse(
                    launchd["journal_source_unavailable_on_macos"])
                plist = plistlib.loads(
                    launchd["plist"].encode("utf-8"))
                self.assertEqual(plist["ProgramArguments"],
                                 payload["check_argv"])
                self.assertIn(log, plist["ProgramArguments"])
                self.assertEqual(plist["StartCalendarInterval"],
                                 {"Minute": 7})
                self.assertEqual(
                    plist["EnvironmentVariables"]["ORINA_HOME"],
                    home)
                self.assertFalse(plist["RunAtLoad"])
                patrol_plist = plistlib.loads(
                    payload["patrol"]["launchd"]["plist"]
                    .encode("utf-8"))
                self.assertEqual(patrol_plist["Label"],
                                 "local.orina.patrol")
                self.assertEqual(
                    patrol_plist["StartCalendarInterval"],
                    {"Minute": 37})
                self.assertIn("patrol",
                              patrol_plist["ProgramArguments"])
                self.assertFalse(os.path.exists(home))

                # journal 既定では macOS 注意が出る (daily は 9:07)
                code, out, err = self._run(
                    ["schedule-draft", "--interval", "daily",
                     "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertTrue(payload["launchd"]
                                ["journal_source_unavailable_on_macos"])
                plist = plistlib.loads(
                    payload["launchd"]["plist"].encode("utf-8"))
                self.assertEqual(plist["StartCalendarInterval"],
                                 {"Hour": 9, "Minute": 7})
                code, out, err = self._run(["schedule-draft"])
                self.assertEqual(code, 0, err)
                self.assertIn("launchd (macOS", out)
                self.assertIn("macOS には", out)
                self.assertIn("launchctl bootstrap", out)

    def test_schedule_draft_windows_task(self):
        # Windows タスクスケジューラ下書き: check/patrol 両方の
        # XML が UTF-16 でパースでき、時刻 (:07/:37)・繰り返し・
        # ORINA_HOME・置き場を引き継ぐ。journal 取得先は Windows
        # に無い旨を明示し、設置はしない
        import xml.etree.ElementTree as ET
        ns = {"t": "http://schemas.microsoft.com/windows/2004/"
                   "02/mit/task"}
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "orina home's")
            log = os.path.join(tmp, "auth 100%.log")
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code, out, err = self._run(
                    ["schedule-draft", "--log", log,
                     "--patrol", "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                windows = payload["windows"]
                self.assertEqual(windows["task_name"],
                                 "orina-check")
                self.assertFalse(
                    windows["journal_source_unavailable_on_windows"])
                self.assertTrue(
                    windows["orina_home_via_powershell_wrapper"])
                root = ET.fromstring(
                    windows["xml"].encode("utf-16"))
                trigger = root.find(
                    ".//t:CalendarTrigger", ns)
                self.assertEqual(
                    trigger.findtext("t:StartBoundary", namespaces=ns),
                    "2026-01-01T00:07:00")
                self.assertEqual(
                    trigger.findtext(
                        "t:Repetition/t:Interval", namespaces=ns),
                    "PT1H")
                self.assertEqual(
                    root.findtext(".//t:LogonType", namespaces=ns),
                    "InteractiveToken")
                self.assertEqual(
                    root.findtext(
                        ".//t:StartWhenAvailable", namespaces=ns),
                    "true")
                self.assertEqual(
                    root.findtext(".//t:Command", namespaces=ns),
                    "powershell.exe")
                arguments = root.findtext(
                    ".//t:Arguments", namespaces=ns)
                # 単一引用符は二重化され、% はそのまま渡る
                self.assertIn(home.replace("'", "''"), arguments)
                self.assertIn(log, arguments)
                self.assertIn("exit $LASTEXITCODE", arguments)
                patrol_root = ET.fromstring(
                    payload["patrol"]["windows"]["xml"]
                    .encode("utf-16"))
                self.assertEqual(
                    patrol_root.findtext(
                        ".//t:StartBoundary", namespaces=ns),
                    "2026-01-01T00:37:00")
                self.assertIn(
                    "patrol",
                    patrol_root.findtext(
                        ".//t:Arguments", namespaces=ns))
                self.assertFalse(os.path.exists(home))

            # ORINA_HOME 無しでは実行ファイルを直接指し、journal
            # 既定では Windows 注意が出る (daily は 9:07・繰り返しなし)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ORINA_HOME", None)
                code, out, err = self._run(
                    ["schedule-draft", "--interval", "daily",
                     "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                windows = payload["windows"]
                self.assertTrue(
                    windows["journal_source_unavailable_on_windows"])
                self.assertFalse(
                    windows["orina_home_via_powershell_wrapper"])
                root = ET.fromstring(
                    windows["xml"].encode("utf-16"))
                self.assertEqual(
                    root.findtext(
                        ".//t:StartBoundary", namespaces=ns),
                    "2026-01-01T09:07:00")
                self.assertIsNone(
                    root.find(".//t:Repetition", ns))
                self.assertEqual(
                    root.findtext(".//t:Command", namespaces=ns),
                    payload["check_argv"][0])
                code, out, err = self._run(["schedule-draft"])
                self.assertEqual(code, 0, err)
                self.assertIn("Windows タスクスケジューラ", out)
                self.assertIn("Windows には無い", out)
                self.assertIn("schtasks /Create", out)
                self.assertIn("UTF-16", out)

    def test_cli_path_overrides_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = os.path.join(tmp, "config.json")
            with open(config, "w", encoding="utf-8") as f:
                json.dump({"ledger": "from-config.jsonl"}, f)
            other = os.path.join(tmp, "from-cli.jsonl")
            code, out, _err = self._run(
                ["--config", config, "--ledger", other, "verify"])
            self.assertEqual(code, 0)
            self.assertIn("正常", out)

    def test_single_product_flow_init_check_draft_report_verify(self):
        # 単体製品フロー通し: init→check→notify-draft (送信なし)
        # →report→verify が合成ログだけで最後まで通る
        with tempfile.TemporaryDirectory() as tmp:
            init_log = os.path.join(tmp, "init.log")
            with open(init_log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n")
            check_log = os.path.join(tmp, "check.log")
            with open(check_log, "w", encoding="utf-8") as f:
                f.write(KNOWN + "\n" + UNKNOWN_OK + "\n")
            config = os.path.join(tmp, "config.json")
            prefix = ["--config", config]
            code, out, err = self._run(
                prefix + ["init", "--log", init_log,
                          "--no-authorized-keys"])
            self.assertEqual(code, 0, err)
            self.assertIn("既知接続元 1 件", out)
            code, out, err = self._run(
                prefix + ["check", "--log", check_log])
            self.assertEqual(code, 0, err)
            self.assertIn("boundary 1 / allow 1", out)
            code, out, err = self._run(prefix + ["notify-draft"])
            self.assertEqual(code, 0, err)
            self.assertIn("未反応の観測が1件", out)
            self.assertIn("draft_sha256=", out)
            self.assertIn("送信していない", out)
            for raw in ("100.64.0.2", "203.0.113.9", "hatch"):
                self.assertNotIn(raw, out + err)
            code, out, err = self._run(prefix + ["report"])
            self.assertEqual(code, 0, err)
            self.assertIn("観測 2 件 (allow 1 / boundary 1 / deny 0 "
                          "/ unknown 0)", out)
            self.assertIn("誤報率: 標本不足のため非表示", out)
            code, out, err = self._run(prefix + ["verify"])
            self.assertEqual(code, 0, err)
            self.assertIn("台帳チェーン正常 (2 行)", out)

    def test_report_unknown_verdict_in_heading_counts(self):
        # 判定不明の観測も report の内訳へ入れ、allow / boundary /
        # deny / unknown の合計が観測数と合う (週次・dashboard と
        # 同じ物差し)。反応の分母は boundary のまま変えない
        rows = [
            {"action": guardian.ACTION, "task_id": f"{i:016x}",
             "decision": decision, "rule_id": "R-TEST"}
            for i, decision in enumerate(
                (policy.ALLOW, policy.BOUNDARY, policy.DENY,
                 "odd", None, ""))]
        report = guardian.false_positive_report(rows)
        self.assertEqual(report["observations"], 6)
        self.assertEqual(
            (report["allow"], report["boundary"], report["deny"],
             report["unknown"]), (1, 1, 1, 3))
        self.assertEqual(
            report["allow"] + report["boundary"] + report["deny"]
            + report["unknown"], report["observations"])
        self.assertEqual(report["reacted"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            for i, verdict in enumerate(
                    (policy.ALLOW, policy.BOUNDARY, "odd")):
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor="orina", action=guardian.ACTION,
                    decision=policy.Decision(
                        verdict, "R-TEST", "観測", ""),
                    input_text="hash-only", task_id=f"{i:016x}",
                    policy_version=policy.POLICY_VERSION)
            code, out, err = self._run(
                ["--ledger", path, "report"])
            self.assertEqual(code, 0, err)
            self.assertIn(
                "観測 3 件 (allow 1 / boundary 1 / deny 0 "
                "/ unknown 1)", out)

    def test_report_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも report がその正常さで誤報率を確定
        # 表示せず、設定を引き継いだ verify を先に出す
        # (相対指定・既定設定の形でも同じ)
        reactions = ["ok"] * 6 + ["fix"] * 3 + ["stop"] * 2

        def seed(path):
            for i, reaction in enumerate(reactions):
                task_id = f"synthetic-{i}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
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

                # 指定先が正常なら反応11件・誤報率6/11が出る
                code, out, err = self._run(["report"])
                self.assertEqual(code, 0, err)
                self.assertIn("反応あり 11 件", out)
                self.assertIn("誤報率: 0.545", out)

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
                        (["report"], "orina verify"),
                        (["--config", config_path, "report"],
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom, "report"],
                         f"orina --ledger {custom} verify")):
                    code, out, err = self._run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    for word in ("誤報率", "0.545", "観測"):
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
                code, out, err = self._run(
                    ["--config", rel_config, "report"])
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved



    def test_react_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも react がそちらへ反応を記録せず、
        # 設定を引き継いだ verify を先に出す
        # (相対指定・既定設定の形でも同じ)
        def seed(path):
            for i in range(2):
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        "boundary", "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=f"synthetic-{i}")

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

                # 指定先が正常なら反応は指定先だけへ記録される
                code, out, err = self._run(
                    ["react", "synthetic-0", "ok"])
                self.assertEqual(code, 0, err)
                self.assertIn("反応を記録した: ok", out)
                with open(default_ledger, "rb") as f:
                    self.assertEqual(f.read(), ledger_bytes)
                with open(custom, encoding="utf-8") as f:
                    self.assertEqual(len(f.readlines()), 3)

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
                        (["react", "synthetic-1", "ok"],
                         "orina verify"),
                        (["react", "synthetic-1", "fix",
                          "--fix-kind", "judgment"],
                         "orina verify"),
                        (["react", "synthetic-1", "stop"],
                         "orina verify"),
                        (["react", "synthetic-0", "fix",
                          "--correct"],
                         "orina verify"),
                        (["--config", config_path,
                          "react", "synthetic-1", "ok"],
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom,
                          "react", "synthetic-1", "ok"],
                         f"orina --ledger {custom} verify")):
                    code, out, err = self._run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    self.assertNotIn("反応を記録した", err, argv)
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
                code, out, err = self._run(
                    ["--config", rel_config,
                     "react", "synthetic-1", "ok"])
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
                with open(os.path.join(sub, "led.jsonl"),
                          "rb") as f:
                    self.assertEqual(f.read(), before[custom])
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved


    def test_check_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも check がそちらへ観測を追記せず、
        # 状態も進めずに設定を引き継いだ verify を先に出す
        # (相対指定・既定設定の形でも同じ)
        def seed(path):
            ledger.append(
                path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=policy.Decision(
                    "boundary", "R-GUARDIAN-BURST",
                    "synthetic", "synthetic"),
                result="observed", task_id="synthetic-0")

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
                log = os.path.join(tmp, "auth.log")
                with open(log, "w", encoding="utf-8") as f:
                    f.write(KNOWN + "\n" + UNKNOWN_OK + "\n")
                check_args = [
                    "check", "--log", log,
                    "--known", "100.64.0.2"]

                # 指定先が正常なら観測は指定先だけへ追記される
                code, out, err = self._run(check_args)
                self.assertEqual(code, 0, err)
                self.assertIn("boundary 1 / allow 1", out)
                with open(default_ledger, "rb") as f:
                    self.assertEqual(f.read(), ledger_bytes)
                with open(custom, encoding="utf-8") as f:
                    self.assertEqual(len(f.readlines()), 3)
                state_path = os.path.join(
                    home, "guardian-state.json")
                self.assertTrue(os.path.exists(state_path))

                tamper(custom)
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(
                    ledger.verify(default_ledger)["ok"])
                before = {}
                for path in (config_path, custom,
                             default_ledger, state_path):
                    with open(path, "rb") as f:
                        before[path] = f.read()
                new_log = os.path.join(tmp, "new.log")
                with open(new_log, "w", encoding="utf-8") as f:
                    f.write(FAILED.format(i=9) + "\n")
                for argv, verify_tail in (
                        (["check", "--log", new_log],
                         "orina verify"),
                        (check_args, "orina verify"),
                        (["--config", config_path] + check_args,
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom] + check_args,
                         f"orina --ledger {custom} verify")):
                    code, out, err = self._run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    self.assertNotIn("新規イベント", err, argv)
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
                code, out, err = self._run(
                    ["--config", rel_config] + check_args)
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
                with open(os.path.join(sub, "led.jsonl"),
                          "rb") as f:
                    self.assertEqual(f.read(), before[custom])
                with open(state_path, "rb") as f:
                    self.assertEqual(f.read(), before[state_path])
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved


    def test_init_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも init が既知接続元を登録し直さず、
        # 設定を引き継いだ verify を先に出す
        # (相対指定・既定設定の形でも同じ)
        def seed(path):
            ledger.append(
                path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=policy.Decision(
                    "boundary", "R-GUARDIAN-BURST",
                    "synthetic", "synthetic"),
                result="observed", task_id="synthetic-0")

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
                log = os.path.join(tmp, "auth.log")
                with open(log, "w", encoding="utf-8") as f:
                    f.write(KNOWN + "\n")
                init_args = [
                    "init", "--log", log,
                    "--no-authorized-keys"]
                baseline = os.path.join(
                    home, "guardian-baseline.json")

                # 指定先が正常なら既知接続元を登録できる
                code, _out, err = self._run(init_args)
                self.assertEqual(code, 0, err)
                self.assertTrue(os.path.exists(baseline))
                with open(default_ledger, "rb") as f:
                    self.assertEqual(f.read(), ledger_bytes)
                with open(custom, "rb") as f:
                    self.assertEqual(f.read(), ledger_bytes)
                os.remove(baseline)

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
                        (init_args, "orina verify"),
                        (["--config", config_path] + init_args,
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom] + init_args,
                         f"orina --ledger {custom} verify")):
                    code, out, err = self._run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    self.assertFalse(
                        os.path.exists(baseline), argv)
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
                code, out, err = self._run(
                    ["--config", rel_config] + init_args)
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
                self.assertFalse(os.path.exists(baseline))
                with open(os.path.join(sub, "led.jsonl"),
                          "rb") as f:
                    self.assertEqual(f.read(), before[custom])
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved


    def test_all_subcommands_config_ledger_broken_verify_first(self):
        # 合成のみ。全サブコマンド横断: 設定内の ledger 指定先が
        # 壊れている導入先では、既定台帳が正常でも各コマンドが
        # verify 先行で止まる。verify 自身は不一致を報告し、
        # doctor / notify-check は診断として未反応不明・
        # ready でない形で verify を次の一手に出す。新規
        # サブコマンドはここへ足すまでこのテストで落ちる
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
                lines = ledger_bytes.decode("utf-8").splitlines(True)
                row = json.loads(lines[-1])
                row["result"] = "tampered"
                lines[-1] = json.dumps(row, ensure_ascii=False) + "\n"
                with open(custom, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(ledger.verify(default_ledger)["ok"])
                before = {}
                for path in (config_path, custom, default_ledger):
                    with open(path, "rb") as f:
                        before[path] = f.read()

                empty_log = os.path.join(tmp, "empty.log")
                open(empty_log, "w").close()
                missing = os.path.join(tmp, "missing.json")
                transcribe_out = os.path.join(tmp, "out.json")
                argv_by_command = {
                    "init": ["init", "--log", empty_log,
                             "--no-authorized-keys"],
                    "check": ["check", "--log", empty_log],
                    "schedule-draft": ["schedule-draft"],
                    "init-config": ["init-config"],
                    "report": ["report"],
                    "react": ["react", "01234567", "ok"],
                    "verify": ["verify"],
                    "doctor": ["doctor", "--json"],
                    "patrol": ["patrol"],
                    "drill": ["drill", "--json"],
                    "incident-drill": ["incident-drill", "--json"],
                    "revocation-template":
                        ["revocation-template", "--json"],
                    "revocation-check":
                        ["revocation-check", "--file", missing,
                         "--json"],
                    "restore-record-template":
                        ["restore-record-template", "--json"],
                    "restore-record-check":
                        ["restore-record-check", "--file", missing,
                         "--json"],
                    "restore-test-plan": ["restore-test-plan", "--json"],
                    "partner-kit-template":
                        ["partner-kit-template", "--json"],
                    "partner-kit-check":
                        ["partner-kit-check", "--file", missing,
                         "--json"],
                    "partner-kit-transcribe":
                        ["partner-kit-transcribe", "--file", missing,
                         "--slot", "p1", "--weekly", missing,
                         "--out", transcribe_out],
                    "partner-kit-reminders":
                        ["partner-kit-reminders", "--file", missing,
                         "--json"],
                    "notify-draft": ["notify-draft", "--json"],
                    "notify-check": ["notify-check", "--json"],
                    "notify-send": ["notify-send"],
                    "weekly-summary": ["weekly-summary", "--json"],
                    "export-csv": ["export-csv"],
                    "dashboard": ["dashboard", "--json"],
                    "metrics": ["metrics", "--json"],
                }
                parser = orina_cli.build_parser()
                choices = set()
                for action in parser._actions:
                    if getattr(action, "choices", None) and \
                            action.dest == "command":
                        choices = set(action.choices)
                self.assertEqual(choices, set(argv_by_command))

                for command, argv in argv_by_command.items():
                    code, out, err = self._run(argv)
                    self.assertEqual(code, 1, command)
                    if command == "verify":
                        self.assertIn("不一致", out, command)
                    elif command in ("doctor", "notify-check"):
                        payload = json.loads(out)
                        self.assertFalse(payload["ready"], command)
                        self.assertIsNone(
                            payload["pending"]["count"], command)
                        self.assertIn("verify", out, command)
                    else:
                        self.assertEqual(out, "", command)
                        self.assertTrue(
                            err.rstrip().endswith("verify"),
                            (command, err))
                self.assertFalse(os.path.exists(transcribe_out))
                for path, data in before.items():
                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), data)
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved


class ProfileDeviationThroughputTest(unittest.TestCase):
    def test_measure_with_fake_clocks_counts_and_throughput(self):
        def ticking():
            state = {"now": 0.0}
            def clock():
                state["now"] += 0.001
                return state["now"]
            return clock
        pauses = []
        out = guardian.measure_profile_deviation_throughput(
            lengths=(100, 1000), repeats=3,
            wall_clock=ticking(), cpu_clock=ticking(),
            between_rounds=lambda: pauses.append(1),
            load_fn=lambda: (1.5, 1.0, 0.5))
        self.assertTrue(out["synthetic"])
        self.assertEqual(out["load_before"], 1.5)
        self.assertEqual(len(pauses), 2)
        self.assertEqual([row["events"] for row in out["lengths"]],
                         [100, 1000])
        self.assertEqual(
            out["lengths"][1]["deviation_counts_proportional"], {
                "": 40, "key-source-mismatch": 20,
                "password-on-known-source": 20,
                "unresolved-failures": 20})
        for row in out["lengths"]:
            self.assertEqual(row["known_sources_proportional"],
                             row["sources"] * 3 // 5)
            for measured in row["passes"].values():
                self.assertEqual(measured["cpu_ms"]["median"], 1.0)
                self.assertEqual(
                    measured["events_per_cpu_second_median"],
                    row["events"] * 1000.0)
                self.assertEqual(
                    measured["cpu_us_per_source_median"],
                    round(1000 / row["sources"], 4))
        self.assertEqual(len(out["scaling"]), 5)
        self.assertTrue(all(row["cpu_median_ratio"] == 1.0
                            and row["exponent"] == 0.0
                            for row in out["scaling"]))
        rendered = json.dumps(out)
        self.assertNotIn("SHA256:synthetic", rendered)
        self.assertNotIn("10.0.", rendered)

    def test_measure_rejects_bad_arguments(self):
        for kwargs in (
                {"lengths": ()}, {"lengths": (1000, 100)},
                {"lengths": (120,)}, {"lengths": (100, 100)},
                {"repeats": 0}, {"repeats": True},
                {"events_per_source": 3}, {"small_registry": -1},
                {"between_rounds": 1}):
            with self.assertRaises(ValueError):
                guardian.measure_profile_deviation_throughput(**kwargs)

    def test_measure_real_clocks_small(self):
        out = guardian.measure_profile_deviation_throughput(
            lengths=(100, 500), repeats=2)
        for row in out["lengths"]:
            measured = row["passes"]["profile_proportional_registry"]
            self.assertGreater(measured["cpu_ms"]["median"], 0)
            self.assertGreater(
                measured["sources_per_cpu_second_median"], 0)


class ProfileDeviationFrozensetTrialTest(unittest.TestCase):
    def test_trial_matches_current_and_rejects_list_registry(self):
        rows, known_sources, known_fingerprints = \
            guardian._synthetic_profile_events(500, 10)
        frozen_sources = frozenset(known_sources)
        frozen_fingerprints = frozenset(known_fingerprints)
        for agg in guardian.aggregate(rows):
            self.assertEqual(
                guardian._profile_deviation_frozenset(
                    agg, known_sources=frozen_sources,
                    known_fingerprints=frozen_fingerprints),
                guardian.profile_deviation(
                    agg, known_sources=known_sources,
                    known_fingerprints=known_fingerprints))
        agg = guardian.aggregate(rows)[0]
        for kwargs in (
                {"known_sources": known_sources,
                 "known_fingerprints": frozen_fingerprints},
                {"known_sources": frozen_sources,
                 "known_fingerprints": set(known_fingerprints)},
                {"known_sources": frozen_sources,
                 "known_fingerprints": frozen_fingerprints,
                 "unresolved_failures": 0}):
            with self.assertRaises(ValueError):
                guardian._profile_deviation_frozenset(agg, **kwargs)

    def test_measure_with_fake_clocks(self):
        def ticking():
            state = {"now": 0.0}
            def clock():
                state["now"] += 0.001
                return state["now"]
            return clock
        pauses = []
        out = guardian.measure_profile_deviation_frozenset_trial(
            lengths=(100, 1000), repeats=3,
            wall_clock=ticking(), cpu_clock=ticking(),
            between_rounds=lambda: pauses.append(1),
            load_fn=lambda: (1.5, 1.0, 0.5))
        self.assertTrue(out["synthetic"])
        self.assertTrue(out["trial_only"])
        self.assertEqual(len(pauses), 2)
        for row in out["lengths"]:
            self.assertTrue(row["reasons_match_current"])
            self.assertEqual(row["known_sources"],
                             row["sources"] * 3 // 5)
            self.assertEqual(row["current_over_trial_cpu_ratio"], 1.0)
            self.assertEqual(row["trial_cpu_reduction_pct"], 0.0)
            for measured in row["passes"].values():
                self.assertEqual(measured["cpu_ms"]["median"], 1.0)
        self.assertEqual(len(out["scaling"]), 4)
        rendered = json.dumps(out)
        self.assertNotIn("SHA256:synthetic", rendered)
        self.assertNotIn("10.0.", rendered)

    def test_measure_rejects_bad_arguments(self):
        for kwargs in (
                {"lengths": ()}, {"lengths": (1000, 100)},
                {"lengths": (120,)}, {"repeats": 0},
                {"repeats": True}, {"events_per_source": 3},
                {"between_rounds": 1}):
            with self.assertRaises(ValueError):
                guardian.measure_profile_deviation_frozenset_trial(
                    **kwargs)

    def test_measure_real_clocks_small(self):
        out = guardian.measure_profile_deviation_frozenset_trial(
            lengths=(100, 500), repeats=2)
        for row in out["lengths"]:
            self.assertGreater(
                row["passes"]["frozenset_trial"]["cpu_ms"]["median"],
                0)
            self.assertGreater(row["current_over_trial_cpu_ratio"], 0)


class JudgeProportionalBreakdownTest(unittest.TestCase):
    def test_measure_with_fake_clocks(self):
        def ticking():
            state = {"now": 0.0}
            def clock():
                state["now"] += 0.001
                return state["now"]
            return clock
        pauses = []
        out = guardian.measure_judge_proportional_breakdown(
            lengths=(100, 1000), repeats=3,
            wall_clock=ticking(), cpu_clock=ticking(),
            between_rounds=lambda: pauses.append(1),
            load_fn=lambda: (1.5, 1.0, 0.5))
        self.assertTrue(out["synthetic"])
        self.assertEqual(len(pauses), 2)
        for row in out["lengths"]:
            sources = row["sources"]
            self.assertEqual(row["source_known_count"],
                             sources * 3 // 5)
            self.assertEqual(row["known_count"], sources * 4 // 5)
            self.assertEqual(row["judge_fingerprint_set_builds"],
                             sources * 2 // 5)
            self.assertEqual(row["decision_counts"], {
                "R-GUARDIAN-KNOWN": sources // 5,
                "R-GUARDIAN-PROFILE": sources * 3 // 5,
                "R-GUARDIAN-UNKNOWN-SUCCESS": sources // 5})
            # judge の構築要素は短絡分だけ profile より少ない
            self.assertEqual(
                row["judge_over_profile_build_elements_ratio"], 0.7)
            self.assertEqual(row["judge_over_profile_cpu_ratio"], 1.0)
            self.assertEqual(
                row["residual_judge_minus_profile_minus_known_line_ms"],
                -1.0)
            for measured in row["passes"].values():
                self.assertEqual(measured["cpu_ms"]["median"], 1.0)
        self.assertEqual(len(out["scaling"]), 6)
        rendered = json.dumps(out)
        self.assertNotIn("SHA256:synthetic", rendered)
        self.assertNotIn("10.0.", rendered)

    def test_measure_rejects_bad_arguments(self):
        for kwargs in (
                {"lengths": ()}, {"lengths": (1000, 100)},
                {"lengths": (120,)}, {"repeats": 0},
                {"repeats": True}, {"events_per_source": 3},
                {"between_rounds": 1}):
            with self.assertRaises(ValueError):
                guardian.measure_judge_proportional_breakdown(**kwargs)

    def test_measure_real_clocks_small(self):
        out = guardian.measure_judge_proportional_breakdown(
            lengths=(100, 500), repeats=2)
        for row in out["lengths"]:
            self.assertGreater(
                row["passes"]["judge_proportional"]["cpu_ms"]["median"],
                0)
            self.assertGreater(row["double_build_share_of_judge_pct"], 0)


class AggregateBreakdownTest(unittest.TestCase):
    def test_measure_with_fake_clocks(self):
        def ticking():
            state = {"now": 0.0}
            def clock():
                state["now"] += 0.001
                return state["now"]
            return clock
        pauses = []
        out = guardian.measure_aggregate_breakdown(
            lengths=(1000,), densities=(1, 10, 100), repeats=3,
            wall_clock=ticking(), cpu_clock=ticking(),
            between_rounds=lambda: pauses.append(1),
            load_fn=lambda: (1.5, 1.0, 0.5))
        self.assertTrue(out["synthetic"])
        self.assertEqual(len(pauses), 2)
        self.assertEqual(
            [row["events_per_source"] for row in out["rows"]],
            [1, 10, 100])
        for row in out["rows"]:
            self.assertEqual(row["sources"],
                             row["events"] // row["events_per_source"])
            # 密度によらず結果内訳は成功7割・失敗2割・無効1割
            self.assertEqual(row["result_counts"], {
                "failure": 200, "invalid": 100, "success": 700})
            # 集合追加は成功7回・失敗3回・無効2回で密度によらない
            self.assertEqual(row["set_add_calls"], 700 * 7 + 200 * 3
                             + 100 * 2)
            self.assertEqual(row["no_sort_share_of_full_pct"], 100.0)
            self.assertEqual(row["hash_share_of_sort_pct"], 100.0)
            self.assertEqual(
                row["residual_full_minus_no_sort_minus_sort_ms"], -1.0)
            self.assertEqual(row["residual_after_creation_ms"], -2.0)
            for measured in row["passes"].values():
                self.assertEqual(measured["cpu_ms"]["median"], 1.0)
        # 接続元あたりの集合要素は密度が上がるほど増える
        per_source = [row["set_elements_per_source"]
                      for row in out["rows"]]
        self.assertEqual(per_source, sorted(per_source))
        self.assertLess(per_source[0], per_source[-1])
        rendered = json.dumps(out)
        self.assertNotIn("SHA256:synthetic", rendered)
        self.assertNotIn("10.0.", rendered)

    def test_measure_rejects_bad_arguments(self):
        for kwargs in (
                {"lengths": ()}, {"lengths": (20000, 2000)},
                {"lengths": (1500,)}, {"densities": ()},
                {"densities": (10, 1)}, {"densities": (0,)},
                {"densities": (True,)}, {"repeats": 0},
                {"repeats": True}, {"between_rounds": 1}):
            with self.assertRaises(ValueError):
                guardian.measure_aggregate_breakdown(**kwargs)

    def test_measure_real_clocks_small(self):
        out = guardian.measure_aggregate_breakdown(
            lengths=(1000,), densities=(1, 100), repeats=2)
        for row in out["rows"]:
            self.assertGreater(
                row["passes"]["aggregate_full"]["cpu_ms"]["median"], 0)
            self.assertGreater(row["sort_share_of_full_pct"], 0)


class ParseLinesThroughputTest(unittest.TestCase):
    def test_measure_with_fake_clocks(self):
        def ticking():
            state = {"now": 0.0}
            def clock():
                state["now"] += 0.001
                return state["now"]
            return clock
        pauses = []
        out = guardian.measure_parse_lines_throughput(
            line_chars=(160, 512), lines=100, repeats=3,
            wall_clock=ticking(), cpu_clock=ticking(),
            between_rounds=lambda: pauses.append(1),
            load_fn=lambda: (1.5, 1.0, 0.5))
        self.assertTrue(out["synthetic"])
        self.assertEqual(len(pauses), 2)
        # 配置2 x 行長2 x 比率5
        self.assertEqual(len(out["rows"]), 20)
        for row in out["rows"]:
            mix = row["mix"]
            self.assertEqual(sum(mix.values()), 10)
            self.assertEqual(
                row["events"], (mix["success"] + mix["failure"]) * 10)
            self.assertEqual(row["cpu_ms"]["median"], 1.0)
            self.assertEqual(row["cpu_us_per_line_median"], 10.0)
            # 偽時計では全条件同単価のため予測と一致する
            self.assertEqual(
                row["predicted_us_per_line_from_pure"], 10.0)
            self.assertEqual(row["measured_over_predicted_ratio"], 1.0)
            if row["events"] == 0:
                self.assertIsNone(row["cpu_us_per_event_median"])
        # 配置2 x 比率5 x 行長の段1
        self.assertEqual(len(out["scaling"]), 10)
        for entry in out["scaling"]:
            self.assertEqual(entry["cpu_us_per_line_ratio"], 1.0)
            self.assertEqual(entry["slope_us_per_1000_chars"], 0.0)
        rendered = json.dumps(out)
        self.assertNotIn("SHA256:synthetic", rendered)
        self.assertNotIn("10.0.", rendered)
        self.assertNotIn("filler", rendered)

    def test_measure_rejects_bad_arguments(self):
        for kwargs in (
                {"mixes": ()}, {"mixes": ((1, 1),)},
                {"mixes": ((0, 0, 0),)}, {"mixes": ((10, 0, 0),) * 2},
                {"mixes": ((True, 0, 0),)},
                {"line_chars": ()}, {"line_chars": (512, 160)},
                {"line_chars": (100,)},
                {"placements": ()}, {"placements": ("middle",)},
                {"placements": ("suffix", "suffix")},
                {"lines": 0}, {"lines": 105},
                {"repeats": 0}, {"repeats": True},
                {"between_rounds": 1}):
            with self.assertRaises(ValueError):
                guardian.measure_parse_lines_throughput(**kwargs)

    def test_measure_real_clocks_small(self):
        out = guardian.measure_parse_lines_throughput(
            mixes=((10, 0, 0), (0, 0, 10), (5, 2, 3)),
            line_chars=(160, 2048), lines=1000, repeats=2)
        for row in out["rows"]:
            self.assertGreater(row["cpu_ms"]["median"], 0)
            self.assertGreater(row["lines_per_cpu_second_median"], 0)
        # 失敗の純粋条件が無いため混在条件の予測は出さない
        mixed = [row for row in out["rows"]
                 if row["mix"]["failure"]]
        self.assertTrue(mixed)
        for row in mixed:
            self.assertIsNone(row["predicted_us_per_line_from_pure"])


class RecordShadowIdentityHashTest(unittest.TestCase):
    def test_measure_with_fake_clocks(self):
        def ticking():
            state = {"now": 0.0}
            def clock():
                state["now"] += 0.001
                return state["now"]
            return clock
        pauses = []
        out = guardian.measure_record_shadow_identity_hash(
            lengths=(100, 1000), repeats=3,
            wall_clock=ticking(), cpu_clock=ticking(),
            between_rounds=lambda: pauses.append(1),
            load_fn=lambda: (1.5, 1.0, 0.5))
        self.assertTrue(out["synthetic"])
        self.assertEqual(len(pauses), 2)
        for row in out["lengths"]:
            events = row["events"]
            self.assertEqual(row["result_counts"], {
                "failure": events * 2 // 10,
                "invalid_user": events // 10,
                "success": events * 7 // 10})
            self.assertLess(row["canonical_chars_min"],
                            row["canonical_chars_max"])
            # 偽時計では全パス同時間のため内訳は100%・残差は-1ms
            self.assertEqual(row["canonical_share_of_identity_pct"],
                             100.0)
            self.assertEqual(row["sha256_share_of_identity_pct"], 100.0)
            self.assertEqual(
                row["residual_identity_minus_parts_ms"], -1.0)
            self.assertEqual(row["fresh_dedup_over_identity_pct"],
                             100.0)
            self.assertEqual(row["seen_hit_over_identity_pct"], 100.0)
            for measured in row["passes"].values():
                self.assertEqual(measured["cpu_ms"]["median"], 1.0)
        # 長さの段1 x 5パス
        self.assertEqual(len(out["scaling"]), 5)
        for entry in out["scaling"]:
            self.assertEqual(entry["cpu_median_ratio"], 1.0)
            self.assertEqual(entry["exponent"], 0.0)
        rendered = json.dumps(out)
        self.assertNotIn("SHA256:synthetic", rendered)
        self.assertNotIn("10.0.", rendered)
        self.assertNotIn("synthetic-user", rendered)

    def test_measure_rejects_bad_arguments(self):
        for kwargs in (
                {"lengths": ()}, {"lengths": (1000, 100)},
                {"lengths": (105,)}, {"lengths": (True,)},
                {"repeats": 0}, {"repeats": True},
                {"between_rounds": 1}):
            with self.assertRaises(ValueError):
                guardian.measure_record_shadow_identity_hash(**kwargs)

    def test_measure_real_clocks_small(self):
        out = guardian.measure_record_shadow_identity_hash(
            lengths=(100, 1000), repeats=2)
        for row in out["lengths"]:
            self.assertGreater(
                row["passes"]["identity_only"]["cpu_ms"]["median"], 0)
            self.assertGreater(
                row["passes"]["identity_only"]
                ["events_per_cpu_second_median"], 0)


if __name__ == "__main__":
    unittest.main()
