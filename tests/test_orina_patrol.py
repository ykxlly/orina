import datetime
import json
import os
import pathlib
import stat
import tempfile
import unittest
from unittest import mock

from rusuban import ledger, orina_cli, orina_patrol


class ParseTest(unittest.TestCase):
    def test_listening_and_loopback(self):
        text = ("State Recv-Q Send-Q Local Address:Port Peer\n"
                "LISTEN 0 4096 127.0.0.1:8642 0.0.0.0:*\n"
                "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n")
        addrs = orina_patrol.parse_listening(text)
        self.assertEqual(addrs, ["127.0.0.1:8642", "0.0.0.0:22"])
        self.assertTrue(orina_patrol.is_loopback("127.0.0.1:8642"))
        self.assertFalse(orina_patrol.is_loopback("0.0.0.0:22"))

    def test_password_auth_parse(self):
        self.assertIsNone(
            orina_patrol.parse_sshd_password_auth("# comment\n"))
        self.assertEqual(
            orina_patrol.parse_sshd_password_auth(
                "PasswordAuthentication no\n"), "no")
        self.assertEqual(
            orina_patrol.parse_sshd_password_auth(
                "PasswordAuthentication yes\n"
                "PasswordAuthentication no\n"), "no")


class PatrolTest(unittest.TestCase):
    def test_patrol_records_findings_without_raw_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            baseline_path = os.path.join(tmp, "baseline.json")
            payload = orina_patrol.patrol(
                ledger_path=ledger_path, baseline_path=baseline_path)
            rules = {f.rule_id for f in payload["findings"]}
            self.assertIn("R-ORINA-NO-BASELINE", rules)
            self.assertTrue(ledger.verify(ledger_path)["ok"])
            for finding in payload["findings"]:
                self.assertTrue(finding.task_id)
                if finding.verdict == "boundary":
                    self.assertTrue(finding.proposal)
                    self.assertTrue(finding.rollback)

    def test_baseline_registered_clears_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": ["100.64.0.10"]}, f)
            self.assertEqual(
                orina_patrol.check_baseline(baseline_path), [])

    def test_windows_sshd_default_is_boundary(self):
        findings = orina_patrol.check_windows_sshd(
            "lenovo@100.64.0.10", run=lambda cmd, timeout=30: (0, ""))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].verdict, "boundary")
        findings = orina_patrol.check_windows_sshd(
            "lenovo@100.64.0.10",
            run=lambda cmd, timeout=30: (
                0, "PasswordAuthentication no\n"))
        self.assertEqual(findings, [])


class WindowsHostsTest(unittest.TestCase):
    def _run_by_target(self, results):
        def run(cmd, timeout=30):
            target = cmd[-2]
            return results[target]
        return run

    def test_named_hosts_are_distinguished_without_target(self):
        run = self._run_by_target({
            "host-a": (0, ""), "host-b": (0, "PasswordAuthentication no\n")})
        # 更新確認は同じ run を通るため、sshd 側だけを見る
        findings = []
        for label, target in (("lenovo", "host-a"), ("fmv", "host-b")):
            findings += orina_patrol.check_windows_sshd(
                target, label=label, run=run)
        self.assertEqual([f.subject for f in findings],
                         ["windows:lenovo:sshd"])
        self.assertIn("(lenovo)", findings[0].summary)
        self.assertNotIn("host-a", findings[0].summary
                         + findings[0].proposal)

    def test_unreachable_is_one_finding_and_offline_is_allow(self):
        calls = []
        def run(cmd, timeout=30):
            calls.append(cmd)
            return 255, ""
        down = orina_patrol.check_windows_host(
            orina_patrol.WindowsHost("fmv", "host-b"), run=run)
        self.assertEqual([f.rule_id for f in down],
                         ["R-ORINA-HOST-UNREACHABLE"])
        self.assertEqual(down[0].verdict, "boundary")
        self.assertEqual(len(calls), 1)  # 更新確認を重ねない
        offline = orina_patrol.check_windows_host(
            orina_patrol.WindowsHost(
                "fmv", "host-b", expected_offline=True), run=run)
        self.assertEqual([f.rule_id for f in offline],
                         ["R-ORINA-HOST-OFFLINE"])
        self.assertEqual(offline[0].verdict, "allow")

    def test_duplicate_labels_and_bad_label_rejected(self):
        with self.assertRaises(ValueError):
            orina_patrol.normalize_windows_hosts(windows_hosts=[
                {"label": "fmv", "ssh": "host-a"},
                {"label": "fmv", "ssh": "host-b"}])
        with self.assertRaises(ValueError):
            orina_patrol.WindowsHost("FMV 1", "host-a")
        hosts = orina_patrol.normalize_windows_hosts(
            "host-a", windows_hosts=[{"label": "fmv", "ssh": "host-b"}])
        self.assertEqual([h.label for h in hosts], ["windows", "fmv"])


class UpdateCheckTest(unittest.TestCase):
    APT_OUT = (
        "Listing...\n"
        "openssl/noble-security 3.0.13 amd64 "
        "[upgradable from: 3.0.10]\n"
        "vim/noble-updates 9.1 amd64 [upgradable from: 9.0]\n"
        "not-a-package line\n")

    def test_parse_apt_upgradable_counts_security(self):
        self.assertEqual(
            orina_patrol.parse_apt_upgradable(self.APT_OUT), (2, 1))
        self.assertEqual(
            orina_patrol.parse_apt_upgradable("Listing...\n"), (0, 0))

    def test_apt_pending_and_reboot_are_boundary(self):
        findings = orina_patrol.check_apt_updates(
            run=lambda cmd: (0, self.APT_OUT),
            exists=lambda path: True)
        self.assertEqual(
            [f.rule_id for f in findings],
            ["R-ORINA-REBOOT-REQUIRED", "R-ORINA-UPDATES-PENDING"])
        self.assertEqual(findings[1].count, 2)
        self.assertIn("セキュリティ1件", findings[1].summary)
        for finding in findings:
            self.assertEqual(finding.verdict, "boundary")
            self.assertTrue(finding.proposal)
            self.assertTrue(finding.rollback)

    def test_apt_zero_with_stale_or_missing_lists_is_unknown(self):
        fresh = orina_patrol.check_apt_updates(
            run=lambda cmd: (0, "Listing...\n"),
            exists=lambda path: False,
            lists_mtime=1_000_000, now=1_000_000 + 86400)
        self.assertEqual(fresh, [])
        for mtime in (None, 1_000_000):
            findings = orina_patrol.check_apt_updates(
                run=lambda cmd: (0, "Listing...\n"),
                exists=lambda path: False,
                lists_mtime=mtime, now=1_000_000 + 30 * 86400)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-UPDATE-UNKNOWN"])

    def test_apt_failure_is_unknown_not_ok(self):
        findings = orina_patrol.check_apt_updates(
            run=lambda cmd: (100, ""),
            exists=lambda path: False)
        self.assertEqual(findings[0].rule_id, "R-ORINA-UPDATE-UNKNOWN")

    def test_windows_updates_pending_and_reboot(self):
        self.assertEqual(
            orina_patrol.parse_windows_update_status(
                "PENDING=3\nREBOOT=1\n"), (3, True))
        self.assertIsNone(
            orina_patrol.parse_windows_update_status("PENDING=3\n"))
        self.assertIsNone(
            orina_patrol.parse_windows_update_status(
                "PENDING=x\nREBOOT=2\n"))
        findings = orina_patrol.check_windows_updates(
            "host", run=lambda cmd, timeout=30: (
                0, "PENDING=3\nREBOOT=1\n"))
        self.assertEqual(
            [f.rule_id for f in findings],
            ["R-ORINA-UPDATES-PENDING", "R-ORINA-REBOOT-REQUIRED"])
        self.assertEqual(findings[0].count, 3)
        clean = orina_patrol.check_windows_updates(
            "host", run=lambda cmd, timeout=30: (
                0, "PENDING=0\nREBOOT=0\n"))
        self.assertEqual(clean, [])

    def test_windows_updates_unknown_and_bad_target(self):
        findings = orina_patrol.check_windows_updates(
            "host", run=lambda cmd, timeout=30: (1, ""))
        self.assertEqual(findings[0].rule_id, "R-ORINA-UPDATE-UNKNOWN")
        with self.assertRaises(ValueError):
            orina_patrol.check_windows_updates(
                "a;rm", run=lambda cmd, timeout=30: (0, ""))


class TailnetCheckTest(unittest.TestCase):
    def status(self, *ids, backend="Running"):
        return json.dumps({
            "BackendState": backend,
            "Self": {"ID": "self-id"},
            "Peer": {f"nodekey:{i}": {
                "ID": i, "HostName": f"host-{i}",
                "TailscaleIPs": ["100.64.0.1"], "Online": False}
                for i in ids}})

    def run_with(self, text, code=0):
        def run(cmd, timeout=30):
            if cmd == ["tailscale", "status"]:
                # 表示形式の経路も失敗する形 (確認不能のまま)
                return 1, ""
            self.assertEqual(cmd, ["tailscale", "status", "--json"])
            return code, text
        return run

    def test_parse_hashes_only_and_rejects_bad_shape(self):
        hashes = orina_patrol.parse_tailnet_peers(
            self.status("alpha", "beta"))
        self.assertEqual(len(hashes), 2)
        self.assertTrue(all(len(h) == 64 for h in hashes))
        self.assertNotIn("alpha", str(hashes))
        for bad in ("not json", "[]",
                    self.status("alpha", backend="NeedsLogin"),
                    json.dumps({"Peer": {"k": {"HostName": "x"}}}),
                    json.dumps({"Peer": []})):
            self.assertIsNone(orina_patrol.parse_tailnet_peers(bad))

    def test_first_run_records_baseline_hashes_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "sub", "tailnet.json")
            findings = orina_patrol.check_tailnet(
                state, run=self.run_with(self.status("alpha")))
            self.assertEqual(findings, [])
            with open(state, encoding="utf-8") as f:
                text = f.read()
            self.assertNotIn("alpha", text)
            self.assertNotIn("100.64", text)
            self.assertEqual(os.stat(state).st_mode & 0o777, 0o600)
            # オフラインでも一覧に残る端末は消滅ではない
            self.assertEqual(orina_patrol.check_tailnet(
                state, run=self.run_with(self.status("alpha"))), [])

    def test_new_and_gone_persist_until_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            orina_patrol.check_tailnet(
                state, run=self.run_with(self.status("alpha", "beta")))
            changed = self.run_with(self.status("alpha", "gamma"))
            for _ in range(2):  # 受け入れるまで毎回出る
                findings = orina_patrol.check_tailnet(
                    state, run=changed)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-TAILNET-NEW", "R-ORINA-TAILNET-GONE"])
                self.assertEqual([f.count for f in findings], [1, 1])
                for f in findings:
                    self.assertEqual(f.verdict, "boundary")
                    self.assertNotIn("gamma", f.summary + f.proposal)
            findings = orina_patrol.check_tailnet(
                state, run=changed, accept_changes=True)
            self.assertEqual(len(findings), 2)  # 受け入れ回も報告する
            self.assertEqual(orina_patrol.check_tailnet(
                state, run=changed), [])

    def test_unknown_on_failure_and_corrupt_state_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            findings = orina_patrol.check_tailnet(
                state, run=self.run_with("", code=1))
            self.assertEqual(findings[0].rule_id,
                             "R-ORINA-TAILNET-UNKNOWN")
            self.assertFalse(os.path.exists(state))
            with open(state, "w", encoding="utf-8") as f:
                f.write('{"version": 1, "peer_hashes": ["raw-id"]}')
            findings = orina_patrol.check_tailnet(
                state, run=self.run_with(self.status("alpha")),
                accept_changes=True)
            self.assertEqual(findings[0].rule_id,
                             "R-ORINA-TAILNET-UNKNOWN")
            with open(state, encoding="utf-8") as f:
                self.assertIn("raw-id", f.read())  # 上書きしない


class SecretPermissionTest(unittest.TestCase):
    def make(self, path, mode, text="dummy-not-a-secret"):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, mode)
        return path

    def test_tight_permissions_and_missing_are_ok_without_opening(self):
        with tempfile.TemporaryDirectory() as tmp:
            ssh = os.path.join(tmp, ".ssh")
            os.makedirs(ssh)
            os.chmod(ssh, 0o700)
            self.make(os.path.join(ssh, "id_ed25519"), 0o600)
            # 他の候補は無いが異常ではない。中身を開いたら落ちる
            real_open = open

            def forbidden(*args, **kwargs):
                raise AssertionError("秘密ファイルを開いてはいけない")

            import builtins
            builtins.open = forbidden
            try:
                findings = orina_patrol.check_secret_permissions(
                    home=tmp)
            finally:
                builtins.open = real_open
            self.assertEqual(findings, [])

    def test_group_other_access_is_boundary_without_path_in_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            ssh = os.path.join(tmp, ".ssh")
            os.makedirs(ssh)
            os.chmod(ssh, 0o755)
            key = self.make(os.path.join(ssh, "id_rsa"), 0o644)
            self.make(os.path.join(ssh, "id_ed25519"), 0o640)
            findings = orina_patrol.check_secret_permissions(home=tmp)
            by_subject = {f.subject: f for f in findings}
            self.assertEqual(
                set(by_subject),
                {"secret:ssh-dir", "secret:ssh-private-key"})
            keys = by_subject["secret:ssh-private-key"]
            self.assertEqual(keys.rule_id, "R-ORINA-SECRET-PERMS")
            self.assertEqual(keys.verdict, "boundary")
            self.assertEqual(keys.count, 2)
            self.assertNotIn(tmp, keys.summary)  # 台帳へパスを残さない
            self.assertIn(key, keys.proposal)  # 本人の画面には出す
            self.assertTrue(keys.rollback)

    def test_special_bits_owner_and_symlink_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make(os.path.join(tmp, "real-key"), 0o644)
            link = os.path.join(tmp, "link-key")
            os.symlink(target, link)
            findings = orina_patrol.check_secret_permissions(
                home=None, extra_paths=[link])
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SECRET-PERMS"])
            os.chmod(target, 0o4600)
            findings = orina_patrol.check_secret_permissions(
                home=None, extra_paths=[target])
            self.assertEqual(len(findings), 1)
            self.assertIn("特殊ビット", findings[0].summary)
            os.chmod(target, 0o600)
            owner = os.stat(target).st_uid
            findings = orina_patrol.check_secret_permissions(
                home=None, extra_paths=[target],
                euid=owner + 9999)
            self.assertEqual(len(findings), 1)
            self.assertIn("所有者", findings[0].summary)
            # 同じ所有者なら所見なし
            self.assertEqual(orina_patrol.check_secret_permissions(
                home=None, extra_paths=[target], euid=owner), [])

    def test_unverifiable_is_unknown_not_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            dangling = os.path.join(tmp, "dangling")
            os.symlink(os.path.join(tmp, "no-such"), dangling)
            os.makedirs(os.path.join(tmp, ".netrc"))  # ファイル想定にdir
            findings = orina_patrol.check_secret_permissions(
                home=tmp, extra_paths=[dangling])
            self.assertEqual(
                {f.rule_id for f in findings},
                {"R-ORINA-SECRET-UNKNOWN"})
            self.assertEqual(len(findings), 2)
            for finding in findings:
                self.assertEqual(finding.verdict, "boundary")
                self.assertNotIn(tmp, finding.summary)

            def denied(path):
                raise PermissionError("denied")

            findings = orina_patrol.check_secret_permissions(
                home=None, extra_paths=["/whatever"],
                lstat_fn=denied)
            self.assertEqual(findings[0].rule_id,
                             "R-ORINA-SECRET-UNKNOWN")


class TailnetCheckTest(unittest.TestCase):
    def status(self, *ids, backend="Running"):
        return json.dumps({
            "BackendState": backend,
            "Self": {"ID": "self-id"},
            "Peer": {f"nodekey:{i}": {
                "ID": i, "HostName": f"host-{i}",
                "TailscaleIPs": ["100.64.0.1"], "Online": False}
                for i in ids}})

    def run_with(self, text, code=0):
        def run(cmd, timeout=30):
            if cmd == ["tailscale", "status"]:
                # 表示形式の経路も失敗する形 (確認不能のまま)
                return 1, ""
            self.assertEqual(cmd, ["tailscale", "status", "--json"])
            return code, text
        return run

    def test_parse_hashes_only_and_rejects_bad_shape(self):
        hashes = orina_patrol.parse_tailnet_peers(
            self.status("alpha", "beta"))
        self.assertEqual(len(hashes), 2)
        self.assertTrue(all(len(h) == 64 for h in hashes))
        self.assertNotIn("alpha", str(hashes))
        for bad in ("not json", "[]",
                    self.status("alpha", backend="NeedsLogin"),
                    json.dumps({"Peer": {"k": {"HostName": "x"}}}),
                    json.dumps({"Peer": []})):
            self.assertIsNone(orina_patrol.parse_tailnet_peers(bad))

    def test_first_run_records_baseline_hashes_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "sub", "tailnet.json")
            findings = orina_patrol.check_tailnet(
                state, run=self.run_with(self.status("alpha")))
            self.assertEqual(findings, [])
            text = open(state, encoding="utf-8").read()
            self.assertNotIn("alpha", text)
            self.assertNotIn("100.64", text)
            self.assertEqual(os.stat(state).st_mode & 0o777, 0o600)
            # オフラインでも一覧に残る端末は消滅ではない
            self.assertEqual(orina_patrol.check_tailnet(
                state, run=self.run_with(self.status("alpha"))), [])

    def test_new_and_gone_persist_until_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            orina_patrol.check_tailnet(
                state, run=self.run_with(self.status("alpha", "beta")))
            changed = self.run_with(self.status("alpha", "gamma"))
            for _ in range(2):  # 受け入れるまで毎回出る
                findings = orina_patrol.check_tailnet(
                    state, run=changed)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-TAILNET-NEW", "R-ORINA-TAILNET-GONE"])
                self.assertEqual([f.count for f in findings], [1, 1])
                for f in findings:
                    self.assertEqual(f.verdict, "boundary")
                    self.assertNotIn("gamma", f.summary + f.proposal)
            findings = orina_patrol.check_tailnet(
                state, run=changed, accept_changes=True)
            self.assertEqual(len(findings), 2)  # 受け入れ回も報告する
            self.assertEqual(orina_patrol.check_tailnet(
                state, run=changed), [])

    def test_unknown_on_failure_and_corrupt_state_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            findings = orina_patrol.check_tailnet(
                state, run=self.run_with("", code=1))
            self.assertEqual(findings[0].rule_id,
                             "R-ORINA-TAILNET-UNKNOWN")
            self.assertFalse(os.path.exists(state))
            with open(state, "w", encoding="utf-8") as f:
                f.write('{"version": 1, "peer_hashes": ["raw-id"]}')
            findings = orina_patrol.check_tailnet(
                state, run=self.run_with(self.status("alpha")),
                accept_changes=True)
            self.assertEqual(findings[0].rule_id,
                             "R-ORINA-TAILNET-UNKNOWN")
            self.assertIn("raw-id", open(state).read())  # 上書きしない


class BackupFreshnessTest(unittest.TestCase):
    def _record(self, category, days_ago, age):
        tested = datetime.date.today() - datetime.timedelta(
            days=days_ago)
        return {"tested_on": tested.isoformat(),
                "category": category,
                "generation_age_hours": 5 if age is None else age,
                "last_success_age_hours": age, "result": "pass",
                "duration_seconds": 60, "checked_count": 3,
                "mismatch_count": 0, "failure_stage": "none",
                "next_action": "none"}

    def _write(self, tmp, records):
        path = os.path.join(tmp, "restore-record.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"schema_version": 1, "records": records}, f)
        return path

    def test_stale_over_24h_latest_per_category_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, [
                self._record("work_data", 0, 25),
                self._record("ledger_config", 0, 24),
                # 古い stale は最新の新しい記録で置き換わる
                self._record("account_recovery", 10, 100),
                self._record("account_recovery", 0, 1),
                # 3日前・経過1時間は下限でも24時間超が確定する
                self._record("revocation_inventory", 3, 1),
            ])
            before = pathlib.Path(path).read_bytes()
            findings = orina_patrol.check_backup_freshness(path)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-BACKUP-STALE"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertIn("記録上", findings[0].summary)
            self.assertIn("work_data", findings[0].summary)
            self.assertNotIn("account_recovery",
                             findings[0].summary)
            self.assertIn("承認後", findings[0].proposal)
            self.assertEqual(pathlib.Path(path).read_bytes(), before)

    def test_boundary_not_confirmed_and_fresh_no_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 昨日・経過24時間は日付だけでは24時間超と確定しない
            path = self._write(tmp, [
                self._record("work_data", 1, 24),
                self._record("ledger_config", 0, 2)])
            self.assertEqual(
                orina_patrol.check_backup_freshness(path), [])

    def test_unknown_placeholder_missing_age_and_unreadable(self):
        with tempfile.TemporaryDirectory() as tmp:
            placeholder = {"tested_on": None,
                           "category": "work_data",
                           "generation_age_hours": None,
                           "last_success_age_hours": None,
                           "result": "unverified",
                           "duration_seconds": None,
                           "checked_count": 0, "mismatch_count": 0,
                           "failure_stage": "precheck",
                           "next_action": "schedule_test"}
            path = self._write(tmp, [placeholder])
            findings = orina_patrol.check_backup_freshness(path)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-BACKUP-UNKNOWN"])

            path = self._write(tmp, [
                self._record("work_data", 0, None)])
            findings = orina_patrol.check_backup_freshness(path)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-BACKUP-UNKNOWN"])
            self.assertIn("work_data", findings[0].summary)

            missing = os.path.join(tmp, "nope.json")
            findings = orina_patrol.check_backup_freshness(missing)
            self.assertEqual(findings[0].rule_id,
                             "R-ORINA-BACKUP-UNKNOWN")
            self.assertNotIn(tmp, findings[0].summary
                             + findings[0].proposal)
            self.assertFalse(os.path.exists(missing))

            with open(path, "w", encoding="utf-8") as f:
                f.write('{"schema_version": 1, "records": '
                        '[{"value": "dummy-secret-value"}]}')
            before = pathlib.Path(path).read_bytes()
            findings = orina_patrol.check_backup_freshness(path)
            self.assertEqual(findings[0].rule_id,
                             "R-ORINA-BACKUP-UNKNOWN")
            self.assertNotIn("dummy-secret-value",
                             findings[0].summary
                             + findings[0].proposal)
            self.assertEqual(pathlib.Path(path).read_bytes(), before)

    def test_cli_patrol_accepts_restore_record(self):
        args = orina_cli.build_parser().parse_args(
            ["patrol", "--restore-record", "restore-record.json"])
        self.assertEqual(args.restore_record, "restore-record.json")


class RestoreDeadlineTest(unittest.TestCase):
    def _record(self, category, days_ago, result="pass"):
        tested = datetime.date.today() - datetime.timedelta(
            days=days_ago)
        row = {"tested_on": tested.isoformat(),
               "category": category,
               "generation_age_hours": 5,
               "last_success_age_hours": 1, "result": result,
               "duration_seconds": 60, "checked_count": 3,
               "mismatch_count": 0, "failure_stage": "none",
               "next_action": "none"}
        if result != "pass":
            row.update({"failure_stage": "restore",
                        "next_action": "schedule_test"})
        return row

    def _write(self, tmp, records):
        path = os.path.join(tmp, "restore-record.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"schema_version": 1, "records": records}, f)
        return path

    def test_due_soon_within_7_days_including_today(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 最終合格+92日が期限。今日・7日後は到来、8日後はまだ
            path = self._write(tmp, [
                self._record("work_data", 92),
                self._record("ledger_config", 85),
                self._record("account_recovery", 84),
                self._record("revocation_inventory", 0),
            ])
            before = pathlib.Path(path).read_bytes()
            findings = orina_patrol.check_restore_deadline(path)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-RESTORE-DUE-SOON"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            today = datetime.date.today().isoformat()
            self.assertIn(f"work_data (期限 {today})",
                          findings[0].summary)
            self.assertIn("ledger_config", findings[0].summary)
            self.assertNotIn("account_recovery",
                             findings[0].summary)
            self.assertIn("承認後", findings[0].proposal)
            self.assertEqual(pathlib.Path(path).read_bytes(), before)

    def test_overdue_and_never_passed_fail_does_not_extend(self):
        with tempfile.TemporaryDirectory() as tmp:
            placeholder = {"tested_on": None,
                           "category": "revocation_inventory",
                           "generation_age_hours": None,
                           "last_success_age_hours": None,
                           "result": "unverified",
                           "duration_seconds": None,
                           "checked_count": 0, "mismatch_count": 0,
                           "failure_stage": "precheck",
                           "next_action": "schedule_test"}
            path = self._write(tmp, [
                # 93日前の合格は期限切れ。直近の不合格では延びない
                self._record("work_data", 93),
                self._record("work_data", 0, result="fail"),
                # 古い合格は直近の合格で置き換わる
                self._record("ledger_config", 200),
                self._record("ledger_config", 0),
                self._record("account_recovery", 0,
                             result="unverified"),
                placeholder,
            ])
            findings = orina_patrol.check_restore_deadline(path)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-RESTORE-OVERDUE"])
            self.assertEqual(findings[0].count, 3)
            self.assertIn("期限切れ: work_data",
                          findings[0].summary)
            self.assertIn("合格記録なし: account_recovery, "
                          "revocation_inventory",
                          findings[0].summary)
            self.assertNotIn("ledger_config", findings[0].summary)

    def test_all_in_deadline_quiet_and_as_of_validated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, [
                self._record(category, 10)
                for category in ("account_recovery", "work_data",
                                 "ledger_config",
                                 "revocation_inventory")])
            self.assertEqual(
                orina_patrol.check_restore_deadline(path), [])
            with self.assertRaises(ValueError):
                orina_patrol.check_restore_deadline(
                    path, as_of="2026-12-11")

    def test_unreadable_unknown_without_leak_and_patrol_dedupes(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "nope.json")
            findings = orina_patrol.check_restore_deadline(missing)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-RESTORE-UNKNOWN"])
            self.assertNotIn(tmp, findings[0].summary
                             + findings[0].proposal)
            self.assertFalse(os.path.exists(missing))

            path = os.path.join(tmp, "restore-record.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write('{"schema_version": 1, "records": '
                        '[{"value": "dummy-secret-value"}]}')
            before = pathlib.Path(path).read_bytes()
            findings = orina_patrol.check_restore_deadline(path)
            self.assertEqual(findings[0].rule_id,
                             "R-ORINA-RESTORE-UNKNOWN")
            self.assertNotIn("dummy-secret-value",
                             findings[0].summary
                             + findings[0].proposal)
            self.assertEqual(pathlib.Path(path).read_bytes(), before)

            # 巡回では読めない記録の確認不能を鮮度と期限で
            # 二重に出さない
            quiet = mock.Mock(return_value=[])
            with mock.patch.multiple(
                    orina_patrol, check_listening=quiet,
                    check_local_sshd=quiet,
                    check_apt_updates=quiet, check_ledger=quiet,
                    check_baseline=quiet):
                result = orina_patrol.patrol(
                    ledger_path=os.path.join(tmp, "ledger.jsonl"),
                    baseline_path=os.path.join(tmp, "base.json"),
                    check_secrets=False,
                    restore_record_path=missing, record=False)
            self.assertEqual(
                [f.rule_id for f in result["findings"]],
                ["R-ORINA-BACKUP-UNKNOWN"])


class RevocationInventoryAgeTest(unittest.TestCase):
    def _entry(self, entry_id, kind, days_ago, status="active"):
        reviewed = None
        if days_ago is not None:
            reviewed = (datetime.date.today()
                        - datetime.timedelta(days=days_ago)
                        ).isoformat()
        return {"entry_id": entry_id, "kind": kind,
                "purpose": "mail", "scope": "single_service",
                "revoke_step": "revoke_token", "priority": 1,
                "status": status, "last_reviewed": reviewed,
                "depends_on": []}

    def _write(self, tmp, entries):
        path = os.path.join(tmp, "revocation.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"schema_version": 1, "entries": entries}, f)
        return path

    def test_stale_over_90_days_revoked_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, [
                self._entry("old-token", "api_token", 91),
                self._entry("old-key", "ssh_key", 200,
                            status="unknown"),
                # ちょうど90日と新しい確認は古いと言わない
                self._entry("edge", "password", 90),
                self._entry("fresh", "session", 1),
                # 失効済みは確認が古くても問わない
                self._entry("gone", "mfa", 500, status="revoked"),
            ])
            before = pathlib.Path(path).read_bytes()
            findings = orina_patrol.check_revocation_inventory(path)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-REVOCATION-STALE"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertIn("api_token 1件", findings[0].summary)
            self.assertIn("ssh_key 1件", findings[0].summary)
            # entry_id は所見へ残さない
            self.assertNotIn("old-token", findings[0].summary
                             + findings[0].proposal)
            self.assertIn("承認後", findings[0].proposal)
            self.assertEqual(pathlib.Path(path).read_bytes(), before)

    def test_unreviewed_future_empty_and_all_revoked(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, [
                self._entry("never", "api_token", None),
                self._entry("future", "ssh_key", -1),
                self._entry("fresh", "session", 0),
            ])
            findings = orina_patrol.check_revocation_inventory(path)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-REVOCATION-UNKNOWN"])
            self.assertEqual(findings[0].count, 2)

            path = self._write(tmp, [])
            findings = orina_patrol.check_revocation_inventory(path)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-REVOCATION-UNKNOWN"])

            path = self._write(tmp, [
                self._entry("gone", "mfa", None, status="revoked")])
            self.assertEqual(
                orina_patrol.check_revocation_inventory(path), [])

    def test_unreadable_and_secret_like_do_not_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "nope.json")
            findings = orina_patrol.check_revocation_inventory(
                missing)
            self.assertEqual(findings[0].rule_id,
                             "R-ORINA-REVOCATION-UNKNOWN")
            self.assertNotIn(tmp, findings[0].summary
                             + findings[0].proposal)
            self.assertFalse(os.path.exists(missing))

            path = os.path.join(tmp, "revocation.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write('{"schema_version": 1, "entries": '
                        '[{"value": "dummy-secret-value"}]}')
            before = pathlib.Path(path).read_bytes()
            findings = orina_patrol.check_revocation_inventory(path)
            self.assertEqual(findings[0].rule_id,
                             "R-ORINA-REVOCATION-UNKNOWN")
            self.assertNotIn("dummy-secret-value",
                             findings[0].summary
                             + findings[0].proposal)
            self.assertEqual(pathlib.Path(path).read_bytes(), before)

    def test_cli_patrol_accepts_revocation_inventory(self):
        args = orina_cli.build_parser().parse_args(
            ["patrol", "--revocation-inventory", "revocation.json"])
        self.assertEqual(args.revocation_inventory,
                         "revocation.json")


class PatrolHistorySummaryTest(unittest.TestCase):
    def _row(self, ts, rule, subject, source="orina:patrol"):
        return {"ts": ts, "source": source,
                "action": "orina_patrol_finding", "rule_id": rule,
                "detail": {"count": 1, "subject": subject}}

    def test_latest_previous_diff_and_candidate_classes(self):
        rows = [
            # 前々回・前回・最新回の3巡回 (各1時間空き)
            self._row("2026-12-11T01:00:00+09:00",
                      "R-ORINA-SECRET-PERMS", "secret:aws-dir"),
            self._row("2026-12-11T02:00:00+09:00",
                      "R-ORINA-SECRET-PERMS", "secret:aws-dir"),
            self._row("2026-12-11T02:00:01+09:00",
                      "R-ORINA-SECRET-PERMS", "secret:aws-dir"),
            self._row("2026-12-11T02:00:02+09:00",
                      "R-ORINA-UPDATE-UNKNOWN", "local:apt"),
            self._row("2026-12-11T02:00:03+09:00",
                      "R-ORINA-PUBLIC-PORT", "local:port"),
            self._row("2026-12-11T03:00:00+09:00",
                      "R-ORINA-SECRET-PERMS", "secret:aws-dir"),
            self._row("2026-12-11T03:00:01+09:00",
                      "R-ORINA-SECRET-PERMS", "secret:aws-dir"),
            self._row("2026-12-11T03:00:02+09:00",
                      "R-ORINA-UPDATE-UNKNOWN", "local:apt"),
            self._row("2026-12-11T03:00:03+09:00",
                      "R-ORINA-HOST-OFFLINE", "host:fmv"),
            # 巡回でない行・未知ルール・生の対象値は数えない/写さない
            self._row("2026-12-11T03:00:04+09:00",
                      "R-ORINA-SECRET-PERMS", "secret:aws-dir",
                      source="guardian:ssh"),
            self._row("2026-12-11T03:00:05+09:00",
                      "R-UNKNOWN-RULE", "secret:aws-dir"),
            self._row("2026-12-11T03:00:06+09:00",
                      "R-ORINA-PUBLIC-PORT", "192.0.2.1 user@example"),
        ]
        out = orina_patrol.summarize_patrol_history(rows)
        self.assertEqual(out["runs"], 3)
        self.assertEqual(out["patrol_rows"], 10)
        self.assertEqual(out["latest"]["findings"], 5)
        self.assertEqual(out["latest"]["unique_keys"], 4)
        self.assertEqual(out["latest"]["duplicate_excess"], 1)
        self.assertEqual(out["latest"]["by_verdict"],
                         {"allow": 1, "boundary": 4, "deny": 0})
        self.assertEqual(out["previous"]["findings"], 4)
        self.assertEqual(out["diff"]["findings_delta"], 1)
        self.assertEqual(out["diff"]["new"], [
            "R-ORINA-HOST-OFFLINE|host:fmv",
            "R-ORINA-PUBLIC-PORT|unknown-subject"])
        self.assertEqual(out["diff"]["resolved"],
                         ["R-ORINA-PUBLIC-PORT|local:port"])
        self.assertEqual(out["diff"]["persistent"], [
            "R-ORINA-SECRET-PERMS|secret:aws-dir",
            "R-ORINA-UPDATE-UNKNOWN|local:apt"])
        self.assertEqual(
            out["diff"]["streaks"]["R-ORINA-SECRET-PERMS|secret:aws-dir"],
            3)
        cand = out["false_positive_candidates"]
        self.assertEqual(cand["by_class"], {
            "duplicate-overcount": 1,
            "measurement-unknown": 1,
            "persistent-unchanged": 2,
            "expected-allow": 1})
        self.assertEqual(cand["duplicate_excess"], 1)
        self.assertIsNone(cand["confirmed_false_positives"])
        self.assertNotIn("192.0.2.1", json.dumps(out))
        self.assertNotIn("user@example", json.dumps(out))

    def test_empty_and_single_run_and_bad_gap(self):
        out = orina_patrol.summarize_patrol_history([])
        self.assertEqual(out["runs"], 0)
        self.assertIsNone(out["latest"])
        self.assertIsNone(out["diff"])
        single = orina_patrol.summarize_patrol_history([
            self._row("2026-12-11T01:00:00+09:00",
                      "R-ORINA-OK", "patrol")])
        self.assertEqual(single["runs"], 1)
        self.assertIsNone(single["previous"])
        self.assertEqual(single["diff"]["new"], [])
        self.assertIsNone(single["diff"]["findings_delta"])
        self.assertEqual(
            single["false_positive_candidates"]["by_class"]
            ["expected-allow"], 1)
        for bad in (0, -1, True, 1.5, "300", None):
            with self.assertRaises(ValueError):
                orina_patrol.summarize_patrol_history(
                    [], run_gap_seconds=bad)

    def test_apt_unknown_causes_and_streaks_by_cause(self):
        # 3原因は生成側の cause と、cause の無い旧行の要約文型の
        # どちらからでも同じ分類へ寄る。文型に合わない行と
        # Windows側の同ルールは apt の原因へ混ぜない
        generated = {
            "command-failed": orina_patrol.check_apt_updates(
                run=lambda cmd: (100, ""), exists=lambda path: False),
            "lists-missing": orina_patrol.check_apt_updates(
                run=lambda cmd: (0, "Listing...\n"),
                exists=lambda path: False, lists_mtime=None,
                now=1_000_000),
            "lists-stale": orina_patrol.check_apt_updates(
                run=lambda cmd: (0, "Listing...\n"),
                exists=lambda path: False, lists_mtime=1_000_000,
                now=1_000_000 + 30 * 86400),
        }
        for cause, findings in generated.items():
            self.assertEqual([f.cause for f in findings], [cause])
            # 取得失敗は command-failed だけ。一覧側は apt 成功済み
            self.assertEqual(
                orina_patrol._is_acquisition_failure(findings[0]),
                cause == "command-failed", cause)
        def row(hour, cause=None, reason=None, subject="local:apt"):
            detail = {"count": 1, "subject": subject}
            if cause:
                detail["cause"] = cause
            return {"ts": f"2026-12-11T{hour:02d}:00:00+09:00",
                    "source": "orina:patrol",
                    "action": "orina_patrol_finding",
                    "rule_id": "R-ORINA-UPDATE-UNKNOWN",
                    "decision_reason": reason or "",
                    "detail": detail}
        rows = [
            # 旧行2回 (要約文型) → detail 付き1回で同じ原因が続く
            row(1, reason=generated["lists-missing"][0].summary),
            row(2, reason=generated["lists-missing"][0].summary),
            row(3, cause="lists-missing"),
            # 原因が変わると原因別の連続は切れ、全体の連続は続く
            row(4, cause="command-failed"),
            row(5, reason=generated["lists-stale"][0].summary),
            row(6, cause="lists-stale"),
            row(7, reason="自由文の理由"),
            row(8, cause="lists-stale", subject="windows:update"),
        ]
        out = orina_patrol.summarize_patrol_history(rows)
        apt = out["apt_update_unknown"]
        self.assertEqual(apt["rows"], 7)
        self.assertEqual(apt["runs_with_finding"], 7)
        self.assertEqual(apt["by_cause"], {
            "command-failed": 1, "lists-missing": 3,
            "lists-stale": 2, "unclassified": 1})
        self.assertEqual(apt["by_classification_source"], {
            "detail": 3, "legacy-summary": 3, "none": 1})
        self.assertEqual(apt["acquisition_failure_rows"], 1)
        self.assertEqual(apt["lists_rows"], 5)
        self.assertEqual(apt["unclassified_rows"], 1)
        # 最新回は Windows側だけなので apt の連続は0へ切れる
        self.assertEqual(apt["latest_causes"], [])
        self.assertEqual(apt["current_streak_runs"], 0)
        self.assertEqual(apt["current_streak_by_cause"], {})
        # 最新回が lists-stale の時点では全体7回・原因別2回
        apt6 = orina_patrol.summarize_patrol_history(
            rows[:6])["apt_update_unknown"]
        self.assertEqual(apt6["current_streak_runs"], 6)
        self.assertEqual(apt6["current_streak_by_cause"],
                         {"lists-stale": 2})
        empty = orina_patrol.summarize_patrol_history(
            [])["apt_update_unknown"]
        self.assertEqual(empty["rows"], 0)
        self.assertEqual(empty["current_streak_runs"], 0)
        self.assertNotIn("自由文", json.dumps(out, ensure_ascii=False))

    def test_patrol_records_apt_cause_and_timing_excludes_lists(self):
        quiet = mock.Mock(return_value=[])
        missing = mock.Mock(return_value=[orina_patrol.Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN", subject="local:apt",
            summary="一覧が無い", cause="lists-missing")])
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(
                orina_patrol, check_listening=quiet,
                check_local_sshd=quiet, check_apt_updates=missing,
                check_ledger=quiet, check_baseline=quiet):
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            result = orina_patrol.patrol(
                ledger_path=ledger_path,
                baseline_path=os.path.join(tmp, "base.json"),
                check_secrets=False)
            rows = [json.loads(line) for line in
                    pathlib.Path(ledger_path).read_text(
                        encoding="utf-8").splitlines()]
        # 一覧なしは確認不能でも取得失敗0件、原因だけが残る
        self.assertEqual(result["timing"]["acquisition_failures"], 0)
        self.assertEqual(result["timing"]["failures_by_step"], {})
        self.assertEqual(result["timing"]["unknown_by_cause"],
                         {"lists-missing": 1})
        self.assertEqual(rows[0]["detail"], {
            "count": 1, "subject": "local:apt",
            "cause": "lists-missing"})


class PatrolTimingTest(unittest.TestCase):
    def test_step_durations_and_failure_breakdown(self):
        quiet = mock.Mock(return_value=[])
        unknown = mock.Mock(return_value=[orina_patrol.Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN", subject="local:apt",
            summary="確認できない")])
        boom = mock.Mock(side_effect=RuntimeError("secret-path-xyz"))
        ticks = iter([0.0, 0.0, 0.010, 0.010, 0.012, 0.012, 0.042,
                      0.042, 0.043, 0.043, 0.044, 0.044, 0.044,
                      0.045])
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(
                orina_patrol, check_listening=boom,
                check_local_sshd=quiet, check_apt_updates=unknown,
                check_ledger=quiet, check_baseline=quiet):
            result = orina_patrol.patrol(
                ledger_path=os.path.join(tmp, "ledger.jsonl"),
                baseline_path=os.path.join(tmp, "base.json"),
                check_secrets=False, record=False,
                clock=lambda: next(ticks))
        timing = result["timing"]
        self.assertEqual(
            [(r["step"], r["duration_ms"]) for r in timing["steps"]],
            [("listening", 10.0), ("local-sshd", 2.0),
             ("apt-updates", 30.0), ("ledger", 1.0),
             ("baseline", 1.0)])
        self.assertEqual(timing["checks_ms"], 44.0)
        self.assertEqual(timing["record_ms"], 1.0)
        self.assertEqual(timing["total_ms"], 45.0)
        self.assertEqual(timing["slowest_step"], "apt-updates")
        # 例外で落ちたステップも確認不能も取得失敗として数え、
        # 後続ステップは止まらない
        self.assertEqual(timing["acquisition_failures"], 2)
        self.assertEqual(timing["failures_by_step"],
                         {"listening": 1, "apt-updates": 1})
        self.assertEqual(timing["steps"][0]["error"], "RuntimeError")
        self.assertEqual(
            [f.rule_id for f in result["findings"]],
            ["R-ORINA-CHECK-FAILED", "R-ORINA-UPDATE-UNKNOWN"])
        self.assertEqual(result["boundary"], 2)
        # 例外本文 (パス等を含みうる) は所見にも計測にも残さない
        blob = json.dumps(timing) + "".join(
            f.summary + f.proposal for f in result["findings"])
        self.assertNotIn("secret-path-xyz", blob)

    def test_listening_failure_is_not_silent_and_offline_not_failure(
            self):
        findings = orina_patrol.check_listening(
            run=lambda cmd, timeout=30: (1, ""))
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-LISTENING-UNKNOWN"])
        self.assertEqual(orina_patrol.check_listening(
            run=lambda cmd, timeout=30: (
                0, "LISTEN 0 4096 127.0.0.1:8642 0.0.0.0:*\n")), [])
        for rule, expected in (
                ("R-ORINA-LISTENING-UNKNOWN", True),
                ("R-ORINA-HOST-UNREACHABLE", True),
                ("R-ORINA-CHECK-FAILED", True),
                ("R-ORINA-HOST-OFFLINE", False),
                ("R-ORINA-PUBLIC-PORT", False),
                ("R-ORINA-OK", False)):
            finding = orina_patrol.Finding(
                rule_id=rule, subject="x", summary="y")
            self.assertEqual(
                orina_patrol._is_acquisition_failure(finding),
                expected, rule)

    def test_windows_substep_timing_reachable_and_unreachable(self):
        # 到達時は sshd / update の2回分、到達不能時は sshd の
        # 1回分だけが残り、接続先や出力は計測へ入らない
        replies = iter([(0, "PasswordAuthentication no\n"),
                        (0, "PENDING=0\nREBOOT=0\n")])
        ticks = iter([0.0, 0.250, 0.250, 1.750])
        rows = []
        findings = orina_patrol.check_windows_host(
            orina_patrol.WindowsHost("lenovo", "host-secret"),
            run=lambda cmd, timeout=30: next(replies),
            clock=lambda: next(ticks), timing=rows)
        self.assertEqual(findings, [])
        self.assertEqual(rows, [
            {"part": "sshd", "duration_ms": 250.0, "outcome": "ok"},
            {"part": "update", "duration_ms": 1500.0,
             "outcome": "ok"}])
        self.assertNotIn("host-secret", json.dumps(rows))

        for offline, outcome in ((False, "unreachable"),
                                 (True, "offline")):
            ticks = iter([0.0, 20.0])
            rows = []
            findings = orina_patrol.check_windows_host(
                orina_patrol.WindowsHost(
                    "fmv", "host-secret", expected_offline=offline),
                run=lambda cmd, timeout=30: (255, ""),
                clock=lambda: next(ticks), timing=rows)
            self.assertEqual(len(findings), 1)
            self.assertEqual(rows, [{
                "part": "sshd", "duration_ms": 20000.0,
                "outcome": outcome}])

        # 更新側だけ確認不能なら outcome で分かれる
        replies = iter([(0, "PasswordAuthentication no\n"),
                        (255, "")])
        ticks = iter([0.0, 0.1, 0.1, 0.3])
        rows = []
        findings = orina_patrol.check_windows_host(
            orina_patrol.WindowsHost("lenovo", "host-secret"),
            run=lambda cmd, timeout=30: next(replies),
            clock=lambda: next(ticks), timing=rows)
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-UPDATE-UNKNOWN"])
        self.assertEqual(rows[1]["outcome"], "unknown")

    def test_patrol_timing_carries_windows_substeps(self):
        quiet = mock.Mock(return_value=[])
        ticks = iter([0.0] * 30)
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.multiple(
                    orina_patrol, check_listening=quiet,
                    check_local_sshd=quiet, check_apt_updates=quiet,
                    check_ledger=quiet, check_baseline=quiet,
                    check_windows_host=mock.Mock(
                        side_effect=lambda host, clock, timing: (
                            timing.append({
                                "part": "sshd", "duration_ms": 1.0,
                                "outcome": "unreachable"}),
                            [orina_patrol.Finding(
                                rule_id="R-ORINA-HOST-UNREACHABLE",
                                subject="windows:fmv:reachability",
                                summary="到達できない")])[1])):
            result = orina_patrol.patrol(
                ledger_path=os.path.join(tmp, "ledger.jsonl"),
                baseline_path=os.path.join(tmp, "base.json"),
                check_secrets=False, record=False,
                windows_hosts=[{"label": "fmv", "ssh": "host-x"}],
                clock=lambda: next(ticks))
        steps = {r["step"]: r for r in result["timing"]["steps"]}
        self.assertEqual(steps["windows:fmv"]["substeps"], [{
            "part": "sshd", "duration_ms": 1.0,
            "outcome": "unreachable"}])
        self.assertEqual(steps["listening"]["substeps"], [])
        self.assertEqual(
            result["timing"]["failures_by_step"],
            {"windows:fmv": 1})



class LedgerVerifyScalingTest(unittest.TestCase):
    def test_scaling_measurement_with_fake_clock(self):
        # 合成台帳が検証を通ることと、中央値・最小・最大・
        # 1行あたり・直線の傾きが測った値から出ることを確かめる
        durations_ms = [1, 2, 3, 10, 20, 30, 20, 40, 60]
        ticks = []
        now = 0.0
        for duration in durations_ms:
            ticks.append(now)
            now += duration / 1000
            ticks.append(now)
        tick_iter = iter(ticks)
        result = orina_patrol.measure_ledger_verify_scaling(
            sizes=(0, 10, 20), repeats=3,
            clock=lambda: next(tick_iter))
        self.assertTrue(result["synthetic"])
        rows = result["rows"]
        self.assertEqual([r["rows"] for r in rows], [0, 10, 20])
        self.assertEqual(rows[0]["bytes"], 0)
        self.assertLess(rows[1]["bytes"], rows[2]["bytes"])
        self.assertEqual(
            [(r["median_ms"], r["min_ms"], r["max_ms"]) for r in rows],
            [(2.0, 1.0, 3.0), (20.0, 10.0, 30.0), (40.0, 20.0, 60.0)])
        self.assertIsNone(rows[0]["median_us_per_row"])
        self.assertEqual(rows[1]["median_us_per_row"], 2000.0)
        self.assertEqual(result["slope_ms_per_row"], 2.0)
        self.assertEqual(result["intercept_ms"], 0.0)

    def test_scaling_measurement_rejects_bad_conditions(self):
        for sizes, repeats in (((), 1), ((-1,), 1), ((1.5,), 1),
                               ((True,), 1), ((10,), 0), ((10,), -1),
                               ((10,), True)):
            with self.assertRaises(ValueError):
                orina_patrol.measure_ledger_verify_scaling(
                    sizes=sizes, repeats=repeats)
        # 実時計でも小さい合成台帳は検証を通って測れる
        result = orina_patrol.measure_ledger_verify_scaling(
            sizes=(5,), repeats=2)
        self.assertEqual(result["rows"][0]["rows"], 5)
        self.assertGreater(result["rows"][0]["bytes"], 0)
        self.assertIsNone(result["slope_ms_per_row"])


class LedgerAppendScalingTest(unittest.TestCase):
    def test_append_scaling_measurement_with_fake_clock(self):
        # 合成台帳へ所見を追記でき、中央値・最小・最大・
        # 1件あたり・1行あたり・直線の傾きが測った値から出る
        durations_ms = [2, 4, 6, 20, 40, 60, 40, 80, 120]
        ticks = []
        now = 0.0
        for duration in durations_ms:
            ticks.append(now)
            now += duration / 1000
            ticks.append(now)
        tick_iter = iter(ticks)
        result = orina_patrol.measure_ledger_append_scaling(
            sizes=(0, 10, 20), repeats=3, findings=2,
            clock=lambda: next(tick_iter))
        self.assertTrue(result["synthetic"])
        rows = result["rows"]
        self.assertEqual([r["rows"] for r in rows], [0, 10, 20])
        self.assertEqual(rows[0]["bytes"], 0)
        self.assertLess(rows[1]["bytes"], rows[2]["bytes"])
        self.assertEqual(
            [(r["median_ms"], r["min_ms"], r["max_ms"]) for r in rows],
            [(4.0, 2.0, 6.0), (40.0, 20.0, 60.0),
             (80.0, 40.0, 120.0)])
        self.assertEqual(
            [r["median_ms_per_finding"] for r in rows],
            [2.0, 20.0, 40.0])
        self.assertIsNone(rows[0]["median_us_per_row"])
        self.assertEqual(rows[1]["median_us_per_row"], 2000.0)
        self.assertEqual(result["slope_ms_per_row"], 2.0)
        self.assertEqual(result["intercept_ms"], 0.0)

    def test_append_scaling_measurement_rejects_bad_conditions(self):
        for sizes, repeats, findings in (
                ((), 1, 1), ((-1,), 1, 1), ((1.5,), 1, 1),
                ((True,), 1, 1), ((10,), 0, 1), ((10,), True, 1),
                ((10,), 1, 0), ((10,), 1, -1), ((10,), 1, True)):
            with self.assertRaises(ValueError):
                orina_patrol.measure_ledger_append_scaling(
                    sizes=sizes, repeats=repeats, findings=findings)
        # 実時計でも小さい合成台帳へ追記して測れる
        result = orina_patrol.measure_ledger_append_scaling(
            sizes=(5,), repeats=2, findings=3)
        self.assertEqual(result["rows"][0]["rows"], 5)
        self.assertGreater(result["rows"][0]["bytes"], 0)
        self.assertGreater(result["rows"][0]["median_ms"], 0)
        self.assertIsNone(result["slope_ms_per_row"])


class PatrolRunsSummaryTest(unittest.TestCase):
    def _payload(self, keys, total_ms, step_ms, failures=0):
        findings = [
            orina_patrol.Finding(rule_id=rule, subject=subject,
                                 summary="合成")
            for rule, subject in keys]
        return {
            "findings": findings,
            "allow": sum(1 for f in findings if f.verdict == "allow"),
            "boundary": sum(1 for f in findings
                            if f.verdict == "boundary"),
            "deny": sum(1 for f in findings if f.verdict == "deny"),
            "timing": {
                "steps": [{"step": "apt-updates",
                           "duration_ms": step_ms,
                           "findings": len(findings),
                           "acquisition_failures": failures,
                           "unknown_by_cause": {},
                           "error": "", "substeps": []}],
                "checks_ms": total_ms, "record_ms": 0.0,
                "total_ms": total_ms,
                "acquisition_failures": failures,
                "failures_by_step": {},
                "unknown_by_cause": ({"lists-missing": 1}
                                     if failures else {}),
                "slowest_step": "apt-updates",
            },
        }

    def test_stability_transitions_and_timing_stats(self):
        a = ("R-ORINA-SSH-PASSWORD", "local-sshd")
        b = ("R-ORINA-UPDATE-UNKNOWN", "apt")
        c = ("R-ORINA-UPDATES-PENDING", "apt")
        # b は出る→消える→出る (flapping)、c は最後に新規、
        # a は全回継続。2回目は a の重複超過1件
        payloads = [
            self._payload([a, b], 10.0, 6.0, failures=1),
            self._payload([a, a], 20.0, 12.0),
            self._payload([a, b, c], 30.0, 18.0, failures=1),
        ]
        result = orina_patrol.summarize_patrol_runs(payloads)
        self.assertEqual(result["runs"], 3)
        self.assertEqual(result["findings"]["per_run"], [2, 2, 3])
        self.assertEqual(
            result["findings"]["duplicate_excess_per_run"], [0, 1, 0])
        self.assertEqual(result["findings"]["unique_keys_ever"], 3)
        self.assertEqual(result["findings"]["keys_in_every_run"],
                         ["R-ORINA-SSH-PASSWORD|local-sshd"])
        transitions = result["transitions"]
        self.assertEqual(transitions["count"], 2)
        self.assertEqual(transitions["identical"], 0)
        self.assertEqual(transitions["new_total"], 2)
        self.assertEqual(transitions["resolved_total"], 1)
        self.assertEqual(
            transitions["persistent_per_transition"], [1, 1])
        self.assertEqual(transitions["flapping_keys"],
                         ["R-ORINA-UPDATE-UNKNOWN|apt"])
        total = result["timing"]["total"]
        self.assertEqual(
            (total["median_ms"], total["min_ms"], total["max_ms"],
             total["max_min_ratio"]), (20.0, 10.0, 30.0, 3.0))
        self.assertAlmostEqual(total["cv"], 0.408, places=3)
        step = result["timing"]["steps"]["apt-updates"]
        self.assertEqual(step["median_ms"], 12.0)
        self.assertEqual(result["timing"]["slowest_counts"],
                         {"apt-updates": 3})
        self.assertEqual(result["acquisition_failures"]["per_run"],
                         [1, 0, 1])
        self.assertEqual(
            result["acquisition_failures"]["unknown_by_cause_total"],
            {"lists-missing": 2})

    def test_empty_and_unsafe_subject_is_sanitized(self):
        self.assertEqual(orina_patrol.summarize_patrol_runs([]),
                         {"runs": 0, "findings": None,
                          "transitions": None, "timing": None,
                          "acquisition_failures": None})
        payload = self._payload(
            [("R-ORINA-SSH-PASSWORD", "/home/someone/secret")],
            5.0, 5.0)
        result = orina_patrol.summarize_patrol_runs([payload, payload])
        self.assertEqual(result["findings"]["keys_in_every_run"],
                         ["R-ORINA-SSH-PASSWORD|unknown-subject"])
        self.assertEqual(result["transitions"]["identical"], 1)
        self.assertNotIn("someone", json.dumps(result))
        # 記録なし巡回の record_ms のような分解能以下の平均では
        # 変動係数を出さない
        self.assertIsNone(
            orina_patrol._duration_stats([0.0, 0.001])["cv"])


class DuplicateExcessMeasureTest(unittest.TestCase):
    def _row(self, ts, rule, subject):
        return {"ts": ts, "source": "orina:patrol",
                "action": "orina_patrol_finding", "rule_id": rule,
                "detail": {"count": 1, "subject": subject}}

    def test_inflation_and_pending_repeats_are_separate(self):
        rows = []
        for hour in ("01", "02", "03"):
            # SECRET-PERMS は理由違いで毎回2行、他は各1行
            rows += [
                self._row(f"2026-12-11T{hour}:00:00+09:00",
                          "R-ORINA-SECRET-PERMS", "secret:aws-dir"),
                self._row(f"2026-12-11T{hour}:00:01+09:00",
                          "R-ORINA-SECRET-PERMS", "secret:aws-dir"),
                self._row(f"2026-12-11T{hour}:00:02+09:00",
                          "R-ORINA-UPDATE-UNKNOWN", "local:apt"),
            ]
        pending_items = [
            {"action": "orina_patrol_finding",
             "rule_id": "R-ORINA-SECRET-PERMS",
             "subject": "secret:aws-dir", "repeats": 6},
            {"action": "orina_patrol_finding",
             "rule_id": "R-ORINA-UPDATE-UNKNOWN",
             "subject": "local:apt", "repeats": 3},
            # 巡回以外 (SSH集計) はキー集約の対象外で1件ずつ残る
            {"action": "guardian_ssh_source",
             "rule_id": "R-GUARDIAN-KNOWN",
             "subject": "known", "repeats": 1},
        ]
        out = orina_patrol.measure_duplicate_excess(
            rows, pending_items)
        self.assertEqual(out["runs"], 3)
        self.assertEqual(out["findings_per_run"], [3, 3, 3])
        self.assertEqual(out["unique_keys_per_run"], [2, 2, 2])
        self.assertEqual(out["duplicate_excess_per_run"], [1, 1, 1])
        self.assertEqual(
            (out["findings_total"], out["unique_key_slots"],
             out["duplicate_excess_total"]), (9, 6, 3))
        self.assertEqual(out["inflation_ratio"], 1.5)
        self.assertEqual(out["excess_share"], 0.333)
        self.assertEqual(out["by_verdict_before"]["boundary"], 9)
        self.assertEqual(
            out["by_verdict_after_key_aggregation"]["boundary"], 6)
        dup = out["duplicated_keys"][
            "R-ORINA-SECRET-PERMS|secret:aws-dir"]
        self.assertEqual(
            (dup["findings"], dup["runs_present"], dup["excess"],
             dup["max_per_run"]), (6, 3, 3, 2))
        # pending 件数は通知側で既にキー集約済みのため変わらず、
        # 膨らむのは repeats (巡回3回に対して6) だけ
        self.assertEqual(out["pending"]["pending"], 3)
        self.assertEqual(
            out["pending"]["pending_after_key_aggregation"], 3)
        self.assertEqual(out["pending"]["repeats_total"], 10)
        self.assertEqual(
            out["pending"]["duplicated_keys"][
                "R-ORINA-SECRET-PERMS|secret:aws-dir"],
            {"repeats": 6, "runs_present": 3, "excess_repeats": 3})

    def test_empty_unsafe_and_bad_gap(self):
        out = orina_patrol.measure_duplicate_excess([])
        self.assertEqual(out["runs"], 0)
        self.assertIsNone(out["inflation_ratio"])
        self.assertIsNone(out["excess_share"])
        self.assertIsNone(out["pending"])
        rows = [
            self._row("2026-12-11T01:00:00+09:00",
                      "R-ORINA-PUBLIC-PORT", "192.0.2.1 user@example"),
            self._row("2026-12-11T01:00:01+09:00",
                      "R-ORINA-PUBLIC-PORT", "192.0.2.1 user@example"),
        ]
        out = orina_patrol.measure_duplicate_excess(rows, [])
        self.assertEqual(list(out["duplicated_keys"]),
                         ["R-ORINA-PUBLIC-PORT|unknown-subject"])
        self.assertNotIn("192.0.2.1", json.dumps(out))
        self.assertEqual(out["pending"]["pending"], 0)
        for bad in (0, -1, True, 1.5, "300", None):
            with self.assertRaises(ValueError):
                orina_patrol.measure_duplicate_excess(
                    [], run_gap_seconds=bad)


class AptUpdatesStepMeasureTest(unittest.TestCase):
    def test_duration_cause_stability_and_errors(self):
        # 偽時計: 1回ごとに 10, 20, 30, 40ms かかる形にする
        ticks = iter([0.0, 0.010, 0.010, 0.030,
                      0.030, 0.060, 0.060, 0.100])
        calls = []

        def check():
            calls.append(1)
            if len(calls) == 3:
                raise RuntimeError("生の詳細は残さない")
            cause = ("lists-missing" if len(calls) < 3
                     else "lists-stale")
            return [orina_patrol.Finding(
                rule_id="R-ORINA-UPDATE-UNKNOWN", subject="local:apt",
                summary="要約文は集計へ持ち込まない", cause=cause)]

        out = orina_patrol.measure_apt_updates_step(
            4, check=check, clock=lambda: next(ticks))
        self.assertEqual(out["runs"], 4)
        self.assertEqual(out["duration"]["median_ms"], 25.0)
        self.assertEqual(
            (out["duration"]["min_ms"], out["duration"]["max_ms"]),
            (10.0, 40.0))
        # check 差し替え時はコマンド内訳を測っていない
        self.assertIsNone(out["apt_command"])
        self.assertIsNone(out["apt_command_share"])
        self.assertIsNone(out["overhead"])
        self.assertEqual(out["findings_per_run"], [1, 1, 0, 1])
        self.assertEqual(out["cause_counts"],
                         {"lists-missing": 2, "lists-stale": 1})
        self.assertEqual(out["errors"], {"RuntimeError": 1})
        self.assertEqual(out["transitions"]["identical"], 1)
        self.assertEqual(
            (out["transitions"]["new_total"],
             out["transitions"]["resolved_total"]), (1, 1))
        self.assertEqual(out["keys_in_every_run"], [])
        self.assertNotIn("要約文", json.dumps(out, ensure_ascii=False))
        self.assertNotIn("生の詳細", json.dumps(out, ensure_ascii=False))

    def test_unsafe_subject_and_bad_repeats(self):
        finding = orina_patrol.Finding(
            rule_id="R-ORINA-UPDATES-PENDING",
            subject="192.0.2.1 user@example", summary="x", count=3)
        out = orina_patrol.measure_apt_updates_step(
            2, check=lambda: [finding])
        self.assertEqual(
            out["keys_in_every_run"],
            ["R-ORINA-UPDATES-PENDING|unknown-subject|none"])
        self.assertEqual(out["transitions"]["identical"], 1)
        self.assertEqual(
            out["count_values"][
                "R-ORINA-UPDATES-PENDING|unknown-subject|none"],
            {"min": 3, "max": 3, "distinct": [3]})
        self.assertNotIn("192.0.2.1", json.dumps(out))
        for bad in (0, -1, True, 1.5, "30", None):
            with self.assertRaises(ValueError):
                orina_patrol.measure_apt_updates_step(bad)


class AptUpdatesCpuSplitMeasureTest(unittest.TestCase):
    def test_wall_self_children_residual_split(self):
        # 壁時計100/200/300ms、自CPU各10ms、子CPU 80/160/240ms。
        # 残りは10/30/50msで、壁のばらつきは子CPUに追随する形
        wall = iter([0.0, 0.100, 0.100, 0.300, 0.300, 0.600])
        self_cpu = iter([0.0, 0.010, 0.010, 0.020, 0.020, 0.030])
        children = iter([1.0, 1.080, 1.080, 1.240, 1.240, 1.480])
        finding = orina_patrol.Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN", subject="local:apt",
            summary="要約文は集計へ持ち込まない",
            cause="lists-missing")
        out = orina_patrol.measure_apt_updates_cpu_split(
            3, check=lambda: [finding],
            wall_clock=lambda: next(wall),
            self_cpu_clock=lambda: next(self_cpu),
            children_cpu_fn=lambda: next(children),
            load_fn=lambda: (4.0, 3.0, 2.0))
        self.assertEqual(out["split_runs"], 3)
        self.assertEqual(out["wall"]["median_ms"], 200.0)
        self.assertEqual(out["self_cpu"]["median_ms"], 10.0)
        self.assertEqual(out["children_cpu"]["median_ms"], 160.0)
        self.assertEqual(out["residual_wait"]["median_ms"], 30.0)
        self.assertEqual(out["share_of_wall_total"], {
            "self_cpu": 0.05, "children_cpu": 0.8,
            "residual_wait": 0.15})
        self.assertEqual(out["wall_correlation"]["children_cpu"], 1.0)
        self.assertEqual(
            out["dominant_component_counts"],
            {"self_cpu": 0, "children_cpu": 3, "residual_wait": 0})
        self.assertEqual(out["top_wall_runs"][0]["run"], 2)
        self.assertEqual(out["cause_counts"], {"lists-missing": 3})
        self.assertIsNone(out["apt_command_wall"])
        self.assertNotIn("要約文", json.dumps(out, ensure_ascii=False))

    def test_unreadable_children_and_bad_repeats(self):
        out = orina_patrol.measure_apt_updates_cpu_split(
            2, check=lambda: [],
            children_cpu_fn=lambda: None,
            load_fn=lambda: (1.0, 1.0, 1.0))
        self.assertEqual(out["split_runs"], 0)
        self.assertIsNone(out["children_cpu"])
        self.assertIsNone(out["residual_wait"])
        self.assertEqual(out["share_of_wall_total"], {
            "self_cpu": None, "children_cpu": None,
            "residual_wait": None})
        for bad in (0, -1, True, 1.5, "30", None):
            with self.assertRaises(ValueError):
                orina_patrol.measure_apt_updates_cpu_split(bad)


class PatrolLoadCorrelationMeasureTest(unittest.TestCase):
    def _payload(self, total_ms, step_ms):
        finding = orina_patrol.Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN", subject="local:apt",
            summary="要約文は集計へ持ち込まない",
            cause="lists-missing")
        return {
            "findings": [finding], "allow": 0, "boundary": 1,
            "deny": 0,
            "timing": {
                "steps": [{"step": "apt-updates",
                           "duration_ms": step_ms, "findings": 1,
                           "acquisition_failures": 0,
                           "unknown_by_cause": {"lists-missing": 1},
                           "error": "", "substeps": []}],
                "checks_ms": total_ms, "record_ms": 0.0,
                "total_ms": total_ms, "acquisition_failures": 0,
                "failures_by_step": {},
                "unknown_by_cause": {"lists-missing": 1},
                "slowest_step": "apt-updates",
            },
        }

    def test_linear_load_explains_all_variance(self):
        # 合計 = 50 + 10 * load1 の完全な直線。負荷の読みは
        # 各回の前後で呼ばれるため、同じ値を2回ずつ返す
        load_values = [1.0, 2.0, 4.0, 3.0, 5.0]
        samples = iter([v for v in load_values for _ in range(2)])
        totals = iter([50.0 + 10.0 * v for v in load_values])
        out = orina_patrol.measure_patrol_load_correlation(
            5,
            patrol_fn=lambda: self._payload(
                total := next(totals), total - 10.0),
            load_fn=lambda: (next(samples), 2.0, 1.0))
        self.assertEqual(out["runs"], 5)
        self.assertFalse(out["record"])
        corr = out["load1_correlation"]
        self.assertEqual(
            (corr["pearson_r"], corr["spearman_rho"],
             corr["r_squared"]), (1.0, 1.0, 1.0))
        self.assertEqual(
            (corr["slope_ms_per_load"], corr["intercept_ms"]),
            (10.0, 50.0))
        # 定数の5分・15分負荷では相関は定義できず None (0でない)
        self.assertIsNone(out["load5_correlation"]["pearson_r"])
        self.assertIsNone(out["load5_correlation"]["r_squared"])
        self.assertEqual(
            out["steps"]["apt-updates"]["load1_correlation"]
            ["r_squared"], 1.0)
        self.assertEqual(out["findings"]["per_run"], [1] * 5)
        self.assertEqual(
            out["findings"]["transitions_identical"], 4)
        self.assertNotIn("要約文", json.dumps(out, ensure_ascii=False))

    def test_constant_total_and_bad_arguments(self):
        out = orina_patrol.measure_patrol_load_correlation(
            3, patrol_fn=lambda: self._payload(100.0, 90.0),
            load_fn=lambda: (1.0, 1.0, 1.0))
        # 負荷も所要時間も定数なら相関も傾向除去後も None
        self.assertIsNone(out["load1_correlation"]["pearson_r"])
        self.assertIsNone(
            out["load1_correlation"]["detrended_pearson_r"])
        self.assertEqual(out["load1_before"]["cv"], 0.0)
        for bad in (0, -1, True, 1.5, "30", None):
            with self.assertRaises(ValueError):
                orina_patrol.measure_patrol_load_correlation(
                    bad, patrol_fn=lambda: self._payload(1.0, 1.0))
        # 巡回先が指定されなければ実巡回へ進まず止まる
        with self.assertRaises(ValueError):
            orina_patrol.measure_patrol_load_correlation(3)


class PatrolCpuSplitMeasureTest(unittest.TestCase):
    def _payload(self, wall_ms, cpu_ms):
        finding = orina_patrol.Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN", subject="local:apt",
            summary="要約文は集計へ持ち込まない",
            cause="lists-missing")
        off_ms = None if cpu_ms is None else wall_ms - cpu_ms
        return {
            "findings": [finding], "allow": 0, "boundary": 1,
            "deny": 0,
            "timing": {
                "steps": [{"step": "apt-updates",
                           "duration_ms": wall_ms, "cpu_ms": cpu_ms,
                           "self_cpu_ms": 1.0,
                           "children_cpu_ms": (
                               None if cpu_ms is None
                               else cpu_ms - 1.0),
                           "off_cpu_ms": off_ms, "findings": 1,
                           "acquisition_failures": 0,
                           "unknown_by_cause": {"lists-missing": 1},
                           "error": "", "substeps": []}],
                "checks_ms": wall_ms, "record_ms": 0.0,
                "total_ms": wall_ms, "acquisition_failures": 0,
                "failures_by_step": {},
                "unknown_by_cause": {"lists-missing": 1},
                "slowest_step": "apt-updates",
            },
        }

    def test_off_cpu_variance_decomposition(self):
        # CPUは50ms一定、off-CPUだけ10/30/50/70msと動く形。
        # 壁の分散は全てoff-CPU側で、共分散項は0になる
        payloads = iter([self._payload(w, 50.0)
                         for w in (60.0, 80.0, 100.0, 120.0)])
        out = orina_patrol.measure_patrol_cpu_split(
            4, patrol_fn=lambda: next(payloads),
            load_fn=lambda: (4.0, 3.0, 2.0))
        self.assertEqual(out["split_runs"], 4)
        self.assertFalse(out["record"])
        self.assertEqual(out["steps_wall"]["median_ms"], 90.0)
        self.assertEqual(out["cpu"]["median_ms"], 50.0)
        self.assertEqual(out["off_cpu"]["median_ms"], 40.0)
        decomp = out["variance_decomposition"]
        self.assertEqual(decomp["cpu_variance_ratio"], 0.0)
        self.assertEqual(decomp["off_cpu_variance_ratio"], 1.0)
        self.assertEqual(decomp["covariance_term_ratio"], 0.0)
        self.assertEqual(out["wall_correlation"]["off_cpu"], 1.0)
        self.assertIsNone(out["wall_correlation"]["cpu"])
        self.assertEqual(out["share_of_wall_total"]["off_cpu"],
                         round(160.0 / 360.0, 3))
        self.assertEqual(out["off_cpu_dominant_runs"], 1)
        step = out["steps"]["apt-updates"]
        self.assertEqual(step["split_runs"], 4)
        self.assertEqual(step["children_cpu"]["median_ms"], 49.0)
        self.assertNotIn("要約文", json.dumps(out, ensure_ascii=False))

    def test_unreadable_cpu_and_bad_arguments(self):
        payloads = iter([self._payload(100.0, None)] * 3)
        out = orina_patrol.measure_patrol_cpu_split(
            3, patrol_fn=lambda: next(payloads),
            load_fn=lambda: (1.0, 1.0, 1.0))
        self.assertEqual(out["split_runs"], 0)
        self.assertIsNone(out["variance_decomposition"])
        self.assertEqual(out["share_of_wall_total"],
                         {"cpu": None, "off_cpu": None})
        self.assertIsNone(out["steps"]["apt-updates"]["cpu"])
        for bad in (0, -1, True, 1.5, "30", None):
            with self.assertRaises(ValueError):
                orina_patrol.measure_patrol_cpu_split(
                    bad, patrol_fn=lambda: self._payload(1.0, 1.0))
        with self.assertRaises(ValueError):
            orina_patrol.measure_patrol_cpu_split(3)

    def test_patrol_step_timing_carries_cpu(self):
        # 壁時計10ms・自CPU2ms・子CPU5msのステップ1件だけの形
        quiet = mock.Mock(return_value=[])
        wall = iter([0.0, 0.0, 0.010, 0.010, 0.010, 0.010,
                     0.010, 0.010, 0.010, 0.010, 0.010, 0.010,
                     0.010, 0.010])
        cpu = iter([0.0, 0.002] + [0.002] * 8)
        children = iter([1.0, 1.005] + [1.005] * 8)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(
                orina_patrol, check_listening=quiet,
                check_local_sshd=quiet, check_apt_updates=quiet,
                check_ledger=quiet, check_baseline=quiet):
            result = orina_patrol.patrol(
                ledger_path=os.path.join(tmp, "ledger.jsonl"),
                baseline_path=os.path.join(tmp, "base.json"),
                check_secrets=False, record=False,
                clock=lambda: next(wall),
                cpu_clock=lambda: next(cpu),
                children_cpu_fn=lambda: next(children))
        first = result["timing"]["steps"][0]
        self.assertEqual(
            (first["duration_ms"], first["cpu_ms"],
             first["self_cpu_ms"], first["children_cpu_ms"],
             first["off_cpu_ms"]), (10.0, 7.0, 2.0, 5.0, 3.0))
        self.assertEqual(result["timing"]["steps_cpu_ms"], 7.0)
        self.assertEqual(result["timing"]["steps_off_cpu_ms"], 3.0)


class FastStepOutliersMeasureTest(unittest.TestCase):
    def test_wall_cpu_split_joint_and_switches(self):
        # 偽時計 (ms)。baseline は2回目に壁時計だけ12msへ伸び
        # (実行待ち)、secret-permissions は3回目にCPU時間ごと
        # 11msへ伸びる (ステップ固有の仕事) 形にする
        now = {"wall": 0.0, "cpu": 0.0}
        script = {
            "baseline": [(0.2, 0.2), (12.0, 0.3),
                         (0.2, 0.2), (0.2, 0.2)],
            "secret-permissions": [(0.2, 0.2), (0.2, 0.2),
                                   (11.0, 10.5), (0.2, 0.2)],
            "noop-control": [(0.01, 0.01)] * 4,
        }
        calls = {name: 0 for name in script}

        def make_check(name, findings):
            def check():
                wall_ms, cpu_ms = script[name][calls[name]]
                calls[name] += 1
                now["wall"] += wall_ms / 1000
                now["cpu"] += cpu_ms / 1000
                return findings
            return check

        finding = orina_patrol.Finding(
            rule_id="R-ORINA-SECRET-PERMS", subject="secret:aws-dir",
            summary="要約文は集計へ持ち込まない")
        switches = iter([(0, 0), (1, 0), (1, 0), (1, 2),
                         (1, 2), (2, 2), (2, 2), (2, 3)])
        loads = iter([(2.0, 0.0, 0.0), (3.0, 0.0, 0.0)])
        pauses = []
        out = orina_patrol.measure_fast_step_outliers(
            4,
            checks={
                "baseline": make_check("baseline", [finding]),
                "secret-permissions": make_check(
                    "secret-permissions", [finding, finding]),
                "noop-control": make_check("noop-control", []),
            },
            wall_clock=lambda: now["wall"],
            cpu_clock=lambda: now["cpu"],
            thresholds_ms=(1.0, 10.0),
            between_rounds=lambda: pauses.append(1),
            load_fn=lambda: next(loads),
            rusage_fn=lambda: next(switches))
        self.assertEqual(out["runs"], 4)
        self.assertEqual(out["primary_threshold_ms"], 10.0)
        self.assertEqual(out["pause_calls"], 3)
        self.assertEqual(len(pauses), 3)
        self.assertAlmostEqual(out["elapsed_ms"], 24.24, places=3)
        self.assertEqual(
            (out["load1_before"], out["load1_after"]), (2.0, 3.0))
        baseline = out["steps"]["baseline"]["outliers"][-1]
        self.assertEqual((baseline["count"], baseline["rate"]),
                         (1, 0.25))
        self.assertEqual(baseline["classes"]["off_cpu_dominated"], 1)
        self.assertEqual(baseline["classes"]["cpu_dominated"], 0)
        self.assertEqual(baseline["median_cpu_ms"], 0.3)
        self.assertEqual(baseline["median_off_cpu_ms"], 11.7)
        self.assertEqual(baseline["off_cpu_share"], 0.975)
        self.assertEqual(baseline["rounds"], [1])
        # 順序は回ごとに回るため2回目の baseline は位置2
        self.assertEqual(baseline["by_position"],
                         {"0": 0, "1": 0, "2": 1})
        secret = out["steps"]["secret-permissions"]["outliers"][-1]
        self.assertEqual(secret["classes"]["cpu_dominated"], 1)
        self.assertEqual(secret["classes"]["off_cpu_dominated"], 0)
        self.assertEqual(secret["median_cpu_ms"], 10.5)
        self.assertEqual(secret["off_cpu_share"], 0.045)
        self.assertEqual(secret["rounds"], [2])
        self.assertEqual(
            out["steps"]["noop-control"]["outliers"][-1]["count"], 0)
        self.assertEqual(
            out["steps"]["baseline"]["wall_percentiles_ms"]["p95"],
            12.0)
        self.assertEqual(
            out["steps"]["secret-permissions"]["findings_per_run"],
            [2, 2, 2, 2])
        pair = out["pairs"]["baseline|secret-permissions"]
        joint = pair["joint_outliers"][-1]
        self.assertEqual(
            (joint["both"], joint["first_only"],
             joint["second_only"], joint["neither"]), (0, 1, 1, 2))
        self.assertEqual(
            joint["expected_both_if_independent"], 0.25)
        switches_out = out["context_switches"]
        self.assertEqual(switches_out["involuntary_total"], 3)
        self.assertEqual(
            switches_out["primary_outlier_rounds"]
            ["rounds_with_involuntary"], 1)
        self.assertEqual(
            switches_out["non_outlier_rounds"]
            ["rounds_with_involuntary"], 1)
        self.assertNotIn("要約文", json.dumps(out, ensure_ascii=False))

    def test_errors_unmeasured_and_bad_arguments(self):
        def broken():
            raise RuntimeError("生の詳細は残さない")

        out = orina_patrol.measure_fast_step_outliers(
            2,
            checks={"baseline": broken,
                    "noop-control": lambda: None},
            thresholds_ms=(5.0,),
            load_fn=lambda: (_ for _ in ()).throw(OSError("x")),
            rusage_fn=lambda: None)
        self.assertEqual(out["steps"]["baseline"]["errors"],
                         {"RuntimeError": 2})
        self.assertEqual(
            out["steps"]["baseline"]["findings_per_run"], [0, 0])
        self.assertEqual(
            out["steps"]["noop-control"]["outliers"][0]["rate"], 0.0)
        self.assertIsNone(out["load1_before"])
        self.assertEqual(out["load_errors"], {"OSError": 2})
        self.assertEqual(out["context_switches"]["rounds_measured"], 0)
        self.assertNotIn("生の詳細", json.dumps(out, ensure_ascii=False))
        for bad in (0, -1, True, 1.5, "100", None):
            with self.assertRaises(ValueError):
                orina_patrol.measure_fast_step_outliers(
                    bad, checks={"noop-control": lambda: []})
        for bad in ((), (0.0,), (-1.0,), ("10",), (True,),
                    (float("nan"),), (float("inf"),), None, 10.0):
            with self.assertRaises(ValueError):
                orina_patrol.measure_fast_step_outliers(
                    1, checks={"noop-control": lambda: []},
                    thresholds_ms=bad)
        for bad_checks in ({}, {"Bad Name": lambda: []},
                           {"noop-control": 1}, []):
            with self.assertRaises(ValueError):
                orina_patrol.measure_fast_step_outliers(
                    1, checks=bad_checks)
        # 測定先が指定されなければ実ステップへ進まず止まる
        with self.assertRaises(ValueError):
            orina_patrol.measure_fast_step_outliers(1)



class ListeningSshdOutliersMeasureTest(unittest.TestCase):
    def test_component_remainder_and_cpu_split(self):
        # 偽時計 (ms)。listening は ss が支配的で2回目だけ壁55ms
        # (うち ss 55ms・子CPU 5ms・off-CPU 49.5ms)、local-sshd は
        # ファイル読み取りが支配的で3回目だけ壁11ms
        # (うち読み取り11ms・自CPU 0.5ms) 形にする
        now = {"wall": 0.0, "cpu": 0.0, "children": 0.0}
        ss_script = [(8.0, 0.5, 4.0), (55.0, 0.5, 5.0),
                     (8.0, 0.5, 4.0), (8.0, 0.5, 4.0)]
        read_script = [(0.1, 0.1), (0.1, 0.1),
                       (11.0, 0.5), (0.1, 0.1)]
        calls = {"ss": 0, "read": 0}

        def fake_run(cmd, timeout=30):
            self.assertEqual(cmd, ["ss", "-tln"])
            wall_ms, cpu_ms, child_ms = ss_script[calls["ss"]]
            calls["ss"] += 1
            now["wall"] += wall_ms / 1000
            now["cpu"] += cpu_ms / 1000
            now["children"] += child_ms / 1000
            return 0, "LISTEN 0 4096 127.0.0.1:22 0.0.0.0:*\n"

        def fake_read(path):
            wall_ms, cpu_ms = read_script[calls["read"]]
            calls["read"] += 1
            now["wall"] += wall_ms / 1000
            now["cpu"] += cpu_ms / 1000
            return "PasswordAuthentication yes\n"

        loads = iter([(2.0, 0.0, 0.0), (3.0, 0.0, 0.0)])
        pauses = []
        out = orina_patrol.measure_listening_sshd_outliers(
            4, run=fake_run, read=fake_read,
            wall_clock=lambda: now["wall"],
            cpu_clock=lambda: now["cpu"],
            children_cpu_fn=lambda: now["children"],
            thresholds_ms={"listening": (10.0, 50.0),
                           "local-sshd": (1.0, 10.0)},
            between_rounds=lambda: pauses.append(1),
            load_fn=lambda: next(loads))
        self.assertEqual(out["runs"], 4)
        self.assertEqual(out["pause_calls"], 3)
        listening = out["steps"]["listening"]
        self.assertEqual(listening["component"], "ss_subprocess")
        self.assertEqual(listening["component_calls_per_run"], [1])
        self.assertEqual(listening["findings_per_run"], [0, 0, 0, 0])
        self.assertEqual(listening["wall"]["median_ms"], 8.0)
        self.assertEqual(listening["wall"]["max_ms"], 55.0)
        self.assertEqual(
            listening["component_duration"]["max_ms"], 55.0)
        self.assertEqual(listening["remainder"]["max_ms"], 0.0)
        self.assertEqual(listening["children_cpu"]["max_ms"], 5.0)
        self.assertEqual(listening["off_cpu"]["max_ms"], 49.5)
        self.assertGreater(
            listening["component_share_of_wall"]["total"], 0.8)
        outlier = listening["outliers"][-1]
        self.assertEqual((outlier["count"], outlier["rate"]),
                         (1, 0.25))
        self.assertEqual(
            outlier["classes"]["component_dominated"], 1)
        self.assertEqual(outlier["off_cpu_dominated"], 1)
        self.assertEqual(outlier["rounds"], [1])
        decomp = listening["variance_decomposition"][
            "component_vs_remainder"]
        self.assertGreater(decomp["first_variance_ratio"], 0.9)
        sshd = out["steps"]["local-sshd"]
        self.assertEqual(sshd["component"], "file_read")
        self.assertEqual(sshd["findings_per_run"], [1, 1, 1, 1])
        self.assertEqual(sshd["rule_counts"],
                         {"R-ORINA-SSH-PASSWORD": 4})
        self.assertEqual(sshd["wall"]["max_ms"], 11.0)
        self.assertEqual(
            sshd["component_duration"]["max_ms"], 11.0)
        sshd_outlier = sshd["outliers"][-1]
        self.assertEqual(sshd_outlier["count"], 1)
        self.assertEqual(
            sshd_outlier["classes"]["component_dominated"], 1)
        self.assertEqual(sshd_outlier["rounds"], [2])
        # 設定値・ポート等の生値は集計へ持ち込まない
        dumped = json.dumps(out, ensure_ascii=False)
        self.assertNotIn("PasswordAuthentication", dumped)
        self.assertNotIn("127.0.0.1", dumped)

    def test_errors_unmeasured_children_and_bad_arguments(self):
        def broken_run(cmd, timeout=30):
            raise RuntimeError("生の詳細は残さない")

        out = orina_patrol.measure_listening_sshd_outliers(
            2, run=broken_run, read=lambda path: None,
            children_cpu_fn=lambda: None,
            load_fn=lambda: (_ for _ in ()).throw(OSError("x")))
        listening = out["steps"]["listening"]
        self.assertEqual(listening["errors"], {"RuntimeError": 2})
        self.assertEqual(listening["children_cpu_measured"], 0)
        self.assertIsNone(listening["children_cpu"])
        self.assertIsNone(listening["off_cpu"])
        self.assertEqual(
            out["steps"]["local-sshd"]["findings_per_run"], [0, 0])
        self.assertIsNone(out["load1_before"])
        self.assertEqual(out["load_errors"], {"OSError": 2})
        self.assertNotIn(
            "生の詳細", json.dumps(out, ensure_ascii=False))
        for bad in (0, -1, True, 1.5, "100", None):
            with self.assertRaises(ValueError):
                orina_patrol.measure_listening_sshd_outliers(bad)
        for bad in ({"listening": (10.0,)},
                    {"listening": (), "local-sshd": (1.0,)},
                    {"listening": (0.0,), "local-sshd": (1.0,)},
                    {"listening": ("10",), "local-sshd": (1.0,)},
                    {"listening": (True,), "local-sshd": (1.0,)},
                    {"listening": (float("nan"),),
                     "local-sshd": (1.0,)},
                    {"listening": (float("inf"),),
                     "local-sshd": (1.0,)},
                    None.__class__ and "bad"):
            with self.assertRaises(ValueError):
                orina_patrol.measure_listening_sshd_outliers(
                    1, thresholds_ms=bad)
        with self.assertRaises(ValueError):
            orina_patrol.measure_listening_sshd_outliers(
                1, run=1)
        with self.assertRaises(ValueError):
            orina_patrol.measure_listening_sshd_outliers(
                1, read=1)
        with self.assertRaises(ValueError):
            orina_patrol.measure_listening_sshd_outliers(
                1, config_paths=())


class LedgerVerifyCpuSplitTest(unittest.TestCase):
    def test_cpu_off_split_and_slope_breakdown(self):
        # 偽時計。壁 = 1 + 0.2ms/行、CPU = 0.8 + 0.15ms/行 とし、
        # 現行10行の3回目だけ壁へ待ち40msを足す。平均ベースの
        # 傾きは壁0.2 = CPU0.15 + off-CPU0.05 に厳密に割れるはず
        now = {"wall": 0.0, "cpu": 0.0}
        calls = {"primary": 0}

        def fake_check(path):
            name = os.path.basename(path)
            if name.startswith("synthetic-"):
                rows = int(name[len("synthetic-"):-len(".jsonl")])
                extra_wait = 0.0
            else:
                rows = 10
                calls["primary"] += 1
                extra_wait = 40.0 if calls["primary"] == 3 else 0.0
            now["wall"] += (1.0 + 0.2 * rows + extra_wait) / 1000
            now["cpu"] += (0.8 + 0.15 * rows) / 1000
            return []

        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            orina_patrol._write_synthetic_ledger(ledger_path, 10)
            loads = iter([(2.0, 0.0, 0.0), (3.0, 0.0, 0.0)])
            pauses = []
            out = orina_patrol.measure_ledger_verify_cpu_split(
                4, ledger_path=ledger_path,
                scaling_sizes=(0, 10, 20), scaling_repeats=2,
                check=fake_check,
                wall_clock=lambda: now["wall"],
                cpu_clock=lambda: now["cpu"],
                thresholds_ms=(10.0, 50.0),
                between_rounds=lambda: pauses.append(1),
                load_fn=lambda: next(loads))
        self.assertEqual(out["current_rows"], 10)
        self.assertEqual(out["pause_calls"], 3)
        self.assertEqual(out["wall"]["median_ms"], 3.0)
        self.assertEqual(out["wall"]["max_ms"], 43.0)
        self.assertEqual(out["cpu"]["median_ms"], 2.3)
        self.assertEqual(out["cpu"]["max_ms"], 2.3)
        self.assertEqual(out["off_cpu"]["max_ms"], 40.7)
        self.assertEqual(out["dominant_runs"]["cpu"], 3)
        self.assertEqual(out["dominant_runs"]["off_cpu"], 1)
        self.assertEqual(
            out["dominant_runs"]["off_cpu_at_least_80pct_wall"], 1)
        decomp = out["variance_decomposition"]
        self.assertGreater(decomp["off_cpu_variance_ratio"], 0.9)
        outlier = out["outliers"][0]
        self.assertEqual((outlier["count"], outlier["rounds"]),
                         (1, [2]))
        self.assertEqual(
            outlier["classes"]["off_cpu_dominated"], 1)
        self.assertEqual(out["findings_per_run"], [0])
        scaling = out["scaling"]
        self.assertTrue(scaling["synthetic"])
        self.assertEqual(
            [r["rows"] for r in scaling["sizes"]], [0, 10, 20])
        mean_fit = scaling["slope_breakdown_mean"]
        self.assertEqual(
            mean_fit["fits"]["wall"]["slope_ms_per_row"], 0.2)
        self.assertEqual(
            mean_fit["fits"]["cpu"]["slope_ms_per_row"], 0.15)
        self.assertEqual(
            mean_fit["fits"]["off_cpu"]["slope_ms_per_row"], 0.05)
        self.assertEqual(
            mean_fit["slope_sum_residual_ms_per_row"], 0.0)
        self.assertEqual(mean_fit["slope_shares"],
                         {"cpu": 0.75, "off_cpu": 0.25})
        self.assertEqual(
            scaling["sizes"][1]["median_us_per_row"]["wall"], 300.0)
        # パス等の生値は集計へ持ち込まない
        self.assertNotIn("ledger.jsonl",
                         json.dumps(out, ensure_ascii=False))

    def test_broken_ledger_and_bad_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            with open(ledger_path, "w", encoding="utf-8") as handle:
                handle.write("{\"broken\": true}\n")
            with self.assertRaises(ValueError):
                orina_patrol.measure_ledger_verify_cpu_split(
                    1, ledger_path=ledger_path)
            empty_path = os.path.join(tmp, "empty.jsonl")
            open(empty_path, "w").close()
            for kwargs in (
                    {"repeats": 0}, {"repeats": True},
                    {"scaling_repeats": 0},
                    {"scaling_sizes": ()},
                    {"scaling_sizes": (10, 10)},
                    {"scaling_sizes": (-1,)},
                    {"thresholds_ms": (0.0,)},
                    {"thresholds_ms": (float("nan"),)},
                    {"check": 1}, {"between_rounds": 1}):
                repeats = kwargs.pop("repeats", 1)
                with self.assertRaises(ValueError):
                    orina_patrol.measure_ledger_verify_cpu_split(
                        repeats, ledger_path=empty_path, **kwargs)
            with self.assertRaises(ValueError):
                orina_patrol.measure_ledger_verify_cpu_split(1)
            # 実時計でも小さい合成台帳は測れる (既定の行数は
            # 現行0行のため0だけになり傾きは出ない)
            out = orina_patrol.measure_ledger_verify_cpu_split(
                2, ledger_path=empty_path, scaling_repeats=1)
            self.assertEqual(out["current_rows"], 0)
            self.assertIsNone(
                out["scaling"]["slope_breakdown_mean"]["fits"]["wall"])


class LedgerAppendCpuSplitTest(unittest.TestCase):
    def test_cpu_off_split_slope_and_fixed_cost(self):
        # 偽時計。壁 = 2 + 0.3ms/行 (固定費2msにfsync待ち含む想定)、
        # CPU = 0.5 + 0.2ms/行。平均傾きは壁0.3 = CPU0.2 + off0.1、
        # 切片も壁2.0 = CPU0.5 + off1.5 に厳密に割れるはず
        now = {"wall": 0.0, "cpu": 0.0}
        seen = []

        def fake_append(path):
            name = os.path.basename(path)
            rows = int(name[len("work-"):-len(".jsonl")])
            seen.append(rows)
            now["wall"] += (2.0 + 0.3 * rows) / 1000
            now["cpu"] += (0.5 + 0.2 * rows) / 1000

        loads = iter([(2.0, 0.0, 0.0), (3.0, 0.0, 0.0)])
        pauses = []
        out = orina_patrol.measure_ledger_append_cpu_split(
            sizes=(0, 10, 20), repeats=2, append_one=fake_append,
            wall_clock=lambda: now["wall"],
            cpu_clock=lambda: now["cpu"],
            between_rounds=lambda: pauses.append(1),
            load_fn=lambda: next(loads))
        self.assertTrue(out["synthetic"])
        self.assertEqual(out["pause_calls"], 1)
        # 順序回転: 1回目 0,10,20 / 2回目 10,20,0
        self.assertEqual(seen, [0, 10, 20, 10, 20, 0])
        fixed = out["fixed_cost_zero_rows"]
        self.assertEqual(fixed["wall_median_ms"], 2.0)
        self.assertEqual(fixed["cpu_median_ms"], 0.5)
        self.assertEqual(fixed["off_cpu_median_ms"], 1.5)
        self.assertEqual(fixed["off_cpu_share_of_wall_total"], 0.75)
        mean_fit = out["slope_breakdown_mean"]
        self.assertEqual(
            mean_fit["fits"]["wall"]["slope_ms_per_row"], 0.3)
        self.assertEqual(
            mean_fit["fits"]["cpu"]["slope_ms_per_row"], 0.2)
        self.assertEqual(
            mean_fit["fits"]["off_cpu"]["slope_ms_per_row"], 0.1)
        self.assertEqual(
            mean_fit["slope_sum_residual_ms_per_row"], 0.0)
        self.assertEqual(mean_fit["intercept_sum_residual_ms"], 0.0)
        self.assertEqual(mean_fit["fits"]["wall"]["intercept_ms"], 2.0)
        self.assertEqual(mean_fit["slope_shares"],
                         {"cpu": 0.667, "off_cpu": 0.333})
        self.assertEqual(
            out["sizes"][2]["dominant_runs"]["cpu"], 2)
        self.assertEqual(
            out["sizes"][2]["median_us_per_row"]["cpu"], 225.0)
        self.assertNotIn("work-", json.dumps(out, ensure_ascii=False))

    def test_real_append_and_bad_arguments(self):
        # 実時計・実appendでも小さい合成台帳は測れ、追記後検証を通る
        out = orina_patrol.measure_ledger_append_cpu_split(
            sizes=(0, 5), repeats=2)
        self.assertEqual([r["rows"] for r in out["sizes"]], [0, 5])
        self.assertEqual(out["sizes"][0]["errors"], {})
        self.assertIsNotNone(out["fixed_cost_zero_rows"])
        for kwargs in ({"sizes": ()}, {"sizes": (5, 5)},
                       {"sizes": (-1,)}, {"sizes": (True,)},
                       {"repeats": 0}, {"repeats": True},
                       {"append_one": 1}, {"between_rounds": 1}):
            with self.assertRaises(ValueError):
                orina_patrol.measure_ledger_append_cpu_split(**kwargs)


class LedgerVerifyBreakdownTest(unittest.TestCase):
    def test_phase_shares_and_residual(self):
        # 偽CPU時計は呼ぶたび1ms進むため、各工程も全体も
        # 中央値1ms、工程合計6ms、residual -5ms になるはず
        ticks = {"cpu": 0.0}

        def fake_cpu():
            ticks["cpu"] += 0.001
            return ticks["cpu"]

        loads = iter([(2.0, 0.0, 0.0), (3.0, 0.0, 0.0)])
        pauses = []
        out = orina_patrol.measure_ledger_verify_breakdown(
            rows=12, repeats=3, cpu_clock=fake_cpu,
            between_rounds=lambda: pauses.append(1),
            load_fn=lambda: next(loads))
        self.assertTrue(out["synthetic"])
        self.assertEqual(out["rows"], 12)
        self.assertEqual(out["pause_calls"], 2)
        self.assertEqual(
            set(out["phases"]),
            {"read_split", "json_parse", "hash_recompute",
             "shape_check", "redump_compare", "ts_chain"})
        for phase in out["phases"].values():
            self.assertEqual(phase["cpu"]["median_ms"], 1.0)
            self.assertEqual(phase["share_of_phase_sum"], 0.167)
            self.assertEqual(phase["share_of_full_verify"], 1.0)
        self.assertEqual(out["phase_sum_median_cpu_ms"], 6.0)
        self.assertEqual(
            out["full_verify"]["cpu"]["median_ms"], 1.0)
        self.assertEqual(out["residual_median_cpu_ms"], -5.0)
        self.assertIn(out["dominant_phase"], out["phases"])
        self.assertNotIn("synthetic.jsonl",
                         json.dumps(out, ensure_ascii=False))

    def test_real_small_and_bad_arguments(self):
        out = orina_patrol.measure_ledger_verify_breakdown(
            rows=20, repeats=2)
        self.assertEqual(out["rows"], 20)
        self.assertGreater(out["bytes_per_row"], 0)
        shares = [p["share_of_phase_sum"]
                  for p in out["phases"].values()]
        self.assertAlmostEqual(sum(shares), 1.0, places=2)
        for kwargs in ({"rows": 0}, {"rows": True},
                       {"rows": 1.5}, {"repeats": 0},
                       {"repeats": True},
                       {"between_rounds": 1}):
            with self.assertRaises(ValueError):
                orina_patrol.measure_ledger_verify_breakdown(
                    **kwargs)


class LedgerIncrementalVerifyTest(unittest.TestCase):
    def test_tamper_scope_and_fake_clock_ratio(self):
        # 偽CPU時計は呼ぶたび1ms進むため、全行も増分も中央値
        # 1msで比1.0・高速化1.0倍になるはず
        ticks = {"cpu": 0.0}

        def fake_cpu():
            ticks["cpu"] += 0.001
            return ticks["cpu"]

        loads = iter([(2.0, 0.0, 0.0), (3.0, 0.0, 0.0)])
        pauses = []
        out = orina_patrol.measure_ledger_incremental_verify(
            rows=12, tail_sizes=(0, 3, 6), repeats=3,
            cpu_clock=fake_cpu,
            between_rounds=lambda: pauses.append(1),
            load_fn=lambda: next(loads))
        self.assertTrue(out["synthetic"])
        self.assertEqual(out["pause_calls"], 2)
        for tail in out["tails"]:
            self.assertEqual(tail["cpu"]["median_ms"], 1.0)
            self.assertEqual(tail["median_cpu_ratio_vs_full"], 1.0)
            self.assertEqual(tail["speedup_vs_full"], 1.0)
        self.assertIsNone(
            out["tails"][0]["median_cpu_us_per_tail_row"])
        tamper = out["tamper"]
        self.assertEqual(tamper["checkpoint_rows"], 6)
        self.assertEqual(len(tamper["cases"]), 14)
        # 連鎖を壊したままの前半・チェックポイント行改変だけが
        # 全行で拾えて増分で見逃す範囲
        self.assertEqual(
            tamper["incremental_missed_but_full_detected"],
            ["pre-value", "pre-value-rehash-single",
             "checkpoint-row-value",
             "checkpoint-row-rehash-single"])
        # 末尾の作り直しとチェックポイント時点への切り戻しは
        # 署名のないチェーンではどちらでも見えない
        self.assertEqual(
            tamper["both_missed"],
            ["tail-rewrite-rehash-chain",
             "truncate-to-checkpoint"])
        # 前半の連鎖再計算は head アンカーで、チェックポイント
        # より短い切り捨ては byte_offset で増分側だけが拾う
        self.assertEqual(
            tamper["incremental_only_detected"],
            ["pre-rewrite-rehash-chain",
             "truncate-below-checkpoint"])
        self.assertEqual(tamper["full_detected"], 10)
        self.assertEqual(tamper["incremental_detected"], 8)
        self.assertNotIn("synthetic.jsonl",
                         json.dumps(out, ensure_ascii=False))
        self.assertNotIn("tampered",
                         json.dumps(out, ensure_ascii=False))

    def test_real_small_and_bad_arguments(self):
        out = orina_patrol.measure_ledger_incremental_verify(
            rows=60, tail_sizes=(0, 10), repeats=2)
        self.assertEqual(
            [t["tail_rows"] for t in out["tails"]], [0, 10])
        # 末尾10行の増分は全行60行よりCPUが小さいはず
        self.assertLess(
            out["tails"][1]["cpu"]["median_ms"],
            out["full_verify"]["cpu"]["median_ms"])
        for kwargs in ({"rows": 7}, {"rows": True},
                       {"tail_sizes": ()},
                       {"tail_sizes": (5, 5)},
                       {"tail_sizes": (-1,)},
                       {"tail_sizes": (2000,)},
                       {"repeats": 0}, {"repeats": True},
                       {"between_rounds": 1}):
            with self.assertRaises(ValueError):
                orina_patrol.measure_ledger_incremental_verify(
                    **kwargs)


class TailnetPlainFallbackTest(unittest.TestCase):
    """--json が使えないクライアントの表示形式を読む経路。

    合成データのみ。実環境では終了コード2で表示形式へ落ち、
    ピア4台を読めることを件数だけで確かめた (識別子は残さない)。
    """

    def plain(self, *names):
        lines = [
            "Connected", "", "Tailnet access:",
            "  案内文 (合成)", "",
            "login server: https://example.invalid",
            "100.64.0.1", "fd7a:115c:a1e0::1",
        ]
        for i, name in enumerate(names, start=2):
            lines.append(
                f"{name}\t100.64.0.{i}, fd7a:115c:a1e0::{i:x}")
        return "\n".join(lines) + "\n"

    def run_plain(self, text, json_code=2, plain_code=0):
        calls = []

        def run(cmd, timeout=30):
            calls.append(cmd)
            if cmd == ["tailscale", "status", "--json"]:
                return json_code, ""
            self.assertEqual(cmd, ["tailscale", "status"])
            return plain_code, text
        run.calls = calls
        return run

    def test_plain_fallback_baseline_change_and_accept(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            run = self.run_plain(self.plain("peer-a", "peer-b"))
            self.assertEqual(
                orina_patrol.check_tailnet(state, run=run), [])
            self.assertEqual(run.calls, [
                ["tailscale", "status", "--json"],
                ["tailscale", "status"]])
            with open(state, encoding="utf-8") as f:
                saved = f.read()
            payload = json.loads(saved)
            self.assertEqual(payload["version"], 3)
            self.assertEqual(payload["source"], "plain")
            # 到達範囲は表示形式で観測できない。0件と偽らない
            self.assertIsNone(payload["exposure"])
            self.assertEqual(len(payload["peer_hashes"]), 2)
            self.assertEqual(os.stat(state).st_mode & 0o777, 0o600)
            for raw in ("peer-a", "peer-b", "100.64", "example"):
                self.assertNotIn(raw, saved)
            self.assertEqual(orina_patrol.check_tailnet(
                state, run=self.run_plain(
                    self.plain("peer-a", "peer-b"))), [])
            changed = self.run_plain(self.plain("peer-a", "peer-c"))
            for _ in range(2):  # 受け入れるまで毎回出る
                findings = orina_patrol.check_tailnet(
                    state, run=changed)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-TAILNET-NEW", "R-ORINA-TAILNET-GONE"])
                self.assertEqual([f.count for f in findings], [1, 1])
                blob = "".join(f.summary + f.proposal
                               for f in findings)
                self.assertNotIn("peer-c", blob)
            orina_patrol.check_tailnet(
                state, run=changed, accept_changes=True)
            self.assertEqual(orina_patrol.check_tailnet(
                state, run=self.run_plain(
                    self.plain("peer-a", "peer-c"))), [])

    def test_plain_bad_shape_and_both_fail_are_unknown(self):
        good = self.plain("peer-a")
        for bad in (
                good.replace("Connected", "Disconnected", 1),
                good.replace("login server:", "server:"),
                good.replace("\t100.64.0.2", " 100.64.0.2"),
                good.replace("100.64.0.2", "not-an-address"),
                self.plain("peer-a", "peer-a"),
                good + "advertised-route-line\n",
                "Connected\n"):
            self.assertIsNone(
                orina_patrol.parse_tailnet_plain_peers(bad), bad)
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            findings = orina_patrol.check_tailnet(
                state, run=self.run_plain("", plain_code=1))
            self.assertEqual(findings[0].rule_id,
                             "R-ORINA-TAILNET-UNKNOWN")
            self.assertFalse(os.path.exists(state))

    def test_source_switch_is_not_reported_as_membership_change(self):
        # JSONで作ったベースラインをplainの名前ハッシュと比べると
        # 全端末が新規・消滅に見えるため、形式切替は確認不能にし、
        # 受け入れで初めて新しい形式のベースラインへ移す
        json_text = json.dumps({
            "BackendState": "Running", "Self": {"ID": "self-id"},
            "Peer": {"k": {"ID": "alpha"}}})

        def run_json(cmd, timeout=30):
            self.assertEqual(cmd, ["tailscale", "status", "--json"])
            return 0, json_text

        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            self.assertEqual(orina_patrol.check_tailnet(
                state, run=run_json), [])
            plain_run = self.run_plain(self.plain("peer-a"))
            findings = orina_patrol.check_tailnet(
                state, run=plain_run)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-TAILNET-UNKNOWN"])
            self.assertIn("読み取り形式が変わった",
                          findings[0].summary)
            with open(state, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["source"], "json")
            findings = orina_patrol.check_tailnet(
                state, run=plain_run, accept_changes=True)
            self.assertEqual(len(findings), 1)
            with open(state, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["source"], "plain")
            self.assertEqual(orina_patrol.check_tailnet(
                state, run=self.run_plain(self.plain("peer-a"))), [])

    def test_state_write_fsyncs_parent_dir_after_replace(self):
        # 本体の fsync と os.replace だけでは差し替えの登録が
        # 停電・クラッシュで旧状態へ戻り、受け入れ済みの
        # 接続元が再通知されたり変化を見逃したりしうる。
        # 親ディレクトリも fsync してから保存完了とし、その
        # 固定に失敗したら成功にしないことを合成で確かめる。
        hashes = {"a" * 64}
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            events = []
            real_fsync = os.fsync
            real_replace = os.replace

            def recording_fsync(fd):
                kind = ("dir" if stat.S_ISDIR(os.fstat(fd).st_mode)
                        else "file")
                events.append(f"fsync:{kind}")
                return real_fsync(fd)

            def recording_replace(src, dst):
                events.append("replace")
                return real_replace(src, dst)

            with mock.patch.object(orina_patrol.os, "fsync",
                                   recording_fsync), \
                    mock.patch.object(orina_patrol.os, "replace",
                                      recording_replace):
                self.assertTrue(orina_patrol._write_tailnet_state(
                    state, hashes, None, "plain"))
            self.assertEqual(events,
                             ["fsync:file", "replace", "fsync:dir"])

            def failing_dir_fsync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("synthetic")
                return real_fsync(fd)

            with mock.patch.object(orina_patrol.os, "fsync",
                                   failing_dir_fsync):
                self.assertFalse(orina_patrol._write_tailnet_state(
                    state, {"b" * 64}, None, "plain"))
            # 差し替え済みの新しい状態は戻らず、tmp も残らない
            loaded, _, status, _ = orina_patrol._load_tailnet_state(
                state)
            self.assertEqual((loaded, status), ({"b" * 64}, "ok"))
            self.assertFalse(os.path.exists(state + ".tmp"))


class TailnetExposureTest(unittest.TestCase):
    def status(self, peers, self_node=None):
        return json.dumps({
            "BackendState": "Running",
            "Self": self_node or {"ID": "self-id"},
            "Peer": {f"nodekey:{p['ID']}": p for p in peers}})

    def run_with(self, text):
        def run(cmd, timeout=30):
            self.assertEqual(cmd, ["tailscale", "status", "--json"])
            return 0, text
        return run

    def test_exposure_change_persists_until_accepted(self):
        base = self.status([{"ID": "alpha", "HostName": "host-a"}])
        widened = self.status([
            {"ID": "alpha", "HostName": "host-a",
             "ShareeNode": True, "ExitNodeOption": True,
             "PrimaryRoutes": ["192.168.10.0/24"]},
            {"ID": "beta", "ExitNode": True}])
        # beta は新規端末でもある。分類と件数だけが出て、
        # ホスト名・経路・生の識別子は所見にも状態にも残らない
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            self.assertEqual(orina_patrol.check_tailnet(
                state, run=self.run_with(base)), [])
            for _ in range(2):
                findings = orina_patrol.check_tailnet(
                    state, run=self.run_with(widened))
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-TAILNET-NEW",
                     "R-ORINA-TAILNET-EXPOSURE"])
                exposure = findings[1]
                self.assertEqual(exposure.verdict, "boundary")
                self.assertEqual(exposure.count, 4)
                for label in ("共有端末", "出口ノード候補",
                              "使用中の出口ノード", "サブネット経路"):
                    self.assertIn(label, exposure.summary)
                blob = "".join(f.summary + f.proposal
                               for f in findings)
                for raw in ("alpha", "beta", "host-a", "192.168"):
                    self.assertNotIn(raw, blob)
            orina_patrol.check_tailnet(
                state, run=self.run_with(widened), accept_changes=True)
            self.assertEqual(orina_patrol.check_tailnet(
                state, run=self.run_with(widened)), [])
            with open(state, encoding="utf-8") as f:
                saved = f.read()
            self.assertEqual(json.loads(saved)["version"], 3)
            self.assertEqual(json.loads(saved)["source"], "json")
            for raw in ("alpha", "beta", "192.168"):
                self.assertNotIn(raw, saved)

    def test_v1_state_asks_before_accepting_exposure(self):
        # 旧形式 (端末だけ) では現在の到達範囲を黙って受け入れず、
        # 確認の所見を出してから受け入れる
        text = self.status([{"ID": "alpha", "ShareeNode": True}])
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            hashes = orina_patrol.parse_tailnet_peers(text)
            with open(state, "w", encoding="utf-8") as f:
                json.dump({"version": 1,
                           "peer_hashes": sorted(hashes)}, f)
            findings = orina_patrol.check_tailnet(
                state, run=self.run_with(text))
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-TAILNET-EXPOSURE"])
            self.assertIn("共有端末1件", findings[0].summary)
            orina_patrol.check_tailnet(
                state, run=self.run_with(text), accept_changes=True)
            self.assertEqual(orina_patrol.check_tailnet(
                state, run=self.run_with(text)), [])

    def test_bad_exposure_shape_is_unknown_not_empty(self):
        for peer in ({"ID": "alpha", "ShareeNode": "yes"},
                     {"ID": "alpha", "PrimaryRoutes": "192.168.0.0/16"},
                     {"ID": "alpha", "PrimaryRoutes": [123]}):
            text = self.status([peer])
            self.assertIsNone(
                orina_patrol.parse_tailnet_exposure(text))
            with tempfile.TemporaryDirectory() as tmp:
                state = os.path.join(tmp, "tailnet.json")
                findings = orina_patrol.check_tailnet(
                    state, run=self.run_with(text))
                self.assertEqual(findings[0].rule_id,
                                 "R-ORINA-TAILNET-UNKNOWN")
                self.assertFalse(os.path.exists(state))
        # 自機のサブネット広告も到達範囲に入る
        exposure = orina_patrol.parse_tailnet_exposure(self.status(
            [], self_node={"ID": "self-id",
                           "PrimaryRoutes": ["10.0.0.0/24"]}))
        self.assertEqual(len(exposure["subnet_router"]), 1)
        self.assertNotIn("10.0.0.0", str(exposure))


if __name__ == "__main__":
    unittest.main()
