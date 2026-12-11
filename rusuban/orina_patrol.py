"""Orina 巡回エージェント。

感じる (読み取り巡回) → 判定する (決定的ルール) → 提案する
(対処案と戻し方) までを自動で行う。実行はしない。対処は
本人の承認後にゲート経由で行い、次回巡回で直ったか確かめる。

台帳へは分類と件数だけを残し、生の設定値やアドレスは残さない。
"""

import datetime
import hashlib
import ipaddress
import json
import os
import re
import shutil
import stat
import statistics
import subprocess
import tempfile
import time
from dataclasses import dataclass, field

from . import (guardian, ledger, orina_restore_record,
               orina_revocation, policy)

SOURCE = "orina:patrol"
ACTOR = "orina"
ACTION = "orina_patrol_finding"
# 復元テスト期限がこの日数以内に来たら巡回所見で案内する
# (通知下書きの保守要対応と同じ7日)。
RESTORE_DUE_SOON_DAYS = 7

# ルールと根拠。判定はここに書かれた条件だけで決まる。
RULES = {
    "R-ORINA-PUBLIC-PORT": (
        "boundary",
        "loopback以外で待ち受けるポートは攻撃面になる"),
    "R-ORINA-SSH-PASSWORD": (
        "boundary",
        "SSHのパスワード認証が有効だと総当たりの対象になる"),
    "R-ORINA-LEDGER-BROKEN": (
        "deny",
        "台帳チェーンが切れていると監査の根拠が失われる"),
    "R-ORINA-NO-BASELINE": (
        "boundary",
        "既知接続元の登録がないと普段のログインも異常に見える"),
    "R-ORINA-UPDATES-PENDING": (
        "boundary",
        "未適用の更新があると既知の脆弱性が残る"),
    "R-ORINA-REBOOT-REQUIRED": (
        "boundary",
        "再起動待ちの更新は再起動するまで効いていない"),
    "R-ORINA-UPDATE-UNKNOWN": (
        "boundary",
        "更新状態を確認できない間は最新とは言えない"),
    "R-ORINA-TAILNET-NEW": (
        "boundary",
        "tailnetへの新規端末参加はアカウント侵害の兆候になりうる"),
    "R-ORINA-TAILNET-GONE": (
        "boundary",
        "tailnet端末の消滅は端末喪失や不正な除名の兆候になりうる"),
    "R-ORINA-TAILNET-UNKNOWN": (
        "boundary",
        "tailnet端末を確認できない間は変化なしとは言えない"),
    "R-ORINA-TAILNET-EXPOSURE": (
        "boundary",
        "共有端末・出口ノード・サブネット経路の変化は"
        "tailnetの到達範囲を変える"),
    "R-ORINA-SECRET-PERMS": (
        "boundary",
        "秘密情報ファイルが所有者以外から読める権限だと"
        "鍵や認証情報が漏れる"),
    "R-ORINA-SECRET-UNKNOWN": (
        "boundary",
        "秘密情報ファイルの権限を確認できない間は安全とは言えない"),
    "R-ORINA-HOST-UNREACHABLE": (
        "boundary",
        "巡回対象に到達できない間はその機体の状態を確認できない"),
    "R-ORINA-BACKUP-STALE": (
        "boundary",
        "バックアップの最終成功から24時間超が記録上確定すると"
        "直近の変更を戻せない"),
    "R-ORINA-BACKUP-UNKNOWN": (
        "boundary",
        "バックアップの最終成功を確認できない間は鮮度を"
        "保てているとは言えない"),
    "R-ORINA-RESTORE-DUE-SOON": (
        "boundary",
        "復元テストの四半期期限が7日以内に来たら、期限前に"
        "実施日を決めないと期限切れになる"),
    "R-ORINA-RESTORE-OVERDUE": (
        "boundary",
        "復元テストの四半期期限を過ぎた・合格記録が無い分類は"
        "復旧できるか確かめられていない"),
    "R-ORINA-RESTORE-UNKNOWN": (
        "boundary",
        "復元テスト記録を確認できない間は期限を"
        "保てているとは言えない"),
    "R-ORINA-REVOCATION-STALE": (
        "boundary",
        "失効先インベントリの確認が90日超古いと、事故時に"
        "失効先と手順が現物と合っているか分からない"),
    "R-ORINA-REVOCATION-UNKNOWN": (
        "boundary",
        "失効先インベントリを確認できない間は、失効先を"
        "把握できているとは言えない"),
    "R-ORINA-LISTENING-UNKNOWN": (
        "boundary",
        "待ち受けポートを確認できない間は攻撃面が無いとは言えない"),
    "R-ORINA-CHECK-FAILED": (
        "boundary",
        "巡回ステップ自体が失敗した間はその範囲を確認できていない"),
    "R-ORINA-HOST-OFFLINE": (
        "allow",
        "停止中として登録された機体に到達できないのは想定内"),
    "R-ORINA-OK": (
        "allow",
        "巡回範囲に異常なし"),
}

_HOST_LABEL = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")


@dataclass(frozen=True)
class WindowsHost:
    """巡回対象の Windows 機。label は台帳へ残る分類名で、

    接続先・ユーザー名・アドレスは残さない。expected_offline は
    停止中が想定内の機体 (例: シャットダウン中の FMV) を、
    到達不能のたびに boundary にしないための明示登録。
    """

    label: str
    target: str
    known_hosts: str = ""
    proxy_command: str = ""
    identity: str = ""
    expected_offline: bool = False

    def __post_init__(self):
        if not isinstance(self.label, str) or not _HOST_LABEL.fullmatch(
                self.label):
            raise ValueError("Windows機のlabelが不正")
        if not isinstance(self.target, str) or not self.target or any(
                c in self.target for c in " \t;|&$`\n\r"):
            raise ValueError("SSH対象が不正")
        for value in (self.known_hosts, self.proxy_command,
                      self.identity):
            if not isinstance(value, str) or "\n" in value or "\r" in value:
                raise ValueError("SSH接続設定が不正")
        if not isinstance(self.expected_offline, bool):
            raise ValueError("expected_offline が不正")



@dataclass
class Finding:
    rule_id: str
    subject: str            # 対象の分類 (生の値は入れない)
    summary: str            # 人向けの一文
    proposal: str = ""      # 対処案。実行は承認後
    rollback: str = ""      # 戻し方
    count: int = 1
    task_id: str = ""
    # 原因分類だけ (生の値・出力は入れない)。同じルールでも
    # 取得失敗か既知の状態かで対処と集計が変わる所見に付ける
    cause: str = ""

    @property
    def verdict(self) -> str:
        return RULES[self.rule_id][0]


def _run(cmd, timeout=30):
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=timeout, check=False)
    return proc.returncode, proc.stdout


def parse_listening(text: str) -> list:
    """ss -tln の出力から待ち受けアドレスを取り出す。"""
    addrs = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] != "LISTEN":
            continue
        addrs.append(parts[3])
    return addrs


def is_loopback(addr: str) -> bool:
    host = addr.rsplit(":", 1)[0].strip("[]")
    return host in ("127.0.0.1", "::1") or host.startswith("127.")


def check_listening(run=_run) -> list:
    code, out = run(["ss", "-tln"])
    if code != 0:
        # 取得失敗を「公開ポートなし」と同じ空へ寄せると、
        # 測れていないのに異常なしに見える
        return [Finding(
            rule_id="R-ORINA-LISTENING-UNKNOWN",
            subject="local:listening",
            summary="待ち受けポートを確認できなかった",
            proposal="ss -tln が通る状態か手元で確かめる",
            rollback="確認だけなので戻しは不要")]
    public = [a for a in parse_listening(out) if not is_loopback(a)]
    if not public:
        return []
    ports = sorted({a.rsplit(":", 1)[-1] for a in public})
    return [Finding(
        rule_id="R-ORINA-PUBLIC-PORT",
        subject="local:listening",
        summary=f"loopback以外で待ち受けるポートが{len(public)}件ある",
        proposal="待ち受けを loopback か tailnet 限定へ絞る。"
                 f"対象ポート: {', '.join(ports)}",
        rollback="設定を戻してサービスを再起動する",
        count=len(public))]


def parse_sshd_password_auth(config_text: str):
    """sshd_config から PasswordAuthentication の明示値を読む。

    明示が無ければ None (既定は有効)。
    """
    value = None
    for line in config_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(r"(?i)PasswordAuthentication\s+(\S+)",
                         stripped)
        if match:
            value = match.group(1).lower()
    return value


def check_local_sshd(config_paths=("/etc/ssh/sshd_config",),
                     read=None) -> list:
    read = read or (lambda p: open(p, encoding="utf-8",
                                   errors="replace").read()
                    if os.path.exists(p) else None)
    for path in config_paths:
        text = read(path)
        if text is None:
            continue
        value = parse_sshd_password_auth(text)
        if value == "no":
            return []
        return [Finding(
            rule_id="R-ORINA-SSH-PASSWORD",
            subject="local:sshd",
            summary="この機体のSSHでパスワード認証が"
                    + ("明示的に有効" if value == "yes"
                       else "既定のまま有効"),
            proposal="sshd_config に PasswordAuthentication no を"
                     "追加して sshd を再読み込みする",
            rollback="追加した行を消して再読み込みする")]
    return []


_WINDOWS_CONFIG_REMOTE = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
    "Get-Content C:\\ProgramData\\ssh\\sshd_config "
    "-ErrorAction SilentlyContinue | "
    "Where-Object { $_ -match '^\\s*PasswordAuthentication' }")


def _ssh_cmd(target, remote, *, known_hosts="", proxy_command="",
             identity=""):
    if not target or any(c in target for c in " \t;|&$`"):
        raise ValueError("SSH対象が不正")
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20"]
    if identity:
        cmd += ["-i", identity, "-o", "IdentitiesOnly=yes"]
    if known_hosts:
        cmd += ["-o", f"UserKnownHostsFile={known_hosts}"]
    if proxy_command:
        cmd += ["-o", f"ProxyCommand={proxy_command}"]
    return cmd + [target, remote]


def _host_subject(label: str, part: str) -> str:
    # 従来の単一機の subject は変えず、名前つき機体だけ分ける
    return f"windows:{part}" if label == "windows" \
        else f"windows:{label}:{part}"


def _host_name(label: str) -> str:
    return "Windows機" if label == "windows" else f"Windows機 ({label})"


def _unreachable_finding(host: WindowsHost) -> Finding:
    if host.expected_offline:
        return Finding(
            rule_id="R-ORINA-HOST-OFFLINE",
            subject=_host_subject(host.label, "reachability"),
            summary=f"{_host_name(host.label)}は停止中として"
                    "登録されており到達できない (想定内)",
            proposal="起動したら expected_offline を外して"
                     "巡回対象へ戻す",
            rollback="設定だけなので戻しは不要")
    return Finding(
        rule_id="R-ORINA-HOST-UNREACHABLE",
        subject=_host_subject(host.label, "reachability"),
        summary=f"{_host_name(host.label)}へSSHで到達できず"
                "状態を確認できない",
        proposal="電源・ネットワーク・sshd の状態を手元で確かめる。"
                 "停止中が想定内なら expected_offline として登録する",
        rollback="確認だけなので戻しは不要")


def _sshd_finding(out: str, label: str) -> list:
    value = parse_sshd_password_auth(out)
    if value == "no":
        return []
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=_host_subject(label, "sshd"),
        summary=f"{_host_name(label)}のSSHでパスワード認証が"
                + ("明示的に有効" if value == "yes"
                   else "既定のまま有効"),
        proposal="C:\\ProgramData\\ssh\\sshd_config に "
                 "PasswordAuthentication no を追加し、"
                 "sshd サービスを再起動する。鍵認証で入れることを"
                 "先に確認する",
        rollback="追加した行を消して sshd を再起動する")]


def check_windows_sshd(target: str, *, known_hosts: str = "",
                       proxy_command: str = "", identity: str = "",
                       label: str = "windows",
                       expected_offline: bool = False,
                       run=_run) -> list:
    host = WindowsHost(label, target, known_hosts, proxy_command,
                       identity, expected_offline)
    cmd = _ssh_cmd(target, _WINDOWS_CONFIG_REMOTE,
                   known_hosts=known_hosts,
                   proxy_command=proxy_command, identity=identity)
    code, out = run(cmd, timeout=60)
    if code != 0:
        # 到達不能を「異常なし」と扱わない
        return [_unreachable_finding(host)]
    return _sshd_finding(out, label)


APT_LISTS_MAX_AGE_DAYS = 14
# apt UPDATE-UNKNOWN の原因分類。command-failed だけが取得失敗で、
# lists-missing / lists-stale は apt 自体は成功して一覧の状態が
# 分かったものなので取得失敗には数えない
APT_UNKNOWN_CAUSES = ("command-failed", "lists-missing", "lists-stale")
APT_ACQUISITION_FAILURE_CAUSES = frozenset({"command-failed"})


def parse_apt_upgradable(text: str) -> tuple:
    """apt list --upgradable の出力から (総数, セキュリティ数) を数える。

    パッケージ名は台帳へ残さないため件数だけを返す。
    """
    total = security = 0
    for line in text.splitlines():
        match = re.match(r"^[^/\s]+/(\S+)\s+\S+\s+\S+\s+"
                         r"\[upgradable from:", line.strip())
        if not match:
            continue
        total += 1
        if "-security" in match.group(1):
            security += 1
    return total, security


def _apt_lists_mtime(lists_dir="/var/lib/apt/lists"):
    try:
        mtimes = [os.path.getmtime(os.path.join(lists_dir, name))
                  for name in os.listdir(lists_dir)
                  if os.path.isfile(os.path.join(lists_dir, name))]
    except OSError:
        return None
    return max(mtimes) if mtimes else None


def check_apt_updates(run=_run, exists=os.path.exists,
                      lists_mtime="auto", now=None) -> list:
    """apt の更新状態を読み取りだけで検出する。

    apt update (一覧の取得) や upgrade はしない。手元の一覧が
    古い・無い間は「更新0件」を最新と扱わず unknown にする。
    """
    findings = []
    if exists("/var/run/reboot-required"):
        findings.append(Finding(
            rule_id="R-ORINA-REBOOT-REQUIRED",
            subject="local:reboot",
            summary="この機体は更新の適用に再起動待ち",
            proposal="作業の区切りで再起動し、次回巡回で"
                     "再起動待ちが消えたか確かめる",
            rollback="再起動自体は戻せないため実施時刻を本人が決める"))
    code, out = run(["apt", "list", "--upgradable"])
    if code != 0:
        findings.append(Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN",
            subject="local:apt",
            summary="apt の更新状態を確認できなかった",
            proposal="apt list --upgradable が通る状態か手元で確かめる",
            rollback="確認だけなので戻しは不要",
            cause="command-failed"))
        return findings
    total, security = parse_apt_upgradable(out)
    if total:
        findings.append(Finding(
            rule_id="R-ORINA-UPDATES-PENDING",
            subject="local:apt",
            summary=f"未適用の更新が{total}件ある"
                    f" (うちセキュリティ{security}件)",
            proposal="承認後に apt upgrade を実施し、次回巡回で"
                     "件数が減ったか確かめる",
            rollback="更新は原則戻せないため、実施前に"
                     "対象一覧を本人が確認する",
            count=total))
        return findings
    mtime = _apt_lists_mtime() if lists_mtime == "auto" else lists_mtime
    age_days = None if mtime is None else (
        (time.time() if now is None else now) - mtime) / 86400
    if age_days is None or age_days > APT_LISTS_MAX_AGE_DAYS:
        findings.append(Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN",
            subject="local:apt",
            summary="更新は0件だが apt の一覧が"
                    + ("無い" if age_days is None
                       else f"{int(age_days)}日前のもの")
                    + "ため最新とは言えない",
            proposal="承認後に apt update で一覧を取り直して"
                     "再巡回する",
            rollback="一覧の取得だけなら戻しは不要",
            cause=("lists-missing" if age_days is None
                   else "lists-stale")))
    return findings


# Online=$false でキャッシュ済み情報だけを読み、更新サーバーへ
# 問い合わせない。出すのは件数と再起動待ちの有無だけ。
_WINDOWS_UPDATE_REMOTE = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
    "$reboot = (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\"
    "CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') "
    "-or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\"
    "CurrentVersion\\Component Based Servicing\\RebootPending'); "
    "$session = New-Object -ComObject Microsoft.Update.Session; "
    "$searcher = $session.CreateUpdateSearcher(); "
    "$searcher.Online = $false; "
    "$result = $searcher.Search('IsInstalled=0 and IsHidden=0'); "
    "Write-Output ('PENDING=' + $result.Updates.Count); "
    "Write-Output ('REBOOT=' + [int]$reboot)")


def parse_windows_update_status(text: str):
    """PENDING=n / REBOOT=0|1 の2行だけを受け付ける。無ければ None。"""
    pending = reboot = None
    for line in text.splitlines():
        match = re.match(r"^(PENDING|REBOOT)=(\d+)$", line.strip())
        if not match:
            continue
        if match.group(1) == "PENDING":
            pending = int(match.group(2))
        else:
            reboot = int(match.group(2))
    if pending is None or reboot not in (0, 1):
        return None
    return pending, bool(reboot)


def check_windows_updates(target: str, *, known_hosts: str = "",
                          proxy_command: str = "", identity: str = "",
                          label: str = "windows",
                          run=_run) -> list:
    WindowsHost(label, target, known_hosts, proxy_command, identity)
    cmd = _ssh_cmd(target, _WINDOWS_UPDATE_REMOTE,
                   known_hosts=known_hosts,
                   proxy_command=proxy_command, identity=identity)
    code, out = run(cmd, timeout=120)
    status = parse_windows_update_status(out) if code == 0 else None
    if status is None:
        return [Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN",
            subject=_host_subject(label, "update"),
            summary=f"{_host_name(label)}の Windows Update の"
                    "状態を確認できなかった",
            proposal="Windows機で更新状態を手元で確かめる",
            rollback="確認だけなので戻しは不要")]
    pending, reboot = status
    findings = []
    if pending:
        findings.append(Finding(
            rule_id="R-ORINA-UPDATES-PENDING",
            subject=_host_subject(label, "update"),
            summary=f"{_host_name(label)}の Windows Update の"
                    f"未適用が{pending}件ある"
                    " (キャッシュ済み情報)",
            proposal="承認後に Windows Update を実施し、"
                     "次回巡回で件数が減ったか確かめる",
            rollback="更新は原則戻せないため、実施前に"
                     "対象を本人が確認する",
            count=pending))
    if reboot:
        findings.append(Finding(
            rule_id="R-ORINA-REBOOT-REQUIRED",
            subject=_host_subject(label, "reboot"),
            summary=f"{_host_name(label)}は更新の適用に再起動待ち",
            proposal="作業の区切りで再起動し、次回巡回で"
                     "再起動待ちが消えたか確かめる",
            rollback="再起動自体は戻せないため実施時刻を本人が決める"))
    return findings


TAILNET_EXPOSURE_CATEGORIES = (
    "shared", "exit_option", "exit_in_use", "subnet_router")
_TAILNET_EXPOSURE_LABELS = {
    "shared": "共有端末",
    "exit_option": "出口ノード候補",
    "exit_in_use": "使用中の出口ノード",
    "subnet_router": "サブネット経路を広告する端末",
}
_TAILNET_EXPOSURE_FLAGS = {
    "shared": "ShareeNode",
    "exit_option": "ExitNodeOption",
    "exit_in_use": "ExitNode",
}


def _tailnet_peer_hash(ident: str) -> str:
    return hashlib.sha256(
        f"orina-tailnet-peer|{ident.strip()}".encode()).hexdigest()


def _parse_tailnet_payload(text: str):
    try:
        payload = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("BackendState", "Running") != "Running":
        return None
    if not isinstance(payload.get("Peer"), dict):
        return None
    return payload


def parse_tailnet_peers(text: str):
    """tailscale status --json から端末識別子のハッシュ集合を作る。

    ホスト名・IP・ユーザー名・生の識別子は返さない。形式が
    想定と違う場合は一部だけを数えず None (確認不能) を返す。
    """
    payload = _parse_tailnet_payload(text)
    if payload is None:
        return None
    hashes = set()
    for peer in payload["Peer"].values():
        if not isinstance(peer, dict):
            return None
        ident = peer.get("ID") or peer.get("PublicKey")
        if not isinstance(ident, str) or not ident.strip():
            return None
        hashes.add(_tailnet_peer_hash(ident))
    return hashes


def _plain_address_list(text: str) -> bool:
    """カンマ区切りが全てIPアドレスなら True (値は返さない)。"""
    parts = [part.strip() for part in text.split(",")]
    if not parts or any(not part for part in parts):
        return False
    for part in parts:
        try:
            ipaddress.ip_address(part)
        except ValueError:
            return False
    return True


def parse_tailnet_plain_peers(text: str):
    """`tailscale status` の表示形式から端末名のハッシュ集合を作る。

    `--json` を受け付けないクライアント向けの読み取り経路。
    形式は Connected の1行目、案内文の後に
    ``login server: ...`` と自機アドレス行が続き、
    ピアは ``名前<TAB>アドレス, アドレス`` の行で並ぶ形だけを
    受ける。名前・アドレスは返さず、名前空間を分けたハッシュ
    だけを返す。共有・出口ノード・経路広告はこの形式では
    観測できないため、ここでは扱わない (0件とは言わない)。
    想定と違う行が1つでもあれば一部だけを数えず None
    (確認不能) を返す。経路広告など未知の行が増えた場合も
    確認不能として出る。
    """
    if not isinstance(text, str):
        return None
    lines = text.splitlines()
    if not lines or lines[0].strip() != "Connected":
        return None
    marker = None
    for i, line in enumerate(lines[1:], start=1):
        if line.startswith("login server:"):
            marker = i
            break
    if marker is None or marker + 1 >= len(lines):
        return None
    rest = [line for line in lines[marker + 1:] if line.strip()]
    # 自機アドレス行 (タブなし・アドレスだけ) を読み飛ばす。
    # 自機アドレスが1行も無い形は想定と違うため確認不能にする
    self_addresses = 0
    while rest and "\t" not in rest[0] \
            and _plain_address_list(rest[0].strip()):
        rest.pop(0)
        self_addresses += 1
    if not self_addresses:
        return None
    hashes = set()
    names = set()
    for line in rest:
        name, sep, addresses = line.partition("\t")
        name = name.strip()
        if (not sep or not name
                or any(c.isspace() for c in name)
                or name in names
                or not _plain_address_list(addresses.strip())):
            return None
        names.add(name)
        hashes.add(_tailnet_peer_hash(f"plain-name|{name}"))
    return hashes


def parse_tailnet_exposure(text: str):
    """到達範囲を広げる属性を分類ごとのハッシュ集合で返す。

    共有端末 (他tailnetから共有された端末)・出口ノード候補・
    使用中の出口ノード・サブネット経路 (PrimaryRoutes) を広告
    する端末が対象。自機 (Self) の広告も含める。経路文字列・
    ホスト名・IPは返さない。属性の型が想定と違う場合は一部
    だけを数えず None (確認不能) を返す。属性が無い旧形式は
    その分類なしとして扱う。
    """
    payload = _parse_tailnet_payload(text)
    if payload is None:
        return None
    nodes = list(payload["Peer"].values())
    self_node = payload.get("Self")
    if self_node is not None:
        if not isinstance(self_node, dict):
            return None
        nodes.append(self_node)
    exposure = {cat: set() for cat in TAILNET_EXPOSURE_CATEGORIES}
    for node in nodes:
        if not isinstance(node, dict):
            return None
        ident = node.get("ID") or node.get("PublicKey")
        if node is self_node and not (
                isinstance(ident, str) and ident.strip()):
            ident = "self"
        if not isinstance(ident, str) or not ident.strip():
            return None
        digest = _tailnet_peer_hash(ident)
        for cat, flag in _TAILNET_EXPOSURE_FLAGS.items():
            value = node.get(flag, False)
            if not isinstance(value, bool):
                return None
            if value:
                exposure[cat].add(digest)
        routes = node.get("PrimaryRoutes", [])
        if (not isinstance(routes, list)
                or any(not isinstance(r, str) for r in routes)):
            return None
        if routes:
            exposure["subnet_router"].add(digest)
    return exposure


def _valid_hash_list(hashes) -> bool:
    return (isinstance(hashes, list)
            and all(isinstance(h, str)
                    and re.fullmatch(r"[0-9a-f]{64}", h)
                    for h in hashes)
            and len(set(hashes)) == len(hashes))


def _load_tailnet_state(path: str):
    """(端末ハッシュ, 到達範囲 or None, 状態, 読み取り形式) を返す。

    状態は ok/missing/corrupt。version 1 (端末だけ) は到達範囲
    のベースラインが無いものとして None を返し、黙って現在の
    到達範囲を受け入れない。version 3 は読み取り形式
    (json/plain) を持ち、plain では到達範囲を観測できないため
    exposure は None でなければならない。形式が違うベース
    ライン同士は識別子の作り方が違うため比べない。
    """
    if not os.path.exists(path):
        return None, None, "missing", ""
    try:
        with open(path, encoding="utf-8") as f:
            payload = json.load(f)
        hashes = payload["peer_hashes"]
        if not _valid_hash_list(hashes):
            return None, None, "corrupt", ""
        if payload.get("version") == 1:
            return set(hashes), None, "ok", "json"
        if payload.get("version") == 2:
            source = "json"
        elif payload.get("version") == 3:
            source = payload.get("source")
            if source not in ("json", "plain"):
                return None, None, "corrupt", ""
        else:
            return None, None, "corrupt", ""
        raw = payload["exposure"]
        if raw is None:
            if source != "plain":
                return None, None, "corrupt", ""
            return set(hashes), None, "ok", source
        if (source == "plain"
                or not isinstance(raw, dict)
                or set(raw) != set(TAILNET_EXPOSURE_CATEGORIES)
                or any(not _valid_hash_list(raw[cat])
                       for cat in TAILNET_EXPOSURE_CATEGORIES)):
            return None, None, "corrupt", ""
        exposure = {cat: set(raw[cat])
                    for cat in TAILNET_EXPOSURE_CATEGORIES}
    except (OSError, ValueError, KeyError, TypeError):
        return None, None, "corrupt", ""
    return set(hashes), exposure, "ok", source


def _write_tailnet_state(path: str, hashes, exposure,
                         source: str = "json") -> bool:
    """ハッシュだけを0600で原子的に書く。失敗したら False。"""
    tmp = path + ".tmp"
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)),
                    exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({
                "version": 3,
                "source": source,
                "peer_hashes": sorted(hashes),
                "exposure": None if exposure is None else {
                    cat: sorted(exposure[cat])
                    for cat in TAILNET_EXPOSURE_CATEGORIES},
            }, f)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
        # 本体の fsync と os.replace だけでは差し替え後の
        # ディレクトリ登録が停電・クラッシュで旧状態へ戻り、
        # 受け入れ済みの接続元が再び新規として通知されたり、
        # 新しいベースラインが消えて変化を見逃したりしうる。
        # 親ディレクトリも固定してから保存完了とし、固定に
        # 失敗したら成功にしない (差し替え自体は済んでいる
        # ため新しい状態は残る)。
        parent = os.path.dirname(os.path.abspath(path))
        fd = os.open(parent,
                     os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False
    return True


def _tailnet_unknown(summary: str) -> list:
    return [Finding(
        rule_id="R-ORINA-TAILNET-UNKNOWN",
        subject="tailnet:peers",
        summary=summary,
        proposal="tailscale status が通る状態か手元で確かめる。"
                 "状態ファイルが壊れている場合は中身を確認してから"
                 "作り直す",
        rollback="確認だけなので戻しは不要。"
                 "壊れた状態ファイルは上書きしていない")]


def _tailnet_exposure_finding(current, baseline) -> list:
    """到達範囲の変化を分類と件数だけで所見にする。"""
    if baseline is None:
        present = [(cat, len(current[cat]))
                   for cat in TAILNET_EXPOSURE_CATEGORIES
                   if current[cat]]
        detail = ("、".join(
            f"{_TAILNET_EXPOSURE_LABELS[cat]}{n}件"
            for cat, n in present) or "該当なし")
        return [Finding(
            rule_id="R-ORINA-TAILNET-EXPOSURE",
            subject="tailnet:exposure",
            summary="tailnet到達範囲のベースラインがまだ無い"
                    f" (現在: {detail})",
            proposal="管理画面で共有・出口ノード・サブネット経路の"
                     "承認が意図どおりか確かめる。意図どおりなら "
                     "--accept-tailnet-changes で現在の到達範囲を"
                     "ベースラインとして受け入れる。覚えがなければ"
                     "承認後に共有・経路承認・ACLを取り消す",
            rollback="受け入れを取り消す場合は状態ファイルを"
                     "以前の内容へ戻す。共有や経路の取り消しは"
                     "再共有・再承認で戻せる",
            count=sum(n for _cat, n in present) or 1)]
    changes = []
    total = 0
    for cat in TAILNET_EXPOSURE_CATEGORIES:
        added = len(current[cat] - baseline[cat])
        removed = len(baseline[cat] - current[cat])
        if added or removed:
            changes.append(
                f"{_TAILNET_EXPOSURE_LABELS[cat]}"
                f" 増{added}件・減{removed}件")
            total += added + removed
    if not changes:
        return []
    return [Finding(
        rule_id="R-ORINA-TAILNET-EXPOSURE",
        subject="tailnet:exposure",
        summary="tailnetの到達範囲が変わった ("
                + "、".join(changes) + ")",
        proposal="管理画面で共有・出口ノード・サブネット経路の"
                 "変更が自分の操作か確かめる。覚えがなければ"
                 "承認後に共有・経路承認・ACLを取り消し、"
                 "端末の鍵やセッションを見直す。意図した変更なら "
                 "--accept-tailnet-changes で受け入れる",
        rollback="受け入れを取り消す場合は状態ファイルを"
                 "以前の内容へ戻す。共有や経路の取り消しは"
                 "再共有・再承認で戻せる",
        count=total)]


def check_tailnet(state_path: str, run=_run,
                  accept_changes: bool = False) -> list:
    """tailnet端末と到達範囲の変化をベースラインと比べて検出する。

    読み取りのみ (tailscale status)。端末の新規参加・消滅に
    加え、共有端末・出口ノード・サブネット経路の増減も見る。
    `--json` が使えないクライアント (終了コード非0) では表示
    形式を読む経路へ落ち、端末の増減だけを見る。その形式では
    到達範囲を観測できないため0件とは扱わない。JSONが返った
    のに形が崩れている場合は表示形式へ落とさず確認不能に
    する。オフラインの端末は一覧に残るため消滅とは扱わない。
    変化は本人が確認して accept_changes で受け入れるまで
    ベースラインへ取り込まず、次回巡回でも所見として残る。
    読み取り形式がベースラインと違う場合も、識別子の作り方
    が違うため増減とは扱わず、確認して受け入れるまで
    確認不能の所見を残す。初回だけ現在の構成をベースライン
    として記録する。ACL・共有・経路承認の変更は行わない
    (承認後の対処)。
    """
    code, out = run(["tailscale", "status", "--json"])
    source = "json"
    current = parse_tailnet_peers(out) if code == 0 else None
    exposure = parse_tailnet_exposure(out) if code == 0 else None
    if code != 0:
        plain_code, plain_out = run(["tailscale", "status"])
        if plain_code == 0:
            current = parse_tailnet_plain_peers(plain_out)
            if current is not None:
                source = "plain"
                exposure = None
    if current is None or (source == "json" and exposure is None):
        return _tailnet_unknown("tailnet端末を確認できなかった")
    (baseline, baseline_exposure, state,
     baseline_source) = _load_tailnet_state(state_path)
    if state == "corrupt":
        return _tailnet_unknown(
            "tailnet端末のベースラインが壊れているため比べられない")
    if state == "missing":
        if not _write_tailnet_state(state_path, current, exposure,
                                    source):
            return _tailnet_unknown(
                "tailnet端末のベースラインを記録できなかった")
        return []
    if baseline_source != source:
        findings = _tailnet_unknown(
            "tailnet端末の読み取り形式が変わったため"
            "ベースラインと比べられない")
        if accept_changes and not _write_tailnet_state(
                state_path, current, exposure, source):
            findings += _tailnet_unknown(
                "tailnet端末の変化を受け入れとして記録できなかった")
        return findings
    findings = []
    new = current - baseline
    gone = baseline - current
    if new:
        findings.append(Finding(
            rule_id="R-ORINA-TAILNET-NEW",
            subject="tailnet:peers",
            summary=f"tailnetに新しい端末が{len(new)}件ある",
            proposal="自分の端末か管理画面で確かめる。覚えがなければ"
                     "承認後に端末を除名し鍵やセッションを見直す。"
                     "自分の端末なら --accept-tailnet-changes で"
                     "受け入れる",
            rollback="受け入れを取り消す場合は状態ファイルを"
                     "以前の内容へ戻す。除名した端末は再参加が必要",
            count=len(new)))
    if gone:
        findings.append(Finding(
            rule_id="R-ORINA-TAILNET-GONE",
            subject="tailnet:peers",
            summary=f"tailnetから消えた端末が{len(gone)}件ある",
            proposal="自分で除名したか、端末の紛失・故障でないか"
                     "確かめる。意図した消滅なら "
                     "--accept-tailnet-changes で受け入れる",
            rollback="受け入れを取り消す場合は状態ファイルを"
                     "以前の内容へ戻す",
            count=len(gone)))
    if exposure is not None:
        findings += _tailnet_exposure_finding(
            exposure, baseline_exposure)
    if findings and accept_changes:
        if not _write_tailnet_state(state_path, current, exposure,
                                    source):
            findings += _tailnet_unknown(
                "tailnet端末の変化を受け入れとして記録できなかった")
    return findings


def default_secret_targets(home: str = "") -> list:
    """既定の秘密情報ファイル候補 (分類, パス, 種別) を返す。

    存在しないものは点検側で黙って飛ばす。ここではパスを
    組み立てるだけで、ファイルは開かない。
    """
    home = home or os.path.expanduser("~")
    join = os.path.join
    targets = [
        ("ssh-dir", join(home, ".ssh"), "dir"),
        ("aws-dir", join(home, ".aws"), "dir"),
        ("aws-credentials", join(home, ".aws", "credentials"),
         "file"),
        ("gnupg-dir", join(home, ".gnupg"), "dir"),
        ("netrc", join(home, ".netrc"), "file"),
        ("docker-config", join(home, ".docker", "config.json"),
         "file"),
        ("kube-config", join(home, ".kube", "config"), "file"),
        ("env-file", join(home, ".env"), "file"),
        ("orina-config", join(home, ".orina", "config.json"),
         "file"),
    ]
    for name in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"):
        targets.append(
            ("ssh-private-key", join(home, ".ssh", name), "file"))
    return targets


_SECRET_CATEGORY = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")

_SECRET_REASONS = {
    "group-other": "所有者以外にも権限が開いている",
    "special-bits": "setuid 等の特殊ビットが立っている",
    "owner": "所有者が巡回を実行するユーザーと違う",
    "stat-failed": "権限を確認できなかった",
    "wrong-type": "想定したファイル・ディレクトリの形ではない",
}


def check_secret_permissions(home: str = "", extra_paths=(),
                             lstat_fn=os.lstat, stat_fn=os.stat,
                             euid=None) -> list:
    """秘密情報ファイルの権限だけを点検する。中身は開かない。

    lstat / stat のメタデータ (権限・所有者・種別) だけを見て、
    グループ・他者への権限、特殊ビット、所有者の不一致を
    boundary とする。存在しない候補は異常ではないので飛ばし、
    確認できないもの (壊れたリンク・種別違い等) は安全と
    扱わず unknown にする。台帳へ残る summary / subject には
    パスを入れず分類と件数だけにし、パスは本人の画面に出る
    提案文にだけ含める。権限の変更は承認後のためしない。
    """
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else None
    targets = list(default_secret_targets(home)) if home is not None \
        else []
    for item in extra_paths:
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            category, path = item[0], item[1]
            kind = item[2] if len(item) > 2 else "any"
        else:
            category, path, kind = "specified", item, "any"
        if not isinstance(category, str) or \
                not _SECRET_CATEGORY.match(category):
            category = "specified"
        if kind not in ("file", "dir", "any"):
            kind = "any"
        targets.append((category, str(path), kind))

    grouped = {}  # (rule_id, category, reason) -> [paths]
    for category, path, kind in targets:
        try:
            info = lstat_fn(path)
        except FileNotFoundError:
            continue  # 無いものは異常ではない
        except OSError:
            grouped.setdefault(
                ("R-ORINA-SECRET-UNKNOWN", category,
                 "stat-failed"), []).append(path)
            continue
        if stat.S_ISLNK(info.st_mode):
            try:
                info = stat_fn(path)  # リンク先の権限を見る
            except OSError:
                grouped.setdefault(
                    ("R-ORINA-SECRET-UNKNOWN", category,
                     "stat-failed"), []).append(path)
                continue
        is_file = stat.S_ISREG(info.st_mode)
        is_dir = stat.S_ISDIR(info.st_mode)
        if (kind == "file" and not is_file) or \
                (kind == "dir" and not is_dir) or \
                (kind == "any" and not (is_file or is_dir)):
            grouped.setdefault(
                ("R-ORINA-SECRET-UNKNOWN", category,
                 "wrong-type"), []).append(path)
            continue
        if info.st_mode & 0o077:
            grouped.setdefault(
                ("R-ORINA-SECRET-PERMS", category,
                 "group-other"), []).append(path)
        if info.st_mode & 0o7000:
            grouped.setdefault(
                ("R-ORINA-SECRET-PERMS", category,
                 "special-bits"), []).append(path)
        # root で巡回する場合は所有者違いが通常運用でも起きる
        # ため、その場合だけ所有者判定をしない
        if euid not in (None, 0) and info.st_uid != euid:
            grouped.setdefault(
                ("R-ORINA-SECRET-PERMS", category,
                 "owner"), []).append(path)

    findings = []
    for (rule_id, category, reason), paths in sorted(grouped.items()):
        shown = ", ".join(paths)
        if rule_id == "R-ORINA-SECRET-PERMS":
            proposal = (
                "承認後に所有者だけの権限へ絞る"
                f" (ファイルは chmod 600、ディレクトリは chmod 700): "
                f"{shown}。絞る前に共有が必要な相手がいないか確かめる")
            rollback = "元の権限へ戻す (戻すと漏えい面も戻る)"
        else:
            proposal = f"手元で実体と権限を確かめる: {shown}"
            rollback = "確認だけなので戻しは不要"
        findings.append(Finding(
            rule_id=rule_id,
            subject=f"secret:{category}",
            summary=f"秘密情報ファイル ({category}) が{len(paths)}件、"
                    + _SECRET_REASONS[reason],
            proposal=proposal,
            rollback=rollback,
            count=len(paths)))
    return findings


def check_ledger(path: str) -> list:
    payload = ledger.verify(path)
    if payload["ok"]:
        return []
    return [Finding(
        rule_id="R-ORINA-LEDGER-BROKEN",
        subject="ledger",
        summary=f"台帳チェーンが{payload['broken_at']}行目で"
                f"切れている ({payload['reason']})",
        proposal="台帳への追記を止め、バックアップと突き合わせて"
                 "改変か破損かを切り分ける",
        rollback="切り分けが終わるまで復元しない")]


def _write_synthetic_ledger(path: str, rows: int) -> None:
    """巡回所見と同形の合成台帳を書く (実台帳には触れない)。

    append は追記のたびに全行を走査するため、大きな合成台帳を
    append で作ると構築自体が二乗時間になる。ここでは append が
    書く欄の並び・hash・prev_hash の連なりをそのまま組み立て、
    測定前に ledger.verify を通ることを呼び出し側で確かめる。
    ts は未来にならないよう現在から行数分だけ遡って1分間隔で置く。
    """
    verdict, quote = RULES["R-ORINA-SSH-PASSWORD"]
    canonical = hashlib.sha256(
        b"R-ORINA-SSH-PASSWORD|sshd").hexdigest()
    base = datetime.datetime.now(ledger.JST).replace(
        microsecond=0) - datetime.timedelta(seconds=60 * rows + 3600)
    prev_hash = "genesis:empty"
    with open(path, "w", encoding="utf-8") as handle:
        for index in range(rows):
            record = {
                "schema": ledger.SCHEMA_VERSION,
                "task_id": f"{index:032x}",
                "ts": (base + datetime.timedelta(
                    seconds=60 * index)).isoformat(timespec="seconds"),
                "tier": "light",
                "source": SOURCE,
                "actor": ACTOR,
                "action": ACTION,
                "target": canonical[:16],
                "input_hash": canonical,
                "decision": verdict,
                "rule_id": "R-ORINA-SSH-PASSWORD",
                "rule_quote": quote,
                "decision_reason": "SSHのパスワード認証が有効になっている",
                "executor": "",
                "ai_called": False,
                "result": "observed",
                "duration_ms": None,
                "policy_version": policy.POLICY_VERSION,
                "effect_digest": "",
                "scope": "",
                "prev_hash": prev_hash,
                "detail": {"count": 1, "subject": "sshd"},
            }
            record["hash"] = ledger._record_hash(record)
            prev_hash = record["hash"]
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def measure_ledger_verify_scaling(
        sizes=(0, 45, 100, 500, 1000, 5000, 10000), repeats=10,
        clock=time.perf_counter) -> dict:
    """台帳検証ステップの所要時間が台帳行数でどう伸びるか測る。

    合成台帳 (巡回所見と同形) を一時ディレクトリへ作り、
    check_ledger を repeats 回測って中央値・最小・最大と
    1行あたりの中央値を返す。あわせて行数>0 の中央値へ
    直線を当てはめた傾き (ms/行) と切片を返す。実台帳は
    読まない。合成台帳が検証を通らなければ測定せず止める
    (壊れた台帳は途中で走査が止まり、伸びを測れないため)。
    """
    sizes = tuple(sizes)
    if (not sizes or any(type(n) is not int or n < 0 for n in sizes)
            or type(repeats) is not int or repeats < 1):
        raise ValueError("測定条件が不正")
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for size in sizes:
            path = os.path.join(tmp, f"synthetic-{size}.jsonl")
            _write_synthetic_ledger(path, size)
            payload = ledger.verify(path)
            if not payload["ok"] or payload["rows"] != size:
                raise ValueError("合成台帳が検証を通らない")
            durations = []
            for _ in range(repeats):
                started = clock()
                findings = check_ledger(path)
                durations.append(
                    max(0.0, clock() - started) * 1000)
                if findings:
                    raise ValueError("合成台帳が検証を通らない")
            median_ms = statistics.median(durations)
            rows.append({
                "rows": size,
                "bytes": os.path.getsize(path),
                "repeats": repeats,
                "median_ms": round(median_ms, 3),
                "min_ms": round(min(durations), 3),
                "max_ms": round(max(durations), 3),
                "median_us_per_row": (
                    round(median_ms * 1000 / size, 1) if size else None),
            })
    points = [(r["rows"], r["median_ms"]) for r in rows if r["rows"]]
    slope = intercept = None
    if len(points) >= 2:
        mean_x = statistics.fmean(x for x, _ in points)
        mean_y = statistics.fmean(y for _, y in points)
        denom = sum((x - mean_x) ** 2 for x, _ in points)
        if denom:
            slope = sum((x - mean_x) * (y - mean_y)
                        for x, y in points) / denom
            intercept = mean_y - slope * mean_x
    return {
        "synthetic": True,
        "rows": rows,
        "slope_ms_per_row": (
            round(slope, 6) if slope is not None else None),
        "intercept_ms": (
            round(intercept, 3) if intercept is not None else None),
    }


def measure_ledger_append_scaling(
        sizes=(0, 45, 100, 500, 1000, 5000, 10000), repeats=10,
        findings=1, clock=time.perf_counter) -> dict:
    """台帳への所見記録 (追記側) の所要時間が行数でどう伸びるか測る。

    合成台帳 (巡回所見と同形) を一時ディレクトリへ作り、
    repeats 回とも同じ行数から始めて findings 件の所見を
    巡回記録と同じ形で ledger.append し、合計の中央値・
    最小・最大と1件あたりの中央値を返す。append は追記の
    たびに全行を走査して prev_hash を確かめ、fsync まで
    するため、検証側 (check_ledger) と違い固定費も含む。
    あわせて行数>0 の1件あたり中央値へ直線を当てはめた
    傾き (ms/行) と切片を返す。実台帳は読まない。合成台帳
    が検証を通らなければ測定せず止める。最後の追記後も
    検証を通ることを確かめる。
    """
    sizes = tuple(sizes)
    if (not sizes or any(type(n) is not int or n < 0 for n in sizes)
            or type(repeats) is not int or repeats < 1
            or type(findings) is not int or findings < 1):
        raise ValueError("測定条件が不正")
    verdict, quote = RULES["R-ORINA-SSH-PASSWORD"]
    decision = policy.Decision(
        verdict, "R-ORINA-SSH-PASSWORD", quote,
        "SSHのパスワード認証が有効になっている")
    canonical = hashlib.sha256(
        b"R-ORINA-SSH-PASSWORD|sshd").hexdigest()
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for size in sizes:
            base = os.path.join(tmp, f"synthetic-{size}.jsonl")
            work = os.path.join(tmp, f"work-{size}.jsonl")
            _write_synthetic_ledger(base, size)
            payload = ledger.verify(base)
            if not payload["ok"] or payload["rows"] != size:
                raise ValueError("合成台帳が検証を通らない")
            durations = []
            for _ in range(repeats):
                # 毎回同じ行数から始める。コピーは計測の外
                shutil.copyfile(base, work)
                started = clock()
                for _ in range(findings):
                    ledger.append(
                        work, tier="light", source=SOURCE,
                        actor=ACTOR, action=ACTION,
                        decision=decision, input_text=canonical,
                        target=canonical[:16], result="observed",
                        policy_version=policy.POLICY_VERSION,
                        detail={"count": 1, "subject": "sshd"})
                durations.append(
                    max(0.0, clock() - started) * 1000)
            payload = ledger.verify(work)
            if not payload["ok"] or payload["rows"] != size + findings:
                raise ValueError("追記後の合成台帳が検証を通らない")
            median_ms = statistics.median(durations)
            per_finding_ms = median_ms / findings
            rows.append({
                "rows": size,
                "bytes": os.path.getsize(base),
                "repeats": repeats,
                "findings": findings,
                "median_ms": round(median_ms, 3),
                "min_ms": round(min(durations), 3),
                "max_ms": round(max(durations), 3),
                "median_ms_per_finding": round(per_finding_ms, 3),
                "median_us_per_row": (
                    round(per_finding_ms * 1000 / size, 1)
                    if size else None),
            })
    points = [(r["rows"], r["median_ms_per_finding"])
              for r in rows if r["rows"]]
    slope = intercept = None
    if len(points) >= 2:
        mean_x = statistics.fmean(x for x, _ in points)
        mean_y = statistics.fmean(y for _, y in points)
        denom = sum((x - mean_x) ** 2 for x, _ in points)
        if denom:
            slope = sum((x - mean_x) * (y - mean_y)
                        for x, y in points) / denom
            intercept = mean_y - slope * mean_x
    return {
        "synthetic": True,
        "rows": rows,
        "slope_ms_per_row": (
            round(slope, 6) if slope is not None else None),
        "intercept_ms": (
            round(intercept, 3) if intercept is not None else None),
    }


def check_baseline(path: str) -> list:
    baseline = guardian.load_baseline(path)
    if baseline["known_sources"] or baseline["known_fingerprints"]:
        return []
    return [Finding(
        rule_id="R-ORINA-NO-BASELINE",
        subject="baseline",
        summary="既知接続元が未登録",
        proposal="自分の端末のtailnet IPか鍵指紋を "
                 "guardian-baseline.json へ登録する",
        rollback="登録を消せば元に戻る")]


def check_backup_freshness(record_path: str, as_of=None) -> list:
    """復元テスト記録からバックアップ鮮度を読み取りだけで見る。

    分類ごとに最新の実施記録だけを使い、その時点の
    last_success_age_hours に実施日からの経過の下限を足して
    24時間を超えることが確定する分類を boundary にする。
    実施日は日付だけなので、経過は (日数-1)*24 時間を下限とし、
    境界付近で確定できないものは古いとは言わない。新しい成功が
    記録されていないだけの可能性を含むため、所見は「記録上」と
    明示し、対処は最終成功の確認と記録更新の提案まで。記録が
    読めない・実施済み記録が無い・最終成功からの経過が未記録の
    分類は unknown とし、鮮度が保てているとは扱わない。所見が
    無いことは現在も24時間以内である証明ではない (記録の更新
    頻度に依存する)。ファイルは書き換えず、パスや記録の自由文は
    所見・台帳へ残さない。
    """
    if as_of is None:
        as_of = datetime.date.today()
    if not isinstance(as_of, datetime.date) or isinstance(
            as_of, datetime.datetime):
        raise ValueError("as_of は日付で書く")
    try:
        doc = orina_restore_record.load(record_path)
    except orina_restore_record.RecordError:
        return [Finding(
            rule_id="R-ORINA-BACKUP-UNKNOWN",
            subject="backup",
            summary="復元テスト記録を読めずバックアップの"
                    "最終成功を確認できない",
            proposal="記録ファイルの置き場と形を確認する "
                     "(orina restore-record-check)。"
                     "バックアップ自体の実行は承認後",
            rollback="記録を直す前に元のファイルを消さない")]
    latest = {}
    for record in doc["records"]:
        if record["tested_on"] is None:
            continue
        category = record["category"]
        prev = latest.get(category)
        if prev is None or record["tested_on"] > prev[0]:
            latest[category] = (record["tested_on"], [record])
        elif record["tested_on"] == prev[0]:
            prev[1].append(record)
    if not latest:
        return [Finding(
            rule_id="R-ORINA-BACKUP-UNKNOWN",
            subject="backup",
            summary="実施済みの復元テスト記録が無くバックアップの"
                    "最終成功を確認できない",
            proposal="復元テストを実施して最終成功からの経過を"
                     "記録する (手順は "
                     "docs/orina-backup-restore-test.md)。"
                     "復元の実行は承認後",
            rollback="記録が無い間は鮮度を保てていると扱わない")]
    stale, unknown = [], []
    for category in orina_restore_record.CATEGORIES:
        if category not in latest:
            continue
        tested_on, rows = latest[category]
        ages = [r["last_success_age_hours"] for r in rows]
        if any(age is None for age in ages):
            unknown.append(category)
            continue
        days = (as_of - datetime.date.fromisoformat(tested_on)).days
        elapsed_lower = max(0, days - 1) * 24 if days >= 1 else 0
        if max(ages) + elapsed_lower > orina_restore_record.FRESH_HOURS:
            stale.append(category)
    findings = []
    if stale:
        findings.append(Finding(
            rule_id="R-ORINA-BACKUP-STALE",
            subject="backup",
            summary="記録上、バックアップの最終成功から"
                    f"{orina_restore_record.FRESH_HOURS}時間超が"
                    f"確定する分類が{len(stale)}件ある "
                    f"({', '.join(stale)})。"
                    "新しい成功が未記録の可能性を含む",
            proposal="各分類のバックアップ最終成功を確認し、"
                     "成功していれば記録を更新、止まっていれば"
                     "原因を確認する。実行・設定変更は承認後",
            rollback="古い世代を消さず、確認が終わるまで"
                     "復元先を上書きしない",
            count=len(stale)))
    if unknown:
        findings.append(Finding(
            rule_id="R-ORINA-BACKUP-UNKNOWN",
            subject="backup",
            summary="最終成功からの経過が未記録で鮮度を"
                    f"確認できない分類が{len(unknown)}件ある "
                    f"({', '.join(unknown)})",
            proposal="次回の復元テストで最終成功からの経過を"
                     "記録する。復元の実行は承認後",
            rollback="記録が無い間は鮮度を保てていると扱わない",
            count=len(unknown)))
    return findings


def check_restore_deadline(record_path: str, as_of=None) -> list:
    """復元テストの四半期期限の到来を読み取りだけで見る。

    分類ごとに最後の合格日から QUARTER_DAYS (92日) 後を期限とし、
    期限が今日から RESTORE_DUE_SOON_DAYS (7日) 以内に来る分類を
    due-soon、期限を過ぎた分類と合格記録が無い分類を overdue と
    して boundary にする (週次サマリ・通知下書きの保守要対応と
    同じ物差し)。期限当日は期限切れではなく到来として扱い、
    8日先はまだ案内しない。不合格・未確認・未実施の placeholder
    は合格に数えず、期限を延ばさない。記録が読めない場合は
    unknown とし、期限を保てているとは扱わない。所見が無いことは
    記録に無い対象まで復旧できる証明ではない。所見へ残すのは
    分類・件数・期限日だけで、パスや記録の自由文は残さない。
    ファイルは書き換えず、復元の実行はしない。対処は実施日の
    決定と記録更新の提案まで。
    """
    if as_of is None:
        as_of = datetime.date.today()
    if not isinstance(as_of, datetime.date) or isinstance(
            as_of, datetime.datetime):
        raise ValueError("as_of は日付で書く")
    try:
        doc = orina_restore_record.load(record_path)
    except orina_restore_record.RecordError:
        return [Finding(
            rule_id="R-ORINA-RESTORE-UNKNOWN",
            subject="restore_deadline",
            summary="復元テスト記録を読めず四半期期限を"
                    "確かめられない",
            proposal="記録ファイルの置き場と形を確認する "
                     "(orina restore-record-check)。"
                     "復元の実行は承認後",
            rollback="記録を直す前に元のファイルを消さない")]
    last_pass = {}
    for record in doc["records"]:
        if record["tested_on"] is None or record["result"] != "pass":
            continue
        category = record["category"]
        if category not in last_pass or \
                record["tested_on"] > last_pass[category]:
            last_pass[category] = record["tested_on"]
    overdue, never, due_soon = [], [], []
    for category in orina_restore_record.CATEGORIES:
        passed = last_pass.get(category)
        if passed is None:
            never.append(category)
            continue
        due = datetime.date.fromisoformat(passed) + datetime.timedelta(
            days=orina_restore_record.QUARTER_DAYS)
        if as_of > due:
            overdue.append((category, due))
        elif (due - as_of).days <= RESTORE_DUE_SOON_DAYS:
            due_soon.append((category, due))
    findings = []
    if overdue or never:
        parts = []
        if overdue:
            parts.append("期限切れ: " + ", ".join(
                f"{c} (期限 {due.isoformat()})"
                for c, due in overdue))
        if never:
            parts.append("合格記録なし: " + ", ".join(never))
        findings.append(Finding(
            rule_id="R-ORINA-RESTORE-OVERDUE",
            subject="restore_deadline",
            summary="復元テストの四半期期限を過ぎた・合格記録が"
                    f"無い分類が{len(overdue) + len(never)}件ある "
                    f"({' / '.join(parts)})",
            proposal="各分類の復元テスト実施日を決めて記録する "
                     "(手順は "
                     "docs/orina-backup-restore-test.md)。"
                     "復元の実行は承認後",
            rollback="合格記録が無い間は復旧できると扱わない",
            count=len(overdue) + len(never)))
    if due_soon:
        findings.append(Finding(
            rule_id="R-ORINA-RESTORE-DUE-SOON",
            subject="restore_deadline",
            summary=f"復元テストの四半期期限が"
                    f"{RESTORE_DUE_SOON_DAYS}日以内に来る分類が"
                    f"{len(due_soon)}件ある (" + ", ".join(
                        f"{c} (期限 {due.isoformat()})"
                        for c, due in due_soon) + ")",
            proposal="期限前に復元テストの実施日を決める "
                     "(手順は "
                     "docs/orina-backup-restore-test.md)。"
                     "復元の実行は承認後",
            rollback="期限を過ぎたら期限切れとして扱い直す",
            count=len(due_soon)))
    return findings


def check_revocation_inventory(inventory_path: str, as_of=None) -> list:
    """失効先インベントリの確認の古さを読み取りだけで見る。

    失効済み (revoked) 以外の entry について、last_reviewed が
    STALE_DAYS (90日) より古いものを stale、未確認 (null) と
    未来の日付を確認不能として boundary にする。ちょうど90日は
    古いとは言わない (orina_revocation.summarize と同じ物差し)。
    entry が1件も無い・読めない・形が違う場合も確認不能とし、
    失効先を把握できているとは扱わない。全件失効済みなら
    確認の古さは問わない。所見が無いことはインベントリが
    漏れなく完全である証明ではない (載っていない鍵・トークンは
    この確認では見えない)。所見へ残すのは分類と件数だけで、
    entry_id・パス・値は残さない。ファイルは書き換えず、失効・
    差し替えの実行はしない。対処は現物との突き合わせと
    last_reviewed 更新の提案まで。
    """
    if as_of is None:
        as_of = datetime.date.today()
    if not isinstance(as_of, datetime.date) or isinstance(
            as_of, datetime.datetime):
        raise ValueError("as_of は日付で書く")
    try:
        doc = orina_revocation.load(inventory_path)
    except orina_revocation.InventoryError:
        return [Finding(
            rule_id="R-ORINA-REVOCATION-UNKNOWN",
            subject="revocation_inventory",
            summary="失効先インベントリを読めず確認の古さを"
                    "確かめられない",
            proposal="インベントリの置き場と形を確認する "
                     "(orina revocation-check)。"
                     "失効・差し替えの実行は承認後",
            rollback="直す前に元のファイルを消さない")]
    entries = [e for e in doc["entries"]
               if e["status"] != "revoked"]
    if not doc["entries"]:
        return [Finding(
            rule_id="R-ORINA-REVOCATION-UNKNOWN",
            subject="revocation_inventory",
            summary="失効先インベントリに entry が無く失効先を"
                    "把握できているか確かめられない",
            proposal="鍵・トークンの用途分類を記入する "
                     "(orina revocation-template)。"
                     "値は書かない",
            rollback="記入が無い間は把握できていると扱わない")]
    stale, unknown = [], []
    for entry in entries:
        reviewed = entry["last_reviewed"]
        if reviewed is None:
            unknown.append(entry)
            continue
        days = (as_of - datetime.date.fromisoformat(reviewed)).days
        if days < 0:
            unknown.append(entry)
        elif days > orina_revocation.STALE_DAYS:
            stale.append(entry)

    def kinds(rows):
        counts = {}
        for row in rows:
            counts[row["kind"]] = counts.get(row["kind"], 0) + 1
        return ", ".join(f"{kind} {counts[kind]}件"
                         for kind in orina_revocation.KINDS
                         if kind in counts)

    findings = []
    if stale:
        findings.append(Finding(
            rule_id="R-ORINA-REVOCATION-STALE",
            subject="revocation_inventory",
            summary=f"失効先インベントリの確認が"
                    f"{orina_revocation.STALE_DAYS}日超古い "
                    f"entry が{len(stale)}件ある ({kinds(stale)})",
            proposal="各 entry が今も有効か・失効手順が現物と"
                     "合うかを突き合わせて last_reviewed を"
                     "更新する。失効・差し替えの実行は承認後",
            rollback="古い entry を消さず、失効済みなら "
                     "status を revoked へ寄せる",
            count=len(stale)))
    if unknown:
        findings.append(Finding(
            rule_id="R-ORINA-REVOCATION-UNKNOWN",
            subject="revocation_inventory",
            summary="確認日が未記録か未来で古さを確かめられない "
                    f"entry が{len(unknown)}件ある "
                    f"({kinds(unknown)})",
            proposal="現物と突き合わせて確認日を記録する。"
                     "失効・差し替えの実行は承認後",
            rollback="記録が無い間は把握できていると扱わない",
            count=len(unknown)))
    return findings


def check_windows_host(host: WindowsHost, run=_run,
                       clock=time.perf_counter, timing=None) -> list:
    """1台分を巡回する。到達不能なら所見1件で止め、更新確認を

    重ねて同じ原因の boundary を増やさない。他の機体の巡回は
    呼び出し側で続ける。timing へは SSH 2回分 (sshd 設定・
    更新状態) の所要時間と結果分類だけを残し、接続先や出力は
    残さない。到達不能時は更新側を呼ばないため1件だけ残る。
    """
    if not isinstance(host, WindowsHost):
        raise ValueError("WindowsHost が必要")

    def note(part, started, outcome):
        if timing is not None:
            timing.append({
                "part": part,
                "duration_ms": round(
                    max(0.0, clock() - started) * 1000, 3),
                "outcome": outcome,
            })

    cmd = _ssh_cmd(host.target, _WINDOWS_CONFIG_REMOTE,
                   known_hosts=host.known_hosts,
                   proxy_command=host.proxy_command,
                   identity=host.identity)
    started = clock()
    code, out = run(cmd, timeout=60)
    if code != 0:
        note("sshd", started,
             "offline" if host.expected_offline else "unreachable")
        return [_unreachable_finding(host)]
    note("sshd", started, "ok")
    findings = _sshd_finding(out, host.label)
    started = clock()
    updates = check_windows_updates(
        host.target, known_hosts=host.known_hosts,
        proxy_command=host.proxy_command, identity=host.identity,
        label=host.label, run=run)
    note("update", started,
         "unknown" if any(f.rule_id == "R-ORINA-UPDATE-UNKNOWN"
                          for f in updates) else "ok")
    return findings + updates


def normalize_windows_hosts(windows_ssh: str = "",
                            ssh_known_hosts: str = "",
                            ssh_proxy: str = "",
                            ssh_identity: str = "",
                            windows_hosts=()) -> list:
    """従来の単一指定と名前つき複数機を1つの一覧へそろえる。"""
    hosts = []
    if windows_ssh:
        hosts.append(WindowsHost(
            "windows", windows_ssh, ssh_known_hosts, ssh_proxy,
            ssh_identity))
    for item in windows_hosts or ():
        if isinstance(item, WindowsHost):
            hosts.append(item)
        elif isinstance(item, dict):
            hosts.append(WindowsHost(
                label=item.get("label", ""),
                target=item.get("target", item.get("ssh", "")),
                known_hosts=item.get("known_hosts", ""),
                proxy_command=item.get(
                    "proxy_command", item.get("proxy", "")),
                identity=item.get("identity", ""),
                expected_offline=item.get("expected_offline", False)))
        else:
            raise ValueError("windows_hosts の形が不正")
    labels = [h.label for h in hosts]
    if len(set(labels)) != len(labels):
        raise ValueError("Windows機のlabelが重複している")
    return hosts


def _is_acquisition_failure(finding) -> bool:
    """取得失敗か。確認不能 (-UNKNOWN)・到達不能・ステップ失敗。

    想定内停止 (HOST-OFFLINE) は取得できていないが失敗には
    数えない。露出が確定した所見とも分ける。apt の一覧が
    無い・古いのは apt が成功して状態が分かったものなので
    取得失敗ではなく、原因分類で分ける。
    """
    if finding.cause in APT_UNKNOWN_CAUSES:
        return finding.cause in APT_ACQUISITION_FAILURE_CAUSES
    return (finding.rule_id.endswith("-UNKNOWN")
            or finding.rule_id in ("R-ORINA-HOST-UNREACHABLE",
                                   "R-ORINA-CHECK-FAILED"))


def _children_cpu_seconds():
    """終了し回収済みの子プロセスの累積CPU時間 (秒)。

    読めなければ None。subprocess.run は子を回収してから戻るため、
    実行前後の差分がその回の子プロセス側CPU時間になる。
    """
    try:
        import resource
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    except Exception:
        return None
    return usage.ru_utime + usage.ru_stime


def patrol(*, ledger_path: str, baseline_path: str,
           windows_ssh: str = "", ssh_known_hosts: str = "",
           ssh_proxy: str = "", ssh_identity: str = "",
           tailnet_state_path: str = "",
           accept_tailnet_changes: bool = False,
           secret_paths=(), check_secrets: bool = True,
           windows_hosts=(), restore_record_path: str = "",
           revocation_inventory_path: str = "",
           record: bool = True, clock=time.perf_counter,
           cpu_clock=time.process_time,
           children_cpu_fn=_children_cpu_seconds) -> dict:
    """巡回して所見を台帳へ記録し、提案つきで返す。実行はしない。

    windows_hosts は名前つきの複数機 (例: lenovo / fmv)。1台が
    到達不能でも他の機体の巡回は続ける。

    timing へステップごとの所要時間 (ms) と取得失敗の内訳を
    実測で残す。各ステップには壁時計 (duration_ms) に加えて
    CPU時間 (cpu_ms = 自プロセス + 回収済み子プロセス) と
    off-CPU (off_cpu_ms = 壁時計 - CPU時間、実行待ち・I/O待ち)
    を併記する。子CPUが読めなければ cpu_ms / off_cpu_ms は
    None とし、自CPUだけで代用しない。子が並列に働くと
    CPU時間が壁時計を超え off_cpu_ms が負になりうるため、
    負もそのまま残す。ステップが例外で落ちても巡回全体は止めず、
    CHECK-FAILED の所見1件と例外の型名だけ (本文は残さない)
    を記録して次のステップへ進む。以前は ss / apt / tailscale
    の不在やタイムアウトで巡回ごと落ち、失敗が数えられなかった。
    """
    hosts = normalize_windows_hosts(
        windows_ssh, ssh_known_hosts, ssh_proxy, ssh_identity,
        windows_hosts)

    def restore_checks():
        fresh = check_backup_freshness(restore_record_path)
        deadline = check_restore_deadline(restore_record_path)
        # 記録が読めない場合は鮮度側の確認不能と原因が同じなので、
        # 期限側の確認不能を重ねて boundary を増やさない。
        if (len(deadline) == 1
                and deadline[0].rule_id == "R-ORINA-RESTORE-UNKNOWN"
                and any(f.rule_id == "R-ORINA-BACKUP-UNKNOWN"
                        for f in fresh)):
            return fresh
        return fresh + deadline

    steps = [
        ("listening", check_listening),
        ("local-sshd", check_local_sshd),
        ("apt-updates", check_apt_updates),
        ("ledger", lambda: check_ledger(ledger_path)),
        ("baseline", lambda: check_baseline(baseline_path)),
    ]
    if check_secrets:
        steps.append(("secret-permissions", lambda:
                      check_secret_permissions(
                          extra_paths=secret_paths)))
    if tailnet_state_path:
        steps.append(("tailnet", lambda: check_tailnet(
            tailnet_state_path,
            accept_changes=accept_tailnet_changes)))
    if restore_record_path:
        steps.append(("restore-record", restore_checks))
    if revocation_inventory_path:
        steps.append(("revocation-inventory", lambda:
                      check_revocation_inventory(
                          revocation_inventory_path)))
    substeps = {}
    for host in hosts:
        rows = []
        substeps[f"windows:{host.label}"] = rows
        steps.append((f"windows:{host.label}",
                      lambda host=host, rows=rows:
                      check_windows_host(host, clock=clock,
                                         timing=rows)))

    findings = []
    step_rows = []
    started_all = clock()
    def read_children():
        try:
            value = children_cpu_fn()
        except Exception:
            return None
        if value is None:
            return None
        value = float(value)
        return value if value == value and abs(value) != float("inf") \
            else None

    for name, run_step in steps:
        started = clock()
        cpu_started = cpu_clock()
        children_started = read_children()
        error = ""
        try:
            got = run_step()
        except Exception as exc:  # 1ステップの失敗で巡回を止めない
            error = type(exc).__name__
            got = [Finding(
                rule_id="R-ORINA-CHECK-FAILED",
                subject=f"patrol:{name}",
                summary=f"巡回ステップ {name} が失敗した ({error})",
                proposal="手元で同じ確認が通るか確かめる。"
                         "例外の本文は台帳へ残していない",
                rollback="確認だけなので戻しは不要")]
        children_after = read_children()
        self_cpu_ms = round(
            max(0.0, cpu_clock() - cpu_started) * 1000, 3)
        duration_ms = round(max(0.0, clock() - started) * 1000, 3)
        if children_started is None or children_after is None:
            children_cpu_ms = None
            cpu_ms = None
            off_cpu_ms = None
        else:
            children_cpu_ms = round(max(
                0.0, children_after - children_started) * 1000, 3)
            cpu_ms = round(self_cpu_ms + children_cpu_ms, 3)
            off_cpu_ms = round(duration_ms - cpu_ms, 3)
        failures = sum(1 for f in got if _is_acquisition_failure(f))
        causes = {}
        for f in got:
            if f.cause:
                causes[f.cause] = causes.get(f.cause, 0) + 1
        step_rows.append({
            "step": name,
            "duration_ms": duration_ms,
            "cpu_ms": cpu_ms,
            "self_cpu_ms": self_cpu_ms,
            "children_cpu_ms": children_cpu_ms,
            "off_cpu_ms": off_cpu_ms,
            "findings": len(got),
            "acquisition_failures": failures,
            "unknown_by_cause": dict(sorted(causes.items())),
            "error": error,
            "substeps": substeps.get(name, []),
        })
        findings += got
    checks_ms = round(max(0.0, clock() - started_all) * 1000, 3)
    if not findings:
        findings = [Finding(rule_id="R-ORINA-OK", subject="patrol",
                            summary="巡回範囲に異常なし")]
    record_started = clock()
    if record:
        for finding in findings:
            verdict, quote = RULES[finding.rule_id]
            decision = policy.Decision(
                verdict, finding.rule_id, quote, finding.summary)
            canonical = hashlib.sha256(
                f"{finding.rule_id}|{finding.subject}".encode()
            ).hexdigest()
            row = ledger.append(
                ledger_path, tier="light", source=SOURCE,
                actor=ACTOR, action=ACTION, decision=decision,
                input_text=canonical,
                target=canonical[:16], result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"count": finding.count,
                        "subject": finding.subject[:64],
                        **({"cause": finding.cause}
                           if finding.cause else {})})
            finding.task_id = row["task_id"]
    record_ms = round(max(0.0, clock() - record_started) * 1000, 3)
    slowest = max(step_rows, key=lambda r: r["duration_ms"],
                  default=None)
    return {
        "windows_hosts": [h.label for h in hosts],
        "findings": findings,
        "boundary": sum(1 for f in findings
                        if f.verdict == "boundary"),
        "deny": sum(1 for f in findings if f.verdict == "deny"),
        "allow": sum(1 for f in findings if f.verdict == "allow"),
        "timing": {
            "steps": step_rows,
            "checks_ms": checks_ms,
            "record_ms": record_ms,
            "total_ms": round(checks_ms + record_ms, 3),
            "acquisition_failures": sum(
                r["acquisition_failures"] for r in step_rows),
            "failures_by_step": {
                r["step"]: r["acquisition_failures"]
                for r in step_rows if r["acquisition_failures"]},
            "unknown_by_cause": {
                cause: sum(r["unknown_by_cause"].get(cause, 0)
                           for r in step_rows)
                for cause in sorted({
                    c for r in step_rows
                    for c in r["unknown_by_cause"]})},
            "slowest_step": slowest["step"] if slowest else None,
            # ステップ合計のCPU / off-CPU。1つでも読めなければ
            # 合計を作らず None (部分合計で率を作らない)
            "steps_cpu_ms": (
                round(sum(r["cpu_ms"] for r in step_rows), 3)
                if step_rows and all(
                    r["cpu_ms"] is not None for r in step_rows)
                else None),
            "steps_off_cpu_ms": (
                round(sum(r["off_cpu_ms"] for r in step_rows), 3)
                if step_rows and all(
                    r["off_cpu_ms"] is not None for r in step_rows)
                else None),
        },
    }

_SAFE_SUBJECT = re.compile(r"[a-z0-9][a-z0-9:_-]{0,63}\Z")
# cause を台帳 detail へ残す前の行は、check_apt_updates が生成した
# 要約文型そのものからだけ原因を復元する。文型に合わない行は
# unclassified とし、自由文から推測しない。要約自体は集計へ出さない
_APT_LEGACY_SUMMARIES = (
    ("command-failed", re.compile(
        r"apt の更新状態を確認できなかった\Z")),
    ("lists-missing", re.compile(
        r"更新は0件だが apt の一覧が無いため最新とは言えない\Z")),
    ("lists-stale", re.compile(
        r"更新は0件だが apt の一覧が\d+日前のものため"
        r"最新とは言えない\Z")),
)


def _apt_unknown_cause(row, detail, rule_id, subject):
    """apt UPDATE-UNKNOWN の (原因分類, 分類の出所) を返す。

    対象でない行は ("", "")。detail の cause が既知の分類なら
    それを使い、無い旧行だけ生成済み要約の文型で復元する。
    """
    if rule_id != "R-ORINA-UPDATE-UNKNOWN" or subject != "local:apt":
        return "", ""
    cause = detail.get("cause") if isinstance(detail, dict) else ""
    if cause in APT_UNKNOWN_CAUSES:
        return cause, "detail"
    reason = row.get("decision_reason")
    if isinstance(reason, str):
        for name, pattern in _APT_LEGACY_SUMMARIES:
            if pattern.match(reason):
                return name, "legacy-summary"
    return "unclassified", "none"


def _patrol_row_key(row):
    """台帳行から (時刻, ルール, 対象分類, 原因, 出所) を取り出す。

    巡回所見でない行・未知ルール・読めない時刻は None。
    対象分類は分類らしい形のときだけ残し、それ以外は
    unknown-subject へ寄せて生の値を集計へ持ち込まない。
    """
    if not isinstance(row, dict):
        return None
    if row.get("source") != SOURCE or row.get("action") != ACTION:
        return None
    rule_id = row.get("rule_id")
    if rule_id not in RULES:
        return None
    try:
        ts = datetime.datetime.fromisoformat(str(row.get("ts", "")))
    except ValueError:
        return None
    if ts.tzinfo is None:
        return None
    detail = row.get("detail")
    subject = detail.get("subject") if isinstance(detail, dict) else ""
    if not isinstance(subject, str) or not _SAFE_SUBJECT.match(subject):
        subject = "unknown-subject"
    cause, cause_source = _apt_unknown_cause(
        row, detail, rule_id, subject)
    return ts, rule_id, subject, cause, cause_source


def _apt_unknown_summary(summaries, entries) -> dict:
    """apt UPDATE-UNKNOWN の原因別件数と連続回数。

    連続回数は最新回から遡って途切れるまでの巡回数で、原因別は
    その原因が出た巡回が続く間だけ数える。最新回に出ていない
    原因の連続は0。行数と巡回数は分けて出す。
    """
    by_cause, by_source = {}, {}
    for _ts, _rule, _subject, cause, source in entries:
        if not cause:
            continue
        by_cause[cause] = by_cause.get(cause, 0) + 1
        by_source[source] = by_source.get(source, 0) + 1

    def streak(cause=None):
        count = 0
        for summary in reversed(summaries):
            causes = summary["_apt_causes"]
            if cause is None:
                present = bool(causes)
            else:
                present = cause in causes
            if not present:
                break
            count += 1
        return count

    latest_causes = (sorted(summaries[-1]["_apt_causes"])
                     if summaries else [])
    return {
        "rows": sum(by_cause.values()),
        "runs_with_finding": sum(
            1 for summary in summaries if summary["_apt_causes"]),
        "by_cause": dict(sorted(by_cause.items())),
        "by_classification_source": dict(sorted(by_source.items())),
        "acquisition_failure_rows": by_cause.get("command-failed", 0),
        "lists_rows": (by_cause.get("lists-missing", 0)
                       + by_cause.get("lists-stale", 0)),
        "unclassified_rows": by_cause.get("unclassified", 0),
        "latest_causes": latest_causes,
        "current_streak_runs": streak(),
        "current_streak_by_cause": {
            cause: streak(cause) for cause in latest_causes},
    }


def summarize_patrol_history(rows, *, run_gap_seconds=300) -> dict:
    """実巡回の台帳行を巡回単位へまとめ、最新回と前回の差分と

    誤報候補の分類を集計する。読み取りのみで対処はしない。

    巡回1回分の所見はまとめて台帳へ書かれるため、前行から
    run_gap_seconds を超えて空いたら次の巡回として分ける。
    誤報候補は確定した誤報ではない。分類は次の4つで、重なり
    うる: duplicate-overcount (同じルール・対象分類が1回の中
    で複数行あり件数が膨らむ)、measurement-unknown (確認不能
    で、露出が確定した所見ではない)、persistent-unchanged
    (前回から変わらず残り、既知として受け入れるか本物の
    未対処か人の判断が要る)、expected-allow (想定内の allow)。
    確定した誤報は本人の ok 反応でしか数えない。apt の
    UPDATE-UNKNOWN は原因 (取得失敗 command-failed / 一覧なし
    lists-missing / 一覧が古い lists-stale / 分類不能
    unclassified) ごとに件数と連続回数を分け、取得失敗の行数と
    一覧側の行数を混ぜない。
    """
    if (isinstance(run_gap_seconds, bool)
            or not isinstance(run_gap_seconds, int)
            or run_gap_seconds <= 0):
        raise ValueError("run_gap_seconds が不正")
    entries = sorted(
        (e for e in (_patrol_row_key(r) for r in rows or ())
         if e is not None),
        key=lambda e: e[0])
    runs = []  # 各要素は [(ts, rule_id, subject, cause, 出所), ...]
    for entry in entries:
        if (not runs or (entry[0] - runs[-1][-1][0]).total_seconds()
                > run_gap_seconds):
            runs.append([])
        runs[-1].append(entry)

    def run_summary(run):
        keys = {}
        by_verdict = {"allow": 0, "boundary": 0, "deny": 0}
        by_rule = {}
        apt_causes = {}
        for _ts, rule_id, subject, cause, _src in run:
            keys[(rule_id, subject)] = keys.get((rule_id, subject), 0) + 1
            by_verdict[RULES[rule_id][0]] += 1
            by_rule[rule_id] = by_rule.get(rule_id, 0) + 1
            if cause:
                apt_causes[cause] = apt_causes.get(cause, 0) + 1
        return {
            "started_at": run[0][0].isoformat(),
            "findings": len(run),
            "unique_keys": len(keys),
            "duplicate_excess": len(run) - len(keys),
            "by_verdict": by_verdict,
            "by_rule": dict(sorted(by_rule.items())),
            "_keys": keys,
            "_apt_causes": apt_causes,
        }

    summaries = [run_summary(run) for run in runs]
    latest = summaries[-1] if summaries else None
    previous = summaries[-2] if len(summaries) >= 2 else None
    result = {
        "runs": len(summaries),
        "patrol_rows": len(entries),
        "latest": None,
        "previous": None,
        "diff": None,
        "false_positive_candidates": None,
        "apt_update_unknown": None,
    }
    if latest is None:
        # 巡回行が無くても apt 集計は0として出す (未測定ではない)
        result["apt_update_unknown"] = _apt_unknown_summary(
            summaries, entries)
        return result

    def public(summary):
        if summary is None:
            return None
        return {k: v for k, v in summary.items()
                if not k.startswith("_")}

    result["latest"] = public(latest)
    result["previous"] = public(previous)
    latest_keys = set(latest["_keys"])
    previous_keys = set(previous["_keys"]) if previous else set()
    fmt = lambda keys: sorted(f"{r}|{s}" for r, s in keys)
    # 最新回の各キーが何回連続で出ているか (最新回を含む)
    streaks = {}
    for key in latest_keys:
        streak = 0
        for summary in reversed(summaries):
            if key not in summary["_keys"]:
                break
            streak += 1
        streaks[f"{key[0]}|{key[1]}"] = streak
    result["diff"] = {
        "new": fmt(latest_keys - previous_keys) if previous else [],
        "resolved": fmt(previous_keys - latest_keys) if previous else [],
        "persistent": fmt(latest_keys & previous_keys) if previous else [],
        "findings_delta": (
            latest["findings"] - previous["findings"]
            if previous else None),
        "streaks": dict(sorted(streaks.items())),
    }
    candidates = {
        "duplicate-overcount": fmt(
            k for k, n in latest["_keys"].items() if n > 1),
        "measurement-unknown": fmt(
            k for k in latest_keys if k[0].endswith("-UNKNOWN")),
        "persistent-unchanged": (
            fmt(latest_keys & previous_keys) if previous else []),
        "expected-allow": fmt(
            k for k in latest_keys if RULES[k[0]][0] == "allow"),
    }
    result["false_positive_candidates"] = {
        "by_class": {name: len(keys)
                     for name, keys in candidates.items()},
        "keys_by_class": candidates,
        "duplicate_excess": latest["duplicate_excess"],
        "confirmed_false_positives": None,  # 本人の ok 反応が要る
    }
    result["apt_update_unknown"] = _apt_unknown_summary(
        summaries, entries)
    return result


def _duration_stats(values):
    """所要時間 (ms) の列を中央値・最小・最大・ばらつきへまとめる。"""
    if not values:
        return None
    mean = statistics.fmean(values)
    stdev = statistics.pstdev(values)
    return {
        "n": len(values),
        "median_ms": round(statistics.median(values), 3),
        "min_ms": round(min(values), 3),
        "max_ms": round(max(values), 3),
        "mean_ms": round(mean, 3),
        "stdev_ms": round(stdev, 3),
        # 平均に対する相対的なばらつき。平均が計測分解能以下では
        # 比が意味を持たないため出さない
        "cv": round(stdev / mean, 3) if mean >= 0.01 else None,
        "max_min_ratio": (round(max(values) / min(values), 3)
                          if min(values) > 0 else None),
    }


def summarize_patrol_runs(payloads) -> dict:
    """連続巡回 (patrol の戻り値の列) の所見の安定性と所要時間を集計する。

    所見は (ルール, 対象分類) のキーで比べ、回ごとの新規・解消・
    継続と、出たり消えたりするキー (flapping) を数える。対象分類は
    分類らしい形のときだけ残し、それ以外は unknown-subject へ寄せて
    生の値を集計へ持ち込まない。所要時間は合計とステップごとに
    中央値・最小・最大・変動係数を出す。読み取り集計のみで、
    対処も記録もしない。入力が空なら未測定として None を返す。
    """
    payloads = list(payloads or ())
    if not payloads:
        return {"runs": 0, "findings": None, "transitions": None,
                "timing": None, "acquisition_failures": None}
    key_sets = []
    findings_per_run = []
    duplicate_excess_per_run = []
    verdicts_per_run = []
    for payload in payloads:
        findings = payload.get("findings") or []
        keys = []
        for finding in findings:
            rule_id = getattr(finding, "rule_id", "")
            if rule_id not in RULES:
                rule_id = "unknown-rule"
            subject = getattr(finding, "subject", "")
            if (not isinstance(subject, str)
                    or not _SAFE_SUBJECT.match(subject)):
                subject = "unknown-subject"
            keys.append(f"{rule_id}|{subject}")
        key_sets.append(set(keys))
        findings_per_run.append(len(findings))
        duplicate_excess_per_run.append(len(keys) - len(set(keys)))
        verdicts_per_run.append({
            verdict: payload.get(verdict, 0)
            for verdict in ("allow", "boundary", "deny")})
    transitions = []
    for previous, current in zip(key_sets, key_sets[1:]):
        transitions.append({
            "new": sorted(current - previous),
            "resolved": sorted(previous - current),
            "persistent": sorted(previous & current),
        })
    ever = set().union(*key_sets)
    always = set.intersection(*key_sets)
    # 出現が2回以上切り替わるキー (出る→消える→出る等) は不安定
    flapping = []
    for key in sorted(ever):
        presence = [key in keys for keys in key_sets]
        switches = sum(1 for a, b in zip(presence, presence[1:])
                       if a != b)
        if switches >= 2:
            flapping.append(key)
    step_values = {}
    step_errors = {}
    slowest_counts = {}
    failures_per_run = []
    causes_total = {}
    for payload in payloads:
        timing = payload.get("timing") or {}
        failures_per_run.append(timing.get("acquisition_failures", 0))
        for cause, count in (timing.get("unknown_by_cause")
                             or {}).items():
            causes_total[cause] = causes_total.get(cause, 0) + count
        slowest = timing.get("slowest_step")
        if slowest:
            slowest_counts[slowest] = slowest_counts.get(slowest, 0) + 1
        for row in timing.get("steps") or []:
            step_values.setdefault(row["step"], []).append(
                row["duration_ms"])
            if row.get("error"):
                step_errors[row["step"]] = (
                    step_errors.get(row["step"], 0) + 1)
    return {
        "runs": len(payloads),
        "findings": {
            "per_run": findings_per_run,
            "duplicate_excess_per_run": duplicate_excess_per_run,
            "verdicts_per_run": verdicts_per_run,
            "unique_keys_ever": len(ever),
            "keys_in_every_run": sorted(always),
            "keys_not_in_every_run": sorted(ever - always),
        },
        "transitions": {
            "count": len(transitions),
            "identical": sum(1 for t in transitions
                             if not t["new"] and not t["resolved"]),
            "new_total": sum(len(t["new"]) for t in transitions),
            "resolved_total": sum(len(t["resolved"])
                                  for t in transitions),
            "persistent_per_transition": [
                len(t["persistent"]) for t in transitions],
            "flapping_keys": flapping,
            "detail": transitions,
        },
        "timing": {
            "total": _duration_stats([
                (p.get("timing") or {}).get("total_ms", 0.0)
                for p in payloads]),
            "checks": _duration_stats([
                (p.get("timing") or {}).get("checks_ms", 0.0)
                for p in payloads]),
            "record": _duration_stats([
                (p.get("timing") or {}).get("record_ms", 0.0)
                for p in payloads]),
            "steps": {step: _duration_stats(values)
                      for step, values in sorted(step_values.items())},
            "slowest_counts": dict(sorted(slowest_counts.items())),
            "step_errors": dict(sorted(step_errors.items())),
        },
        "acquisition_failures": {
            "per_run": failures_per_run,
            "total": sum(failures_per_run),
            "unknown_by_cause_total": dict(sorted(causes_total.items())),
        },
    }


def measure_duplicate_excess(rows, pending_items=None, *,
                             run_gap_seconds=300) -> dict:
    """同じ (ルール, 対象分類) が理由違いで複数行出る重複超過が、

    所見件数・台帳行数・通知 pending をどれだけ膨らませるかと、
    キー単位へ集約した場合の件数変化を測る。読み取り集計のみで
    集約自体は実装しない (理由の区別が消えるため判断は数字の後)。

    pending_items は orina_notify.pending_findings の戻り値。巡回
    所見は通知側で既にキー単位へまとまっているため、pending 件数
    は集約しても変わらない一方、repeats は重複超過の分だけ
    巡回回数より多くなる。その両方を分けて出す。対象分類は
    分類らしい形だけ残し、生の値は unknown-subject へ寄せる。
    """
    if (isinstance(run_gap_seconds, bool)
            or not isinstance(run_gap_seconds, int)
            or run_gap_seconds <= 0):
        raise ValueError("run_gap_seconds が不正")
    entries = sorted(
        (e for e in (_patrol_row_key(r) for r in rows or ())
         if e is not None),
        key=lambda e: e[0])
    run_keys = []  # 各要素は [(rule_id, subject), ...]
    last_ts = None
    for entry in entries:
        if (not run_keys or (entry[0] - last_ts).total_seconds()
                > run_gap_seconds):
            run_keys.append([])
        run_keys[-1].append((entry[1], entry[2]))
        last_ts = entry[0]

    findings_total = sum(len(keys) for keys in run_keys)
    unique_slots = sum(len(set(keys)) for keys in run_keys)
    excess_total = findings_total - unique_slots
    verdict_before = {"allow": 0, "boundary": 0, "deny": 0}
    verdict_after = {"allow": 0, "boundary": 0, "deny": 0}
    per_key = {}
    for keys in run_keys:
        for rule_id, _subject in keys:
            verdict_before[RULES[rule_id][0]] += 1
        for key in set(keys):
            verdict_after[RULES[key[0]][0]] += 1
        for key in set(keys):
            slot = per_key.setdefault(key, {
                "findings": 0, "runs_present": 0, "max_per_run": 0})
            count = keys.count(key)
            slot["findings"] += count
            slot["runs_present"] += 1
            slot["max_per_run"] = max(slot["max_per_run"], count)
    duplicated = {
        f"{rule_id}|{subject}": {
            **slot,
            "excess": slot["findings"] - slot["runs_present"],
        }
        for (rule_id, subject), slot in sorted(per_key.items())
        if slot["findings"] > slot["runs_present"]
    }

    pending = None
    if pending_items is not None:
        items = [i for i in pending_items if isinstance(i, dict)]
        patrol_keys = set()
        other = 0
        repeats_total = 0
        repeats_by_key = {}
        for item in items:
            repeats = item.get("repeats")
            if (isinstance(repeats, int)
                    and not isinstance(repeats, bool) and repeats > 0):
                repeats_total += repeats
            else:
                repeats = None
            if item.get("action") != ACTION:
                other += 1
                continue
            rule_id = item.get("rule_id")
            if rule_id not in RULES:
                rule_id = "unknown-rule"
            subject = item.get("subject")
            if (not isinstance(subject, str)
                    or not _SAFE_SUBJECT.match(subject)):
                subject = "unknown-subject"
            patrol_keys.add((rule_id, subject))
            name = f"{rule_id}|{subject}"
            if name in duplicated:
                runs_present = duplicated[name]["runs_present"]
                repeats_by_key[name] = {
                    "repeats": repeats,
                    "runs_present": runs_present,
                    "excess_repeats": (
                        repeats - runs_present
                        if repeats is not None else None),
                }
        pending = {
            "pending": len(items),
            # 巡回分はキー単位、SSH集計など巡回以外は1件ずつ残る
            "pending_after_key_aggregation": len(patrol_keys) + other,
            "repeats_total": repeats_total,
            "duplicated_keys": repeats_by_key,
        }
    return {
        "runs": len(run_keys),
        "findings_per_run": [len(keys) for keys in run_keys],
        "unique_keys_per_run": [len(set(keys)) for keys in run_keys],
        "duplicate_excess_per_run": [
            len(keys) - len(set(keys)) for keys in run_keys],
        "findings_total": findings_total,
        "unique_key_slots": unique_slots,
        "duplicate_excess_total": excess_total,
        # 集約後の件数に対する膨らみと、全体に占める超過の割合。
        # 分母が無い (巡回行なし) ときは率を作らず None
        "inflation_ratio": (
            round(findings_total / unique_slots, 3)
            if unique_slots else None),
        "excess_share": (
            round(excess_total / findings_total, 3)
            if findings_total else None),
        "by_verdict_before": verdict_before,
        "by_verdict_after_key_aggregation": verdict_after,
        "duplicated_keys": duplicated,
        "pending": pending,
    }


def measure_apt_updates_step(repeats=30, *, check=None,
                             clock=time.perf_counter) -> dict:
    """apt-updates ステップだけを反復し、所要時間と原因分類を測る。

    既定では check_apt_updates をそのまま回す (apt list の読み取り
    のみで apt update はしない)。apt コマンド自体の所要時間は
    run の差し替えで分けて測り、ステップ全体との差を残り
    (再起動待ち確認・出力解析・一覧の鮮度確認) として出す。
    check を渡した場合はその戻り値だけを使い、コマンド内訳は
    未測定 (None) とする。所見は (ルール, 対象分類, 原因分類)
    のキーだけへ寄せ、要約文や生の値は集計へ持ち込まない。
    例外で落ちた回は型名だけ数えて反復を止めない。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    command_ms = []

    def timed_run(cmd, timeout=30):
        started = clock()
        try:
            return _run(cmd, timeout=timeout)
        finally:
            command_ms.append((clock() - started) * 1000)

    if check is None:
        check = lambda: check_apt_updates(run=timed_run)  # noqa: E731
    durations = []
    key_sets = []
    findings_per_run = []
    cause_counts = {}
    rule_counts = {}
    count_values = {}
    errors = {}
    for _ in range(repeats):
        started = clock()
        try:
            findings = list(check() or ())
        except Exception as exc:  # 測定を止めず型名だけ残す
            findings = []
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
        durations.append((clock() - started) * 1000)
        keys = []
        for finding in findings:
            rule_id = getattr(finding, "rule_id", "")
            if rule_id not in RULES:
                rule_id = "unknown-rule"
            subject = getattr(finding, "subject", "")
            if (not isinstance(subject, str)
                    or not _SAFE_SUBJECT.match(subject)):
                subject = "unknown-subject"
            cause = getattr(finding, "cause", None)
            if cause not in APT_UNKNOWN_CAUSES:
                cause = "none" if not cause else "unclassified"
            keys.append(f"{rule_id}|{subject}|{cause}")
            cause_counts[cause] = cause_counts.get(cause, 0) + 1
            rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1
            count = getattr(finding, "count", None)
            if isinstance(count, int) and not isinstance(count, bool):
                count_values.setdefault(keys[-1], []).append(count)
        key_sets.append(set(keys))
        findings_per_run.append(len(findings))
    transitions = [
        {"new": sorted(cur - prev), "resolved": sorted(prev - cur),
         "persistent": sorted(prev & cur)}
        for prev, cur in zip(key_sets, key_sets[1:])]
    ever = set().union(*key_sets) if key_sets else set()
    always = set.intersection(*key_sets) if key_sets else set()
    flapping = []
    for key in sorted(ever):
        presence = [key in keys for keys in key_sets]
        if sum(1 for a, b in zip(presence, presence[1:])
               if a != b) >= 2:
            flapping.append(key)
    command_stats = _duration_stats(command_ms) if command_ms else None
    overhead = None
    if len(command_ms) == repeats:
        overhead = _duration_stats([
            max(total - cmd, 0.0)
            for total, cmd in zip(durations, command_ms)])
    return {
        "runs": repeats,
        "duration": _duration_stats(durations),
        "apt_command": command_stats,
        # コマンド合計がステップ合計に占める割合。内訳が測れた
        # ときだけ出し、測れなければ率を作らない
        "apt_command_share": (
            round(sum(command_ms) / sum(durations), 3)
            if command_ms and sum(durations) > 0 else None),
        "overhead": overhead,
        "findings_per_run": findings_per_run,
        "keys_in_every_run": sorted(always),
        "keys_not_in_every_run": sorted(ever - always),
        "flapping_keys": flapping,
        "transitions": {
            "count": len(transitions),
            "identical": sum(1 for t in transitions
                             if not t["new"] and not t["resolved"]),
            "new_total": sum(len(t["new"]) for t in transitions),
            "resolved_total": sum(len(t["resolved"])
                                  for t in transitions),
        },
        "cause_counts": dict(sorted(cause_counts.items())),
        "rule_counts": dict(sorted(rule_counts.items())),
        "count_values": {
            key: {"min": min(values), "max": max(values),
                  "distinct": sorted(set(values))}
            for key, values in sorted(count_values.items())},
        "errors": dict(sorted(errors.items())),
    }


def measure_apt_updates_cpu_split(repeats=30, *, check=None,
                                  wall_clock=time.perf_counter,
                                  self_cpu_clock=time.process_time,
                                  children_cpu_fn=_children_cpu_seconds,
                                  load_fn=os.getloadavg) -> dict:
    """apt-updates の所要時間を壁時計・自CPU・子CPUへ分けて測る。

    壁時計 = 自プロセスCPU + 子プロセスCPU (RUSAGE_CHILDREN の
    差分) + 残り、と分解する。残りは apt がCPUを使わずに待った
    時間と、自プロセスが子を待つ間の実行待ちの合計で、この2つは
    この測定では分離できない。子CPUが壁時計のばらつきと一緒に
    動けば apt 自体の仕事、残りだけが動けば待ちが支配的と
    切り分ける。子が複数スレッドで並列に働くと子CPUは壁時計を
    超えうるため、残りは負もそのまま残す。既定では apt list の
    読み取りのみで apt update はしない。所見は原因分類の件数
    だけ数え、要約文や生の値は集計へ持ち込まない。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    command_ms = []

    def timed_run(cmd, timeout=30):
        started = wall_clock()
        try:
            return _run(cmd, timeout=timeout)
        finally:
            command_ms.append((wall_clock() - started) * 1000)

    if check is None:
        check = lambda: check_apt_updates(run=timed_run)  # noqa: E731

    def read_children():
        try:
            value = children_cpu_fn()
        except Exception:
            return None
        if value is None:
            return None
        value = float(value)
        return value if value == value and abs(value) != float("inf") \
            else None

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    load_errors = {}
    load_before = read_load(load_errors)
    rows = []
    cause_counts = {}
    findings_per_run = []
    errors = {}
    for index in range(repeats):
        wall_started = wall_clock()
        self_started = self_cpu_clock()
        children_started = read_children()
        try:
            findings = list(check() or ())
        except Exception as exc:  # 測定を止めず型名だけ残す
            findings = []
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
        children_after = read_children()
        self_ms = max(0.0, self_cpu_clock() - self_started) * 1000
        wall_ms = max(0.0, wall_clock() - wall_started) * 1000
        if children_started is None or children_after is None:
            children_ms = None
            residual_ms = None
        else:
            children_ms = max(
                0.0, children_after - children_started) * 1000
            residual_ms = wall_ms - self_ms - children_ms
        rows.append({
            "run": index, "wall_ms": wall_ms, "self_cpu_ms": self_ms,
            "children_cpu_ms": children_ms,
            "residual_wait_ms": residual_ms})
        findings_per_run.append(len(findings))
        for finding in findings:
            cause = getattr(finding, "cause", None)
            if cause not in APT_UNKNOWN_CAUSES:
                cause = "none" if not cause else "unclassified"
            cause_counts[cause] = cause_counts.get(cause, 0) + 1
    load_after = read_load(load_errors)

    wall_values = [r["wall_ms"] for r in rows]
    self_values = [r["self_cpu_ms"] for r in rows]
    split_rows = [r for r in rows if r["children_cpu_ms"] is not None]
    children_values = [r["children_cpu_ms"] for r in split_rows]
    residual_values = [r["residual_wait_ms"] for r in split_rows]
    split_wall = [r["wall_ms"] for r in split_rows]
    split_self = [r["self_cpu_ms"] for r in split_rows]

    def share(values, totals):
        total = sum(totals)
        return (round(sum(values) / total, 3)
                if values and total > 0 else None)

    def correlation(xs, ys):
        value = _pearson(xs, ys)
        return round(value, 3) if value is not None else None

    def variance_ratio(values, totals):
        if len(values) < 2 or len(values) != len(totals):
            return None
        wall_var = statistics.pvariance(totals)
        if wall_var <= 0:
            return None
        return round(statistics.pvariance(values) / wall_var, 3)

    dominant = {"self_cpu": 0, "children_cpu": 0, "residual_wait": 0}
    for row in split_rows:
        parts = {"self_cpu": row["self_cpu_ms"],
                 "children_cpu": row["children_cpu_ms"],
                 "residual_wait": row["residual_wait_ms"]}
        dominant[max(parts, key=parts.get)] += 1

    return {
        "runs": repeats,
        "split_runs": len(split_rows),
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "wall": _duration_stats(wall_values),
        "self_cpu": _duration_stats(self_values),
        "children_cpu": (_duration_stats(children_values)
                         if children_values else None),
        "residual_wait": (_duration_stats(residual_values)
                          if residual_values else None),
        "apt_command_wall": (_duration_stats(command_ms)
                             if command_ms else None),
        # 合計に対する内訳。子CPUが測れた回だけで分母をそろえる
        "share_of_wall_total": {
            "self_cpu": share(split_self, split_wall),
            "children_cpu": share(children_values, split_wall),
            "residual_wait": share(residual_values, split_wall),
        },
        # 壁時計のばらつきに各内訳がどれだけ追随するか。
        # 分散比は共分散を含むため合計は1にならない
        "wall_correlation": {
            "self_cpu": correlation(split_wall, split_self),
            "children_cpu": correlation(split_wall, children_values),
            "residual_wait": correlation(split_wall, residual_values),
        },
        "variance_ratio_to_wall": {
            "self_cpu": variance_ratio(split_self, split_wall),
            "children_cpu": variance_ratio(
                children_values, split_wall),
            "residual_wait": variance_ratio(
                residual_values, split_wall),
        },
        "dominant_component_counts": dominant,
        "top_wall_runs": [
            {"run": r["run"],
             "wall_ms": round(r["wall_ms"], 3),
             "self_cpu_ms": round(r["self_cpu_ms"], 3),
             "children_cpu_ms": (
                 round(r["children_cpu_ms"], 3)
                 if r["children_cpu_ms"] is not None else None),
             "residual_wait_ms": (
                 round(r["residual_wait_ms"], 3)
                 if r["residual_wait_ms"] is not None else None)}
            for r in sorted(rows, key=lambda r: -r["wall_ms"])[:5]],
        "findings_per_run": findings_per_run,
        "cause_counts": dict(sorted(cause_counts.items())),
        "errors": dict(sorted(errors.items())),
    }


def _pearson(xs, ys):
    """Pearson 相関。どちらかが定数なら定義できないので None。"""
    if len(xs) < 3 or len(xs) != len(ys):
        return None
    mean_x = statistics.fmean(xs)
    mean_y = statistics.fmean(ys)
    sxx = sum((x - mean_x) ** 2 for x in xs)
    syy = sum((y - mean_y) ** 2 for y in ys)
    if sxx <= 0 or syy <= 0:
        return None
    sxy = sum((x - mean_x) * (y - mean_y)
              for x, y in zip(xs, ys))
    return sxy / (sxx * syy) ** 0.5


def _ranks(values):
    """同順位を平均順位にした順位列 (Spearman 用)。"""
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while (j + 1 < len(order)
               and values[order[j + 1]] == values[order[i]]):
            j += 1
        average = (i + j) / 2 + 1
        for k in range(i, j + 1):
            ranks[order[k]] = average
        i = j + 1
    return ranks


def _detrended(values):
    """回番号への直線回帰の残差。時間傾向と切り分けるため。"""
    n = len(values)
    if n < 3:
        return list(values)
    xs = list(range(n))
    mean_x = statistics.fmean(xs)
    mean_y = statistics.fmean(values)
    sxx = sum((x - mean_x) ** 2 for x in xs)
    slope = (sum((x - mean_x) * (y - mean_y)
                 for x, y in zip(xs, values)) / sxx) if sxx else 0.0
    return [y - (mean_y + slope * (x - mean_x))
            for x, y in zip(xs, values)]


def _load_correlation(loads, durations):
    """負荷と所要時間の相関・回帰・説明できるばらつきの割合。

    r_squared は単回帰で説明できる分散の割合そのもの。ただし
    連続測定では負荷も所要時間も時間傾向を持ちうるため、回番号の
    直線傾向を除いた残差同士の相関も併記し、傾向込みの値と分ける。
    負荷か所要時間が定数なら相関は定義できず None (0 とは書かない)。
    """
    pairs = [(load, ms) for load, ms in zip(loads, durations)
             if load is not None and ms is not None]
    if len(pairs) < 3:
        return {"n": len(pairs), "pearson_r": None,
                "spearman_rho": None, "r_squared": None,
                "slope_ms_per_load": None, "intercept_ms": None,
                "detrended_pearson_r": None,
                "detrended_r_squared": None}
    xs = [p[0] for p in pairs]
    ys = [p[1] for p in pairs]
    r = _pearson(xs, ys)
    rho = _pearson(_ranks(xs), _ranks(ys))
    mean_x = statistics.fmean(xs)
    mean_y = statistics.fmean(ys)
    sxx = sum((x - mean_x) ** 2 for x in xs)
    slope = (sum((x - mean_x) * (y - mean_y)
                 for x, y in zip(xs, ys)) / sxx) if sxx > 0 else None
    detrended_r = _pearson(_detrended(xs), _detrended(ys))
    return {
        "n": len(pairs),
        "pearson_r": round(r, 3) if r is not None else None,
        "spearman_rho": round(rho, 3) if rho is not None else None,
        "r_squared": round(r * r, 3) if r is not None else None,
        "slope_ms_per_load": (round(slope, 3)
                              if slope is not None else None),
        "intercept_ms": (round(mean_y - slope * mean_x, 3)
                         if slope is not None else None),
        "detrended_pearson_r": (round(detrended_r, 3)
                                if detrended_r is not None else None),
        "detrended_r_squared": (round(detrended_r ** 2, 3)
                                if detrended_r is not None else None),
    }


_SAFE_STEP = re.compile(r"[a-z0-9][a-z0-9:_-]{0,63}\Z")


def measure_patrol_load_correlation(repeats=30, *, ledger_path="",
                                    baseline_path="",
                                    patrol_fn=None,
                                    load_fn=os.getloadavg) -> dict:
    """ローカル巡回を反復し、負荷と合計所要時間の相関を実測する。

    各回の直前に load average (1/5/15分) を読み、巡回は必ず
    record=False で回す (台帳へ書かない)。主指標は1分負荷と
    合計所要時間の Pearson r・Spearman rho・単回帰の R²
    (負荷で説明できるばらつきの割合) と傾き。ステップ別にも
    同じ相関を出し、どのステップが負荷に引かれるか分ける。
    連続測定は独立標本ではなく、1分負荷は指数移動平均で回を
    またいで自己相関するため、R² は因果の証明ではない。時間
    傾向の混入を見るため回番号との相関と傾向除去後の相関も
    併記する。負荷が読めない回は型名だけ数えて対から外す。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    if patrol_fn is None:
        if not ledger_path or not baseline_path:
            raise ValueError(
                "patrol_fn か ledger_path と baseline_path が必要")
        patrol_fn = lambda: patrol(  # noqa: E731
            ledger_path=ledger_path, baseline_path=baseline_path,
            record=False)
    loads = {1: [], 5: [], 15: []}
    loads_after_1 = []
    totals = []
    step_durations = {}
    payloads = []
    errors = {}
    for _ in range(repeats):
        sample = None
        try:
            got = load_fn()
            values = [float(v) for v in got[:3]]
            if len(values) == 3 and all(
                    v == v and abs(v) != float("inf")
                    for v in values):
                sample = values
        except Exception as exc:  # 負荷が読めない回は対から外す
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
        for window, value in zip((1, 5, 15),
                                 sample or (None, None, None)):
            loads[window].append(value)
        payload = patrol_fn()
        payloads.append(payload)
        timing = payload.get("timing") or {}
        totals.append(timing.get("total_ms"))
        for row in timing.get("steps") or []:
            step = row.get("step", "")
            if not isinstance(step, str) or not _SAFE_STEP.match(step):
                step = "unknown-step"
            step_durations.setdefault(step, []).append(
                row.get("duration_ms"))
        try:
            loads_after_1.append(float(load_fn()[0]))
        except Exception as exc:
            loads_after_1.append(None)
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
    # ステップが一部の回にしか無い場合は回と対応が取れないため、
    # 全回そろったステップだけ相関を出す
    steps = {}
    for step, values in sorted(step_durations.items()):
        if len(values) == repeats:
            steps[step] = {
                "duration": _duration_stats(
                    [v for v in values if v is not None]),
                "load1_correlation": _load_correlation(
                    loads[1], values),
            }
    index = list(range(repeats))
    load1 = [v for v in loads[1] if v is not None]
    total_values = [v for v in totals if v is not None]
    load1_stats = None
    if load1:
        mean = statistics.fmean(load1)
        stdev = statistics.pstdev(load1)
        load1_stats = {
            "n": len(load1),
            "median": round(statistics.median(load1), 3),
            "min": round(min(load1), 3),
            "max": round(max(load1), 3),
            "mean": round(mean, 3),
            "stdev": round(stdev, 3),
            "cv": round(stdev / mean, 3) if mean > 0 else None,
            "first": round(load1[0], 3),
            "last": round(load1[-1], 3),
        }
    summary = summarize_patrol_runs(payloads)
    return {
        "runs": repeats,
        "record": False,
        "load1_before": load1_stats,
        "load1_after_last": (
            round(loads_after_1[-1], 3)
            if loads_after_1 and loads_after_1[-1] is not None
            else None),
        "total_duration": _duration_stats(total_values),
        "load1_correlation": _load_correlation(loads[1], totals),
        "load5_correlation": _load_correlation(loads[5], totals),
        "load15_correlation": _load_correlation(loads[15], totals),
        "run_index_correlation": {
            "load1": _load_correlation(index, loads[1]),
            "total_ms": _load_correlation(index, totals),
        },
        "steps": steps,
        "findings": {
            "per_run": summary["findings"]["per_run"],
            "verdicts_per_run": summary["findings"][
                "verdicts_per_run"],
            "transitions_identical": summary["transitions"][
                "identical"],
            "flapping_keys": summary["transitions"][
                "flapping_keys"],
            "acquisition_failures_per_run": summary[
                "acquisition_failures"]["per_run"],
            "slowest_counts": summary["timing"]["slowest_counts"],
        },
        "load_errors": dict(sorted(errors.items())),
    }


def measure_patrol_cpu_split(repeats=30, *, ledger_path="",
                             baseline_path="", patrol_fn=None,
                             load_fn=os.getloadavg) -> dict:
    """ローカル巡回を反復し、合計のばらつきをCPU / off-CPUへ分ける。

    各回は record=False 固定 (台帳へ書かない)。ステップ壁時計
    合計 = CPU合計 (自+子) + off-CPU合計 (実行待ち・I/O待ち)
    の恒等式を使い、分散を Var(壁) = Var(CPU) + Var(off-CPU)
    + 2Cov(CPU, off-CPU) へ分解して、合計のばらつきのうち
    off-CPU が占める割合 (分散比) と共分散項を出す。合計時間
    に対する割合・壁時計との相関・ステップ別内訳も併記する。
    CPUが読めない回は分解から外し、部分合計で率を作らない。
    off-CPU にはスケジューラ実行待ちと apt 等のI/O・ロック
    待ちが混ざり、この測定では分離できない。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    if patrol_fn is None:
        if not ledger_path or not baseline_path:
            raise ValueError(
                "patrol_fn か ledger_path と baseline_path が必要")
        patrol_fn = lambda: patrol(  # noqa: E731
            ledger_path=ledger_path, baseline_path=baseline_path,
            record=False)

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    def num(value):
        if (isinstance(value, bool)
                or not isinstance(value, (int, float))
                or value != value or abs(value) == float("inf")):
            return None
        return float(value)

    load_errors = {}
    load_before = read_load(load_errors)
    rows = []
    payloads = []
    step_rows = {}
    for index in range(repeats):
        payload = patrol_fn()
        payloads.append(payload)
        timing = payload.get("timing") or {}
        steps = timing.get("steps") or []
        wall = cpu = off = None
        durations = [num(r.get("duration_ms")) for r in steps]
        cpus = [num(r.get("cpu_ms")) for r in steps]
        offs = [num(r.get("off_cpu_ms")) for r in steps]
        if steps and all(v is not None for v in durations):
            wall = sum(durations)
            if all(v is not None for v in cpus + offs):
                cpu = sum(cpus)
                off = sum(offs)
        rows.append({
            "run": index, "wall_ms": wall, "cpu_ms": cpu,
            "off_cpu_ms": off,
            "checks_ms": num(timing.get("checks_ms")),
            "total_ms": num(timing.get("total_ms"))})
        for row in steps:
            step = row.get("step", "")
            if not isinstance(step, str) or not _SAFE_STEP.match(step):
                step = "unknown-step"
            step_rows.setdefault(step, []).append({
                "wall_ms": num(row.get("duration_ms")),
                "cpu_ms": num(row.get("cpu_ms")),
                "self_cpu_ms": num(row.get("self_cpu_ms")),
                "children_cpu_ms": num(row.get("children_cpu_ms")),
                "off_cpu_ms": num(row.get("off_cpu_ms"))})
    load_after = read_load(load_errors)

    split = [r for r in rows if r["cpu_ms"] is not None]
    wall_values = [r["wall_ms"] for r in split]
    cpu_values = [r["cpu_ms"] for r in split]
    off_values = [r["off_cpu_ms"] for r in split]

    def share(values, totals):
        total = sum(totals)
        return (round(sum(values) / total, 3)
                if values and total > 0 else None)

    def correlation(xs, ys):
        value = _pearson(xs, ys)
        return round(value, 3) if value is not None else None

    decomposition = None
    if len(split) >= 2:
        wall_var = statistics.pvariance(wall_values)
        if wall_var > 0:
            cpu_var = statistics.pvariance(cpu_values)
            off_var = statistics.pvariance(off_values)
            cov = statistics.covariance(
                cpu_values, off_values) * (len(split) - 1) / len(split)
            decomposition = {
                "wall_variance_ms2": round(wall_var, 3),
                "cpu_variance_ratio": round(cpu_var / wall_var, 3),
                "off_cpu_variance_ratio": round(off_var / wall_var, 3),
                "covariance_term_ratio": round(2 * cov / wall_var, 3),
                "cpu_off_cpu_pearson_r": correlation(
                    cpu_values, off_values),
            }

    steps_out = {}
    for step, entries in sorted(step_rows.items()):
        if len(entries) != repeats:
            continue
        walls = [e["wall_ms"] for e in entries
                 if e["wall_ms"] is not None]
        paired = [e for e in entries if e["cpu_ms"] is not None
                  and e["wall_ms"] is not None]
        steps_out[step] = {
            "wall": _duration_stats(walls),
            "cpu": (_duration_stats([e["cpu_ms"] for e in paired])
                    if paired else None),
            "self_cpu": _duration_stats(
                [e["self_cpu_ms"] for e in entries
                 if e["self_cpu_ms"] is not None]),
            "children_cpu": _duration_stats(
                [e["children_cpu_ms"] for e in entries
                 if e["children_cpu_ms"] is not None]),
            "off_cpu": (_duration_stats(
                [e["off_cpu_ms"] for e in paired]) if paired else None),
            "off_cpu_share_of_wall_total": share(
                [e["off_cpu_ms"] for e in paired],
                [e["wall_ms"] for e in paired]),
            "off_cpu_dominant_runs": sum(
                1 for e in paired if e["off_cpu_ms"] > e["cpu_ms"]),
            "split_runs": len(paired),
        }

    summary = summarize_patrol_runs(payloads)
    return {
        "runs": repeats,
        "record": False,
        "split_runs": len(split),
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "steps_wall": _duration_stats(wall_values),
        "cpu": _duration_stats(cpu_values),
        "off_cpu": _duration_stats(off_values),
        "checks_wall": _duration_stats(
            [r["checks_ms"] for r in rows if r["checks_ms"] is not None]),
        "share_of_wall_total": {
            "cpu": share(cpu_values, wall_values),
            "off_cpu": share(off_values, wall_values),
        },
        "wall_correlation": {
            "cpu": correlation(wall_values, cpu_values),
            "off_cpu": correlation(wall_values, off_values),
        },
        "variance_decomposition": decomposition,
        "off_cpu_dominant_runs": sum(
            1 for r in split if r["off_cpu_ms"] > r["cpu_ms"]),
        "top_wall_runs": [
            {"run": r["run"], "wall_ms": round(r["wall_ms"], 3),
             "cpu_ms": round(r["cpu_ms"], 3),
             "off_cpu_ms": round(r["off_cpu_ms"], 3)}
            for r in sorted(split, key=lambda r: -r["wall_ms"])[:5]],
        "steps": steps_out,
        "findings": {
            "per_run": summary["findings"]["per_run"],
            "verdicts_per_run": summary["findings"][
                "verdicts_per_run"],
            "transitions_identical": summary["transitions"][
                "identical"],
            "flapping_keys": summary["transitions"]["flapping_keys"],
            "acquisition_failures_per_run": summary[
                "acquisition_failures"]["per_run"],
            "slowest_counts": summary["timing"]["slowest_counts"],
        },
    }


def _rusage_counts():
    """自プロセスの文脈切替回数 (自発・非自発)。読めなければ None。"""
    try:
        import resource
        usage = resource.getrusage(resource.RUSAGE_SELF)
    except Exception:
        return None
    return (usage.ru_nvcsw, usage.ru_nivcsw)


def _percentile_nearest_rank(values, quantile):
    """最近順位法のパーセンタイル。空なら None。"""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, -(-int(quantile * 100) * len(ordered) // 100))
    return round(ordered[min(rank, len(ordered)) - 1], 3)


def measure_fast_step_outliers(repeats=100, *, baseline_path="",
                               secret_paths=(), checks=None,
                               wall_clock=time.perf_counter,
                               cpu_clock=time.process_time,
                               thresholds_ms=(1.0, 5.0, 10.0),
                               between_rounds=None,
                               load_fn=os.getloadavg,
                               rusage_fn=_rusage_counts) -> dict:
    """通常0.2ms級ステップの10ms級外れ値の頻度と正体を実測する。

    baseline (ファイル読み取り) と secret-permissions (stat のみ)
    を、対照の noop-control (何もしない) と busy-control
    (固定回数の純Python計算) と同じ回の中で順序を回しながら
    repeats 回測る。各回・各ステップで壁時計とプロセスCPU時間の
    両方を取り、壁時計だけ伸びてCPU時間が伸びなければ
    「ステップが働いた」のではなく実行待ち (スケジューラ競合・
    I/O待ち) で、CPU時間も一緒に伸びればステップ固有の仕事と
    切り分ける。外れ値はしきい値ごとに数え、off-CPU支配
    (壁時計の8割以上がCPU時間で説明できない) / CPU支配 /
    混在へ分ける。同じ回で複数ステップが同時に外れるか
    (独立なら期待できる同時発生数との比較) と、回ごとの
    非自発文脈切替の有無も併記する。所見は件数だけ数え、
    要約文や生の値は集計へ持ち込まない。読み取りのみで
    対処も記録もしない。between_rounds は回の間隔を空ける
    ための呼び出し (巡回ではステップ同士が他の仕事を挟んで
    離れているため、詰めて回すと観測窓が短くなる)。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    try:
        raw_thresholds = list(thresholds_ms)
    except TypeError:
        raise ValueError("thresholds_ms が不正") from None
    if (not raw_thresholds or any(
            isinstance(v, bool)
            or not isinstance(v, (int, float))
            or v <= 0 or v != v or abs(v) == float("inf")
            for v in raw_thresholds)):
        raise ValueError("thresholds_ms が不正")
    thresholds = sorted({float(v) for v in raw_thresholds})
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")
    if checks is None:
        if not baseline_path:
            raise ValueError("checks か baseline_path が必要")

        def busy_control():
            total = 0
            for i in range(3000):
                total += i * i
            return []

        checks = {
            "baseline": lambda: check_baseline(baseline_path),
            "secret-permissions": lambda: check_secret_permissions(
                extra_paths=secret_paths),
            "noop-control": lambda: [],
            "busy-control": busy_control,
        }
    if not isinstance(checks, dict) or not checks:
        raise ValueError("checks が不正")
    names = list(checks)
    for name in names:
        if (not isinstance(name, str) or not _SAFE_STEP.match(name)
                or not callable(checks[name])):
            raise ValueError("checks が不正")
    primary = max(thresholds)

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    def read_rusage():
        try:
            got = rusage_fn()
            if got is None:
                return None
            return (int(got[0]), int(got[1]))
        except Exception:
            return None

    load_errors = {}
    load_before = read_load(load_errors)
    records = {name: [] for name in names}
    findings_per_run = {name: [] for name in names}
    errors = {name: {} for name in names}
    round_switches = []
    pause_calls = 0
    started_all = wall_clock()
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
            pause_calls += 1
        shift = round_index % len(names)
        order = names[shift:] + names[:shift]
        switches_before = read_rusage()
        for position, name in enumerate(order):
            wall_started = wall_clock()
            cpu_started = cpu_clock()
            try:
                findings = list(checks[name]() or ())
            except Exception as exc:  # 測定を止めず型名だけ残す
                findings = []
                errors[name][type(exc).__name__] = (
                    errors[name].get(type(exc).__name__, 0) + 1)
            cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
            wall_ms = max(0.0, wall_clock() - wall_started) * 1000
            records[name].append({
                "round": round_index,
                "position": position,
                "wall_ms": wall_ms,
                "cpu_ms": cpu_ms,
                "off_cpu_ms": max(wall_ms - cpu_ms, 0.0),
            })
            findings_per_run[name].append(len(findings))
        switches_after = read_rusage()
        if switches_before is None or switches_after is None:
            round_switches.append(None)
        else:
            round_switches.append((
                max(switches_after[0] - switches_before[0], 0),
                max(switches_after[1] - switches_before[1], 0)))
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load(load_errors)

    def outlier_summary(rows, threshold):
        picked = [r for r in rows if r["wall_ms"] >= threshold]
        classes = {"off_cpu_dominated": 0, "cpu_dominated": 0,
                   "mixed": 0}
        for row in picked:
            if row["off_cpu_ms"] >= 0.8 * row["wall_ms"]:
                classes["off_cpu_dominated"] += 1
            elif row["cpu_ms"] >= 0.8 * row["wall_ms"]:
                classes["cpu_dominated"] += 1
            else:
                classes["mixed"] += 1
        wall_total = sum(r["wall_ms"] for r in picked)
        return {
            "threshold_ms": threshold,
            "count": len(picked),
            "rate": round(len(picked) / len(rows), 3) if rows else None,
            "classes": classes,
            "median_wall_ms": (
                round(statistics.median(
                    [r["wall_ms"] for r in picked]), 3)
                if picked else None),
            "median_cpu_ms": (
                round(statistics.median(
                    [r["cpu_ms"] for r in picked]), 3)
                if picked else None),
            "median_off_cpu_ms": (
                round(statistics.median(
                    [r["off_cpu_ms"] for r in picked]), 3)
                if picked else None),
            "off_cpu_share": (
                round(sum(r["off_cpu_ms"] for r in picked)
                      / wall_total, 3) if wall_total > 0 else None),
            "by_position": {
                str(position): sum(
                    1 for r in picked if r["position"] == position)
                for position in range(len(names))},
            "rounds": [r["round"] for r in picked],
        }

    steps = {}
    for name in names:
        rows = records[name]
        wall_values = [r["wall_ms"] for r in rows]
        cpu_values = [r["cpu_ms"] for r in rows]
        steps[name] = {
            "wall": _duration_stats(wall_values),
            "cpu": _duration_stats(cpu_values),
            "off_cpu": _duration_stats(
                [r["off_cpu_ms"] for r in rows]),
            "wall_percentiles_ms": {
                "p90": _percentile_nearest_rank(wall_values, 0.90),
                "p95": _percentile_nearest_rank(wall_values, 0.95),
                "p99": _percentile_nearest_rank(wall_values, 0.99),
            },
            "outliers": [outlier_summary(rows, t) for t in thresholds],
            "top_wall": [
                {"round": r["round"], "position": r["position"],
                 "wall_ms": round(r["wall_ms"], 3),
                 "cpu_ms": round(r["cpu_ms"], 3),
                 "off_cpu_ms": round(r["off_cpu_ms"], 3)}
                for r in sorted(rows, key=lambda r: -r["wall_ms"])[:5]],
            "findings_per_run": findings_per_run[name],
            "errors": dict(sorted(errors[name].items())),
        }

    pairs = {}
    for i, first in enumerate(names):
        for second in names[i + 1:]:
            first_rows = {r["round"]: r for r in records[first]}
            second_rows = {r["round"]: r for r in records[second]}
            joint = []
            for threshold in thresholds:
                first_out = {r for r, row in first_rows.items()
                             if row["wall_ms"] >= threshold}
                second_out = {r for r, row in second_rows.items()
                              if row["wall_ms"] >= threshold}
                joint.append({
                    "threshold_ms": threshold,
                    "both": len(first_out & second_out),
                    "first_only": len(first_out - second_out),
                    "second_only": len(second_out - first_out),
                    "neither": repeats - len(first_out | second_out),
                    # 独立に起きるなら同時発生はこの件数程度
                    "expected_both_if_independent": round(
                        len(first_out) * len(second_out) / repeats, 3),
                })
            wall_r = _pearson(
                [first_rows[r]["wall_ms"] for r in range(repeats)],
                [second_rows[r]["wall_ms"] for r in range(repeats)])
            off_r = _pearson(
                [first_rows[r]["off_cpu_ms"] for r in range(repeats)],
                [second_rows[r]["off_cpu_ms"] for r in range(repeats)])
            pairs[f"{first}|{second}"] = {
                "joint_outliers": joint,
                "wall_pearson_r": (
                    round(wall_r, 3) if wall_r is not None else None),
                "off_cpu_pearson_r": (
                    round(off_r, 3) if off_r is not None else None),
            }

    outlier_rounds = {
        r["round"] for rows in records.values() for r in rows
        if r["wall_ms"] >= primary}
    measured_switches = [s for s in round_switches if s is not None]

    def switch_summary(round_set):
        picked = [round_switches[r] for r in sorted(round_set)
                  if round_switches[r] is not None]
        return {
            "rounds": len(round_set),
            "rounds_measured": len(picked),
            "rounds_with_involuntary": sum(
                1 for s in picked if s[1] > 0),
            "involuntary_total": sum(s[1] for s in picked),
        }

    return {
        "runs": repeats,
        "primary_threshold_ms": primary,
        "thresholds_ms": thresholds,
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "steps": steps,
        "pairs": pairs,
        "context_switches": {
            "rounds_measured": len(measured_switches),
            "voluntary_total": sum(s[0] for s in measured_switches),
            "involuntary_total": sum(s[1] for s in measured_switches),
            "rounds_with_involuntary": sum(
                1 for s in measured_switches if s[1] > 0),
            "primary_outlier_rounds": switch_summary(outlier_rounds),
            "non_outlier_rounds": switch_summary(
                set(range(repeats)) - outlier_rounds),
        },
    }


def measure_listening_sshd_outliers(
        repeats=100, *, run=_run,
        config_paths=("/etc/ssh/sshd_config",), read=None,
        wall_clock=time.perf_counter, cpu_clock=time.process_time,
        children_cpu_fn=_children_cpu_seconds,
        thresholds_ms=None, between_rounds=None,
        load_fn=os.getloadavg) -> dict:
    """listening・local-sshd の外れ値頻度と支配内訳を実測する。

    listening は ss サブプロセス (run の呼び出し) と残り
    (出力解析・所見生成) に、local-sshd は設定ファイル読み取り
    (read の呼び出し) と残り (解析・所見生成) に分けて測る。
    あわせて壁時計を自CPU・子CPU (RUSAGE_CHILDREN 差分)・
    off-CPU (壁時計−自−子) へ分けるため、ss の待ちが子プロセス
    自体の仕事か、子も含めた実行待ち・I/O待ちかも切り分けられる。
    2ステップは同じ回の中で順序を回しながら repeats 回測り、
    外れ値はステップごとのしきい値で数えて内訳支配 / 残り支配 /
    混在へ分類する。分散分解 Var(合計)=Var(内訳)+Var(残り)
    +2Cov で、ばらつきのどちらが支配的かも出す。所見はルールと
    件数だけ数え、ポート・設定値・生の出力は集計へ持ち込まない。
    読み取りのみで対処も記録もしない。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    if not callable(run):
        raise ValueError("run が不正")
    if read is not None and not callable(read):
        raise ValueError("read が不正")
    try:
        paths = tuple(config_paths)
    except TypeError:
        raise ValueError("config_paths が不正") from None
    if not paths or any(not isinstance(p, str) or not p
                         for p in paths):
        raise ValueError("config_paths が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")
    if thresholds_ms is None:
        thresholds_ms = {"listening": (10.0, 20.0, 50.0),
                         "local-sshd": (1.0, 5.0, 10.0)}
    if not isinstance(thresholds_ms, dict) or set(thresholds_ms) != {
            "listening", "local-sshd"}:
        raise ValueError("thresholds_ms が不正")
    thresholds = {}
    for name, values in thresholds_ms.items():
        try:
            raw = list(values)
        except TypeError:
            raise ValueError("thresholds_ms が不正") from None
        if (not raw or any(
                isinstance(v, bool)
                or not isinstance(v, (int, float))
                or v <= 0 or v != v or abs(v) == float("inf")
                for v in raw)):
            raise ValueError("thresholds_ms が不正")
        thresholds[name] = sorted({float(v) for v in raw})

    if read is None:
        def base_read(path):
            if not os.path.exists(path):
                return None
            with open(path, encoding="utf-8",
                      errors="replace") as handle:
                return handle.read()
    else:
        base_read = read

    component_names = {"listening": "ss_subprocess",
                       "local-sshd": "file_read"}
    names = ["listening", "local-sshd"]

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    def read_children():
        try:
            value = children_cpu_fn()
            return None if value is None else float(value)
        except Exception:
            return None

    load_errors = {}
    load_before = read_load(load_errors)
    records = {name: [] for name in names}
    findings_per_run = {name: [] for name in names}
    rule_counts = {name: {} for name in names}
    errors = {name: {} for name in names}
    pause_calls = 0
    started_all = wall_clock()
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
            pause_calls += 1
        order = names if round_index % 2 == 0 else names[::-1]
        for position, name in enumerate(order):
            component = {"ms": 0.0, "calls": 0}

            def timed_run(cmd, timeout=30):
                started = wall_clock()
                try:
                    return run(cmd, timeout=timeout)
                finally:
                    component["ms"] += max(
                        0.0, wall_clock() - started) * 1000
                    component["calls"] += 1

            def timed_read(path):
                started = wall_clock()
                try:
                    return base_read(path)
                finally:
                    component["ms"] += max(
                        0.0, wall_clock() - started) * 1000
                    component["calls"] += 1

            wall_started = wall_clock()
            cpu_started = cpu_clock()
            children_started = read_children()
            try:
                if name == "listening":
                    findings = list(check_listening(run=timed_run)
                                    or ())
                else:
                    findings = list(check_local_sshd(
                        config_paths=paths, read=timed_read) or ())
            except Exception as exc:  # 測定を止めず型名だけ残す
                findings = []
                errors[name][type(exc).__name__] = (
                    errors[name].get(type(exc).__name__, 0) + 1)
            children_after = read_children()
            self_cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
            wall_ms = max(0.0, wall_clock() - wall_started) * 1000
            if children_started is None or children_after is None:
                children_ms = None
                off_cpu_ms = None
            else:
                children_ms = max(
                    0.0, children_after - children_started) * 1000
                off_cpu_ms = max(
                    wall_ms - self_cpu_ms - children_ms, 0.0)
            component_ms = min(component["ms"], wall_ms)
            records[name].append({
                "round": round_index,
                "position": position,
                "wall_ms": wall_ms,
                "self_cpu_ms": self_cpu_ms,
                "children_cpu_ms": children_ms,
                "off_cpu_ms": off_cpu_ms,
                "component_ms": component_ms,
                "component_calls": component["calls"],
                "remainder_ms": max(wall_ms - component_ms, 0.0),
            })
            findings_per_run[name].append(len(findings))
            for finding in findings:
                rule = getattr(finding, "rule_id", "unknown")
                if not isinstance(rule, str) or not rule:
                    rule = "unknown"
                rule_counts[name][rule] = (
                    rule_counts[name].get(rule, 0) + 1)
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load(load_errors)

    def variance_decomposition(rows, first_key, second_key):
        pairs = [(r[first_key], r[second_key]) for r in rows
                 if r[first_key] is not None
                 and r[second_key] is not None]
        if not pairs:
            return None
        totals = [a + b for a, b in pairs]
        var_total = statistics.pvariance(totals)
        var_first = statistics.pvariance([a for a, _ in pairs])
        var_second = statistics.pvariance([b for _, b in pairs])
        if var_total <= 0:
            return {"n": len(pairs), "total_variance_ms2": 0.0,
                    "first_variance_ratio": None,
                    "second_variance_ratio": None,
                    "covariance_term_ratio": None}
        return {
            "n": len(pairs),
            "total_variance_ms2": round(var_total, 3),
            "first_variance_ratio": round(var_first / var_total, 3),
            "second_variance_ratio": round(
                var_second / var_total, 3),
            "covariance_term_ratio": round(
                (var_total - var_first - var_second) / var_total, 3),
        }

    def outlier_summary(rows, threshold):
        picked = [r for r in rows if r["wall_ms"] >= threshold]
        classes = {"component_dominated": 0,
                   "remainder_dominated": 0, "mixed": 0}
        for row in picked:
            if row["component_ms"] >= 0.8 * row["wall_ms"]:
                classes["component_dominated"] += 1
            elif row["remainder_ms"] >= 0.8 * row["wall_ms"]:
                classes["remainder_dominated"] += 1
            else:
                classes["mixed"] += 1
        wall_total = sum(r["wall_ms"] for r in picked)
        off_rows = [r for r in picked
                    if r["off_cpu_ms"] is not None]
        return {
            "threshold_ms": threshold,
            "count": len(picked),
            "rate": round(len(picked) / len(rows), 3) if rows else None,
            "classes": classes,
            "median_wall_ms": (
                round(statistics.median(
                    [r["wall_ms"] for r in picked]), 3)
                if picked else None),
            "median_component_ms": (
                round(statistics.median(
                    [r["component_ms"] for r in picked]), 3)
                if picked else None),
            "median_remainder_ms": (
                round(statistics.median(
                    [r["remainder_ms"] for r in picked]), 3)
                if picked else None),
            "component_share": (
                round(sum(r["component_ms"] for r in picked)
                      / wall_total, 3) if wall_total > 0 else None),
            "off_cpu_dominated": sum(
                1 for r in off_rows
                if r["off_cpu_ms"] >= 0.8 * r["wall_ms"]),
            "off_cpu_measured": len(off_rows),
            "rounds": [r["round"] for r in picked],
        }

    steps = {}
    for name in names:
        rows = records[name]
        wall_values = [r["wall_ms"] for r in rows]
        component_values = [r["component_ms"] for r in rows]
        shares = [r["component_ms"] / r["wall_ms"]
                  for r in rows if r["wall_ms"] > 0]
        steps[name] = {
            "component": component_names[name],
            "wall": _duration_stats(wall_values),
            "self_cpu": _duration_stats(
                [r["self_cpu_ms"] for r in rows]),
            "children_cpu": _duration_stats(
                [r["children_cpu_ms"] for r in rows
                 if r["children_cpu_ms"] is not None]),
            "children_cpu_measured": sum(
                1 for r in rows if r["children_cpu_ms"] is not None),
            "off_cpu": _duration_stats(
                [r["off_cpu_ms"] for r in rows
                 if r["off_cpu_ms"] is not None]),
            "component_duration": _duration_stats(component_values),
            "remainder": _duration_stats(
                [r["remainder_ms"] for r in rows]),
            "component_share_of_wall": (
                {"median": round(statistics.median(shares), 3),
                 "total": round(
                     sum(component_values) / sum(wall_values), 3)
                 if sum(wall_values) > 0 else None}
                if shares else None),
            "component_calls_per_run": sorted(
                {r["component_calls"] for r in rows}),
            "wall_percentiles_ms": {
                "p90": _percentile_nearest_rank(wall_values, 0.90),
                "p95": _percentile_nearest_rank(wall_values, 0.95),
                "p99": _percentile_nearest_rank(wall_values, 0.99),
            },
            "outliers": [outlier_summary(rows, t)
                         for t in thresholds[name]],
            "variance_decomposition": {
                "component_vs_remainder": variance_decomposition(
                    rows, "component_ms", "remainder_ms"),
            },
            "top_wall": [
                {"round": r["round"], "position": r["position"],
                 "wall_ms": round(r["wall_ms"], 3),
                 "component_ms": round(r["component_ms"], 3),
                 "remainder_ms": round(r["remainder_ms"], 3),
                 "self_cpu_ms": round(r["self_cpu_ms"], 3),
                 "children_cpu_ms": (
                     round(r["children_cpu_ms"], 3)
                     if r["children_cpu_ms"] is not None else None),
                 "off_cpu_ms": (
                     round(r["off_cpu_ms"], 3)
                     if r["off_cpu_ms"] is not None else None)}
                for r in sorted(rows, key=lambda r: -r["wall_ms"])[:5]],
            "findings_per_run": findings_per_run[name],
            "rule_counts": dict(sorted(rule_counts[name].items())),
            "errors": dict(sorted(errors[name].items())),
        }
    return {
        "runs": repeats,
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "steps": steps,
    }


def measure_ledger_verify_cpu_split(
        repeats=100, *, ledger_path="", scaling_sizes=None,
        scaling_repeats=20, check=None,
        wall_clock=time.perf_counter, cpu_clock=time.process_time,
        thresholds_ms=(10.0, 20.0, 50.0), between_rounds=None,
        load_fn=os.getloadavg) -> dict:
    """ledger 検証ステップの壁時計をCPU時間と待ちへ分けて実測する。

    現行台帳 (ledger_path、読み取りのみ) を repeats 回
    check_ledger し、各回で壁時計と自プロセスCPU時間を取って
    off-CPU (壁時計−CPU、実行待ち・I/O待ち) を出す。検証は
    子プロセスを使わないため子CPUは測らない。off-CPU は
    切り捨てず生の差で持つ (CPU時間が壁時計を僅かに超える回は
    負になりうる) ため、平均でも分散分解でも
    壁時計=CPU+off-CPU がそのまま成り立つ。

    あわせて行数スケーリングの傾きの内訳を出す。合成台帳
    (巡回所見と同形、実台帳には触れない) を scaling_sizes の
    各行数で scaling_repeats 回ずつ、負荷の時間変化が特定の
    行数へ寄らないよう回ごとに順序を回しながら測り、行数への
    直線回帰の傾きを壁時計・CPU・off-CPU の3本に分ける。
    平均ベースの傾きは線形性から
    傾き(壁)=傾き(CPU)+傾き(off-CPU) が厳密に成り立ち、
    傾きの何割が仕事で何割が待ちかを読める。中央値ベースも
    併記するが、中央値同士は足し算が厳密には成り立たない。
    scaling_sizes 省略時は現行行数の 0・1・2・5・10・20倍。

    所見は件数だけ数え、台帳の中身・パスは集計へ持ち込まない。
    現行台帳が検証を通らなければ、走査が途中で止まって
    全行検証の時間を測れないため測定せず止める。
    読み取りのみで対処も記録もしない。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    if (isinstance(scaling_repeats, bool)
            or not isinstance(scaling_repeats, int)
            or scaling_repeats <= 0):
        raise ValueError("scaling_repeats が不正")
    if not isinstance(ledger_path, str) or not ledger_path:
        raise ValueError("ledger_path が不正")
    if check is not None and not callable(check):
        raise ValueError("check が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")
    try:
        raw_thresholds = list(thresholds_ms)
    except TypeError:
        raise ValueError("thresholds_ms が不正") from None
    if (not raw_thresholds or any(
            isinstance(v, bool)
            or not isinstance(v, (int, float))
            or v <= 0 or v != v or abs(v) == float("inf")
            for v in raw_thresholds)):
        raise ValueError("thresholds_ms が不正")
    thresholds = sorted({float(v) for v in raw_thresholds})
    if scaling_sizes is not None:
        try:
            scaling_sizes = tuple(scaling_sizes)
        except TypeError:
            raise ValueError("scaling_sizes が不正") from None
        if (not scaling_sizes or any(
                type(n) is not int or n < 0
                for n in scaling_sizes)
                or len(set(scaling_sizes)) != len(scaling_sizes)):
            raise ValueError("scaling_sizes が不正")

    payload = ledger.verify(ledger_path)
    if not payload["ok"]:
        raise ValueError("現行台帳が検証を通らない")
    current_rows = payload["rows"]
    if scaling_sizes is None:
        scaling_sizes = tuple(dict.fromkeys(
            current_rows * factor
            for factor in (0, 1, 2, 5, 10, 20)))
    run_check = check if check is not None else check_ledger

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    def timed(path):
        wall_started = wall_clock()
        cpu_started = cpu_clock()
        findings = []
        error = None
        try:
            findings = list(run_check(path) or ())
        except Exception as exc:  # 測定を止めず型名だけ残す
            error = type(exc).__name__
        cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
        wall_ms = max(0.0, wall_clock() - wall_started) * 1000
        return {"wall_ms": wall_ms, "cpu_ms": cpu_ms,
                "off_cpu_ms": wall_ms - cpu_ms,
                "findings": len(findings), "error": error}

    def regression(points):
        """(行数, ms) の列への直線回帰。点が2未満なら None。"""
        if len(points) < 2:
            return None
        mean_x = statistics.fmean(x for x, _ in points)
        mean_y = statistics.fmean(y for _, y in points)
        denom = sum((x - mean_x) ** 2 for x, _ in points)
        if not denom:
            return None
        slope = (sum((x - mean_x) * (y - mean_y)
                     for x, y in points) / denom)
        return {"slope_ms_per_row": round(slope, 6),
                "intercept_ms": round(mean_y - slope * mean_x, 3)}

    def slope_breakdown(size_rows, stat_key):
        fits = {}
        for part in ("wall", "cpu", "off_cpu"):
            fits[part] = regression([
                (r["rows"], r[part][stat_key]) for r in size_rows])
        wall_fit = fits["wall"]
        shares = {"cpu": None, "off_cpu": None}
        residual = None
        if (wall_fit is not None and fits["cpu"] is not None
                and fits["off_cpu"] is not None):
            wall_slope = wall_fit["slope_ms_per_row"]
            residual = round(
                wall_slope - fits["cpu"]["slope_ms_per_row"]
                - fits["off_cpu"]["slope_ms_per_row"], 6)
            if wall_slope:
                shares = {
                    "cpu": round(
                        fits["cpu"]["slope_ms_per_row"]
                        / wall_slope, 3),
                    "off_cpu": round(
                        fits["off_cpu"]["slope_ms_per_row"]
                        / wall_slope, 3),
                }
        return {"fits": fits, "slope_shares": shares,
                "slope_sum_residual_ms_per_row": residual}

    load_errors = {}
    load_before = read_load(load_errors)
    pause_calls = 0
    started_all = wall_clock()

    records = []
    errors = {}
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
            pause_calls += 1
        row = timed(ledger_path)
        row["round"] = round_index
        if row["error"]:
            errors[row["error"]] = errors.get(row["error"], 0) + 1
        records.append(row)

    size_records = {size: [] for size in scaling_sizes}
    size_errors = {size: {} for size in scaling_sizes}
    size_bytes = {}
    with tempfile.TemporaryDirectory() as tmp:
        paths = {}
        for size in scaling_sizes:
            path = os.path.join(tmp, f"synthetic-{size}.jsonl")
            _write_synthetic_ledger(path, size)
            got = ledger.verify(path)
            if not got["ok"] or got["rows"] != size:
                raise ValueError("合成台帳が検証を通らない")
            paths[size] = path
            size_bytes[size] = os.path.getsize(path)
        for round_index in range(scaling_repeats):
            shift = round_index % len(scaling_sizes)
            order = (scaling_sizes[shift:]
                     + scaling_sizes[:shift])
            for size in order:
                row = timed(paths[size])
                row["round"] = round_index
                if row["error"]:
                    bucket = size_errors[size]
                    bucket[row["error"]] = (
                        bucket.get(row["error"], 0) + 1)
                if row["findings"]:
                    raise ValueError("合成台帳が検証を通らない")
                size_records[size].append(row)
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load(load_errors)

    wall_values = [r["wall_ms"] for r in records]
    cpu_values = [r["cpu_ms"] for r in records]
    off_values = [r["off_cpu_ms"] for r in records]
    wall_total = sum(wall_values)
    var_wall = statistics.pvariance(wall_values)
    var_cpu = statistics.pvariance(cpu_values)
    var_off = statistics.pvariance(off_values)
    if var_wall > 0:
        variance_decomposition = {
            "total_variance_ms2": round(var_wall, 3),
            "cpu_variance_ratio": round(var_cpu / var_wall, 3),
            "off_cpu_variance_ratio": round(var_off / var_wall, 3),
            "covariance_term_ratio": round(
                (var_wall - var_cpu - var_off) / var_wall, 3),
        }
    else:
        variance_decomposition = {
            "total_variance_ms2": 0.0, "cpu_variance_ratio": None,
            "off_cpu_variance_ratio": None,
            "covariance_term_ratio": None}
    wall_cpu_r = _pearson(wall_values, cpu_values)
    wall_off_r = _pearson(wall_values, off_values)
    cpu_shares = [r["cpu_ms"] / r["wall_ms"] for r in records
                  if r["wall_ms"] > 0]

    def outlier_summary(threshold):
        picked = [r for r in records if r["wall_ms"] >= threshold]
        classes = {"cpu_dominated": 0, "off_cpu_dominated": 0,
                   "mixed": 0}
        for row in picked:
            if row["cpu_ms"] >= 0.8 * row["wall_ms"]:
                classes["cpu_dominated"] += 1
            elif row["off_cpu_ms"] >= 0.8 * row["wall_ms"]:
                classes["off_cpu_dominated"] += 1
            else:
                classes["mixed"] += 1
        picked_wall = sum(r["wall_ms"] for r in picked)
        return {
            "threshold_ms": threshold,
            "count": len(picked),
            "rate": round(len(picked) / len(records), 3),
            "classes": classes,
            "median_wall_ms": (
                round(statistics.median(
                    [r["wall_ms"] for r in picked]), 3)
                if picked else None),
            "median_cpu_ms": (
                round(statistics.median(
                    [r["cpu_ms"] for r in picked]), 3)
                if picked else None),
            "median_off_cpu_ms": (
                round(statistics.median(
                    [r["off_cpu_ms"] for r in picked]), 3)
                if picked else None),
            "off_cpu_share": (
                round(sum(r["off_cpu_ms"] for r in picked)
                      / picked_wall, 3) if picked_wall > 0 else None),
            "rounds": [r["round"] for r in picked],
        }

    size_rows = []
    for size in scaling_sizes:
        rows = size_records[size]
        size_rows.append({
            "rows": size,
            "bytes": size_bytes[size],
            "repeats": scaling_repeats,
            "wall": _duration_stats([r["wall_ms"] for r in rows]),
            "cpu": _duration_stats([r["cpu_ms"] for r in rows]),
            "off_cpu": _duration_stats(
                [r["off_cpu_ms"] for r in rows]),
            "median_us_per_row": {
                part: (round(
                    statistics.median(
                        [r[f"{part}_ms"] for r in rows])
                    * 1000 / size, 1) if size else None)
                for part in ("wall", "cpu", "off_cpu")},
            "errors": dict(sorted(size_errors[size].items())),
        })

    return {
        "runs": repeats,
        "current_rows": current_rows,
        "current_bytes": (os.path.getsize(ledger_path)
                          if os.path.exists(ledger_path) else 0),
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "wall": _duration_stats(wall_values),
        "cpu": _duration_stats(cpu_values),
        "off_cpu": _duration_stats(off_values),
        "wall_percentiles_ms": {
            "p90": _percentile_nearest_rank(wall_values, 0.90),
            "p95": _percentile_nearest_rank(wall_values, 0.95),
            "p99": _percentile_nearest_rank(wall_values, 0.99),
        },
        "cpu_share_of_wall": (
            {"median": round(statistics.median(cpu_shares), 3),
             "total": (round(sum(cpu_values) / wall_total, 3)
                       if wall_total > 0 else None)}
            if cpu_shares else None),
        "off_cpu_share_of_wall_total": (
            round(sum(off_values) / wall_total, 3)
            if wall_total > 0 else None),
        "dominant_runs": {
            "cpu": sum(1 for r in records
                       if r["cpu_ms"] > r["off_cpu_ms"]),
            "off_cpu": sum(1 for r in records
                           if r["off_cpu_ms"] > r["cpu_ms"]),
            "cpu_at_least_80pct_wall": sum(
                1 for r in records
                if r["cpu_ms"] >= 0.8 * r["wall_ms"]),
            "off_cpu_at_least_80pct_wall": sum(
                1 for r in records
                if r["off_cpu_ms"] >= 0.8 * r["wall_ms"]),
        },
        "variance_decomposition": variance_decomposition,
        "wall_cpu_pearson_r": (
            round(wall_cpu_r, 3) if wall_cpu_r is not None else None),
        "wall_off_cpu_pearson_r": (
            round(wall_off_r, 3) if wall_off_r is not None else None),
        "outliers": [outlier_summary(t) for t in thresholds],
        "top_wall": [
            {"round": r["round"],
             "wall_ms": round(r["wall_ms"], 3),
             "cpu_ms": round(r["cpu_ms"], 3),
             "off_cpu_ms": round(r["off_cpu_ms"], 3)}
            for r in sorted(records, key=lambda r: -r["wall_ms"])[:5]],
        "findings_per_run": sorted({r["findings"] for r in records}),
        "errors": dict(sorted(errors.items())),
        "scaling": {
            "synthetic": True,
            "repeats": scaling_repeats,
            "sizes": size_rows,
            "slope_breakdown_mean": slope_breakdown(
                size_rows, "mean_ms"),
            "slope_breakdown_median": slope_breakdown(
                size_rows, "median_ms"),
        },
    }


def measure_ledger_append_cpu_split(
        sizes=(0, 58, 116, 290, 580, 1160), repeats=20, *,
        append_one=None, wall_clock=time.perf_counter,
        cpu_clock=time.process_time, between_rounds=None,
        load_fn=os.getloadavg) -> dict:
    """ledger 追記1件の壁時計をCPUと off-CPU へ分けて実測する。

    合成台帳 (巡回所見と同形、実台帳には触れない) を各行数で
    用意し、毎回同じ行数へ戻して (コピーは計測の外) から巡回
    記録と同じ形で1件 ledger.append する。append は全行走査
    (prev_hash 確認) と書き込み・fsync を含むため、壁時計と
    自プロセスCPU時間を取り、off-CPU = 壁時計−CPU (生の差、
    切り捨てなし) を出す。fsync 待ち・ファイルI/O待ち・
    スケジューラ実行待ちはいずれも off-CPU 側に入り、この
    測定では互いに分離できない。負荷の時間変化が特定の行数へ
    寄らないよう回ごとに順序を回す。

    行数への直線回帰の傾きを壁・CPU・off-CPU の3本へ割る。
    平均ベースは線形性から傾き(壁)=傾き(CPU)+傾き(off-CPU)
    と切片の和が厳密に成り立つ。中央値ベースも併記するが
    足し算は厳密には成り立たない。0行の実測は走査なしの
    固定費 (書き込み・fsync・ロック等) の目安として別に出す。

    合成台帳が検証を通らなければ測定せず止める。最後の追記後
    も検証を通ることを確かめる (append_one 差し替え時は
    呼び出し側の責務として検証を省く)。パス・中身は集計へ
    持ち込まない。対処・記録は合成台帳の外では行わない。
    """
    try:
        sizes = tuple(sizes)
    except TypeError:
        raise ValueError("sizes が不正") from None
    if (not sizes or any(type(n) is not int or n < 0 for n in sizes)
            or len(set(sizes)) != len(sizes)):
        raise ValueError("sizes が不正")
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    if append_one is not None and not callable(append_one):
        raise ValueError("append_one が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    verdict, quote = RULES["R-ORINA-SSH-PASSWORD"]
    decision = policy.Decision(
        verdict, "R-ORINA-SSH-PASSWORD", quote,
        "SSHのパスワード認証が有効になっている")
    canonical = hashlib.sha256(
        b"R-ORINA-SSH-PASSWORD|sshd").hexdigest()

    def real_append(path):
        ledger.append(
            path, tier="light", source=SOURCE, actor=ACTOR,
            action=ACTION, decision=decision, input_text=canonical,
            target=canonical[:16], result="observed",
            policy_version=policy.POLICY_VERSION,
            detail={"count": 1, "subject": "sshd"})

    run_append = append_one if append_one is not None else real_append

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    def regression(points):
        if len(points) < 2:
            return None
        mean_x = statistics.fmean(x for x, _ in points)
        mean_y = statistics.fmean(y for _, y in points)
        denom = sum((x - mean_x) ** 2 for x, _ in points)
        if not denom:
            return None
        slope = (sum((x - mean_x) * (y - mean_y)
                     for x, y in points) / denom)
        return {"slope_ms_per_row": round(slope, 6),
                "intercept_ms": round(mean_y - slope * mean_x, 3)}

    def breakdown(size_rows, stat_key):
        fits = {part: regression([
            (r["rows"], r[part][stat_key]) for r in size_rows])
            for part in ("wall", "cpu", "off_cpu")}
        shares = {"cpu": None, "off_cpu": None}
        residual = intercept_residual = None
        if all(fits.values()):
            wall_slope = fits["wall"]["slope_ms_per_row"]
            residual = round(
                wall_slope - fits["cpu"]["slope_ms_per_row"]
                - fits["off_cpu"]["slope_ms_per_row"], 6)
            intercept_residual = round(
                fits["wall"]["intercept_ms"]
                - fits["cpu"]["intercept_ms"]
                - fits["off_cpu"]["intercept_ms"], 3)
            if wall_slope:
                shares = {
                    part: round(fits[part]["slope_ms_per_row"]
                                / wall_slope, 3)
                    for part in ("cpu", "off_cpu")}
        return {"fits": fits, "slope_shares": shares,
                "slope_sum_residual_ms_per_row": residual,
                "intercept_sum_residual_ms": intercept_residual}

    load_errors = {}
    load_before = read_load(load_errors)
    pause_calls = 0
    started_all = wall_clock()
    records = {size: [] for size in sizes}
    errors = {size: {} for size in sizes}
    size_bytes = {}
    with tempfile.TemporaryDirectory() as tmp:
        bases, works = {}, {}
        for size in sizes:
            base = os.path.join(tmp, f"synthetic-{size}.jsonl")
            _write_synthetic_ledger(base, size)
            got = ledger.verify(base)
            if not got["ok"] or got["rows"] != size:
                raise ValueError("合成台帳が検証を通らない")
            bases[size] = base
            works[size] = os.path.join(tmp, f"work-{size}.jsonl")
            size_bytes[size] = os.path.getsize(base)
        for round_index in range(repeats):
            if round_index and between_rounds is not None:
                between_rounds()
                pause_calls += 1
            shift = round_index % len(sizes)
            for size in sizes[shift:] + sizes[:shift]:
                shutil.copyfile(bases[size], works[size])
                wall_started = wall_clock()
                cpu_started = cpu_clock()
                error = None
                try:
                    run_append(works[size])
                except Exception as exc:  # 型名だけ残す
                    error = type(exc).__name__
                cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
                wall_ms = max(0.0, wall_clock() - wall_started) * 1000
                if error:
                    bucket = errors[size]
                    bucket[error] = bucket.get(error, 0) + 1
                records[size].append({
                    "round": round_index, "wall_ms": wall_ms,
                    "cpu_ms": cpu_ms, "off_cpu_ms": wall_ms - cpu_ms,
                    "error": error})
        if append_one is None:
            for size in sizes:
                got = ledger.verify(works[size])
                if not got["ok"] or got["rows"] != size + 1:
                    raise ValueError("追記後の合成台帳が検証を通らない")
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load(load_errors)

    size_rows = []
    for size in sizes:
        rows = records[size]
        wall_total = sum(r["wall_ms"] for r in rows)
        var_wall = statistics.pvariance([r["wall_ms"] for r in rows])
        var_cpu = statistics.pvariance([r["cpu_ms"] for r in rows])
        var_off = statistics.pvariance([r["off_cpu_ms"] for r in rows])
        size_rows.append({
            "rows": size,
            "bytes": size_bytes[size],
            "repeats": repeats,
            "wall": _duration_stats([r["wall_ms"] for r in rows]),
            "cpu": _duration_stats([r["cpu_ms"] for r in rows]),
            "off_cpu": _duration_stats([r["off_cpu_ms"] for r in rows]),
            "cpu_share_of_wall_total": (
                round(sum(r["cpu_ms"] for r in rows) / wall_total, 3)
                if wall_total > 0 else None),
            "off_cpu_share_of_wall_total": (
                round(sum(r["off_cpu_ms"] for r in rows) / wall_total, 3)
                if wall_total > 0 else None),
            "dominant_runs": {
                "cpu": sum(1 for r in rows
                           if r["cpu_ms"] > r["off_cpu_ms"]),
                "off_cpu": sum(1 for r in rows
                               if r["off_cpu_ms"] > r["cpu_ms"]),
                "off_cpu_at_least_80pct_wall": sum(
                    1 for r in rows
                    if r["off_cpu_ms"] >= 0.8 * r["wall_ms"]),
            },
            "variance_decomposition": {
                "total_variance_ms2": round(var_wall, 3),
                "cpu_variance_ratio": (
                    round(var_cpu / var_wall, 3) if var_wall > 0
                    else None),
                "off_cpu_variance_ratio": (
                    round(var_off / var_wall, 3) if var_wall > 0
                    else None),
                "covariance_term_ratio": (
                    round((var_wall - var_cpu - var_off) / var_wall, 3)
                    if var_wall > 0 else None),
            },
            "median_us_per_row": {
                part: (round(statistics.median(
                    [r[f"{part}_ms"] for r in rows]) * 1000 / size, 1)
                    if size else None)
                for part in ("wall", "cpu", "off_cpu")},
            "errors": dict(sorted(errors[size].items())),
        })
    zero = next((r for r in size_rows if r["rows"] == 0), None)
    return {
        "synthetic": True,
        "repeats": repeats,
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "sizes": size_rows,
        "fixed_cost_zero_rows": (
            {"wall_median_ms": zero["wall"]["median_ms"],
             "cpu_median_ms": zero["cpu"]["median_ms"],
             "off_cpu_median_ms": zero["off_cpu"]["median_ms"],
             "cpu_share_of_wall_total":
                 zero["cpu_share_of_wall_total"],
             "off_cpu_share_of_wall_total":
                 zero["off_cpu_share_of_wall_total"]}
            if zero is not None else None),
        "slope_breakdown_mean": breakdown(size_rows, "mean_ms"),
        "slope_breakdown_median": breakdown(size_rows, "median_ms"),
    }


def measure_ledger_verify_breakdown(
        rows=1160, repeats=20, *, wall_clock=time.perf_counter,
        cpu_clock=time.process_time, between_rounds=None,
        load_fn=os.getloadavg) -> dict:
    """ledger 検証のCPU時間を工程別に分けて合成台帳で実測する。

    合成台帳 (巡回所見と同形、実台帳には触れない) を作り、
    検証を構成する工程を1工程ずつ全行へ回すパスとして測る:
    read_split (ファイル読み取り+行分割) / json_parse
    (UTF-8復号+重複キー・定数を弾く json.loads) /
    hash_recompute (正規形 dumps+sha256 の再計算と比較) /
    shape_check (欄の集合・型・上限) / redump_compare
    (キー順+append と同じ形へ書き直して元の行と比較) /
    ts_chain (ts 書式・単調性・prev_hash の連なり)。
    あわせて ledger.verify 全体 (full_verify) も同じ回で測り、
    工程中央値の合計との差を residual として出す。

    工程を分けて回すため、入力 (行・解析済みレコード) は
    計測前に用意し、キャッシュや GC の効き方は実検証の
    交互実行とは違う。read_split も実検証の pread
    チャンク読みではなく全読み+分割である。したがって
    シェアは厳密な帰属ではなく、residual の大きさと
    あわせて読む。負荷の時間変化が特定工程へ寄らないよう
    工程の順序は回ごとに回す。台帳の中身・パスは集計へ
    持ち込まない。合成台帳が検証を通らなければ止める。
    読み取りのみで対処も記録もしない。
    """
    if type(rows) is not int or rows <= 0:
        raise ValueError("rows が不正")
    if type(repeats) is not int or repeats <= 0:
        raise ValueError("repeats が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    def no_duplicates(pairs):
        record = {}
        for key, value in pairs:
            if key in record:
                raise ValueError("台帳が壊れている")
            record[key] = value
        return record

    def no_constants(_name):
        raise ValueError("台帳が壊れている")

    def parse_line(line):
        return json.loads(
            line.decode("utf-8"),
            object_pairs_hook=no_duplicates,
            parse_constant=no_constants)

    load_errors = {}

    def read_load():
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            load_errors[type(exc).__name__] = (
                load_errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "synthetic.jsonl")
        _write_synthetic_ledger(path, rows)
        payload = ledger.verify(path)
        if not payload["ok"] or payload["rows"] != rows:
            raise ValueError("合成台帳が検証を通らない")
        size_bytes = os.path.getsize(path)
        with open(path, "rb") as handle:
            lines = handle.read().split(b"\n")[:-1]
        records = [parse_line(line) for line in lines]
        if len(lines) != rows or len(records) != rows:
            raise ValueError("合成台帳が検証を通らない")

        def pass_read_split():
            with open(path, "rb") as handle:
                return len(handle.read().split(b"\n")) - 1

        def pass_json_parse():
            return sum(1 for line in lines if parse_line(line))

        def pass_hash_recompute():
            matched = 0
            for record in records:
                digest = record.get("hash")
                if (isinstance(digest, str) and len(digest) == 64
                        and all(c in "0123456789abcdef"
                                for c in digest)
                        and digest == ledger._record_hash(record)):
                    matched += 1
            return matched

        def pass_shape_check():
            for record in records:
                ledger._check_chain_shape(record)
            return len(records)

        def pass_redump_compare():
            matched = 0
            for line, record in zip(lines, records):
                if (list(record) == ledger._chain_field_order(
                        "detail" in record)
                        and json.dumps(
                            record, ensure_ascii=False).encode(
                                "utf-8") == line):
                    matched += 1
            return matched

        def pass_ts_chain():
            prev_hash = "genesis:empty"
            prev_ts = None
            count = 0
            for record in records:
                record_ts = ledger._chain_ts(record)
                if (prev_ts is not None and record_ts < prev_ts) \
                        or record.get("prev_hash") != prev_hash:
                    raise ValueError("合成台帳が検証を通らない")
                prev_hash = record["hash"]
                prev_ts = record_ts
                count += 1
            return count

        def pass_full_verify():
            got = ledger.verify(path)
            if not got["ok"]:
                raise ValueError("合成台帳が検証を通らない")
            return got["rows"]

        passes = [
            ("read_split", pass_read_split),
            ("json_parse", pass_json_parse),
            ("hash_recompute", pass_hash_recompute),
            ("shape_check", pass_shape_check),
            ("redump_compare", pass_redump_compare),
            ("ts_chain", pass_ts_chain),
            ("full_verify", pass_full_verify),
        ]
        samples = {name: {"wall": [], "cpu": []}
                   for name, _ in passes}
        load_before = read_load()
        pause_calls = 0
        started_all = wall_clock()
        for round_index in range(repeats):
            if round_index and between_rounds is not None:
                between_rounds()
                pause_calls += 1
            shift = round_index % len(passes)
            order = passes[shift:] + passes[:shift]
            for name, run in order:
                wall_started = wall_clock()
                cpu_started = cpu_clock()
                count = run()
                cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
                wall_ms = max(
                    0.0, wall_clock() - wall_started) * 1000
                if count != rows:
                    raise ValueError("合成台帳が検証を通らない")
                samples[name]["cpu"].append(cpu_ms)
                samples[name]["wall"].append(wall_ms)
        elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
        load_after = read_load()

    phase_names = [name for name, _ in passes
                   if name != "full_verify"]
    medians = {
        name: statistics.median(samples[name]["cpu"])
        for name, _ in passes}
    phase_sum_median = sum(medians[name] for name in phase_names)
    full_median = medians["full_verify"]
    phases = {}
    for name in phase_names:
        median_cpu = medians[name]
        phases[name] = {
            "cpu": _duration_stats(samples[name]["cpu"]),
            "wall": _duration_stats(samples[name]["wall"]),
            "median_cpu_us_per_row": round(
                median_cpu * 1000 / rows, 1),
            "share_of_phase_sum": (
                round(median_cpu / phase_sum_median, 3)
                if phase_sum_median > 0 else None),
            "share_of_full_verify": (
                round(median_cpu / full_median, 3)
                if full_median > 0 else None),
        }
    dominant = max(phase_names, key=lambda name: medians[name])
    return {
        "synthetic": True,
        "rows": rows,
        "bytes": size_bytes,
        "bytes_per_row": round(size_bytes / rows, 1),
        "repeats": repeats,
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "phases": phases,
        "phase_sum_median_cpu_ms": round(phase_sum_median, 3),
        "phase_sum_median_cpu_us_per_row": round(
            phase_sum_median * 1000 / rows, 1),
        "full_verify": {
            "cpu": _duration_stats(samples["full_verify"]["cpu"]),
            "wall": _duration_stats(
                samples["full_verify"]["wall"]),
            "median_cpu_us_per_row": round(
                full_median * 1000 / rows, 1),
        },
        "residual_median_cpu_ms": round(
            full_median - phase_sum_median, 3),
        "residual_share_of_full_verify": (
            round((full_median - phase_sum_median) / full_median, 3)
            if full_median > 0 else None),
        "dominant_phase": dominant,
        "dominant_share_of_phase_sum": (
            phases[dominant]["share_of_phase_sum"]),
    }


def _verify_ledger_tail(path, checkpoint) -> dict:
    """チェックポイント以降だけを厳密検証する試作 (実台帳未組込)。

    checkpoint は {rows, head_hash, byte_offset, last_ts}。
    byte_offset へ seek して末尾だけ読み、各行は全行検証と
    同じ _parse_chain_line / _chain_ts で確かめ、prev_hash は
    head_hash から、ts は last_ts から単調性を見る。チェック
    ポイントより前は一切読まないため、その範囲の改変は
    原理的に見えない (見逃し範囲は測定側で数える)。
    ファイルが byte_offset より短ければ切り捨てとして止める。
    末尾は丸ごと読む試作であり、末尾が巨大ならメモリを使う。
    """
    offset = checkpoint["byte_offset"]
    rows = checkpoint["rows"]
    if os.path.getsize(path) < offset:
        return {"ok": False, "tail_rows": 0, "broken_at": rows,
                "reason_class": "truncated-below-checkpoint"}
    with open(path, "rb") as handle:
        handle.seek(offset)
        rest = handle.read()
    if rest and not rest.endswith(b"\n"):
        return {"ok": False, "tail_rows": 0,
                "broken_at": rows + rest.count(b"\n"),
                "reason_class": "partial-tail-line"}
    lines = rest.split(b"\n")[:-1] if rest else []
    prev_hash = checkpoint["head_hash"]
    prev_ts = checkpoint["last_ts"]
    now = datetime.datetime.now(ledger.JST).replace(microsecond=0)
    for index, line in enumerate(lines):
        try:
            record = ledger._parse_chain_line(line)
            record_ts = ledger._chain_ts(record)
        except ValueError:
            return {"ok": False, "tail_rows": index,
                    "broken_at": rows + index,
                    "reason_class": "broken-tail-row"}
        if record_ts > now \
                or (prev_ts is not None and record_ts < prev_ts) \
                or record.get("prev_hash") != prev_hash:
            return {"ok": False, "tail_rows": index,
                    "broken_at": rows + index,
                    "reason_class": "broken-tail-chain"}
        prev_hash = record["hash"]
        prev_ts = record_ts
    return {"ok": True, "tail_rows": len(lines),
            "broken_at": None, "reason_class": ""}


def measure_ledger_incremental_verify(
        rows=1160, tail_sizes=(0, 10, 58, 116, 290, 580),
        repeats=20, *, wall_clock=time.perf_counter,
        cpu_clock=time.process_time, between_rounds=None,
        load_fn=os.getloadavg) -> dict:
    """増分検証試作のCPU時間比と改変見逃し範囲を合成台帳で測る。

    合成台帳 (実台帳には触れない) に対し、全行検証
    (ledger.verify) と、末尾 tail_sizes 行だけを見る増分検証
    (_verify_ledger_tail、チェックポイントは rows-tail 行時点の
    head_hash・byte_offset・last_ts) を順序回転で測り、CPU
    中央値の比と高速化倍率を出す。あわせて中央のチェック
    ポイント (rows//2) に対し改変ケースを合成し、全行検証と
    増分検証のどちらが検知するか (ok でないか) を数える。

    見逃しの読み方: チェックポイントより前とチェックポイント
    行自体を、連鎖を壊したまま (hash 再計算なし、または単行
    だけ再計算) 改変すると増分側では読まないため見えず、全行
    側だけが拾う。一方、前半を作り直して hash を末尾まで連鎖
    再計算するとチェックポイント head と末尾の prev_hash が
    合わなくなり増分側でも検知する (head が前半全体のアンカー
    になる)。末尾を hash 再計算まで含めて作り直す改変と、
    チェックポイント時点まで切り戻す改変は、署名のない hash
    チェーンでは全行検証でも見えない。逆にチェックポイント
    より短い切り捨ては全行では正常な短い台帳に見えるが増分
    側は byte_offset で検知する。行の削除・挿入で byte_offset が
    ずれるケースは、合成台帳の行長がほぼ一定なため検知側へ
    寄りうる (実台帳の可変長では偶然の一致がありうる)。
    中身・パス・hash は集計へ持ち込まない。対処はしない。
    """
    if type(rows) is not int or rows < 8:
        raise ValueError("rows が不正")
    try:
        tail_sizes = tuple(tail_sizes)
    except TypeError:
        raise ValueError("tail_sizes が不正") from None
    if (not tail_sizes
            or any(type(n) is not int or n < 0 or n > rows
                   for n in tail_sizes)
            or len(set(tail_sizes)) != len(tail_sizes)):
        raise ValueError("tail_sizes が不正")
    if type(repeats) is not int or repeats <= 0:
        raise ValueError("repeats が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    load_errors = {}

    def read_load():
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            load_errors[type(exc).__name__] = (
                load_errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "synthetic.jsonl")
        _write_synthetic_ledger(path, rows)
        payload = ledger.verify(path)
        if not payload["ok"] or payload["rows"] != rows:
            raise ValueError("合成台帳が検証を通らない")
        size_bytes = os.path.getsize(path)
        with open(path, "rb") as handle:
            lines = handle.read().split(b"\n")[:-1]
        records = [json.loads(line) for line in lines]
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line) + 1)

        def checkpoint_at(cp_rows):
            if cp_rows == 0:
                return {"rows": 0, "head_hash": "genesis:empty",
                        "byte_offset": 0, "last_ts": None}
            return {
                "rows": cp_rows,
                "head_hash": records[cp_rows - 1]["hash"],
                "byte_offset": offsets[cp_rows],
                "last_ts": ledger._chain_ts(records[cp_rows - 1]),
            }

        variants = [("full", None)] + [
            (f"tail-{tail}", tail) for tail in tail_sizes]
        checkpoints = {tail: checkpoint_at(rows - tail)
                       for tail in tail_sizes}
        for tail in tail_sizes:
            got = _verify_ledger_tail(path, checkpoints[tail])
            if not got["ok"] or got["tail_rows"] != tail:
                raise ValueError("合成台帳が検証を通らない")

        samples = {name: {"wall": [], "cpu": []}
                   for name, _ in variants}
        load_before = read_load()
        pause_calls = 0
        started_all = wall_clock()
        for round_index in range(repeats):
            if round_index and between_rounds is not None:
                between_rounds()
                pause_calls += 1
            shift = round_index % len(variants)
            for name, tail in variants[shift:] + variants[:shift]:
                wall_started = wall_clock()
                cpu_started = cpu_clock()
                if tail is None:
                    ok = ledger.verify(path)["ok"]
                else:
                    ok = _verify_ledger_tail(
                        path, checkpoints[tail])["ok"]
                cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
                wall_ms = max(
                    0.0, wall_clock() - wall_started) * 1000
                if not ok:
                    raise ValueError("合成台帳が検証を通らない")
                samples[name]["cpu"].append(cpu_ms)
                samples[name]["wall"].append(wall_ms)
        elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
        load_after = read_load()

        # 改変ケース: 中央チェックポイントで全行/増分の検知を比べる
        cp = rows // 2
        checkpoint = checkpoint_at(cp)

        def dump(recs):
            return b"".join(
                (json.dumps(r, ensure_ascii=False) + "\n").encode(
                    "utf-8") for r in recs)

        def fresh():
            return [json.loads(line) for line in lines]

        def rehash_from(recs, start):
            prev = (recs[start - 1]["hash"] if start
                    else "genesis:empty")
            for rec in recs[start:]:
                rec["prev_hash"] = prev
                rec["hash"] = ledger._record_hash(rec)
                prev = rec["hash"]
            return recs

        def changed(index, rehash):
            recs = fresh()
            recs[index]["result"] = "tampered"
            if rehash == "single":
                recs[index]["hash"] = ledger._record_hash(
                    recs[index])
            elif rehash == "chain":
                rehash_from(recs, index)
            return dump(recs)

        before, at_cp, tail_first = cp // 2, cp - 1, cp
        deleted_before = fresh()
        del deleted_before[before]
        inserted_before = fresh()
        inserted_before.insert(before, dict(inserted_before[before]))
        deleted_tail = fresh()
        del deleted_tail[tail_first]
        cases = [
            ("pre-value", changed(before, None)),
            ("pre-value-rehash-single", changed(before, "single")),
            ("pre-rewrite-rehash-chain", changed(before, "chain")),
            ("pre-delete-row", dump(deleted_before)),
            ("pre-insert-row", dump(inserted_before)),
            ("checkpoint-row-value", changed(at_cp, None)),
            ("checkpoint-row-rehash-single",
             changed(at_cp, "single")),
            ("tail-value", changed(tail_first, None)),
            ("tail-value-rehash-single",
             changed(tail_first, "single")),
            ("tail-rewrite-rehash-chain",
             changed(tail_first, "chain")),
            ("tail-delete-row", dump(deleted_tail)),
            ("truncate-below-checkpoint",
             dump(fresh()[:cp - 1])),
            ("truncate-to-checkpoint", dump(fresh()[:cp])),
            ("truncate-partial-tail",
             dump(fresh()[:cp + 1]) + lines[cp + 1][:40]),
        ]
        case_rows = []
        for name, blob in cases:
            case_path = os.path.join(tmp, "case.jsonl")
            with open(case_path, "wb") as handle:
                handle.write(blob)
            case_rows.append({
                "case": name,
                "full_detected": not ledger.verify(case_path)["ok"],
                "incremental_detected": not _verify_ledger_tail(
                    case_path, checkpoint)["ok"],
            })

    full_median = statistics.median(samples["full"]["cpu"])
    tail_rows = []
    for tail in tail_sizes:
        name = f"tail-{tail}"
        median_cpu = statistics.median(samples[name]["cpu"])
        tail_rows.append({
            "tail_rows": tail,
            "checkpoint_rows": rows - tail,
            "cpu": _duration_stats(samples[name]["cpu"]),
            "wall": _duration_stats(samples[name]["wall"]),
            "median_cpu_ratio_vs_full": (
                round(median_cpu / full_median, 4)
                if full_median > 0 else None),
            "speedup_vs_full": (
                round(full_median / median_cpu, 2)
                if median_cpu > 0 else None),
            "median_cpu_us_per_tail_row": (
                round(median_cpu * 1000 / tail, 1) if tail else None),
        })
    missed = [c["case"] for c in case_rows
              if c["full_detected"]
              and not c["incremental_detected"]]
    both_missed = [c["case"] for c in case_rows
                   if not c["full_detected"]
                   and not c["incremental_detected"]]
    return {
        "synthetic": True,
        "rows": rows,
        "bytes": size_bytes,
        "bytes_per_row": round(size_bytes / rows, 1),
        "repeats": repeats,
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "full_verify": {
            "cpu": _duration_stats(samples["full"]["cpu"]),
            "wall": _duration_stats(samples["full"]["wall"]),
            "median_cpu_us_per_row": round(
                full_median * 1000 / rows, 1),
        },
        "tails": tail_rows,
        "tamper": {
            "checkpoint_rows": cp,
            "tail_rows": rows - cp,
            "cases": case_rows,
            "full_detected": sum(
                c["full_detected"] for c in case_rows),
            "incremental_detected": sum(
                c["incremental_detected"] for c in case_rows),
            "incremental_missed_but_full_detected": missed,
            "both_missed": both_missed,
            "incremental_only_detected": [
                c["case"] for c in case_rows
                if c["incremental_detected"]
                and not c["full_detected"]],
        },
    }
