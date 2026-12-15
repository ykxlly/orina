"""Orina 単体配布用の入口。

Orin 本体なしで、SSH認証ログの収集・集計・判定・台帳記録と
誤報率測定だけを使える。影モード専用で、遮断・設定変更・
外部送信は行わない。
"""

import argparse
import getpass
from datetime import datetime, timedelta
import json
import os
import plistlib
import shlex
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET

from . import (approval_cards, feedback, gate, guardian, identity, ledger, orina_dashboard, orina_drill,
               policy,
               orina_export, orina_incident_drill, orina_metrics,
               orina_notify,
               orina_partner_kit, orina_patrol, orina_restore_record,
               orina_revocation,
               orina_weekly)

DEFAULT_HOME = os.path.expanduser(os.path.join("~", ".orina"))

# 設定は JSON 1枚 (~/.orina/config.json)。許可するキーは置き場と
# 既知接続元・時間外だけで、許可範囲を広げる項目は持たない。
# 未知のキー・型違い・重複キーは黙って無視せず止める (fail-closed)。
CONFIG_KEYS = ("ledger", "state", "baseline", "known_sources",
               "known_fingerprints", "off_hours", "windows_hosts",
               "discord_webhook_url", "line_channel_access_token",
               "line_to")
WINDOWS_HOST_KEYS = ("label", "ssh", "known_hosts", "proxy",
                     "identity", "expected_offline")
WINDOWS_HOSTS_MAX = 16
CONFIG_MAX_BYTES = 64 * 1024
CONFIG_TEMPLATE = {
    "ledger": "ledger.jsonl",
    "state": "guardian-state.json",
    "baseline": "guardian-baseline.json",
    "known_sources": [],
    "known_fingerprints": [],
    "off_hours": [],
    "windows_hosts": [],
    "discord_webhook_url": "",
    "line_channel_access_token": "",
    "line_to": "",
}


class ConfigError(ValueError):
    """設定ファイルが読めない・形が違う。値は文面へ出さない。"""


def _write_config_template(path: str) -> None:
    """設定の雛形を 0600・O_EXCL で書く。既存は上書きしない。

    本体を fsync し、親ディレクトリも固定してから完了とする。
    固定に失敗したら成功にしない (書き出し先は例外文に出さない)。
    """
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(CONFIG_TEMPLATE, f, ensure_ascii=False, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    try:
        ledger.fsync_directory(parent)
    except OSError:
        raise OSError("設定ファイルの書き出し先を固定できない") from None


def _no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ConfigError("設定ファイルに重複したキーがある")
        out[key] = value
    return out


def _read_config_raw(path: str) -> bytes:
    """設定ファイルの生バイトを読む。通常ファイル以外は読まない。

    置き場が FIFO・デバイスへ差し替わっていると素の open は
    書き手待ちで止まる (合成で実測: 5秒で戻らない)。止まらない
    開き方で通常ファイルか確かめてから上限+1まで読む。
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("設定ファイルが通常ファイルでない")
        chunks, total = [], 0
        while total <= CONFIG_MAX_BYTES:
            chunk = os.read(fd, CONFIG_MAX_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def load_config(path: str) -> dict:
    """設定 JSON を検証して返す。相対パスは設定ファイルの場所基準。"""
    try:
        raw = _read_config_raw(path)
    except OSError as exc:
        raise ConfigError(
            f"設定ファイルを読めない ({type(exc).__name__})") from None
    if len(raw) > CONFIG_MAX_BYTES:
        raise ConfigError("設定ファイルが大きすぎる (上限 64KiB)")
    try:
        data = json.loads(raw.decode("utf-8"),
                          object_pairs_hook=_no_duplicate_keys)
    except ConfigError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise ConfigError("設定ファイルが JSON として読めない") from None
    if not isinstance(data, dict):
        raise ConfigError("設定ファイルはオブジェクトで書く")
    if set(data) - set(CONFIG_KEYS):
        raise ConfigError("設定ファイルに未知のキーがある")
    base = os.path.dirname(os.path.abspath(path))
    out = {"known_sources": [], "known_fingerprints": [],
           "off_hours": []}
    for key in ("ledger", "state", "baseline"):
        value = data.get(key, "")
        if not isinstance(value, str) or (key in data and not value):
            raise ConfigError(f"設定 {key} は空でない文字列で書く")
        if value:
            value = os.path.expanduser(value)
            if not os.path.isabs(value):
                value = os.path.join(base, value)
            out[key] = value
    for key in ("known_sources", "known_fingerprints"):
        value = data.get(key, [])
        if not isinstance(value, list) or not all(
                isinstance(v, str) and v for v in value):
            raise ConfigError(f"設定 {key} は文字列の配列で書く")
        out[key] = list(value)
    hours = data.get("off_hours", [])
    if not isinstance(hours, list) or not all(
            isinstance(h, int) and not isinstance(h, bool)
            and 0 <= h <= 23 for h in hours):
        raise ConfigError("設定 off_hours は 0-23 の整数の配列で書く")
    out["off_hours"] = list(hours)
    out["windows_hosts"] = _load_windows_hosts(
        data.get("windows_hosts", []), base)
    webhook = data.get("discord_webhook_url", "")
    if not isinstance(webhook, str):
        raise ConfigError(
            "設定 discord_webhook_url は文字列で書く")
    if webhook:
        # 形だけ検証する。値は秘密情報のため文面へ出さない
        try:
            orina_notify.validate_webhook_url(webhook)
        except orina_notify.NotifyDeliveryError:
            raise ConfigError(
                "設定 discord_webhook_url の形が違う") from None
    out["discord_webhook_url"] = webhook
    for key, validate in (
            ("line_channel_access_token",
             orina_notify.validate_line_token),
            ("line_to", orina_notify.validate_line_to)):
        value = data.get(key, "")
        if not isinstance(value, str):
            raise ConfigError(f"設定 {key} は文字列で書く")
        if value:
            # 形だけ検証する。値は秘密情報のため文面へ出さない
            try:
                validate(value)
            except orina_notify.NotifyDeliveryError:
                raise ConfigError(
                    f"設定 {key} の形が違う") from None
        out[key] = value
    return out


def _load_windows_hosts(value, base: str) -> list:
    """名前つき Windows 機の一覧を検証する。

    label だけが台帳・報告へ出る分類名で、接続先は設定ファイル
    (0600) の中だけに置く。未知キー・重複 label・型違いは止める。
    """
    if not isinstance(value, list) or len(value) > WINDOWS_HOSTS_MAX:
        raise ConfigError(
            "設定 windows_hosts は16件以下の配列で書く")
    hosts, labels = [], set()
    for item in value:
        if not isinstance(item, dict) or set(item) - set(
                WINDOWS_HOST_KEYS):
            raise ConfigError("設定 windows_hosts の形が違う")
        label, target = item.get("label"), item.get("ssh")
        expected = item.get("expected_offline", False)
        if not isinstance(expected, bool):
            raise ConfigError(
                "設定 windows_hosts の expected_offline は真偽値で書く")
        fields = {}
        for key in ("known_hosts", "proxy", "identity"):
            field = item.get(key, "")
            if not isinstance(field, str) or len(field) > 1024:
                raise ConfigError(
                    "設定 windows_hosts の接続設定が違う")
            fields[key] = field
        for key in ("known_hosts", "identity"):
            if fields[key]:
                path = os.path.expanduser(fields[key])
                if not os.path.isabs(path):
                    path = os.path.join(base, path)
                fields[key] = path
        try:
            host = orina_patrol.WindowsHost(
                label=label, target=target,
                known_hosts=fields["known_hosts"],
                proxy_command=fields["proxy"],
                identity=fields["identity"],
                expected_offline=expected)
        except (ValueError, TypeError):
            raise ConfigError(
                "設定 windows_hosts の label か ssh が不正") from None
        if host.label in labels:
            raise ConfigError("設定 windows_hosts の label が重複")
        labels.add(host.label)
        hosts.append(host)
    return hosts


def _home() -> str:
    return os.environ.get("ORINA_HOME", DEFAULT_HOME)


def _config_path(args) -> str:
    return args.config or os.path.join(_home(), "config.json")


def _load_config(args) -> dict:
    path = _config_path(args)
    if not args.config and not os.path.exists(path):
        return {"known_sources": [], "known_fingerprints": [],
                "off_hours": [], "windows_hosts": [],
                "discord_webhook_url": "",
                "line_channel_access_token": "", "line_to": ""}
    return load_config(path)


def _paths(args, config) -> tuple:
    home = _home()
    return (
        args.ledger or config.get("ledger")
        or os.path.join(home, "ledger.jsonl"),
        args.state or config.get("state")
        or os.path.join(home, "guardian-state.json"),
        args.baseline or config.get("baseline")
        or os.path.join(home, "guardian-baseline.json"),
    )



def _init_no_material_guidance(args, summary, skipped_keys) -> str:
    """材料なしで止まるとき、走査結果と再実行の形を出す。

    件数だけでは次に何を渡せばよいか分からず、導入がそこで
    止まる。明示した置き場・取得先は引き継ぎ、足りない材料は
    --log / --authorized-keys の置き換え先として示す。成功が
    あっても除外対象の接続元だけなら、その接続元を既知へ
    入れる形は案内しない。生の IP・ユーザー名・指紋は出さない。
    """
    lines = [
        "材料が足りないため何も書いていない: "
        f"走査した認証イベント {summary['events']} 件 "
        f"(成功 {summary['successes']} 件) / "
        "有効な公開鍵 0 件"
        + (f" (形の崩れた公開鍵行 {skipped_keys} 件)"
           if skipped_keys else ""),
    ]
    if summary["excluded_sources"]:
        lines.append(
            f"成功 {summary['excluded_successes']} 件は、無効"
            "ユーザー試行・失敗急増のある接続元 "
            f"{summary['excluded_sources']} 件のため既知に"
            "入れていない。その接続元を無理に既知にせず、"
            "心当たりのある別の成功ログインか公開鍵を用意する")
    else:
        lines.append(
            "次の一手: 一度SSHでログインしてから再実行するか、"
            "成功ログインを含む認証ログか公開鍵ファイルを指定する")
    argv = ["orina"]
    for flag in ("config", "baseline"):
        value = getattr(args, flag, "")
        if value:
            argv += [f"--{flag}", value]
    argv.append("init")
    for log in args.log:
        argv += ["--log", log]
    if args.journal or not args.log:
        argv.append("--journal")
        if args.since != "7 days ago":
            argv += ["--since", args.since]
    argv += ["--log", "AUTH_LOG"]
    for keys in args.authorized_keys:
        argv += ["--authorized-keys", keys]
    argv += ["--authorized-keys", "AUTHORIZED_KEYS"]
    note = ("再実行の形 (AUTH_LOG と AUTHORIZED_KEYS を実際の"
            "場所へ置き換える")
    if args.no_authorized_keys:
        note += "。--no-authorized-keys は外した"
    lines.append(f"{note}): {shlex.join(argv)}")
    return "\n".join(lines) + "\n"


def _init_success_next_steps(args) -> str:
    """init 成功後の次の一手を、そのまま打てる形で出す。

    check / notify-draft だけでなく、通知先の不足確認
    (notify-check)、定期実行の下書き (schedule-draft) と
    導入状態の確認 (doctor) まで添える。init 直後は送信先が
    未設定のことが多く、notify-check なら不足が見える。
    設定と初回送信は本人の承認後で、ここでは送信しない。
    取得先は init と同じものへ合わせ、明示した置き場
    (--config 等) は全コマンドへ引き継ぐ。落とすと別の
    置き場を見て「入っていない」と誤解する。journal は
    明示する (設定に windows_hosts があると schedule-draft
    の既定はそちらだけ読む形になるため)。init の --since
    はベースラインの遡り期間なので定期実行へは引き継がず、
    schedule-draft 既定の間隔に合わせた期間に任せる。
    設置・送信はしない。
    """
    prefix = ["orina"]
    for flag in ("config", "ledger", "state", "baseline"):
        value = getattr(args, flag, "")
        if value:
            prefix += [f"--{flag}", value]
    source = []
    for log in args.log:
        source += ["--log", log]
    if args.journal or not args.log:
        source.append("--journal")
    check = shlex.join(prefix + ["check"] + source)
    draft = shlex.join(prefix + ["notify-draft"])
    notify_check = shlex.join(prefix + ["notify-check"])
    schedule = shlex.join(prefix + ["schedule-draft"] + source)
    doctor = shlex.join(prefix + ["doctor"])
    return (
        f"次: {check} → {draft}\n"
        "通知先の不足確認 (送信先が未設定でも不足が見える。"
        "設定と初回送信は本人の承認後。送信しない): "
        f"{notify_check}\n"
        "定期実行の下書き (設置は本人が行う。まだ設置して"
        f"いない): {schedule}\n"
        f"導入状態の確認: {doctor}\n")



def _react_success_next_step(args, before, after) -> str:
    """react 成功後に、未反応の増減と確認コマンドを添える。

    反応したのに未反応が減ったか分からないと、通知が止まるか
    判断できない。記録前後の未反応件数 (集約後の件数) を出し、
    そのまま打てる notify-draft の1コマンドで残りを確認できる
    形にする。訂正 (既に反応済みへの再記録) では件数が減らない
    ため、減ったとは言わずそのままの件数を出す。明示した
    --config / --ledger は引き継ぎ (落とすと別の台帳を見て
    減っていないと誤解する)、空白入りは引用する。送信はしない。
    """
    argv = ["orina"]
    for flag in ("config", "ledger"):
        value = getattr(args, flag, "")
        if value:
            argv += [f"--{flag}", value]
    argv.append("notify-draft")
    command = shlex.join(argv)
    if after < before:
        state = f"未反応は {before} 件 → {after} 件"
    else:
        state = f"未反応は {after} 件のまま"
    return (f"{state}。減ったか・残りを確認する "
            f"(下書きのみ。送信していない): {command}\n")


def _check_boundary_next_step(args, boundary) -> str:
    """check で boundary があるとき、確認コマンドを添える。

    素の `orina notify-draft` とだけ案内すると、check に明示
    した置き場 (--config 等) を使った導入では別の台帳を見て
    「未反応が無い」と誤解する。明示した置き場を全て引き継ぎ
    (空白入りは引用)、そのまま打てる1コマンドで出す。
    下書き確認のみで、送信はしない。
    """
    argv = ["orina"]
    for flag in ("config", "ledger", "state", "baseline"):
        value = getattr(args, flag, "")
        if value:
            argv += [f"--{flag}", value]
    argv.append("notify-draft")
    return (f"次: boundary {boundary} 件の未反応の下書きを"
            f"確認する (下書きのみ。送信はしない): "
            f"{shlex.join(argv)}\n")


def _check_waiting(args, payload, ledger_path,
                   observation_complete=True) -> str:
    """check で boundary が無く通知 ready・未反応0件なら待つ形。

    notify-check / doctor / notify-draft と揃え、送る下書きが
    無いのに合成・テスト送信で確かめる形にはしない。今回の
    boundary が無くても過去の未反応や保守要対応の下書きが
    あれば送るものがあるため待つ形を出さない。台帳を確認
    できない・観測が欠けた (取得失敗・ベースライン無し) ときも
    0件とは言わない。明示した置き場は check / notify-draft の
    両方へ引き継ぎ、値・送信先は出さず送信もしない。
    """
    if payload.get("boundary") or not observation_complete:
        return ""
    snap = ledger.snapshot(ledger_path)
    if not snap["ok"]:
        return ""
    if orina_notify.pending_findings(snap["rows"]):
        return ""
    try:
        draft = orina_notify.draft_from_ledger(ledger_path)
    except orina_notify.NotifyDraftError:
        return ""
    if draft.get("draft"):
        return ""
    prefix = ["orina"]
    for flag in ("config", "ledger", "state", "baseline"):
        value = getattr(args, flag, "")
        if value:
            prefix += [f"--{flag}", value]
    waiting = orina_notify.waiting_for_boundary(
        orina_notify.delivery_readiness(
            _delivery_diagnosis(args)),
        0, command_prefix=prefix, check_prefix=prefix)
    if not waiting:
        return ""
    labels = " / ".join(
        "Discord" if channel == "discord" else "LINE"
        for channel in waiting["ready_channels"])
    return ("待機: 今回の check で boundary は無く、未反応の "
            "boundary / deny / unknown は0件で、通知は送れる形 "
            f"({labels})。合成・テスト送信はせず、実 "
            "boundary / deny / unknown が記録されるまで初回送信は"
            "待つ。check の定期実行を続ける "
            f"({waiting['check_command']}。取得先が journal "
            "でなければ今回使った --log 等を付ける)。出たら "
            f"{waiting['draft_command']} で本文を確認し、"
            "本人の承認後に送る\n")


def _notify_draft_approved_send(args, payload):
    """承認後に使う notify-send を ready な経路ごとに作る。

    未反応があるか保守要対応だけの下書きがあり、送れる形の
    経路があるときだけ、確認した draft_sha256 を付けた
    そのまま打てる形を経路ごとに返す。保守のみでは反応
    コードも再通知予定も無いことを表示側で明記する。
    明示した --config / --ledger と下書きに効く指定
    (--limit・保守記録・言語) を引き継ぎ、別の台帳・別の
    本文へ打たせない。確認なしでは送れないこと自体は
    表示側で明記し、ここでは送信しない。再通知が上限まで
    送り切った集合は打っても送れないため、コマンドを出さず
    理由だけ返す。間隔内は --force-renotify を付けず、
    次に送れる時刻を表示側で添える。
    """
    delivery = payload.get("delivery") or {}
    ready = delivery.get("ready_channels") or []
    if not payload.get("draft"):
        return {}, "no_pending"
    if not ready:
        return {}, "no_ready_channel"
    renotify = payload.get("renotify") or {}
    if payload.get("pending") and renotify.get("exhausted"):
        return {}, "renotify_exhausted"
    commands = {}
    for channel in ready:
        argv = ["orina"]
        for flag in ("config", "ledger"):
            value = getattr(args, flag, "")
            if value:
                argv += [f"--{flag}", value]
        argv += ["notify-send", "--channel", channel,
                 "--limit", str(args.limit)]
        if args.restore_record:
            argv += ["--restore-record", args.restore_record]
        if args.revocation_inventory:
            argv += ["--revocation-inventory",
                     args.revocation_inventory]
        if args.lang != "ja":
            argv += ["--lang", args.lang]
        argv += ["--confirm-send", "--draft-sha256",
                 payload["draft_sha256"]]
        commands[channel] = shlex.join(argv)
    return commands, None


def _notify_draft_first_send_selection(commands):
    """ready が2経路あるとき、初回送信を1経路に絞る提示。

    両経路のコマンドが並ぶと、初回から両方へ送ってよい
    形に見える。初回はどちらか1経路だけを選び、もう一方は
    初回の承認に含めない。選んだ経路で届いたことを確かめて
    から、必要なら改めて承認して送る。ここでは送信しない。
    ready が1経路以下なら絞る提示自体が要らないため None。
    """
    if len(commands) < 2:
        return None
    return {
        "ready_channels": list(commands),
        "first_send_channel_limit": 1,
        "choose_one_channel_only": True,
        "both_channels_in_first_send": False,
        "other_channel_included_in_first_approval": False,
        "confirm_delivery_before_other_channel": True,
        "requires_owner_approval": True,
        "sent": False,
    }


def _notify_draft_single_ready_channel(commands):
    """ready が1経路だけのとき、もう一方の扱いを提示する。

    送れる経路が1つだけでも、もう一方も初回送信に含まれる
    ように見えてはいけない。もう一方は初回送信にも初回の
    承認にも含めず、設定した後に改めて承認してから送る。
    ここでは設定も送信もしない。ready が1経路でなければ
    (0経路は不足確認、2経路は1経路選択の提示) None。
    """
    if len(commands) != 1:
        return None
    ready_channel = next(iter(commands))
    other_channel = ("line" if ready_channel == "discord"
                     else "discord")
    return {
        "ready_channel": ready_channel,
        "other_channel": other_channel,
        "other_channel_ready": False,
        "other_channel_included_in_first_send": False,
        "other_channel_included_in_first_approval": False,
        "approve_other_channel_afresh_after_setup": True,
        "requires_owner_approval": True,
        "sent": False,
    }


def _notify_check_command(args):
    """明示した置き場と言語を引き継ぐ notify-check 1コマンド。"""
    argv = ["orina"]
    for flag in ("config", "ledger", "state", "baseline"):
        value = getattr(args, flag, "")
        if value:
            argv += [f"--{flag}", value]
    argv.append("notify-check")
    if getattr(args, "lang", "ja") != "ja":
        argv += ["--lang", args.lang]
    return shlex.join(argv)


def _notify_draft_delivery_confirmation(args, commands):
    """初回送信後に届いたことを確かめる確認欄の提示。

    承認後コマンドがあるときだけ、送った経路・届いたか・
    確認時刻を本人が埋める空欄を添える。届いていなければ
    その場で再送せず、明示した置き場を引き継ぐ
    notify-check で設定確認へ戻り、設定を直した後の再送は
    初回の承認に含めず改めて承認する。届いたと記録した
    場合はその経路だけを初回完了とし、もう一方は初回完了
    にも初回の承認にも含めず、必要なら改めて承認する。
    その改めての承認提示は、届いた経路を含めずもう一方の
    1経路だけに出す (もう一方が未設定なら設定後にその
    1経路だけ)。届いていない記録ではどの経路も初回完了に
    せず、もう一方の承認提示も出さない。
    ここでは送信も
    再送もせず、値・送信先も出さない。コマンドが無ければ
    (下書きなし・ready なし・再通知上限) None。
    """
    if not commands:
        return None
    by_arrived = {}
    for arrived in commands:
        other = "line" if arrived == "discord" else "discord"
        by_arrived[arrived] = {
            "arrived_channel": arrived,
            "present_channel": other,
            "presented_channels": [other],
            "arrived_channel_included": False,
            "other_channel_ready": other in commands,
            "present_after_setup_if_not_ready":
                other not in commands,
            "requires_fresh_owner_approval": True,
            "sent": False,
        }
    return {
        "ready_channels": list(commands),
        "confirm_after_send": True,
        "confirmation_record": {
            "sent_channel": None,
            "arrived": None,
            "checked_at": None,
        },
        "arrival_outcome": {
            "when_arrived": {
                "arrived_channel_first_send_complete": True,
                "only_arrived_channel_first_send_complete": True,
                "other_channel_first_send_complete": False,
                "other_channel_included_in_first_approval": False,
                "approve_other_channel_afresh": True,
                "other_channel_send_requires_owner_approval": True,
                "other_channel_reapproval_presentation": {
                    "present_only_other_channel": True,
                    "by_arrived_channel": by_arrived,
                },
            },
            "when_not_arrived": {
                "any_channel_first_send_complete": False,
                "other_channel_reapproval_presented": False,
            },
            "recording_sends_nothing": True,
        },
        "do_not_resend_if_not_arrived": True,
        "return_to_setup_check_if_not_arrived": True,
        "setup_check_command": _notify_check_command(args),
        "resend_included_in_first_approval": False,
        "reapprove_before_any_resend": True,
        "requires_owner_approval": True,
        "sent": False,
    }


def _render_notify_draft_approved_send(args, payload) -> str:
    """承認後コマンドを、承認前は打たない形で表示する。"""
    commands = (payload.get("delivery") or {}).get(
        "approved_send_commands") or {}
    blocked = (payload.get("delivery") or {}).get(
        "approved_send_blocked_reason")
    if blocked == "renotify_exhausted":
        if args.lang == "en":
            return ("No send command is shown: reminders for "
                    "this unreacted set have reached the limit, "
                    "so nothing can be sent until the set "
                    "changes (react, or wait for a new "
                    "observation)\n")
        return ("送信コマンドは出さない: この未反応集合への"
                "再通知は上限に達しており、反応するか新しい"
                "観測で集合が変わるまで送れない\n")
    if not commands:
        return ""
    renotify = payload.get("renotify") or {}
    lines = []
    if args.lang == "en":
        lines.append(
            "Send command to use only after approval "
            "(do not run it before approving this exact "
            "draft; without that approval nothing may be "
            "sent):")
    else:
        lines.append(
            "承認後に使う送信コマンド (この下書きそのものを"
            "承認するまでは打たない。確認・承認なしでは"
            "送れない):")
    for channel, command in commands.items():
        label = "Discord" if channel == "discord" else "LINE"
        lines.append(f"  {label}: {command}")
    if not payload.get("pending"):
        lines.append(
            "Maintenance-only draft: it carries no reaction "
            "code, so no react is needed, and no reminder "
            "is scheduled."
            if args.lang == "en" else
            "保守要対応だけの下書き: 反応コードは無く react "
            "不要で、再通知の予定も無い。")
    if len(commands) > 1:
        lines.append(
            "For the first send, choose only one of the two "
            "ready channels. Sending to both at once is not "
            "part of the first send, and the other channel "
            "is not included in the first approval. Confirm "
            "delivery on the chosen channel first; only then, "
            "if still needed, approve the other channel "
            "afresh."
            if args.lang == "en" else
            "初回送信は ready な2経路のどちらか1経路だけに"
            "絞る。両経路への同時送信は初回に含めず、もう"
            "一方は初回の承認に含めない。選んだ経路で届いた"
            "ことを確かめてから、必要なら改めて承認する。")
    if len(commands) == 1:
        ready_channel = next(iter(commands))
        ready_label = ("Discord" if ready_channel == "discord"
                       else "LINE")
        other_label = ("LINE" if ready_channel == "discord"
                       else "Discord")
        lines.append(
            f"Only {ready_label} is ready. The other channel "
            f"({other_label}) is not included in the first "
            "send or the first approval; after setting it up, "
            "approve it afresh before sending there."
            if args.lang == "en" else
            f"ready なのは {ready_label} だけ。もう一方の "
            f"{other_label} は初回送信にも初回の承認にも"
            "含めず、設定した後に改めて承認してから送る。")
    confirmation = (payload.get("delivery") or {}).get(
        "approved_send_delivery_confirmation")
    if confirmation:
        check_command = confirmation["setup_check_command"]
        lines.append(
            "After sending, fill in the delivery confirmation: "
            "sent channel ___ / arrived (yes or no) ___ / "
            "checked at ___. If you record that it arrived, "
            "only that channel counts as first-send complete; "
            "the other channel is neither first-send complete "
            "nor included in the first approval, so approve it "
            "afresh before sending there if still needed. That "
            "fresh-approval presentation covers only the other "
            "channel and does not include the channel that "
            "arrived (if the other channel is not set up yet, "
            "present it for that one channel only after setup). "
            "If it did not arrive, do not "
            "resend; go back to checking the setup instead "
            f"({check_command}). A resend after fixing the "
            "setup is not part of the first approval and "
            "needs fresh approval."
            if args.lang == "en" else
            "送信後の確認欄: 送った経路 ___ / 届いたか "
            "(はい・いいえ) ___ / 確認時刻 ___。届いたと"
            "記録した場合はその経路だけを初回完了とし、"
            "もう一方は初回完了にも初回の承認にも含めず、"
            "必要なら改めて承認してから送る。その改めての"
            "承認提示はもう一方の1経路だけに出し、届いた"
            "経路は含めない (もう一方が未設定なら設定後に"
            "その1経路だけ)。届いて"
            "いなければ再送せず、設定確認へ戻る "
            f"({check_command})。設定を直した後の再送は"
            "初回の承認に含めず、改めて承認する。")
    if (payload.get("pending") and renotify
            and not renotify.get("eligible", True)):
        when = renotify.get("next_eligible_at") or ""
        if args.lang == "en":
            lines.append(
                f"Reminders are still in their interval: "
                f"running this before {when} sends nothing "
                "and stops (no --force-renotify is included).")
        else:
            lines.append(
                f"再通知の間隔内: {when} より前に打っても"
                "送らず止まる (--force-renotify は付けていない)。")
    lines.append(
        "If the draft changes, the digest will not match "
        "and nothing is sent; review and approve afresh."
        if args.lang == "en" else
        "下書きが変われば一致せず送らない。そのときは"
        "確認し直して新しい承認を取る。")
    return "\n".join(lines) + "\n"


def _notify_draft_setup_check(args, payload):
    """下書きがあるのに送れる経路が無いときの確認コマンド。

    素の `orina notify-check` とだけ案内すると、明示した
    置き場 (--config 等) を使った導入では別の設定を見て
    不足を取り違える。明示した置き場を全て引き継ぎ
    (空白入りは引用)、表示言語も合わせた1コマンドを返す。
    下書きが無い・送れる経路があるときは None。診断は
    読み取りのみで、値・送信先は出さず送信もしない。
    設定と初回送信は本人の承認後であることは表示側で明記する。
    """
    delivery = payload.get("delivery") or {}
    if not payload.get("draft") or delivery.get("ready_channels"):
        return None
    return _notify_check_command(args)


def _render_notify_draft_setup_check(args, payload) -> str:
    """不足確認コマンドを、設定・送信は承認後の形で表示する。"""
    command = (payload.get("delivery") or {}).get(
        "notify_check_command")
    if not command:
        return ""
    if args.lang == "en":
        return ("Nothing can be sent yet. See what is missing "
                "(read-only; setting a destination and the "
                "first send wait for the owner's approval, "
                f"and nothing is sent here): {command}\n")
    return ("まだ送れない。不足を確認する (読み取りのみ。"
            "送信先設定と初回送信は本人の承認後で、"
            f"ここでは送信しない): {command}\n")


def _notify_draft_local_react(args, payload):
    """明示した置き場でそのまま打てる react コマンド一覧。

    下書き本文の react 行は送信対象のため置き場のパスを入れず
    素の形のままにする (digest も変えない)。ただし明示した
    置き場 (--config 等) で導入した相手が本文の素のコマンドを
    そのまま打つと既定の台帳を見て「台帳にない」で止まるため、
    notify-draft のローカル表示・JSON にだけ置き場を引き継ぐ
    形を併記する。表示に出た分 (shown) だけを対象にし、
    下書きに入れていない分は作らない。送信はしない。
    """
    prefix = ["orina"]
    for flag in ("config", "ledger", "state", "baseline"):
        value = getattr(args, flag, "")
        if value:
            prefix += [f"--{flag}", value]
    if len(prefix) == 1 or not payload.get("draft"):
        return []
    commands = []
    for part in payload["draft"].split("`orina react ")[1:]:
        code = part[:orina_notify.REACT_CODE_LEN]
        if len(code) == orina_notify.REACT_CODE_LEN and all(
                c in "0123456789abcdef" for c in code):
            commands.append(shlex.join(
                prefix + ["react", code, "ok|fix|stop"]))
    return commands[:payload.get("shown", len(commands))]


def _render_notify_draft_local_react(args, payload) -> str:
    """置き場つき react コマンドを下書き本文の外に表示する。"""
    commands = payload.get("local_react_commands") or []
    if not commands:
        return ""
    if args.lang == "en":
        head = ("React from this machine with the places you "
                "specified (the draft above keeps the bare form "
                "for sending; nothing is sent here):")
    else:
        head = ("この端末で反応する場合は明示した置き場つきで"
                "打つ (上の下書き本文は送信用に素の形のまま。"
                "ここでは送信しない):")
    return head + "\n" + "\n".join(
        f"  {command}" for command in commands) + "\n"


def _notify_draft_waiting(args, payload):
    """ready でも未反応0件なら、実 boundary 待ちの形を返す。

    notify-check / doctor と揃え、送る下書きが無いのに合成・
    テスト送信で確かめる形にはしない。保守要対応だけの下書きが
    あるときは送るものがあるため待つ形を出さない。明示した
    置き場は check / notify-draft の両方へ引き継ぎ、下書きに
    効く指定 (既定でない --limit・保守記録・言語) も
    notify-draft へ残す。値・送信先は出さず送信もしない。
    """
    if payload.get("pending") or payload.get("draft"):
        return None
    prefix = ["orina"]
    for flag in ("config", "ledger", "state", "baseline"):
        value = getattr(args, flag, "")
        if value:
            prefix += [f"--{flag}", value]
    waiting = orina_notify.waiting_for_boundary(
        payload.get("delivery") or {}, 0,
        command_prefix=prefix, check_prefix=prefix,
        lang=getattr(args, "lang", "ja"))
    if not waiting:
        return None
    argv = prefix + ["notify-draft"]
    if args.limit != orina_notify.DEFAULT_LIMIT:
        argv += ["--limit", str(args.limit)]
    if args.restore_record:
        argv += ["--restore-record", args.restore_record]
    if args.revocation_inventory:
        argv += ["--revocation-inventory",
                 args.revocation_inventory]
    if args.lang != "ja":
        argv += ["--lang", args.lang]
    waiting["draft_command"] = shlex.join(argv)
    return waiting


def _render_notify_draft_waiting(args, payload) -> str:
    """実 boundary 待ちを、check 継続つきで表示する。"""
    waiting = payload.get("waiting_for_boundary")
    if not waiting:
        return ""
    if args.lang == "en":
        return ("waiting: no unreacted boundary / deny / unknown, so "
                "there is no draft to send. Do not send a "
                "synthetic or test message; the first send "
                "waits until a real boundary / deny / unknown is "
                f"recorded. Keep running check regularly "
                f"({waiting['check_command']}; if the source "
                "is not the journal, add the --log etc. used "
                "for init / check). When one appears, review "
                f"it with {waiting['draft_command']} and send "
                "only after the owner's approval\n")
    return ("待機: 未反応の boundary / deny / unknown は0件で、送る"
            "下書きは無い。合成・テスト送信はせず、実 "
            "boundary / deny / unknown が記録されるまで初回送信は"
            f"待つ。check の定期実行を続ける "
            f"({waiting['check_command']}。取得先が "
            "journal でなければ init / check で使った "
            "--log 等を付ける)。出たら "
            f"{waiting['draft_command']} で本文を確認し、"
            "本人の承認後に送る\n")


def _transcribe_success_next_step(out_path) -> str:
    """transcribe 成功後に、転記先を確認する1コマンドを添える。

    転記は元の記録を書き換えず新しいファイルへ書くため、
    確認コマンドが元の記録を指すと転記前の件数を見て
    「反映されていない」と誤解する。転記先 (--out) を指す
    partner-kit-check をそのまま打てる形で出し、空白入り
    パスは引用する。確認は読み取りのみで、送信はしない。
    """
    command = shlex.join(
        ["orina", "partner-kit-check", "--file", out_path])
    return ("転記先を確認する (元の記録ではなく転記先を見る。"
            f"検証のみで送信していない): {command}\n")


# init が登録する永続化・供給網の入口。旧 baseline には後から
# 増えた入口のキーが無く、巡回はその入口で沈黙する (未登録は
# 「変化なし」ではない)。--upgrade は不足キーだけを足す。
# (baselineキー, 表示名, --no-* の属性, guardian の取得関数,
#  Windows単体でも登録するか)
_PERSISTENCE_REGISTRATIONS = (
    ("known_user_units", "systemd user ユニット",
     "no_user_units", "user_unit_hashes", False),
    ("known_crontab", "crontab 行",
     "no_crontab", "crontab_hashes", False),
    ("known_shell_rc", "シェル起動行",
     "no_shell_rc", "shell_rc_hashes", False),
    ("known_autostart", "autostart 項目",
     "no_autostart", "autostart_hashes", False),
    ("known_git_config", "git 実行系キー",
     "no_git_config", "git_config_hashes", False),
    ("known_environment_d", "environment.d 危険変数",
     "no_environment_d", "environment_d_hashes", False),
    ("known_ssh_config", "SSH 設定実行系指令",
     "no_ssh_config", "ssh_config_hashes", True),
    ("known_dbus_services", "D-Bus サービス実行系行",
     "no_dbus_services", "dbus_service_hashes", False),
    ("known_desktop_entries", "デスクトップ項目実行系行",
     "no_desktop_entries", "desktop_entry_hashes", False),
    ("known_python_startup", "Python 起動時実行",
     "no_python_startup", "python_startup_hashes", False),
    ("known_native_messaging", "Native Messaging ホスト定義",
     "no_native_messaging", "native_messaging_hashes", False),
    ("known_fish_startup", "fish 起動ファイル",
     "no_fish_startup", "fish_startup_hashes", False),
    ("known_gradle_init", "Gradle 初期化スクリプト",
     "no_gradle_init", "gradle_init_hashes", True),
    ("known_editor_startup", "エディタ起動ファイル",
     "no_editor_startup", "editor_startup_hashes", False),
    ("known_terminal_startup", "tmux/screen 起動ファイル",
     "no_terminal_startup", "terminal_startup_hashes", False),
    ("known_credential_exec", "クラウドCLI資格情報の実行系設定",
     "no_credential_exec", "credential_exec_hashes", True),
    ("known_session_startup", "ログイン時起動スクリプト",
     "no_session_startup", "session_startup_hashes", False),
    ("known_systemd_generators", "systemd user generator",
     "no_systemd_generators", "systemd_generators_hashes",
     False),
    ("known_package_config", "パッケージ取得先設定",
     "no_package_config", "package_config_hashes", True),
    ("known_alt_shell_startup",
     "PowerShell・Nushell 等の起動ファイル",
     "no_alt_shell_startup", "alt_shell_startup_hashes",
     True),
    ("known_windows_autostart",
     "Windows 自動起動項目",
     "no_windows_autostart", "windows_autostart_hashes",
     True),
    ("known_windows_tasks",
     "Windows タスク定義",
     "no_windows_tasks", "windows_tasks_hashes",
     True),
    ("known_windows_services",
     "Windows サービス登録",
     "no_windows_services", "windows_services_hashes",
     True),
    ("known_windows_registry_persistence",
     "Windows レジストリ永続化項目",
     "no_windows_registry_persistence",
     "windows_registry_persistence_hashes", True),
    ("known_windows_wmi_persistence",
     "Windows WMI イベント購読",
     "no_windows_wmi_persistence",
     "windows_wmi_persistence_hashes", True),
    ("known_ld_preload", "ld.so.preload・検索パス",
     "no_ld_preload", "ld_preload_hashes", False),
    ("known_system_cron", "システム cron 項目",
     "no_system_cron", "system_cron_hashes", False),
    ("known_system_units", "システム systemd ユニット",
     "no_system_units", "system_unit_hashes", False),
    ("known_pam_config", "PAM 設定項目",
     "no_pam_config", "pam_config_hashes", False),
    ("known_sudoers_config", "sudoers 設定項目",
     "no_sudoers_config", "sudoers_config_hashes", False),
    ("known_privileged_accounts", "特権アカウント項目",
     "no_privileged_accounts",
     "privileged_account_hashes", False),
    ("known_udev_rules", "udev ルール項目",
     "no_udev_rules", "udev_rule_hashes", False),
    ("known_kernel_module_config",
     "カーネルモジュール設定項目",
     "no_kernel_module_config",
     "kernel_module_config_hashes", False),
    ("known_apt_config", "apt 設定項目",
     "no_apt_config", "apt_config_hashes", False),
    ("known_system_shell_startup",
     "システム共通シェル起動項目",
     "no_system_shell_startup",
     "system_shell_startup_hashes", False),
    ("known_ca_trust", "CA信頼アンカー項目",
     "no_ca_trust", "ca_trust_hashes", False),
    ("known_name_resolution", "名前解決設定項目",
     "no_name_resolution", "name_resolution_hashes", False),
    ("known_system_package_repos",
     "システムパッケージ取得先項目",
     "no_system_package_repos",
     "system_package_repos_hashes", False),
    ("known_system_generators",
     "システム systemd generator 項目",
     "no_system_generators",
     "system_generators_hashes", False),
    ("known_polkit_rules", "polkit ルール項目",
     "no_polkit_rules", "polkit_rules_hashes", False),
    ("known_network_hooks", "ネットワークフック項目",
     "no_network_hooks", "network_hooks_hashes", False),
    ("known_logrotate_config", "logrotate 設定項目",
     "no_logrotate_config", "logrotate_config_hashes", False),
    ("known_sysctl_config", "sysctl 設定項目",
     "no_sysctl_config", "sysctl_config_hashes", False),
    ("known_sysv_init", "SysV init 項目",
     "no_sysv_init", "sysv_init_hashes", False),
    ("known_tmpfiles_sysusers",
     "tmpfiles/sysusers 設定項目",
     "no_tmpfiles_sysusers",
     "tmpfiles_sysusers_hashes", False),
    ("known_boot_hooks", "起動イメージ生成フック項目",
     "no_boot_hooks", "boot_hooks_hashes", False),
    ("known_boot_loader", "ブートローダー設定項目",
     "no_boot_loader", "boot_loader_hashes", False),
    ("known_motd_scripts", "MOTD スクリプト項目",
     "no_motd_scripts", "motd_scripts_hashes", False),
    ("known_binfmt_config", "binfmt 設定項目",
     "no_binfmt_config", "binfmt_config_hashes", False),
    ("known_scheduled_jobs", "at/incron 項目",
     "no_scheduled_jobs", "scheduled_jobs_hashes", False),
    ("known_launchd_jobs", "launchd 項目",
     "no_launchd_jobs", "launchd_jobs_hashes", False),
    ("known_audit_config", "監査設定項目",
     "no_audit_config", "audit_config_hashes", False),
    ("known_syslog_config", "ログデーモン設定項目",
     "no_syslog_config", "syslog_config_hashes", False),
    ("known_firewall_config", "ファイアウォール設定項目",
     "no_firewall_config", "firewall_config_hashes", False),
    ("known_vpn_config", "VPN 設定項目",
     "no_vpn_config", "vpn_config_hashes", False),
    ("known_fail2ban_config", "fail2ban 設定項目",
     "no_fail2ban_config", "fail2ban_config_hashes",
     False),
    ("known_cloud_init_config", "cloud-init 設定項目",
     "no_cloud_init_config", "cloud_init_config_hashes",
     False),
    ("known_container_runtime_config",
     "コンテナ実行基盤設定項目",
     "no_container_runtime_config",
     "container_runtime_config_hashes", False),
    ("known_mail_config", "メール転送設定項目",
     "no_mail_config", "mail_config_hashes", False),
    ("known_web_server_config", "Webサーバー設定項目",
     "no_web_server_config", "web_server_config_hashes",
     False),
    ("known_database_config", "DBサーバー設定項目",
     "no_database_config", "database_config_hashes",
     False),
    ("known_directory_service_config", "ディレクトリ認証設定項目",
     "no_directory_service_config", "directory_service_config_hashes",
     False),
    ("known_display_manager_config",
     "ディスプレイマネージャー設定項目",
     "no_display_manager_config",
     "display_manager_config_hashes", False),
    ("known_file_sharing_config",
     "ファイル共有設定項目",
     "no_file_sharing_config",
     "file_sharing_config_hashes", False),
    ("known_proxy_config", "プロキシ設定項目",
     "no_proxy_config", "proxy_config_hashes", False),
    ("known_dns_server_config", "DNSサーバー設定項目",
     "no_dns_server_config", "dns_server_config_hashes",
     False),
    ("known_dhcp_server_config", "DHCPサーバー設定項目",
     "no_dhcp_server_config", "dhcp_server_config_hashes",
     False),
    ("known_time_sync_config", "時刻同期設定項目",
     "no_time_sync_config", "time_sync_config_hashes",
     False),
    ("known_backup_config", "バックアップ設定項目",
     "no_backup_config", "backup_config_hashes",
     False),
    ("known_monitoring_config", "監視設定項目",
     "no_monitoring_config", "monitoring_config_hashes",
     False),
    ("known_message_broker_config",
     "メッセージ基盤設定項目",
     "no_message_broker_config",
     "message_broker_config_hashes", False),
    ("known_ci_runner_config",
     "CIランナー設定項目",
     "no_ci_runner_config",
     "ci_runner_config_hashes", False),
    ("known_mac_policy_config",
     "強制アクセス制御設定項目",
     "no_mac_policy_config",
     "mac_policy_config_hashes", False),
    ("known_package_signing_keys",
     "パッケージ署名鍵項目",
     "no_package_signing_keys",
     "package_signing_key_hashes", False),
    ("known_account_defaults",
     "アカウント既定値項目",
     "no_account_defaults",
     "account_defaults_hashes", False),
    ("known_mount_config",
     "マウント設定項目",
     "no_mount_config",
     "mount_config_hashes", False),
    ("known_openssl_config",
     "OpenSSL設定項目",
     "no_openssl_config",
     "openssl_config_hashes", False),
    ("known_gnupg_config",
     "GnuPG設定項目",
     "no_gnupg_config",
     "gnupg_config_hashes", True),
    ("known_ssh_host_trust",
     "SSHホスト信頼項目",
     "no_ssh_host_trust",
     "ssh_host_trust_hashes", True),
    ("known_http_client_config",
     "HTTPクライアント設定項目",
     "no_http_client_config",
     "http_client_config_hashes", True),
    ("known_browser_extensions",
     "ブラウザ拡張機能項目",
     "no_browser_extensions",
     "browser_extensions_hashes", True),
    ("known_ide_extensions",
     "IDE拡張機能項目",
     "no_ide_extensions",
     "ide_extensions_hashes", True),
    ("known_mcp_servers",
     "MCPサーバー項目",
     "no_mcp_servers",
     "mcp_servers_hashes", True),
    ("known_agent_hooks",
     "AIエージェントhooks項目",
     "no_agent_hooks",
     "agent_hooks_hashes", True),
    ("known_agent_permissions",
     "AIエージェント権限項目",
     "no_agent_permissions",
     "agent_permissions_hashes", True),
    ("known_agent_instructions",
     "AIエージェント指示項目",
     "no_agent_instructions",
     "agent_instructions_hashes", True),
    ("known_dev_autoexec",
     "開発ツール自動実行項目",
     "no_dev_autoexec",
     "dev_autoexec_hashes", True),
    ("known_kubeconfig_trust",
     "kubeconfig接続先項目",
     "no_kubeconfig_trust",
     "kubeconfig_trust_hashes", True),
    ("known_helm_repos",
     "Helmリポジトリ項目",
     "no_helm_repos",
     "helm_repos_hashes", True),
    ("known_terraform_config",
     "Terraform CLI設定項目",
     "no_terraform_config",
     "terraform_config_hashes", True),
    ("known_ansible_config",
     "Ansible設定項目",
     "no_ansible_config",
     "ansible_config_hashes", True),
    ("known_vagrant_config",
     "Vagrant設定項目",
     "no_vagrant_config",
     "vagrant_config_hashes", True),
    ("known_packer_plugins",
     "Packerプラグイン項目",
     "no_packer_plugins",
     "packer_plugins_hashes", True),
)


def _authorized_key_paths_for_registration(args):
    """登録対象の authorized_keys 置き場を返す。

    戻り値は存在するファイルのリスト (空は「置き場は分かるが
    鍵ファイルが無い」= 0件として登録できる)。sshd 設定が
    読めず置き場を特定できない場合は None を返し、登録自体を
    見送る (空で登録して「鍵なし」を既知にしない)。
    """
    key_paths = list(args.authorized_keys)
    if key_paths:
        return key_paths
    configured = orina_patrol.authorized_keys_paths_from_sshd(
        os.path.expanduser("~"))
    if isinstance(configured, list):
        return [p for p in configured if os.path.exists(p)]
    defaults = [os.path.expanduser(os.path.join("~", ".ssh", name))
                for name in ("authorized_keys",
                             "authorized_keys2")]
    existing = [p for p in defaults if os.path.exists(p)]
    if configured is None:
        return existing
    # 設定が読めない。既定の置き場に実物があればそれを登録し、
    # 無ければ置き場不明として見送る
    return existing or None


def _init_upgrade(args, out, err, baseline_path) -> int:
    """既存 baseline へ不足している入口の登録だけを足す。

    既存キーは値も含めて一切変えない。現在の状態を既知として
    承認する操作なので、件数だけを出し (--dry-run で事前確認
    できる)、ハッシュ・中身は出さない。取得に失敗したら
    部分書き込みをせず止める。
    """
    if not os.path.exists(baseline_path):
        err.write("ベースラインが無い。先に orina init で作る\n")
        return 2
    try:
        # 形の検証は load_baseline に任せ、未知キーも含めて
        # 元の内容をそのまま引き継ぐため生JSONも読む。生読みも
        # 素の open にしない (検証と生読みの間に FIFO・デバイスへ
        # 差し替えられると書き手待ちで止まり、巨大なファイルでは
        # 上限なくメモリへ入るため、guardian と同じ通常ファイル
        # 確認＋64MiB上限つき読みを通す。途中で消えた場合は
        # dict でない値が返り、下の形確認で止まる)
        guardian.load_baseline(baseline_path)
        baseline = guardian._load_json_store(
            baseline_path, "guardian ベースラインが壊れている")
    except (OSError, ValueError):
        err.write("ベースラインが読めない。形を確認する\n")
        return 1
    if not isinstance(baseline, dict):
        err.write("ベースラインが読めない。形を確認する\n")
        return 1
    additions = {}
    # 鍵+オプションの組も旧 baseline には無い。置き場が
    # 特定できるときだけ足し、特定できなければ未登録のまま
    # 明示する (空で登録して「鍵なし」を既知にしない)
    skipped = []
    if ("known_authorized_key_entries" not in baseline
            and not args.no_authorized_keys):
        key_paths = _authorized_key_paths_for_registration(args)
        if key_paths is not None:
            try:
                entries, _skipped = \
                    guardian.authorized_key_entry_hashes(key_paths)
            except (OSError, ValueError) as exc:
                err.write("公開鍵ファイルが読めない "
                          f"({type(exc).__name__})。場所と読み取り"
                          "権限を確認するか、"
                          "--no-authorized-keys で外す\n")
                return 1
            additions["known_authorized_key_entries"] = (
                "authorized_keys の鍵+オプション", entries)
        else:
            skipped.append("authorized_keys の鍵+オプション")
    for key, label, no_attr, collector, windows_ok in \
            _PERSISTENCE_REGISTRATIONS:
        if key in baseline or getattr(args, no_attr, False):
            continue
        if os.name == "nt" and not windows_ok:
            continue
        try:
            collect = getattr(guardian, collector)
            if key == "known_user_units":
                unit_dirs = list(
                    getattr(args, "user_unit_dir", []) or [])
                values = collect(unit_dirs if unit_dirs else None)
            else:
                values = collect()
        except (OSError, ValueError) as exc:
            err.write(f"{label}が読めない "
                      f"({type(exc).__name__})。形を確認するか、"
                      f"--{no_attr.replace('_', '-')} で外す\n")
            return 1
        additions[key] = (label, values)
    if not additions:
        out.write("不足している登録は無い。書き込んでいない\n")
        if skipped:
            out.write("未登録のまま: " + "、".join(skipped)
                      + " (置き場を特定できない)\n")
        return 0
    summary = " / ".join(
        f"{label} {len(values)} 件"
        for label, values in additions.values())
    if getattr(args, "dry_run", False):
        out.write(f"追加予定: {summary}\n"
                  "現在の状態を既知として登録する。"
                  "--dry-run のため書き込んでいない\n")
        if skipped:
            out.write("未登録のまま: " + "、".join(skipped)
                      + " (置き場を特定できない)\n")
        return 0
    for key, (_label, values) in additions.items():
        baseline[key] = values
    try:
        guardian.replace_baseline(baseline_path, baseline)
    except OSError as exc:
        err.write(f"ベースラインを差し替えられない ({exc})\n")
        return 1
    out.write(f"登録を追加した: {summary}\n"
              "既存の登録は変えていない。"
              "次回巡回からこの入口の追加・書き換えを検知する\n")
    if skipped:
        out.write("未登録のまま: " + "、".join(skipped)
                  + " (置き場を特定できない)\n")
    return 0


def _init(args, out, err) -> int:
    """orina init: 手書き JSON なしで導入できる形にする。

    直近の成功ログイン (無効ユーザー試行・失敗急増のある接続元は
    除外) と authorized_keys の公開鍵指紋から baseline を作り、
    設定が無ければ雛形も書く。既存ファイルは上書きせず、材料が
    無ければ何も書かない。生の IP・指紋・ユーザー名は出さない。
    """
    config_path = _config_path(args)
    config_exists = os.path.exists(config_path)
    if config_exists:
        try:
            config = load_config(config_path)
        except ConfigError as exc:
            err.write(f"{exc}\n")
            return 2
        ledger_path, _state, baseline_path = _paths(args, config)
    else:
        # 雛形の相対パスは設定ファイルの場所基準になるため、
        # baseline も同じ場所へ置く
        config_dir = os.path.dirname(os.path.abspath(config_path))
        ledger_path = args.ledger or os.path.join(
            config_dir, "ledger.jsonl")
        baseline_path = args.baseline or os.path.join(
            config_dir, "guardian-baseline.json")
    # 台帳チェーンが切れている導入先では、既知接続元を登録
    # し直さない。ベースラインや設定が消えていても、改変された
    # 台帳の横で初期化して記録の連続性を偽らない
    # (check / patrol と同じ fail-closed。台帳が無い新規導入は通る)
    if not ledger.verify(ledger_path)["ok"]:
        # 設定内の ledger 指定先が壊れている場合も、既定台帳の
        # 正常さで既知接続元を登録し直さず、設定を引き継いだ
        # verify を先に出す (check / patrol と同じ fail-closed)
        prefix = ["orina"]
        for flag in ("config", "ledger"):
            value = getattr(args, flag, "")
            if value:
                prefix += [f"--{flag}", value]
        verify_command = shlex.join(prefix + ["verify"])
        err.write(
            "台帳チェーンが切れているため初期化しない。"
            f"先に verify を実行する: {verify_command}\n")
        return 1
    if getattr(args, "dry_run", False) and not getattr(
            args, "upgrade", False):
        err.write("--dry-run は --upgrade と一緒に使う\n")
        return 2
    if getattr(args, "upgrade", False):
        return _init_upgrade(args, out, err, baseline_path)
    if os.path.exists(baseline_path):
        err.write("ベースラインが既にある。上書きしない"
                  " (不足している入口の登録だけ足すなら "
                  "init --upgrade、事前確認は --dry-run)\n")
        return 2
    # 詰まりの分類 (partner-kit の stuck) へ対応付く形で案内する。
    # 取得先ごとに分けないと、journal が無い環境でも --log の
    # 不在でも同じ文面になり、次の一手が分からない。
    try:
        events = guardian.collect_files(args.log)
    except (OSError, ValueError) as exc:
        err.write("--log の認証ログが読めない "
                  f"({type(exc).__name__})。ファイルの場所と"
                  "読み取り権限を確認する\n")
        return 1
    if getattr(args, "windows_event_log", False):
        try:
            events += guardian.collect_windows_event_log()
        except (OSError, ValueError) as exc:
            err.write("Windowsイベントログ "
                      "(OpenSSH/Operational) が読めない "
                      f"({type(exc).__name__})。Windows上で"
                      "実行しているか、OpenSSH Server の"
                      "イベントログが有効か確認する\n")
            return 1
    if args.journal or (not args.log
                        and not getattr(args, "windows_event_log",
                                        False)):
        try:
            events += guardian.collect_journal(args.since)
        except (OSError, ValueError) as exc:
            err.write("journald の sshd ログが読めない "
                      f"({type(exc).__name__})。"
                      "orina init --log <認証ログ> で渡す"
                      " (Windows単体なら "
                      "--windows-event-log)\n")
            return 1
    # sshd_config の AuthorizedKeysFile が置き場を変えている
    # 機体では、既定の置き場を登録しても巡回が見る置き場と
    # ずれる。置き場が分かり鍵ファイルが無い場合は0件として
    # 登録し、後からの鍵追加を検知できるようにする。外す指定・
    # 置き場不明の場合は登録自体をしない
    key_paths = (None if args.no_authorized_keys else
                 _authorized_key_paths_for_registration(args))
    try:
        fingerprints, skipped_keys = (
            guardian.authorized_key_fingerprints(key_paths)
            if key_paths else ([], 0))
        key_entries = (
            guardian.authorized_key_entry_hashes(key_paths)[0]
            if key_paths is not None else None)
        baseline, summary = guardian.build_baseline(
            events, authorized_fingerprints=fingerprints,
            authorized_key_entries=key_entries)
    except (OSError, ValueError) as exc:
        err.write("--authorized-keys の公開鍵ファイルが読めない "
                  f"({type(exc).__name__})。場所と読み取り権限を"
                  "確認するか、--no-authorized-keys で外す\n")
        return 1
    # systemd user ユニットも永続化の入口として登録する (0件でも
    # 登録済みとして残し、最初の追加を巡回で検知する)。Windows
    # 単体と --no-user-units では登録自体をしない
    if os.name != "nt" and not getattr(args, "no_user_units", False):
        try:
            unit_dirs = list(getattr(args, "user_unit_dir", []) or [])
            user_units = guardian.user_unit_hashes(
                unit_dirs if unit_dirs else None)
        except (OSError, ValueError) as exc:
            err.write("systemd user ユニットが読めない "
                      f"({type(exc).__name__})。~/.config/systemd/user "
                      "の形を確認するか、--no-user-units で外す\n")
            return 1
        baseline["known_user_units"] = user_units
        summary["user_units"] = len(user_units)
    # crontab も永続化の入口として登録する (0件でも登録済み
    # として残し、最初の追加を巡回で検知する)。Windows 単体と
    # --no-crontab では登録自体をしない
    if os.name != "nt" and not getattr(args, "no_crontab", False):
        try:
            crontab = guardian.crontab_hashes()
        except (OSError, ValueError) as exc:
            err.write("crontab が読めない "
                      f"({type(exc).__name__})。crontab -l の形を"
                      "確認するか、--no-crontab で外す\n")
            return 1
        baseline["known_crontab"] = crontab
        summary["crontab"] = len(crontab)
    # シェル起動ファイルも永続化の入口として登録する (0件でも
    # 登録済みとして残し、最初の追加を巡回で検知する)。
    # Windows 単体と --no-shell-rc では登録自体をしない
    if os.name != "nt" and not getattr(args, "no_shell_rc", False):
        try:
            shell_rc = guardian.shell_rc_hashes()
        except (OSError, ValueError) as exc:
            err.write("シェル起動ファイルが読めない "
                      f"({type(exc).__name__})。~/.bashrc 等の形を"
                      "確認するか、--no-shell-rc で外す\n")
            return 1
        baseline["known_shell_rc"] = shell_rc
        summary["shell_rc"] = len(shell_rc)
    # XDG autostart も永続化の入口として登録する (0件でも
    # 登録済みとして残し、最初の追加を巡回で検知する)。
    # Windows 単体と --no-autostart では登録自体をしない
    if os.name != "nt" and not getattr(args, "no_autostart", False):
        try:
            autostart = guardian.autostart_hashes()
        except (OSError, ValueError) as exc:
            err.write("XDG autostart が読めない "
                      f"({type(exc).__name__})。"
                      "~/.config/autostart の形を確認するか、"
                      "--no-autostart で外す\n")
            return 1
        baseline["known_autostart"] = autostart
        summary["autostart"] = len(autostart)
    # git 設定の実行系キーも永続化の入口として登録する
    # (0件でも登録済みとして残し、最初の追加を巡回で
    # 検知する)。Windows 単体と --no-git-config では
    # 登録自体をしない
    if os.name != "nt" and not getattr(args, "no_git_config", False):
        try:
            git_config = guardian.git_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("git 設定が読めない "
                      f"({type(exc).__name__})。~/.gitconfig と "
                      "~/.config/git/config の形を確認するか、"
                      "--no-git-config で外す\n")
            return 1
        baseline["known_git_config"] = git_config
        summary["git_config"] = len(git_config)
    # environment.d の危険な環境変数も永続化・注入の入口
    # として登録する (0件でも登録済みとして残し、最初の
    # 追加を巡回で検知する)。Windows 単体と
    # --no-environment-d では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_environment_d", False):
        try:
            environment_d = guardian.environment_d_hashes()
        except (OSError, ValueError) as exc:
            err.write("environment.d が読めない "
                      f"({type(exc).__name__})。"
                      "~/.config/environment.d と "
                      "~/.pam_environment の形を確認するか、"
                      "--no-environment-d で外す\n")
            return 1
        baseline["known_environment_d"] = environment_d
        summary["environment_d"] = len(environment_d)
    # SSH クライアント設定の実行系指令も永続化の入口として
    # 登録する (0件でも登録済みとして残し、最初の追加を
    # 巡回で検知する)。Windows 単体でも同じ置き場のため
    # 対象にし、--no-ssh-config では登録自体をしない
    if not getattr(args, "no_ssh_config", False):
        try:
            ssh_config = guardian.ssh_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("SSH クライアント設定が読めない "
                      f"({type(exc).__name__})。~/.ssh/config と "
                      "~/.ssh/rc の形を確認するか、"
                      "--no-ssh-config で外す\n")
            return 1
        baseline["known_ssh_config"] = ssh_config
        summary["ssh_config"] = len(ssh_config)
    # D-Bus ユーザーサービスも永続化の入口として登録する
    # (0件でも登録済みとして残し、最初の追加を巡回で
    # 検知する)。Windows 単体と --no-dbus-services では
    # 登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_dbus_services", False):
        try:
            dbus_services = guardian.dbus_service_hashes()
        except (OSError, ValueError) as exc:
            err.write("D-Bus ユーザーサービスが読めない "
                      f"({type(exc).__name__})。"
                      "~/.local/share/dbus-1/services の形を"
                      "確認するか、--no-dbus-services で外す\n")
            return 1
        baseline["known_dbus_services"] = dbus_services
        summary["dbus_services"] = len(dbus_services)
    # デスクトップ項目も永続化の入口として登録する
    # (0件でも登録済みとして残し、最初の追加を巡回で
    # 検知する)。Windows 単体と --no-desktop-entries では
    # 登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_desktop_entries", False):
        try:
            desktop_entries = guardian.desktop_entry_hashes()
        except (OSError, ValueError) as exc:
            err.write("デスクトップ項目が読めない "
                      f"({type(exc).__name__})。"
                      "~/.local/share/applications と "
                      "~/.config/mimeapps.list の形を確認するか、"
                      "--no-desktop-entries で外す\n")
            return 1
        baseline["known_desktop_entries"] = desktop_entries
        summary["desktop_entries"] = len(desktop_entries)
    # Python 起動時実行も永続化の入口として登録する
    # (0件でも登録済みとして残し、最初の追加を巡回で
    # 検知する)。Windows 単体と --no-python-startup では
    # 登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_python_startup", False):
        try:
            python_startup = guardian.python_startup_hashes()
        except (OSError, ValueError) as exc:
            err.write("Python 起動時実行の置き場が読めない "
                      f"({type(exc).__name__})。"
                      "~/.local/lib/python*/site-packages の"
                      "形を確認するか、--no-python-startup で"
                      "外す\n")
            return 1
        baseline["known_python_startup"] = python_startup
        summary["python_startup"] = len(python_startup)
    # Native Messaging ホスト定義も永続化の入口として登録
    # する (0件でも登録済みとして残し、最初の追加を巡回で
    # 検知する)。Windows 単体と --no-native-messaging では
    # 登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_native_messaging", False):
        try:
            native_messaging = \
                guardian.native_messaging_hashes()
        except (OSError, ValueError) as exc:
            err.write("Native Messaging ホスト定義が読めない "
                      f"({type(exc).__name__})。"
                      "~/.config/google-chrome/"
                      "NativeMessagingHosts と "
                      "~/.mozilla/native-messaging-hosts 等の"
                      "形を確認するか、--no-native-messaging "
                      "で外す\n")
            return 1
        baseline["known_native_messaging"] = native_messaging
        summary["native_messaging"] = len(native_messaging)
    # fish 起動ファイルも永続化の入口として登録する
    # (0件でも登録済みとして残し、最初の追加を巡回で
    # 検知する)。Windows 単体と --no-fish-startup では
    # 登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_fish_startup", False):
        try:
            fish_startup = guardian.fish_startup_hashes()
        except (OSError, ValueError) as exc:
            err.write("fish 起動ファイルが読めない "
                      f"({type(exc).__name__})。"
                      "~/.config/fish の形を確認するか、"
                      "--no-fish-startup で外す\n")
            return 1
        baseline["known_fish_startup"] = fish_startup
        summary["fish_startup"] = len(fish_startup)
    # Gradle 初期化スクリプトも永続化の入口として登録する
    # (0件でも登録済みとして残す)。Windows 単体でも同じ
    # 置き場のため常時登録し、--no-gradle-init で外す
    if not getattr(args, "no_gradle_init", False):
        try:
            gradle_init = guardian.gradle_init_hashes()
        except (OSError, ValueError) as exc:
            err.write("Gradle 初期化スクリプトが読めない "
                      f"({type(exc).__name__})。"
                      "~/.gradle の形を確認するか、"
                      "--no-gradle-init で外す\n")
            return 1
        baseline["known_gradle_init"] = gradle_init
        summary["gradle_init"] = len(gradle_init)
    # エディタ起動ファイルも永続化の入口として登録する
    # (0件でも登録済みとして残し、最初の追加を巡回で
    # 検知する)。Windows 単体と --no-editor-startup では
    # 登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_editor_startup", False):
        try:
            editor_startup = guardian.editor_startup_hashes()
        except (OSError, ValueError) as exc:
            err.write("エディタ起動ファイルが読めない "
                      f"({type(exc).__name__})。"
                      "~/.vimrc・~/.config/nvim 等の形を"
                      "確認するか、--no-editor-startup で"
                      "外す\n")
            return 1
        baseline["known_editor_startup"] = editor_startup
        summary["editor_startup"] = len(editor_startup)
    # tmux/screen 起動ファイルも永続化の入口として登録する
    # (0件でも登録済みとして残し、最初の追加を巡回で
    # 検知する)。Windows 単体と --no-terminal-startup では
    # 登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_terminal_startup", False):
        try:
            terminal_startup = guardian.terminal_startup_hashes()
        except (OSError, ValueError) as exc:
            err.write("tmux/screen 起動ファイルが読めない "
                      f"({type(exc).__name__})。"
                      "~/.tmux.conf・~/.screenrc 等の形を"
                      "確認するか、--no-terminal-startup で"
                      "外す\n")
            return 1
        baseline["known_terminal_startup"] = terminal_startup
        summary["terminal_startup"] = len(terminal_startup)
    # クラウドCLI資格情報の実行系設定も永続化の入口として
    # 登録する (0件でも登録済みとして残す)。Windows 単体でも
    # 同じ置き場のため常時登録し、--no-credential-exec で外す
    if not getattr(args, "no_credential_exec", False):
        try:
            credential_exec = guardian.credential_exec_hashes()
        except (OSError, ValueError) as exc:
            err.write("クラウドCLI資格情報の実行系設定が"
                      "読めない "
                      f"({type(exc).__name__})。"
                      "~/.aws/config・~/.kube/config 等の形を"
                      "確認するか、--no-credential-exec で"
                      "外す\n")
            return 1
        baseline["known_credential_exec"] = credential_exec
        summary["credential_exec"] = len(credential_exec)
    # ログイン時起動スクリプトも永続化の入口として登録する
    # (0件でも登録済みとして残し、最初の追加を巡回で
    # 検知する)。Windows 単体と --no-session-startup では
    # 登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_session_startup", False):
        try:
            session_startup = guardian.session_startup_hashes()
        except (OSError, ValueError) as exc:
            err.write("ログイン時起動スクリプトが読めない "
                      f"({type(exc).__name__})。"
                      "~/.xprofile・~/.config/plasma-workspace "
                      "等の形を確認するか、"
                      "--no-session-startup で外す\n")
            return 1
        baseline["known_session_startup"] = session_startup
        summary["session_startup"] = len(session_startup)
    # systemd user generator も永続化の入口として登録する
    # (0件でも登録済みとして残し、最初の追加を巡回で
    # 検知する)。Windows 単体と --no-systemd-generators
    # では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_systemd_generators", False):
        try:
            systemd_generators = \
                guardian.systemd_generators_hashes()
        except (OSError, ValueError) as exc:
            err.write("systemd user generator が読めない "
                      f"({type(exc).__name__})。"
                      "~/.config/systemd/user-generators 等の"
                      "形を確認するか、"
                      "--no-systemd-generators で外す\n")
            return 1
        baseline["known_systemd_generators"] = \
            systemd_generators
        summary["systemd_generators"] = len(systemd_generators)
    # パッケージ取得先設定も供給網の入口として登録する
    # (0件でも登録済みとして残し、最初の追加を巡回で
    # 検知する)。Windows 単体でも同じ置き場のため常時登録し、
    # --no-package-config では登録自体をしない
    if not getattr(args, "no_package_config", False):
        try:
            package_config = guardian.package_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("パッケージ取得先設定が読めない "
                      f"({type(exc).__name__})。"
                      "~/.npmrc・~/.config/pip/pip.conf 等の"
                      "形を確認するか、"
                      "--no-package-config で外す\n")
            return 1
        baseline["known_package_config"] = package_config
        summary["package_config"] = len(package_config)
    # PowerShell・Nushell 等の起動ファイルも永続化の入口として
    # 登録する (0件でも登録済みとして残す)。Windows 単体でも
    # 同じ置き場のため常時登録し、--no-alt-shell-startup では
    # 登録自体をしない
    if not getattr(args, "no_alt_shell_startup", False):
        try:
            alt_shell_startup = \
                guardian.alt_shell_startup_hashes()
        except (OSError, ValueError) as exc:
            err.write("PowerShell・Nushell 等の起動ファイルが"
                      "読めない "
                      f"({type(exc).__name__})。"
                      "プロファイル等の形を確認するか、"
                      "--no-alt-shell-startup で外す\n")
            return 1
        baseline["known_alt_shell_startup"] = alt_shell_startup
        summary["alt_shell_startup"] = len(alt_shell_startup)
    # Windows 自動起動項目も永続化の入口として登録する
    # (0件でも登録済みとして残す)。Windows 単体でも同じ
    # 置き場のため常時登録し、--no-windows-autostart では
    # 登録自体をしない
    if not getattr(args, "no_windows_autostart", False):
        try:
            windows_autostart = \
                guardian.windows_autostart_hashes()
        except (OSError, ValueError) as exc:
            err.write("Windows 自動起動項目が読めない "
                      f"({type(exc).__name__})。"
                      "Run/RunOnce キーとスタートアップ"
                      "フォルダの形を確認するか、"
                      "--no-windows-autostart で外す\n")
            return 1
        baseline["known_windows_autostart"] = \
            windows_autostart
        summary["windows_autostart"] = len(windows_autostart)
    # Windows タスク定義も永続化の入口として登録する
    # (0件でも登録済みとして残す)。Windows 単体でも同じ
    # 置き場のため常時登録し、--no-windows-tasks では
    # 登録自体をしない
    if not getattr(args, "no_windows_tasks", False):
        try:
            windows_tasks = \
                guardian.windows_tasks_hashes()
        except (OSError, ValueError) as exc:
            err.write("Windows タスク定義が読めない "
                      f"({type(exc).__name__})。"
                      "System32\\Tasks の形を確認するか、"
                      "--no-windows-tasks で外す\n")
            return 1
        baseline["known_windows_tasks"] = \
            windows_tasks
        summary["windows_tasks"] = len(windows_tasks)
    # Windows サービス登録も永続化の入口として登録する
    # (0件でも登録済みとして残す)。Windows 単体でも同じ
    # 置き場のため常時登録し、--no-windows-services では
    # 登録自体をしない
    if not getattr(args, "no_windows_services", False):
        try:
            windows_services = \
                guardian.windows_services_hashes()
        except (OSError, ValueError) as exc:
            err.write("Windows サービス登録が読めない "
                      f"({type(exc).__name__})。"
                      "サービス登録の形を確認するか、"
                      "--no-windows-services で外す\n")
            return 1
        baseline["known_windows_services"] = \
            windows_services
        summary["windows_services"] = len(windows_services)
    # Windows レジストリ永続化項目も入口として登録する
    # (0件でも登録済みとして残す)。Windows 単体でも同じ
    # 置き場のため常時登録し、
    # --no-windows-registry-persistence では登録自体をしない
    if not getattr(args, "no_windows_registry_persistence",
                   False):
        try:
            windows_registry_persistence = \
                guardian.windows_registry_persistence_hashes()
        except (OSError, ValueError) as exc:
            err.write("Windows レジストリ永続化項目が読めない "
                      f"({type(exc).__name__})。"
                      "Winlogon・IFEO・AppInit_DLLs 等の形を"
                      "確認するか、"
                      "--no-windows-registry-persistence で"
                      "外す\n")
            return 1
        baseline["known_windows_registry_persistence"] = \
            windows_registry_persistence
        summary["windows_registry_persistence"] = \
            len(windows_registry_persistence)
    # Windows WMI イベント購読も入口として登録する
    # (0件でも登録済みとして残す)。Windows 単体でも同じ
    # 置き場のため常時登録し、
    # --no-windows-wmi-persistence では登録自体をしない
    if not getattr(args, "no_windows_wmi_persistence",
                   False):
        try:
            windows_wmi_persistence = \
                guardian.windows_wmi_persistence_hashes()
        except (OSError, ValueError) as exc:
            err.write("Windows WMI イベント購読が読めない "
                      f"({type(exc).__name__})。"
                      "root\\subscription の形を確認するか、"
                      "--no-windows-wmi-persistence で"
                      "外す\n")
            return 1
        baseline["known_windows_wmi_persistence"] = \
            windows_wmi_persistence
        summary["windows_wmi_persistence"] = \
            len(windows_wmi_persistence)
    # ld.so.preload・ld.so.conf 検索パスも入口として登録する
    # (0件でも登録済みとして残す)。Linux 向けのため Windows
    # 単体では登録せず、--no-ld-preload では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_ld_preload", False):
        try:
            ld_preload = guardian.ld_preload_hashes()
        except (OSError, ValueError) as exc:
            err.write("ld.so.preload・検索パスが読めない "
                      f"({type(exc).__name__})。"
                      "ld.so.preload・ld.so.conf の形を"
                      "確認するか、--no-ld-preload で外す\n")
            return 1
        baseline["known_ld_preload"] = ld_preload
        summary["ld_preload"] = len(ld_preload)
    # システム cron も入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では登録
    # せず、--no-system-cron では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_system_cron", False):
        try:
            system_cron = guardian.system_cron_hashes()
        except (OSError, ValueError) as exc:
            err.write("システム cron が読めない "
                      f"({type(exc).__name__})。"
                      "/etc/crontab・cron.d・定期"
                      "ディレクトリの形を確認するか、"
                      "--no-system-cron で外す\n")
            return 1
        baseline["known_system_cron"] = system_cron
        summary["system_cron"] = len(system_cron)
    # システム systemd ユニットも入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体では
    # 登録せず、--no-system-units では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_system_units", False):
        try:
            system_units = guardian.system_unit_hashes()
        except (OSError, ValueError) as exc:
            err.write("システム systemd ユニットが読めない "
                      f"({type(exc).__name__})。"
                      "/etc/systemd/system 等の形を確認するか、"
                      "--no-system-units で外す\n")
            return 1
        baseline["known_system_units"] = system_units
        summary["system_units"] = len(system_units)
    # PAM 設定も入口として登録する (0件でも登録済みとして
    # 残す)。Linux 向けのため Windows 単体では登録せず、
    # --no-pam-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_pam_config", False):
        try:
            pam_config = guardian.pam_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("PAM 設定が読めない "
                      f"({type(exc).__name__})。"
                      "/etc/pam.d・/etc/security の形を"
                      "確認するか、--no-pam-config で外す\n")
            return 1
        baseline["known_pam_config"] = pam_config
        summary["pam_config"] = len(pam_config)
    # sudoers も入口として登録する (0件でも登録済みとして
    # 残す)。Linux 向けのため Windows 単体では登録せず、
    # --no-sudoers-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_sudoers_config", False):
        try:
            sudoers_config = guardian.sudoers_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("sudoers が読めない "
                      f"({type(exc).__name__})。"
                      "/etc/sudoers・/etc/sudoers.d の形を"
                      "確認するか、--no-sudoers-config で"
                      "外す\n")
            return 1
        baseline["known_sudoers_config"] = sudoers_config
        summary["sudoers_config"] = len(sudoers_config)
    # 特権アカウントも入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では登録
    # せず、--no-privileged-accounts では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_privileged_accounts", False):
        try:
            privileged_accounts = \
                guardian.privileged_account_hashes()
        except (OSError, ValueError) as exc:
            err.write("特権アカウントが読めない "
                      f"({type(exc).__name__})。"
                      "/etc/passwd・/etc/group の形を"
                      "確認するか、"
                      "--no-privileged-accounts で外す\n")
            return 1
        baseline["known_privileged_accounts"] = \
            privileged_accounts
        summary["privileged_accounts"] = \
            len(privileged_accounts)
    # udev ルールも入口として登録する (0件でも登録済みとして
    # 残す)。Linux 向けのため Windows 単体では登録せず、
    # --no-udev-rules では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_udev_rules", False):
        try:
            udev_rules = guardian.udev_rule_hashes()
        except (OSError, ValueError) as exc:
            err.write("udev ルールが読めない "
                      f"({type(exc).__name__})。"
                      "udev/rules.d の形を確認するか、"
                      "--no-udev-rules で外す\n")
            return 1
        baseline["known_udev_rules"] = udev_rules
        summary["udev_rules"] = len(udev_rules)
    # カーネルモジュール設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体では
    # 登録せず、--no-kernel-module-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_kernel_module_config", False):
        try:
            kernel_module_config = \
                guardian.kernel_module_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("カーネルモジュール設定が読めない "
                      f"({type(exc).__name__})。"
                      "modprobe.d・modules-load.d の形を"
                      "確認するか、"
                      "--no-kernel-module-config で外す\n")
            return 1
        baseline["known_kernel_module_config"] = \
            kernel_module_config
        summary["kernel_module_config"] = \
            len(kernel_module_config)
    # apt 設定も入口として登録する (0件でも登録済みとして
    # 残す)。Linux 向けのため Windows 単体では登録せず、
    # --no-apt-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_apt_config", False):
        try:
            apt_config = guardian.apt_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("apt 設定が読めない "
                      f"({type(exc).__name__})。"
                      "apt.conf・apt.conf.d の形を"
                      "確認するか、--no-apt-config で外す\n")
            return 1
        baseline["known_apt_config"] = apt_config
        summary["apt_config"] = len(apt_config)
    # システム共通シェル起動ファイルも入口として登録する
    # (0件でも登録済みとして残す)。Linux 向けのため Windows
    # 単体では登録せず、--no-system-shell-startup では登録
    # 自体をしない
    if os.name != "nt" and not getattr(
            args, "no_system_shell_startup", False):
        try:
            system_shell_startup = \
                guardian.system_shell_startup_hashes()
        except (OSError, ValueError) as exc:
            err.write("システム共通シェル起動ファイルが"
                      "読めない "
                      f"({type(exc).__name__})。"
                      "/etc/profile・profile.d 等の形を"
                      "確認するか、"
                      "--no-system-shell-startup で外す\n")
            return 1
        baseline["known_system_shell_startup"] = \
            system_shell_startup
        summary["system_shell_startup"] = \
            len(system_shell_startup)
    # ローカルCA信頼アンカーも入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-ca-trust では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_ca_trust", False):
        try:
            ca_trust = guardian.ca_trust_hashes()
        except (OSError, ValueError) as exc:
            err.write("ローカルCA信頼アンカーが読めない "
                      f"({type(exc).__name__})。"
                      "ca-certificates 等の置き場の形を"
                      "確認するか、--no-ca-trust で外す\n")
            return 1
        baseline["known_ca_trust"] = ca_trust
        summary["ca_trust"] = len(ca_trust)
    # 名前解決設定も入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では
    # 登録せず、--no-name-resolution では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_name_resolution", False):
        try:
            name_resolution = \
                guardian.name_resolution_hashes()
        except (OSError, ValueError) as exc:
            err.write("名前解決設定が読めない "
                      f"({type(exc).__name__})。"
                      "/etc/hosts・resolv.conf 等の形を"
                      "確認するか、"
                      "--no-name-resolution で外す\n")
            return 1
        baseline["known_name_resolution"] = name_resolution
        summary["name_resolution"] = len(name_resolution)
    # システムパッケージ取得先も入口として登録する (0件
    # でも登録済みとして残す)。Linux 向けのため Windows
    # 単体では登録せず、--no-system-package-repos では
    # 登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_system_package_repos", False):
        try:
            system_package_repos = \
                guardian.system_package_repos_hashes()
        except (OSError, ValueError) as exc:
            err.write("システムパッケージ取得先が読めない "
                      f"({type(exc).__name__})。"
                      "apt sources・.repo 等の形を"
                      "確認するか、"
                      "--no-system-package-repos で外す\n")
            return 1
        baseline["known_system_package_repos"] = \
            system_package_repos
        summary["system_package_repos"] = \
            len(system_package_repos)
    # システム systemd generator も入口として登録する
    # (0件でも登録済みとして残す)。Linux 向けのため
    # Windows 単体では登録せず、--no-system-generators
    # では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_system_generators", False):
        try:
            system_generators = \
                guardian.system_generators_hashes()
        except (OSError, ValueError) as exc:
            err.write("システム systemd generator が"
                      "読めない "
                      f"({type(exc).__name__})。"
                      "/etc/systemd の system-generators "
                      "等の形を確認するか、"
                      "--no-system-generators で外す\n")
            return 1
        baseline["known_system_generators"] = \
            system_generators
        summary["system_generators"] = \
            len(system_generators)
    # polkit ルールも入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では
    # 登録せず、--no-polkit-rules では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_polkit_rules", False):
        try:
            polkit_rules = guardian.polkit_rules_hashes()
        except (OSError, ValueError) as exc:
            err.write("polkit ルールが読めない "
                      f"({type(exc).__name__})。"
                      "/etc/polkit-1/rules.d 等の形を"
                      "確認するか、"
                      "--no-polkit-rules で外す\n")
            return 1
        baseline["known_polkit_rules"] = polkit_rules
        summary["polkit_rules"] = len(polkit_rules)
    # ネットワーク接続時フックも入口として登録する
    # (0件でも登録済みとして残す)。Linux 向けのため
    # Windows 単体では登録せず、--no-network-hooks では
    # 登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_network_hooks", False):
        try:
            network_hooks = guardian.network_hooks_hashes()
        except (OSError, ValueError) as exc:
            err.write("ネットワーク接続時フックが"
                      "読めない "
                      f"({type(exc).__name__})。"
                      "/etc/NetworkManager/dispatcher.d 等の"
                      "形を確認するか、"
                      "--no-network-hooks で外す\n")
            return 1
        baseline["known_network_hooks"] = network_hooks
        summary["network_hooks"] = len(network_hooks)
    # logrotate 設定も入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では
    # 登録せず、--no-logrotate-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_logrotate_config", False):
        try:
            logrotate_config = \
                guardian.logrotate_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("logrotate 設定が読めない "
                      f"({type(exc).__name__})。"
                      "/etc/logrotate.conf・logrotate.d 等の"
                      "形を確認するか、"
                      "--no-logrotate-config で外す\n")
            return 1
        baseline["known_logrotate_config"] = logrotate_config
        summary["logrotate_config"] = len(logrotate_config)
    # sysctl 設定も入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では
    # 登録せず、--no-sysctl-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_sysctl_config", False):
        try:
            sysctl_config = guardian.sysctl_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("sysctl 設定が読めない "
                      f"({type(exc).__name__})。"
                      "/etc/sysctl.conf・sysctl.d 等の"
                      "形を確認するか、"
                      "--no-sysctl-config で外す\n")
            return 1
        baseline["known_sysctl_config"] = sysctl_config
        summary["sysctl_config"] = len(sysctl_config)
    # SysV init スクリプトも入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-sysv-init では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_sysv_init", False):
        try:
            sysv_init = guardian.sysv_init_hashes()
        except (OSError, ValueError) as exc:
            err.write("SysV init スクリプトが読めない "
                      f"({type(exc).__name__})。"
                      "/etc/init.d・rc*.d・rc.local 等の"
                      "形を確認するか、"
                      "--no-sysv-init で外す\n")
            return 1
        baseline["known_sysv_init"] = sysv_init
        summary["sysv_init"] = len(sysv_init)
    # tmpfiles/sysusers 設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-tmpfiles-sysusers では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_tmpfiles_sysusers", False):
        try:
            tmpfiles_sysusers = \
                guardian.tmpfiles_sysusers_hashes()
        except (OSError, ValueError) as exc:
            err.write("tmpfiles/sysusers 設定が読めない "
                      f"({type(exc).__name__})。"
                      "tmpfiles.d・sysusers.d 等の"
                      "形を確認するか、"
                      "--no-tmpfiles-sysusers で外す\n")
            return 1
        baseline["known_tmpfiles_sysusers"] = \
            tmpfiles_sysusers
        summary["tmpfiles_sysusers"] = \
            len(tmpfiles_sysusers)
    # 起動イメージ生成フックも入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-boot-hooks では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_boot_hooks", False):
        try:
            boot_hooks = guardian.boot_hooks_hashes()
        except (OSError, ValueError) as exc:
            err.write("起動イメージ生成フックが読めない "
                      f"({type(exc).__name__})。"
                      "initramfs-tools・dracut・"
                      "kernel-install 等の形を確認するか、"
                      "--no-boot-hooks で外す\n")
            return 1
        baseline["known_boot_hooks"] = boot_hooks
        summary["boot_hooks"] = len(boot_hooks)
    # ブートローダー設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-boot-loader では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_boot_loader", False):
        try:
            boot_loader = guardian.boot_loader_hashes()
        except (OSError, ValueError) as exc:
            err.write("ブートローダー設定が読めない "
                      f"({type(exc).__name__})。"
                      "grub.d・/etc/default/grub・loader "
                      "エントリ等の形を確認するか、"
                      "--no-boot-loader で外す\n")
            return 1
        baseline["known_boot_loader"] = boot_loader
        summary["boot_loader"] = len(boot_loader)
    # MOTD スクリプトも入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では登録
    # せず、--no-motd-scripts では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_motd_scripts", False):
        try:
            motd_scripts = guardian.motd_scripts_hashes()
        except (OSError, ValueError) as exc:
            err.write("MOTD スクリプトが読めない "
                      f"({type(exc).__name__})。"
                      "/etc/update-motd.d の形を確認するか、"
                      "--no-motd-scripts で外す\n")
            return 1
        baseline["known_motd_scripts"] = motd_scripts
        summary["motd_scripts"] = len(motd_scripts)
    # binfmt 設定も入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では登録
    # せず、--no-binfmt-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_binfmt_config", False):
        try:
            binfmt_config = guardian.binfmt_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("binfmt 設定が読めない "
                      f"({type(exc).__name__})。"
                      "binfmt.d の形を確認するか、"
                      "--no-binfmt-config で外す\n")
            return 1
        baseline["known_binfmt_config"] = binfmt_config
        summary["binfmt_config"] = len(binfmt_config)
    # at/incron も入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では登録
    # せず、--no-scheduled-jobs では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_scheduled_jobs", False):
        try:
            scheduled_jobs = guardian.scheduled_jobs_hashes()
        except (OSError, ValueError) as exc:
            err.write("at/incron が読めない "
                      f"({type(exc).__name__})。"
                      "at/incron の置き場の形を確認するか、"
                      "--no-scheduled-jobs で外す\n")
            return 1
        baseline["known_scheduled_jobs"] = scheduled_jobs
        summary["scheduled_jobs"] = len(scheduled_jobs)
    # launchd も入口として登録する (0件でも登録済み
    # として残す)。macOS 向けのため Windows 単体では登録
    # せず、--no-launchd-jobs では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_launchd_jobs", False):
        try:
            launchd_jobs = guardian.launchd_jobs_hashes()
        except (OSError, ValueError) as exc:
            err.write("launchd ジョブが読めない "
                      f"({type(exc).__name__})。"
                      "LaunchAgents/Daemons の置き場の形を"
                      "確認するか、--no-launchd-jobs で外す\n")
            return 1
        baseline["known_launchd_jobs"] = launchd_jobs
        summary["launchd_jobs"] = len(launchd_jobs)
    # 監査設定も入口として登録する (0件でも登録済みとして
    # 残す)。Linux 向けのため Windows 単体では登録せず、
    # --no-audit-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_audit_config", False):
        try:
            audit_config = guardian.audit_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("監査設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/audit・etc/audisp の置き場の形を"
                      "確認するか、--no-audit-config で外す\n")
            return 1
        baseline["known_audit_config"] = audit_config
        summary["audit_config"] = len(audit_config)
    # ログデーモン設定も入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では登録
    # せず、--no-syslog-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_syslog_config", False):
        try:
            syslog_config = guardian.syslog_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("ログデーモン設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/rsyslog.conf・etc/rsyslog.d・"
                      "etc/syslog-ng の置き場の形を確認するか、"
                      "--no-syslog-config で外す\n")
            return 1
        baseline["known_syslog_config"] = syslog_config
        summary["syslog_config"] = len(syslog_config)
    # ファイアウォール設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体では
    # 登録せず、--no-firewall-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_firewall_config", False):
        try:
            firewall_config = guardian.firewall_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("ファイアウォール設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/nftables.conf・etc/ufw・"
                      "etc/firewalld の置き場の形を確認するか、"
                      "--no-firewall-config で外す\n")
            return 1
        baseline["known_firewall_config"] = firewall_config
        summary["firewall_config"] = len(firewall_config)
    # VPN 設定も入口として登録する (0件でも登録済みとして
    # 残す)。Linux 向けのため Windows 単体では登録せず、
    # --no-vpn-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_vpn_config", False):
        try:
            vpn_config = guardian.vpn_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("VPN 設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/wireguard・etc/openvpn・"
                      "etc/ipsec.conf の置き場の形を"
                      "確認するか、--no-vpn-config で外す\n")
            return 1
        baseline["known_vpn_config"] = vpn_config
        summary["vpn_config"] = len(vpn_config)
    # fail2ban 設定も入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では登録
    # せず、--no-fail2ban-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_fail2ban_config", False):
        try:
            fail2ban_config = \
                guardian.fail2ban_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("fail2ban 設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/fail2ban の置き場の形を"
                      "確認するか、"
                      "--no-fail2ban-config で外す\n")
            return 1
        baseline["known_fail2ban_config"] = fail2ban_config
        summary["fail2ban_config"] = len(fail2ban_config)
    # cloud-init 設定も入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では登録
    # せず、--no-cloud-init-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_cloud_init_config", False):
        try:
            cloud_init_config = \
                guardian.cloud_init_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("cloud-init 設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/cloud の置き場の形を"
                      "確認するか、"
                      "--no-cloud-init-config で外す\n")
            return 1
        baseline["known_cloud_init_config"] = \
            cloud_init_config
        summary["cloud_init_config"] = len(cloud_init_config)
    # コンテナ実行基盤設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-container-runtime-config では
    # 登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_container_runtime_config", False):
        try:
            container_runtime_config = \
                guardian.container_runtime_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("コンテナ実行基盤設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/docker・etc/containerd・"
                      "etc/containers の置き場の形を"
                      "確認するか、"
                      "--no-container-runtime-config で"
                      "外す\n")
            return 1
        baseline["known_container_runtime_config"] = \
            container_runtime_config
        summary["container_runtime_config"] = \
            len(container_runtime_config)
    # メール転送・配送設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-mail-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_mail_config", False):
        try:
            mail_config = guardian.mail_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("メール転送・配送設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/aliases・etc/postfix・"
                      "etc/dovecot の置き場の形を"
                      "確認するか、"
                      "--no-mail-config で外す\n")
            return 1
        baseline["known_mail_config"] = mail_config
        summary["mail_config"] = len(mail_config)
    # Webサーバー設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-web-server-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_web_server_config", False):
        try:
            web_server_config = \
                guardian.web_server_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("Webサーバー設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/nginx・etc/apache2・etc/httpd・"
                      "etc/caddy・etc/lighttpd の置き場の"
                      "形を確認するか、"
                      "--no-web-server-config で外す\n")
            return 1
        baseline["known_web_server_config"] = \
            web_server_config
        summary["web_server_config"] = \
            len(web_server_config)
    # DBサーバー設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-database-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_database_config", False):
        try:
            database_config = \
                guardian.database_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("DBサーバー設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/redis・etc/postgresql・"
                      "etc/mysql・etc/mongod.conf・"
                      "etc/elasticsearch の置き場の"
                      "形を確認するか、"
                      "--no-database-config で外す\n")
            return 1
        baseline["known_database_config"] = \
            database_config
        summary["database_config"] = \
            len(database_config)
    # ディレクトリ認証設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-directory-service-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_directory_service_config", False):
        try:
            directory_service_config = \
                guardian.directory_service_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("ディレクトリ認証設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/sssd・etc/krb5.conf・"
                      "etc/ldap.conf・etc/nslcd.conf の置き場の"
                      "形を確認するか、"
                      "--no-directory-service-config で外す\n")
            return 1
        baseline["known_directory_service_config"] = \
            directory_service_config
        summary["directory_service_config"] = \
            len(directory_service_config)
    # ディスプレイマネージャー設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-display-manager-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_display_manager_config", False):
        try:
            display_manager_config = \
                guardian.display_manager_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("ディスプレイマネージャー設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/gdm3・etc/sddm.conf・"
                      "etc/lightdm・etc/greetd の置き場の"
                      "形を確認するか、"
                      "--no-display-manager-config で外す\n")
            return 1
        baseline["known_display_manager_config"] = \
            display_manager_config
        summary["display_manager_config"] = \
            len(display_manager_config)
    # ファイル共有設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-file-sharing-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_file_sharing_config", False):
        try:
            file_sharing_config = \
                guardian.file_sharing_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("ファイル共有設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/exports・etc/samba・"
                      "etc/vsftpd.conf・etc/proftpd の置き場の"
                      "形を確認するか、"
                      "--no-file-sharing-config で外す\n")
            return 1
        baseline["known_file_sharing_config"] = \
            file_sharing_config
        summary["file_sharing_config"] = \
            len(file_sharing_config)
    # プロキシ設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-proxy-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_proxy_config", False):
        try:
            proxy_config = \
                guardian.proxy_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("プロキシ設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/squid・etc/haproxy・"
                      "etc/privoxy・etc/tinyproxy の置き場の"
                      "形を確認するか、"
                      "--no-proxy-config で外す\n")
            return 1
        baseline["known_proxy_config"] = \
            proxy_config
        summary["proxy_config"] = \
            len(proxy_config)
    # DNSサーバー設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-dns-server-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_dns_server_config", False):
        try:
            dns_server_config = \
                guardian.dns_server_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("DNSサーバー設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/bind・etc/unbound・"
                      "etc/dnsmasq・etc/powerdns の置き場の"
                      "形を確認するか、"
                      "--no-dns-server-config で外す\n")
            return 1
        baseline["known_dns_server_config"] = \
            dns_server_config
        summary["dns_server_config"] = \
            len(dns_server_config)
    # DHCPサーバー設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-dhcp-server-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_dhcp_server_config", False):
        try:
            dhcp_server_config = \
                guardian.dhcp_server_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("DHCPサーバー設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/dhcp・etc/kea の置き場の"
                      "形を確認するか、"
                      "--no-dhcp-server-config で外す\n")
            return 1
        baseline["known_dhcp_server_config"] = \
            dhcp_server_config
        summary["dhcp_server_config"] = \
            len(dhcp_server_config)
    # 時刻同期設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-time-sync-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_time_sync_config", False):
        try:
            time_sync_config = \
                guardian.time_sync_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("時刻同期設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/chrony・etc/ntp.conf・etc/systemd/timesyncd.conf の置き場の"
                      "形を確認するか、"
                      "--no-time-sync-config で外す\n")
            return 1
        baseline["known_time_sync_config"] = \
            time_sync_config
        summary["time_sync_config"] = \
            len(time_sync_config)
    # バックアップ設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-backup-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_backup_config", False):
        try:
            backup_config = \
                guardian.backup_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("バックアップ設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/borgmatic・etc/rclone.conf・etc/rsnapshot.conf の置き場の"
                      "形を確認するか、"
                      "--no-backup-config で外す\n")
            return 1
        baseline["known_backup_config"] = \
            backup_config
        summary["backup_config"] = \
            len(backup_config)
    # 監視設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-monitoring-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_monitoring_config", False):
        try:
            monitoring_config = \
                guardian.monitoring_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("監視設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/snmp・etc/zabbix・etc/telegraf の置き場の"
                      "形を確認するか、"
                      "--no-monitoring-config で外す\n")
            return 1
        baseline["known_monitoring_config"] = \
            monitoring_config
        summary["monitoring_config"] = \
            len(monitoring_config)
    # メッセージ基盤設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-message-broker-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_message_broker_config", False):
        try:
            message_broker_config = \
                guardian.message_broker_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("メッセージ基盤設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/mosquitto・etc/rabbitmq・etc/kafka の置き場の"
                      "形を確認するか、"
                      "--no-message-broker-config で外す\n")
            return 1
        baseline["known_message_broker_config"] = \
            message_broker_config
        summary["message_broker_config"] = \
            len(message_broker_config)
    # CIランナー設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-ci-runner-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_ci_runner_config", False):
        try:
            ci_runner_config = \
                guardian.ci_runner_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("CIランナー設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/gitlab-runner・etc/buildkite-agent・etc/circleci-runner の置き場の"
                      "形を確認するか、"
                      "--no-ci-runner-config で外す\n")
            return 1
        baseline["known_ci_runner_config"] = \
            ci_runner_config
        summary["ci_runner_config"] = \
            len(ci_runner_config)
    # 強制アクセス制御設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体
    # では登録せず、--no-mac-policy-config では登録自体を
    # しない
    if os.name != "nt" and not getattr(
            args, "no_mac_policy_config", False):
        try:
            mac_policy_config = \
                guardian.mac_policy_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("強制アクセス制御設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/apparmor.d・etc/selinux の置き場の"
                      "形を確認するか、"
                      "--no-mac-policy-config で外す\n")
            return 1
        baseline["known_mac_policy_config"] = \
            mac_policy_config
        summary["mac_policy_config"] = \
            len(mac_policy_config)
    # パッケージ署名鍵も入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では登録せず、
    # --no-package-signing-keys では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_package_signing_keys", False):
        try:
            package_signing_keys = \
                guardian.package_signing_key_hashes()
        except (OSError, ValueError) as exc:
            err.write("パッケージ署名鍵が読めない "
                      f"({type(exc).__name__})。"
                      "etc/apt/trusted.gpg.d・"
                      "etc/apt/keyrings・etc/pki/rpm-gpg の"
                      "置き場の形を確認するか、"
                      "--no-package-signing-keys で外す\n")
            return 1
        baseline["known_package_signing_keys"] = \
            package_signing_keys
        summary["package_signing_keys"] = \
            len(package_signing_keys)
    # アカウント作成時の既定値も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体では
    # 登録せず、--no-account-defaults では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_account_defaults", False):
        try:
            account_defaults = \
                guardian.account_defaults_hashes()
        except (OSError, ValueError) as exc:
            err.write("アカウント作成時の既定値が読めない "
                      f"({type(exc).__name__})。"
                      "etc/login.defs・etc/skel の"
                      "置き場の形を確認するか、"
                      "--no-account-defaults で外す\n")
            return 1
        baseline["known_account_defaults"] = \
            account_defaults
        summary["account_defaults"] = \
            len(account_defaults)
    # 起動時マウント設定も入口として登録する (0件でも
    # 登録済みとして残す)。Linux 向けのため Windows 単体では
    # 登録せず、--no-mount-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_mount_config", False):
        try:
            mount_config = \
                guardian.mount_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("起動時マウント設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/fstab・etc/crypttab の"
                      "置き場の形を確認するか、"
                      "--no-mount-config で外す\n")
            return 1
        baseline["known_mount_config"] = \
            mount_config
        summary["mount_config"] = \
            len(mount_config)
    # OpenSSL設定も入口として登録する (0件でも登録済み
    # として残す)。Linux 向けのため Windows 単体では
    # 登録せず、--no-openssl-config では登録自体をしない
    if os.name != "nt" and not getattr(
            args, "no_openssl_config", False):
        try:
            openssl_config = \
                guardian.openssl_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("OpenSSL設定が読めない "
                      f"({type(exc).__name__})。"
                      "etc/ssl/openssl.cnf 等の"
                      "置き場の形を確認するか、"
                      "--no-openssl-config で外す\n")
            return 1
        baseline["known_openssl_config"] = \
            openssl_config
        summary["openssl_config"] = \
            len(openssl_config)
    # GnuPG設定も入口として登録する (0件でも登録済み
    # として残す)。Windows 単体でも同じ置き場のため
    # 登録し、--no-gnupg-config では登録自体をしない
    if not getattr(args, "no_gnupg_config", False):
        try:
            gnupg_config = \
                guardian.gnupg_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("GnuPG設定が読めない "
                      f"({type(exc).__name__})。"
                      "~/.gnupg・etc/gnupg の"
                      "置き場の形を確認するか、"
                      "--no-gnupg-config で外す\n")
            return 1
        baseline["known_gnupg_config"] = \
            gnupg_config
        summary["gnupg_config"] = \
            len(gnupg_config)
    # SSHホスト信頼も入口として登録する (0件でも登録済み
    # として残す)。Windows 単体でも同じ置き場のため
    # 登録し、--no-ssh-host-trust では登録自体をしない
    if not getattr(args, "no_ssh_host_trust", False):
        try:
            ssh_host_trust = \
                guardian.ssh_host_trust_hashes()
        except (OSError, ValueError) as exc:
            err.write("SSHホスト信頼が読めない "
                      f"({type(exc).__name__})。"
                      "~/.ssh/known_hosts・"
                      "etc/ssh/ssh_known_hosts の"
                      "置き場の形を確認するか、"
                      "--no-ssh-host-trust で外す\n")
            return 1
        baseline["known_ssh_host_trust"] = \
            ssh_host_trust
        summary["ssh_host_trust"] = \
            len(ssh_host_trust)
    # HTTPクライアント設定も入口として登録する (0件でも登録
    # 済みとして残す)。Windows 単体でも同じ置き場のため
    # 登録し、--no-http-client-config では登録自体をしない
    if not getattr(args, "no_http_client_config", False):
        try:
            http_client_config = \
                guardian.http_client_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("HTTPクライアント設定が読めない "
                      f"({type(exc).__name__})。"
                      "~/.curlrc・~/.wgetrc・etc/wgetrc の"
                      "置き場の形を確認するか、"
                      "--no-http-client-config で外す\n")
            return 1
        baseline["known_http_client_config"] = \
            http_client_config
        summary["http_client_config"] = \
            len(http_client_config)
    # ブラウザ拡張機能も入口として登録する (0件でも登録
    # 済みとして残す)。Windows 単体でも同じ置き場のため
    # 登録し、--no-browser-extensions では登録自体をしない
    if not getattr(args, "no_browser_extensions", False):
        try:
            browser_extensions = \
                guardian.browser_extensions_hashes()
        except (OSError, ValueError) as exc:
            err.write("ブラウザ拡張機能が読めない "
                      f"({type(exc).__name__})。"
                      "ブラウザのプロファイル配下の拡張機能の"
                      "置き場の形を確認するか、"
                      "--no-browser-extensions で外す\n")
            return 1
        baseline["known_browser_extensions"] = \
            browser_extensions
        summary["browser_extensions"] = \
            len(browser_extensions)
    # IDE拡張機能も入口として登録する (0件でも登録
    # 済みとして残す)。Windows 単体でも同じ置き場のため
    # 登録し、--no-ide-extensions では登録自体をしない
    if not getattr(args, "no_ide_extensions", False):
        try:
            ide_extensions = \
                guardian.ide_extensions_hashes()
        except (OSError, ValueError) as exc:
            err.write("IDE拡張機能が読めない "
                      f"({type(exc).__name__})。"
                      "IDEの拡張機能の置き場の形を"
                      "確認するか、"
                      "--no-ide-extensions で外す\n")
            return 1
        baseline["known_ide_extensions"] = \
            ide_extensions
        summary["ide_extensions"] = \
            len(ide_extensions)
    # MCPサーバー設定も入口として登録する (0件でも登録
    # 済みとして残す)。Windows 単体でも同じ置き場のため
    # 登録し、--no-mcp-servers では登録自体をしない
    if not getattr(args, "no_mcp_servers", False):
        try:
            mcp_servers = \
                guardian.mcp_servers_hashes()
        except (OSError, ValueError) as exc:
            err.write("MCPサーバー設定が読めない "
                      f"({type(exc).__name__})。"
                      "AIツールの設定ファイルの形を"
                      "確認するか、"
                      "--no-mcp-servers で外す\n")
            return 1
        baseline["known_mcp_servers"] = \
            mcp_servers
        summary["mcp_servers"] = \
            len(mcp_servers)
    # AIエージェントhooks設定も入口として登録する (0件でも
    # 登録済みとして残す)。Windows 単体でも同じ置き場のため
    # 登録し、--no-agent-hooks では登録自体をしない
    if not getattr(args, "no_agent_hooks", False):
        try:
            agent_hooks = \
                guardian.agent_hooks_hashes()
        except (OSError, ValueError) as exc:
            err.write("AIエージェントhooks設定が読めない "
                      f"({type(exc).__name__})。"
                      "AIツールの設定ファイルの形を"
                      "確認するか、"
                      "--no-agent-hooks で外す\n")
            return 1
        baseline["known_agent_hooks"] = \
            agent_hooks
        summary["agent_hooks"] = \
            len(agent_hooks)
    # AIエージェント権限設定も入口として登録する (0件でも
    # 登録済みとして残す)。Windows 単体でも同じ置き場のため
    # 登録し、--no-agent-permissions では登録自体をしない
    if not getattr(args, "no_agent_permissions", False):
        try:
            agent_permissions = \
                guardian.agent_permissions_hashes()
        except (OSError, ValueError) as exc:
            err.write("AIエージェント権限設定が読めない "
                      f"({type(exc).__name__})。"
                      "AIツールの設定ファイルの形を"
                      "確認するか、"
                      "--no-agent-permissions で外す\n")
            return 1
        baseline["known_agent_permissions"] = \
            agent_permissions
        summary["agent_permissions"] = \
            len(agent_permissions)
    # AIエージェント指示・スキルも入口として登録する
    # (0件でも登録済みとして残す)。Windows 単体でも
    # 同じ置き場のため登録し、--no-agent-instructions
    # では登録自体をしない
    if not getattr(args, "no_agent_instructions", False):
        try:
            agent_instructions = \
                guardian.agent_instructions_hashes()
        except (OSError, ValueError) as exc:
            err.write("AIエージェント指示・スキルが"
                      "読めない "
                      f"({type(exc).__name__})。"
                      "AIツールの指示・スキル置き場を"
                      "確認するか、"
                      "--no-agent-instructions で外す\n")
            return 1
        baseline["known_agent_instructions"] = \
            agent_instructions
        summary["agent_instructions"] = \
            len(agent_instructions)
    # 開発ツール自動実行設定も入口として登録する
    # (0件でも登録済みとして残す)。Windows 単体でも
    # 同じ置き場のため登録し、--no-dev-autoexec
    # では登録自体をしない
    if not getattr(args, "no_dev_autoexec", False):
        try:
            dev_autoexec = \
                guardian.dev_autoexec_hashes()
        except (OSError, ValueError) as exc:
            err.write("開発ツール自動実行設定が読めない "
                      f"({type(exc).__name__})。"
                      "direnv・mise・ユーザータスク・git "
                      "テンプレート hooks の置き場を"
                      "確認するか、"
                      "--no-dev-autoexec で外す\n")
            return 1
        baseline["known_dev_autoexec"] = \
            dev_autoexec
        summary["dev_autoexec"] = \
            len(dev_autoexec)
    # kubeconfig 接続先も入口として登録する
    # (0件でも登録済みとして残す)。Windows 単体でも
    # 同じ置き場のため登録し、--no-kubeconfig-trust
    # では登録自体をしない
    if not getattr(args, "no_kubeconfig_trust", False):
        try:
            kubeconfig_trust = \
                guardian.kubeconfig_trust_hashes()
        except (OSError, ValueError) as exc:
            err.write("kubeconfig の接続先が読めない "
                      f"({type(exc).__name__})。"
                      "~/.kube/config の置き場を"
                      "確認するか、"
                      "--no-kubeconfig-trust で外す\n")
            return 1
        baseline["known_kubeconfig_trust"] = \
            kubeconfig_trust
        summary["kubeconfig_trust"] = \
            len(kubeconfig_trust)
    # Helm リポジトリも入口として登録する
    # (0件でも登録済みとして残す)。Windows 単体でも
    # 同じ置き場のため登録し、--no-helm-repos
    # では登録自体をしない
    if not getattr(args, "no_helm_repos", False):
        try:
            helm_repos = \
                guardian.helm_repos_hashes()
        except (OSError, ValueError) as exc:
            err.write("Helm リポジトリが読めない "
                      f"({type(exc).__name__})。"
                      "repositories.yaml の置き場を"
                      "確認するか、"
                      "--no-helm-repos で外す\n")
            return 1
        baseline["known_helm_repos"] = \
            helm_repos
        summary["helm_repos"] = \
            len(helm_repos)
    # Terraform CLI 設定も入口として登録する
    # (0件でも登録済みとして残す)。Windows 単体でも
    # 同じ置き場のため登録し、--no-terraform-config
    # では登録自体をしない
    if not getattr(args, "no_terraform_config", False):
        try:
            terraform_config = \
                guardian.terraform_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("Terraform CLI 設定が読めない "
                      f"({type(exc).__name__})。"
                      "~/.terraformrc の置き場を"
                      "確認するか、"
                      "--no-terraform-config で外す\n")
            return 1
        baseline["known_terraform_config"] = \
            terraform_config
        summary["terraform_config"] = \
            len(terraform_config)
    # Ansible 設定も入口として登録する
    # (0件でも登録済みとして残す)。--no-ansible-config
    # では登録自体をしない
    if not getattr(args, "no_ansible_config", False):
        try:
            ansible_config = \
                guardian.ansible_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("Ansible 設定が読めない "
                      f"({type(exc).__name__})。"
                      "~/.ansible.cfg の置き場を"
                      "確認するか、"
                      "--no-ansible-config で外す\n")
            return 1
        baseline["known_ansible_config"] = \
            ansible_config
        summary["ansible_config"] = \
            len(ansible_config)
    # Vagrant 設定も入口として登録する
    # (0件でも登録済みとして残す)。--no-vagrant-config
    # では登録自体をしない
    if not getattr(args, "no_vagrant_config", False):
        try:
            vagrant_config = \
                guardian.vagrant_config_hashes()
        except (OSError, ValueError) as exc:
            err.write("Vagrant 設定が読めない "
                      f"({type(exc).__name__})。"
                      "~/.vagrant.d の置き場を"
                      "確認するか、"
                      "--no-vagrant-config で外す\n")
            return 1
        baseline["known_vagrant_config"] = \
            vagrant_config
        summary["vagrant_config"] = \
            len(vagrant_config)
    # Packer プラグインも入口として登録する
    # (0件でも登録済みとして残す)。--no-packer-plugins
    # では登録自体をしない
    if not getattr(args, "no_packer_plugins", False):
        try:
            packer_plugins = \
                guardian.packer_plugins_hashes()
        except (OSError, ValueError) as exc:
            err.write("Packer プラグインが読めない "
                      f"({type(exc).__name__})。"
                      "~/.config/packer/plugins 等の"
                      "置き場を確認するか、"
                      "--no-packer-plugins で外す\n")
            return 1
        baseline["known_packer_plugins"] = \
            packer_plugins
        summary["packer_plugins"] = \
            len(packer_plugins)
    if not baseline["known_sources"] and not baseline[
            "known_fingerprints"]:
        err.write(_init_no_material_guidance(
            args, summary, skipped_keys))
        return 1
    if not config_exists:
        try:
            _write_config_template(config_path)
        except FileExistsError:
            err.write("設定ファイルが既にある。上書きしない\n")
            return 2
        except OSError:
            err.write("設定ファイルを固定できない\n")
            return 1
    try:
        guardian.write_baseline(baseline_path, baseline)
    except FileExistsError:
        err.write("ベースラインが既にある。上書きしない\n")
        return 2
    out.write(
        f"初期化した: 既知接続元 {summary['sources']} 件 / "
        f"既知鍵指紋 {summary['fingerprints']} 件 "
        f"(ログ成功 {summary['log_fingerprints']} 件・"
        f"authorized_keys {summary['authorized_fingerprints']} 件) / "
        f"走査した認証イベント {summary['events']} 件"
        f"(成功 {summary['successes']} 件) / "
        f"登録済み user ユニット {summary.get('user_units', 0)} 件 / "
        f"登録済み crontab 行 {summary.get('crontab', 0)} 件 / "
        f"登録済みシェル起動行 {summary.get('shell_rc', 0)} 件 / "
        f"登録済み autostart 項目 {summary.get('autostart', 0)} 件 / "
        f"登録済み git 実行系キー {summary.get('git_config', 0)} 件 / "
        f"登録済み environment.d 危険変数 "
        f"{summary.get('environment_d', 0)} 件 / "
        f"登録済み SSH 設定実行系指令 "
        f"{summary.get('ssh_config', 0)} 件 / "
        f"登録済み D-Bus サービス実行系行 "
        f"{summary.get('dbus_services', 0)} 件 / "
        f"登録済みデスクトップ項目実行系行 "
        f"{summary.get('desktop_entries', 0)} 件 / "
        f"登録済み Python 起動時実行 "
        f"{summary.get('python_startup', 0)} 件 / "
        f"登録済み Native Messaging ホスト定義 "
        f"{summary.get('native_messaging', 0)} 件 / "
        f"登録済み fish 起動行 "
        f"{summary.get('fish_startup', 0)} 件 / "
        f"登録済み Gradle 初期化行 "
        f"{summary.get('gradle_init', 0)} 件 / "
        f"登録済みエディタ起動行 "
        f"{summary.get('editor_startup', 0)} 件 / "
        f"登録済み tmux/screen 起動行 "
        f"{summary.get('terminal_startup', 0)} 件 / "
        f"登録済み資格情報の実行系設定 "
        f"{summary.get('credential_exec', 0)} 件 / "
        f"登録済みログイン時起動行 "
        f"{summary.get('session_startup', 0)} 件 / "
        f"登録済み systemd user generator "
        f"{summary.get('systemd_generators', 0)} 件 / "
        f"登録済みパッケージ取得先設定 "
        f"{summary.get('package_config', 0)} 件 / "
        f"登録済み PowerShell・Nushell 等の起動行 "
        f"{summary.get('alt_shell_startup', 0)} 件 / "
        f"登録済み Windows 自動起動項目 "
        f"{summary.get('windows_autostart', 0)} 件 / "
        f"登録済み Windows タスク定義 "
        f"{summary.get('windows_tasks', 0)} 件 / "
        f"登録済み Windows サービス登録 "
        f"{summary.get('windows_services', 0)} 件 / "
        f"登録済み Windows レジストリ永続化項目 "
        f"{summary.get('windows_registry_persistence', 0)} "
        f"件 / "
        f"登録済み Windows WMI イベント購読 "
        f"{summary.get('windows_wmi_persistence', 0)} 件 / "
        f"登録済み ld.so.preload・検索パス "
        f"{summary.get('ld_preload', 0)} 件 / "
        f"登録済みシステム cron 項目 "
        f"{summary.get('system_cron', 0)} 件 / "
        f"登録済みシステム systemd ユニット "
        f"{summary.get('system_units', 0)} 件 / "
        f"登録済み PAM 設定項目 "
        f"{summary.get('pam_config', 0)} 件 / "
        f"登録済み sudoers 設定項目 "
        f"{summary.get('sudoers_config', 0)} 件 / "
        f"登録済み特権アカウント項目 "
        f"{summary.get('privileged_accounts', 0)} 件 / "
        f"登録済み udev ルール項目 "
        f"{summary.get('udev_rules', 0)} 件 / "
        f"登録済みカーネルモジュール設定項目 "
        f"{summary.get('kernel_module_config', 0)} 件 / "
        f"登録済み apt 設定項目 "
        f"{summary.get('apt_config', 0)} 件 / "
        f"登録済みシステム共通シェル起動項目 "
        f"{summary.get('system_shell_startup', 0)} 件 / "
        f"登録済みCA信頼アンカー項目 "
        f"{summary.get('ca_trust', 0)} 件 / "
        f"登録済み名前解決設定項目 "
        f"{summary.get('name_resolution', 0)} 件 / "
        f"登録済みシステムパッケージ取得先項目 "
        f"{summary.get('system_package_repos', 0)} 件 / "
        f"登録済みシステム systemd generator "
        f"{summary.get('system_generators', 0)} 件 / "
        f"登録済み polkit ルール "
        f"{summary.get('polkit_rules', 0)} 件 / "
        f"登録済みネットワークフック "
        f"{summary.get('network_hooks', 0)} 件 / "
        f"登録済み logrotate 設定 "
        f"{summary.get('logrotate_config', 0)} 件 / "
        f"登録済み sysctl 設定 "
        f"{summary.get('sysctl_config', 0)} 件 / "
        f"登録済み SysV init "
        f"{summary.get('sysv_init', 0)} 件 / "
        f"登録済み tmpfiles/sysusers 設定 "
        f"{summary.get('tmpfiles_sysusers', 0)} 件 / "
        f"登録済み起動イメージ生成フック "
        f"{summary.get('boot_hooks', 0)} 件 / "
        f"登録済みブートローダー設定 "
        f"{summary.get('boot_loader', 0)} 件 / "
        f"登録済み MOTD スクリプト "
        f"{summary.get('motd_scripts', 0)} 件 / "
        f"登録済み binfmt 設定 "
        f"{summary.get('binfmt_config', 0)} 件 / "
        f"登録済み at/incron "
        f"{summary.get('scheduled_jobs', 0)} 件 / "
        f"登録済み launchd "
        f"{summary.get('launchd_jobs', 0)} 件 / "
        f"登録済み監査設定 "
        f"{summary.get('audit_config', 0)} 件 / "
        f"登録済みログデーモン設定 "
        f"{summary.get('syslog_config', 0)} 件 / "
        f"登録済みファイアウォール設定 "
        f"{summary.get('firewall_config', 0)} 件 / "
        f"登録済み VPN 設定 "
        f"{summary.get('vpn_config', 0)} 件 / "
        f"登録済み fail2ban 設定 "
        f"{summary.get('fail2ban_config', 0)} 件 / "
        f"登録済み cloud-init 設定 "
        f"{summary.get('cloud_init_config', 0)} 件 / "
        f"登録済みコンテナ実行基盤設定 "
        f"{summary.get('container_runtime_config', 0)} 件 / "
        f"登録済みメール転送設定 "
        f"{summary.get('mail_config', 0)} 件 / "
        f"登録済みWebサーバー設定 "
        f"{summary.get('web_server_config', 0)} 件 / "
        f"登録済みDBサーバー設定 "
        f"{summary.get('database_config', 0)} 件 / "
        f"登録済みディレクトリ認証設定 "
        f"{summary.get('directory_service_config', 0)} 件 / "
        f"登録済みディスプレイマネージャー設定 "
        f"{summary.get('display_manager_config', 0)} 件 / "
        f"登録済みファイル共有設定 "
        f"{summary.get('file_sharing_config', 0)} 件 / "
        f"登録済みプロキシ設定 "
        f"{summary.get('proxy_config', 0)} 件 / "
        f"登録済みDNSサーバー設定 "
        f"{summary.get('dns_server_config', 0)} 件 / "
        f"登録済みDHCPサーバー設定 "
        f"{summary.get('dhcp_server_config', 0)} 件 / "
        f"登録済み時刻同期設定 "
        f"{summary.get('time_sync_config', 0)} 件 / "
        f"登録済みバックアップ設定 "
        f"{summary.get('backup_config', 0)} 件 / "
        f"登録済み監視設定 "
        f"{summary.get('monitoring_config', 0)} 件 / "
        f"登録済みメッセージ基盤設定 "
        f"{summary.get('message_broker_config', 0)} 件 / "
        f"登録済みCIランナー設定 "
        f"{summary.get('ci_runner_config', 0)} 件 / "
        f"登録済み強制アクセス制御設定 "
        f"{summary.get('mac_policy_config', 0)} 件 / "
        f"登録済みパッケージ署名鍵 "
        f"{summary.get('package_signing_keys', 0)} 件 / "
        f"登録済みアカウント既定値 "
        f"{summary.get('account_defaults', 0)} 件 / "
        f"登録済みマウント設定 "
        f"{summary.get('mount_config', 0)} 件 / "
        f"登録済みOpenSSL設定 "
        f"{summary.get('openssl_config', 0)} 件 / "
        f"登録済みGnuPG設定 "
        f"{summary.get('gnupg_config', 0)} 件 / "
        f"登録済みSSHホスト信頼 "
        f"{summary.get('ssh_host_trust', 0)} 件 / "
        f"登録済みHTTPクライアント設定 "
        f"{summary.get('http_client_config', 0)} 件 / "
        f"登録済みブラウザ拡張機能 "
        f"{summary.get('browser_extensions', 0)} 件 / "
        f"登録済みIDE拡張機能 "
        f"{summary.get('ide_extensions', 0)} 件 / "
        f"登録済みMCPサーバー "
        f"{summary.get('mcp_servers', 0)} 件 / "
        f"登録済みAIエージェントhooks "
        f"{summary.get('agent_hooks', 0)} 件 / "
        f"登録済みAIエージェント権限 "
        f"{summary.get('agent_permissions', 0)} 件 / "
        f"登録済みAIエージェント指示 "
        f"{summary.get('agent_instructions', 0)} 件 / "
        f"登録済み開発ツール自動実行 "
        f"{summary.get('dev_autoexec', 0)} 件 / "
        f"登録済みkubeconfig接続先 "
        f"{summary.get('kubeconfig_trust', 0)} 件 / "
        f"登録済みHelmリポジトリ "
        f"{summary.get('helm_repos', 0)} 件 / "
        f"登録済みTerraform CLI設定 "
        f"{summary.get('terraform_config', 0)} 件 / "
        f"登録済みAnsible設定 "
        f"{summary.get('ansible_config', 0)} 件 / "
        f"登録済みVagrant設定 "
        f"{summary.get('vagrant_config', 0)} 件 / "
        f"登録済みPackerプラグイン "
        f"{summary.get('packer_plugins', 0)} 件\n")
    if summary["excluded_sources"]:
        out.write(
            f"無効ユーザー試行・失敗急増のある接続元 "
            f"{summary['excluded_sources']} 件"
            f"(成功 {summary['excluded_successes']} 件) は"
            "既知に入れていない\n")
    if skipped_keys:
        out.write(f"形の崩れた公開鍵行 {skipped_keys} 件は飛ばした\n")
    out.write("過去の成功ログインを既知にした。心当たりのない"
              "ログインが混ざる期間なら、このベースラインは"
              "使わず作り直す\n")
    out.write(_init_success_next_steps(args))
    return 0


def _delivery_diagnosis(args, channel="all") -> dict:
    """送信先設定の自己診断。送信・設定変更・台帳記録はしない。

    設定ファイルが形違いでも診断自体は続け、不足として出す
    (通常の読込で先に止めると、直す場所が分からないため)。
    値・長さ・指紋は出さない。notify-check と doctor で共用する。
    """
    path = _config_path(args)
    present = os.path.exists(path)
    values, error, loadable = {}, None, True
    permissions, too_open = None, False
    if present and ledger.posix_permissions_meaningful():
        try:
            mode = os.stat(path).st_mode & 0o777
            permissions = f"0o{mode:03o}"
            too_open = bool(mode & 0o077)
        except OSError:
            permissions = None
        try:
            raw = _read_config_raw(path)
        except OSError:
            raw, values, error = None, None, "config_unreadable"
        if raw is not None and len(raw) > CONFIG_MAX_BYTES:
            values, error = None, "config_too_large"
        elif raw is not None:
            try:
                data = json.loads(
                    raw.decode("utf-8"),
                    object_pairs_hook=_no_duplicate_keys)
            except ConfigError:
                values, error = None, "config_duplicate_key"
            except (UnicodeDecodeError, json.JSONDecodeError,
                    RecursionError):
                values, error = None, "config_invalid_json"
            else:
                if not isinstance(data, dict):
                    values, error = None, "config_not_object"
                else:
                    values = data
                    if set(data) - set(CONFIG_KEYS):
                        error = "config_unknown_key"
        # 送信先以外の項目の形違いでも notify-send は設定読込で
        # 止まるため、読めるかどうかは通常の読込でも確かめる
        try:
            load_config(path)
        except ConfigError:
            loadable = False
            error = error or "config_load_error"
    elif args.config:
        # 明示した設定が無い場合、notify-send は読込で止まる
        loadable, error = False, "config_missing"
    return orina_notify.diagnose_delivery(
        values, os.environ, channel=channel,
        config_present=present, config_loadable=loadable,
        config_error=error, config_too_open=too_open,
        config_permissions=permissions, config_path=path)


def _notify_check_pending(args, payload) -> dict:
    """未反応件数を読み取りだけで数える。確認できなければ不明。

    置き場の決め方は doctor と同じで、読めない設定の中の
    ledger は信じない。壊れた台帳では0件とは言わず、件数を
    None にして理由だけ残す (生の行・値は出さない)。
    """
    config_info = payload["config"]
    config = None
    if config_info["loadable"]:
        try:
            config = _load_config(args)
        except ConfigError:
            config = None
    if config is not None:
        ledger_path = _paths(args, config)[0]
    elif not config_info["present"] and not args.config:
        ledger_path = args.ledger or os.path.join(
            _home(), "ledger.jsonl")
    else:
        ledger_path = args.ledger or None
    if ledger_path is None:
        return {"count": None, "boundary": None, "deny": None,
                "unknown": None,
                "known": False, "reason": "ledger_path_unknown"}
    snap = ledger.snapshot(ledger_path)
    if not snap["ok"]:
        return {"count": None, "boundary": None, "deny": None,
                "unknown": None,
                "known": False,
                "reason": snap["reason"] or "ledger_broken"}
    items = orina_notify.pending_findings(snap["rows"])
    return {
        "count": len(items),
        "boundary": sum(1 for i in items
                        if i["verdict"] == policy.BOUNDARY),
        "deny": sum(1 for i in items
                    if i["verdict"] == policy.DENY),
        "unknown": sum(
            1 for i in items
            if i["verdict"] == orina_notify.UNKNOWN_VERDICT),
        "known": True, "reason": None,
    }


def _notify_check_maintenance(args):
    """保守記録を読み取りだけで要対応分類へまとめる。

    notify-draft と同じく読めない記録は確認不能 ({}) として
    要対応に数え、パスや中身は出さない。渡されなければ
    その分類は未測定 (None) のまま。
    """
    restore_record = None
    if getattr(args, "restore_record", ""):
        try:
            restore_record = orina_restore_record.load(
                args.restore_record)
        except orina_restore_record.RecordError:
            restore_record = {}
    revocation_inventory = None
    if getattr(args, "revocation_inventory", ""):
        try:
            revocation_inventory = orina_revocation.load(
                args.revocation_inventory)
        except orina_revocation.InventoryError:
            revocation_inventory = {}
    return orina_notify.maintenance_summary(
        restore_record, revocation_inventory,
        as_of=orina_restore_record._today_date())


def _notify_check(args, out, err) -> int:
    payload = _delivery_diagnosis(args, channel=args.channel)
    # ready のときだけ初回送信の手順を順番つきで添える。
    # 明示した置き場と言語を引き継ぎ、別の設定・台帳や
    # 別の言語の下書きへ承認を流用させない。送信はしない
    prefix = ["orina"]
    for flag in ("config", "ledger"):
        value = getattr(args, flag, "")
        if value:
            prefix += [f"--{flag}", value]
    draft_args = []
    for flag in ("restore_record", "revocation_inventory"):
        value = getattr(args, flag, "")
        if value:
            draft_args += ["--" + flag.replace("_", "-"), value]
    payload["maintenance"] = _notify_check_maintenance(args)
    # 台帳 verify が失敗する導入先では、設定がそろっていても
    # 送信可能とは出さない。経路ごとの設定のそろいだけを残し、
    # 初回送信手順・設定提示・下書き確認へは進ませず、次は
    # verify だけにする (doctor と同じ優先順位)
    payload["pending"] = _notify_check_pending(args, payload)
    ledger_broken = not payload["pending"]["known"]
    payload["ledger"] = {
        "ok": not ledger_broken,
        "verify_command": shlex.join(prefix + ["verify"]),
    }
    if ledger_broken:
        payload["ready"] = False
        if "ledger_broken" not in payload["blockers"]:
            payload["blockers"].append("ledger_broken")
        payload["next_actions"] = ["inspect_ledger"]
        payload["first_send_procedure"] = None
        payload["first_channel_setup_presentation"] = None
        payload["maintenance_only_review"] = None
        payload["waiting_for_boundary"] = None
        payload["pending_review"] = None
        if args.json:
            out.write(json.dumps(payload, ensure_ascii=False,
                                 indent=2) + "\n")
        else:
            out.write(orina_notify.render_delivery_diagnosis(
                payload, lang=args.lang))
        return 1
    payload["first_send_procedure"] = \
        orina_notify.first_send_procedure(
            payload, command_prefix=prefix, lang=args.lang,
            draft_args=draft_args)
    # ready 経路が無ければ、設定する1経路だけの提示を添える
    # (もう一方は含めず、設定の承認と初回送信の承認は分ける。
    # 値の入力は本人のみで、ここでは設定も送信もしない)
    payload["first_channel_setup_presentation"] = \
        orina_notify.first_channel_setup_presentation(
            payload, command_prefix=prefix, lang=args.lang)
    # ready でも未反応0件なら送る下書きは無い。合成・テスト
    # 送信はせず、実 boundary が check で記録されるまで待つ形と
    # check への案内を出す。件数を確認できないときは0件と
    # 言わない。check は state / baseline も効くので引き継ぐ
    check_prefix = ["orina"]
    for flag in ("config", "ledger", "state", "baseline"):
        value = getattr(args, flag, "")
        if value:
            check_prefix += [f"--{flag}", value]
    # ready・未反応0件でも保守要対応だけの下書きがあれば、
    # 「送る下書きは無い」とは言わず、初回送信へ含めるか
    # 待つかを本人の選択として分けて出す (自動では含めない)
    payload["maintenance_only_review"] = \
        orina_notify.maintenance_only_review(
            payload, payload["pending"]["count"],
            payload["maintenance"], command_prefix=check_prefix,
            check_prefix=check_prefix, lang=args.lang,
            draft_args=draft_args)
    payload["waiting_for_boundary"] = None
    if not payload["maintenance_only_review"]:
        payload["waiting_for_boundary"] = \
            orina_notify.waiting_for_boundary(
                payload, payload["pending"]["count"],
                command_prefix=prefix, check_prefix=check_prefix,
                lang=args.lang, draft_args=draft_args)
    if payload["waiting_for_boundary"]:
        payload["next_actions"] = [
            "wait_for_boundary" if action == "run_notify_draft"
            else action for action in payload["next_actions"]]
    # ready かつ未反応ありなら、明示した置き場を全て引き継ぐ
    # notify-draft の1コマンドを出す (素の案内では別の設定・
    # 台帳の下書きを見てしまう)。値・送信先は出さず、実送信は
    # 本人の承認後。未反応0件・件数不明・ready でなければ None
    payload["pending_review"] = orina_notify.pending_review(
        payload, payload["pending"]["count"],
        command_prefix=check_prefix, lang=args.lang,
        draft_args=draft_args)
    if args.json:
        out.write(json.dumps(payload, ensure_ascii=False,
                             indent=2) + "\n")
    else:
        out.write(orina_notify.render_delivery_diagnosis(
            payload, lang=args.lang))
    return 0 if payload["ready"] else 1


# --- orina doctor: 導入状態を読み取りだけで1画面にまとめる ---
# baseline・台帳チェーン・通知設定・未反応を並べ、次の一手は
# 優先順位の先頭1つだけ出す。何も書かず、送信もしない。生の
# IP・指紋・送信先の値は出さず、件数と分類だけにする。
_DOCTOR_NEXT = {
    "ja": {
        "fix_config": "設定ファイルを読める形に直す "
                      "(orina notify-check で不足を見る)",
        "run_init": "orina init でベースラインを作る",
        "fix_baseline": "ベースラインの中身を確認する "
                        "(空・形違いのまま check しない)",
        "inspect_ledger": "台帳チェーンの不一致を確認する "
                          "(直るまで check・送信をしない)",
        "run_check": "orina check で最初の観測を記録する "
                     "(取得先が journal でなければ、init で"
                     "使った --log 等を check へ付ける。"
                     "windows_hosts を設定済みならそのまま)",
        "review_pending": "orina notify-draft で未反応を確認する "
                          "(反応・送信はその後)",
        "setup_notify": "通知の送信先を設定する "
                        "(orina notify-check で不足を見る。"
                        "初回送信は本人の承認後)",
        "chmod_config_600": "設定ファイルの権限を0600にする",
        "continue_checks": "特になし。orina check の定期実行を続ける",
    },
    "en": {
        "fix_config": "make the config file loadable "
                      "(see orina notify-check)",
        "run_init": "create the baseline with orina init",
        "fix_baseline": "check the baseline contents "
                        "(do not run check while it is empty "
                        "or malformed)",
        "inspect_ledger": "inspect the ledger chain mismatch "
                          "(do not run check or send until fixed)",
        "run_check": "record the first observations with orina "
                     "check (if the source is not the journal, "
                     "add the --log etc. used for init to check; "
                     "as-is if windows_hosts is configured)",
        "review_pending": "review unreacted findings with "
                          "orina notify-draft "
                          "(reacting and sending come after)",
        "setup_notify": "set a notification destination "
                        "(see orina notify-check; the first send "
                        "waits for the owner's approval)",
        "chmod_config_600": "set config file permissions to 0600",
        "continue_checks": "nothing to fix; keep running "
                           "orina check regularly",
    },
}


def _notify_retry_guidance(args, exc, draft_sha256) -> str:
    """再試行してよい分類だけに、同じ承認での再送手順を添える。

    認証・送信先不明など直すまで再試行しない分類には手順も
    コマンドも出さない。再送は同じ経路・同じ draft-sha256 の
    まま1回だけで、下書きが変わっていれば一致せず止まる
    (古い承認を新しい本文へ流用させない)。明示した置き場と
    下書きに効く指定は引き継ぎ、別の台帳・別の本文へ打たせない。
    """
    if not exc.retryable:
        return ""
    argv = ["orina"]
    for flag in ("config", "ledger"):
        value = getattr(args, flag, "")
        if value:
            argv += [f"--{flag}", value]
    argv += ["notify-send", "--channel", args.channel,
             "--limit", str(args.limit)]
    if args.restore_record:
        argv += ["--restore-record", args.restore_record]
    if args.revocation_inventory:
        argv += ["--revocation-inventory",
                 args.revocation_inventory]
    if args.lang != "ja":
        argv += ["--lang", args.lang]
    if args.force_renotify:
        argv.append("--force-renotify")
    argv += ["--confirm-send", "--draft-sha256", draft_sha256]
    command = shlex.join(argv)
    wait = ""
    if exc.kind == "rate_limited" \
            and isinstance(exc.retry_after_seconds, (int, float)) \
            and not isinstance(exc.retry_after_seconds, bool):
        wait = exc.retry_after_seconds
    if args.lang == "en":
        wait_text = (f" Wait at least {wait:g} seconds first."
                     if wait != "" else "")
        return (f"Retry procedure (retryable category only): "
                f"{exc.next_step_en}.{wait_text} Resend once to "
                f"the same channel with the same draft-sha256: "
                f"{command}\n"
                "If the draft has changed and the digest no "
                "longer matches, nothing is sent: review it "
                "again with orina notify-draft and approve the "
                "new draft instead of reusing the old "
                "draft-sha256\n")
    wait_text = f"待ち時間は{wait:g}秒以上空ける。" \
        if wait != "" else ""
    return (f"再送手順 (再試行してよい分類だけ): {exc.next_step}。"
            f"{wait_text}同じ経路へ、同じ draft-sha256 のまま"
            f"1回だけ再送する: {command}\n"
            "下書きが変わっていて一致しなければ送らない。"
            "orina notify-draft で確認し直して新しい承認を取り、"
            "古い draft-sha256 を新しい本文へ流用しない\n")


def _notify_success_renotify_note(lang, payload, sent_at=None):
    """送信成功直後に、反応が無い場合の次回再通知と残り回数を出す。

    今回の送信を数えた後の回数で示す。未反応が無い保守要対応
    だけの送信には再通知の予定が無いため、その旨を明示する。
    上限に達した回では次回時刻を出さず、集合が変わるまで
    通知が来ないと分かるようにする。指紋の無い旧送信は回数へ
    数えていないため、残りが実際より多い可能性を分けて書く。
    自動では送らない: 次回も承認が要る。
    """
    if not payload.get("pending"):
        return ("No unreacted set, so no reminder is scheduled\n"
                if lang == "en" else
                "未反応集合が無いため再通知の予定は無い\n")
    renotify = payload.get("renotify") or {}
    maximum = renotify.get("max_notifications") \
        or orina_notify.MAX_NOTIFICATIONS
    interval = renotify.get("interval_hours") \
        or orina_notify.RENOTIFY_INTERVAL_HOURS
    sent = (renotify.get("sent_count") or 0) + 1
    remaining = max(0, maximum - sent)
    legacy = renotify.get("legacy_sends_without_fingerprint") or 0
    if lang == "en":
        if remaining:
            if sent_at is None:
                sent_at = datetime.now(orina_notify.JST)
            next_at = (sent_at + timedelta(
                    hours=interval,
                    seconds=ledger.CLOCK_SKEW_TOLERANCE_SECONDS)) \
                .astimezone(orina_notify.JST).isoformat()
            note = (f"If there is no reaction, the next reminder "
                    f"can be sent after {next_at} "
                    f"({sent}/{maximum} sent, {remaining} "
                    f"remaining; approval is still required)\n")
        else:
            note = (f"If there is no reaction, no further "
                    f"reminder will be sent for this unreacted "
                    f"set ({sent}/{maximum} sent, 0 remaining) "
                    f"until the set changes\n")
        if legacy:
            note += (f"{legacy} older send(s) without a "
                     f"fingerprint are not counted, so the "
                     f"remaining count may be lower\n")
        return note
    if remaining:
        if sent_at is None:
            sent_at = datetime.now(orina_notify.JST)
        next_at = (sent_at + timedelta(
                hours=interval,
                seconds=ledger.CLOCK_SKEW_TOLERANCE_SECONDS)) \
            .astimezone(orina_notify.JST).isoformat()
        note = (f"反応が無ければ次回再通知は {next_at} 以降"
                f" ({sent}/{maximum}回送信、残り{remaining}回。"
                f"次回も承認が要る)\n")
    else:
        note = (f"反応が無ければ、この未反応集合への再通知は"
                f"これで打ち切り ({sent}/{maximum}回送信、"
                f"残り0回)。集合が変わるまで通知は来ない\n")
    if legacy:
        note += (f"指紋の無い旧送信{legacy}件は回数に数えて"
                 f"いないため、残りは実際より少ない可能性がある\n")
    return note

def _notify_success_react_note(args, payload, label):
    """送信成功直後に、到着確認と8字コードでの反応の打ち方を出す。

    HTTP 成功だけでは送信先に届いたか・どう反応するか分からず、
    反応が無いまま再通知を待つ形になる。送った経路で到着を
    確かめ、通知本文の各行の8字コードで1件ずつ react する形
    (ok/fix/stop、fix のときだけ --fix-kind) を、明示した
    --config / --ledger を引き継いで出す (落とすと別の台帳へ
    記録して未反応が減らない)。通知に入らなかった分は本文に
    コードが無いため、この通知では反応できないと分けて書く。
    未反応が無い保守のみの送信は反応コードが無く react 不要。
    値・送信先は出さない。
    """
    argv = ["orina"]
    for flag in ("config", "ledger"):
        value = getattr(args, flag, "")
        if value:
            argv += [f"--{flag}", value]
    prefix = shlex.join(argv)
    pending = payload.get("pending") or 0
    shown = payload.get("shown")
    if shown is None:
        shown = pending
    omitted = max(0, pending - shown)
    if args.lang == "en":
        if not pending:
            return (f"Arrival check: confirm it arrived on "
                    f"{label}. This was a maintenance-only "
                    f"notification with no unreacted items, so "
                    f"it has no reaction code and no react is "
                    f"needed\n")
        note = (f"Arrival check: confirm it arrived on "
                f"{label}. If it did, react to each line with "
                f"the 8-character code in the notification: "
                f"{prefix} react <8-character-code> "
                f"ok|fix|stop (for fix, also add --fix-kind "
                f"judgment|wording; do not add it for ok/stop). "
                f"After reacting, confirm the unreacted count "
                f"dropped with {prefix} notify-draft\n")
        if omitted:
            note += (f"{omitted} item(s) were not included in "
                     f"the notification and have no code in "
                     f"its text, so they cannot be reacted to "
                     f"from this notification; after reacting "
                     f"to the shown lines, check the rest with "
                     f"{prefix} notify-draft\n")
        return note
    if not pending:
        return (f"到着確認: {label} で届いたか確かめる。"
                f"未反応が無い保守のみの通知のため反応コードは"
                f"無く、react は不要\n")
    note = (f"到着確認: {label} で届いたか確かめる。届いて"
            f"いれば、通知本文の各行の8字コードで1件ずつ"
            f"反応する: {prefix} react <8字コード> "
            f"ok|fix|stop (fix のときは --fix-kind "
            f"judgment|wording も付ける。ok/stop には"
            f"付けない)。反応後は {prefix} notify-draft で"
            f"未反応が減ったか確かめる\n")
    if omitted:
        note += (f"通知に入らなかった残り{omitted}件は本文に"
                 f"コードが無いため、この通知では反応できない。"
                 f"載った分へ反応した後、{prefix} notify-draft "
                 f"で残りを確認する\n")
    return note


# next_action ごとに、そのまま打てるコマンドを1つだけ添える。
# 送信系は下書き確認 (notify-draft) までで、notify-send は出さない。
# fix_baseline は中身を手で直すしかなく、init は上書きせず止まる
# ため、打てるコマンドは無いものとして明示する (None)。
_DOCTOR_COMMAND = {
    "fix_config": "notify-check",
    "run_init": "init",
    "fix_baseline": None,
    "inspect_ledger": "verify",
    "run_check": "check",
    "review_pending": "notify-draft",
    "setup_notify": "notify-check",
    "chmod_config_600": None,  # orina でなく chmod (下で組み立てる)
    "continue_checks": "check",
}


# run_check のコマンドは取得先を含まない。doctor は init で
# 使った取得先を知らないため、journal でなければ --log 等を
# 付ける旨を明示し、素の check で別の取得先を読ませない
# (windows_hosts 設定済みなら素の check が対象機だけ読む)。
_DOCTOR_RUN_CHECK_NOTE = {
    "ja": "取得先が journal でなければ、init で使った "
          "--log 等を check へ付ける "
          "(windows_hosts を設定済みならそのまま)",
    "en": "if the source is not the journal, add the --log "
          "etc. used for init to check "
          "(as-is if windows_hosts is configured)",
}


def _doctor_next_command(args, next_action):
    if next_action == "chmod_config_600":
        return shlex.join(["chmod", "600", _config_path(args)])
    subcommand = _DOCTOR_COMMAND[next_action]
    if subcommand is None:
        return None
    # doctor に明示した置き場を落とすと、別の置き場へ打ってしまう
    argv = ["orina"]
    for flag in ("config", "ledger", "state", "baseline"):
        value = getattr(args, flag, "")
        if value:
            argv += [f"--{flag}", value]
    argv.append(subcommand)
    # 通知系だけ表示言語を持つ。英語 doctor の最短経路が
    # 日本語表示へ落ちないよう引き継ぐ (init / check / verify
    # は --lang を持たないため付けない)
    if getattr(args, "lang", "ja") == "en" and subcommand in (
            "notify-check", "notify-draft"):
        argv += ["--lang", "en"]
    return shlex.join(argv)


# setup_notify のときだけ、送信先設定に必要な入力欄を分類で出す。
# どちらか1経路で足りること (discord は1欄、line は2欄) と、
# 欄の種類 (秘密の送信先URL / 秘密トークン / 宛先識別子)、
# 設定キーと環境変数名、現在の状態と取得元だけを示す。値は
# 出さず、入力そのものと初回送信は本人の承認後。設定後の確認は
# 明示した置き場を引き継ぐ notify-check の1コマンドで、確認では
# 送信しない
_DOCTOR_SETUP_FIELDS = (
    ("discord", "discord_webhook_url", "ORINA_DISCORD_WEBHOOK_URL",
     "secret_destination_url"),
    ("line", "line_channel_access_token",
     "ORINA_LINE_CHANNEL_ACCESS_TOKEN", "secret_token"),
    ("line", "line_to", "ORINA_LINE_TO", "recipient_identifier"),
)


def _doctor_setup_notify_guide(diagnosis, confirm_command):
    channels = []
    for channel in ("discord", "line"):
        fields = []
        for chan, key, env_key, kind in _DOCTOR_SETUP_FIELDS:
            if chan != channel:
                continue
            current = (diagnosis.get("channels", {})
                       .get(chan, {}).get("fields", {})
                       .get(key, {}))
            fields.append({
                "field": key, "kind": kind,
                "config_key": key, "env_var": env_key,
                "status": current.get("status", "unknown"),
                "source": current.get("source", "unknown"),
            })
        channels.append({"channel": channel,
                         "required_fields": fields})
    return {
        "choose_one_channel": True,
        "channels": channels,
        "environment_takes_precedence": True,
        "config_permissions": "0600",
        "values_shown": False,
        "confirm_command": confirm_command,
        "confirm_sends_nothing": True,
        "sent": False,
        "requires_owner_approval": True,
    }


def _doctor_schedule_next_step(args) -> dict:
    """ready のとき、定期実行が未設置なら次は schedule-draft だけ。

    doctor はタイマー / cron の設置自体を確かめないため、未設置
    と断定せず installed は unknown のまま、未設置の場合だけの
    次の一手として1コマンドを出す。明示した置き場と表示言語を
    引き継ぐ。取得先は doctor が知らないため、journal でなけ
    れば init / check で使った --log 等を付ける旨を添える。
    下書きを出すだけで設置も送信もせず、設置は本人の承認後。
    """
    argv = ["orina"]
    for flag in ("config", "ledger", "state", "baseline"):
        value = getattr(args, flag, "")
        if value:
            argv += [f"--{flag}", value]
    argv.append("schedule-draft")
    if getattr(args, "lang", "ja") == "en":
        argv += ["--lang", "en"]
    return {
        "installed": "unknown",
        "only_if_not_installed": True,
        "only_next_command": True,
        "command": shlex.join(argv),
        "source_note": "add_log_if_not_journal",
        "install_requires_owner_approval": True,
        "installed_by_this_command": False,
        "sent": False,
    }


def _doctor_payload(args) -> dict:
    diagnosis = _delivery_diagnosis(args)
    config_info = diagnosis["config"]
    # 設定が読めるときだけ、その中の置き場を信じる。読めない
    # 設定の ledger / baseline は不明として扱い、既定の置き場を
    # 勝手に見て「正常」と言わない (明示指定はそのまま使う)
    config = None
    if config_info["loadable"]:
        try:
            config = _load_config(args)
        except ConfigError:
            config = None
    if config is not None:
        ledger_path, _state, baseline_path = _paths(args, config)
    elif not config_info["present"] and not args.config:
        ledger_path = args.ledger or os.path.join(
            _home(), "ledger.jsonl")
        baseline_path = args.baseline or os.path.join(
            _home(), "guardian-baseline.json")
    else:
        ledger_path = args.ledger or None
        baseline_path = args.baseline or None

    def _count(values):
        return len({v for v in values if isinstance(v, str) and v})

    baseline = {"present": None, "loadable": None,
                "known_sources": None, "known_fingerprints": None,
                "config_known_sources": None,
                "config_known_fingerprints": None,
                "empty": None, "error": None}
    if baseline_path is None:
        baseline["error"] = "baseline_path_unknown"
    else:
        baseline["present"] = os.path.lexists(baseline_path)
        try:
            loaded = guardian.load_baseline(baseline_path)
        except json.JSONDecodeError:
            baseline.update(loadable=False,
                            error="baseline_invalid_json")
        except UnicodeDecodeError:
            baseline.update(loadable=False,
                            error="baseline_invalid_encoding")
        except ValueError:
            baseline.update(loadable=False,
                            error="baseline_invalid_shape")
        except OSError:
            baseline.update(loadable=False,
                            error="baseline_unreadable")
        else:
            baseline["loadable"] = True
            baseline["known_sources"] = _count(
                loaded["known_sources"])
            baseline["known_fingerprints"] = _count(
                loaded["known_fingerprints"])
            if config is not None:
                baseline["config_known_sources"] = _count(
                    config["known_sources"])
                baseline["config_known_fingerprints"] = _count(
                    config["known_fingerprints"])
            total = (baseline["known_sources"]
                     + baseline["known_fingerprints"]
                     + (baseline["config_known_sources"] or 0)
                     + (baseline["config_known_fingerprints"] or 0))
            baseline["empty"] = total == 0

    ledger_info = {"present": None, "ok": None, "rows": None,
                   "broken_at": None, "reason": None}
    pending = {"count": None, "deny": None, "boundary": None,
               "unknown": None}
    if ledger_path is None:
        ledger_info["reason"] = "ledger_path_unknown"
    else:
        ledger_info["present"] = os.path.lexists(ledger_path)
        snap = ledger.snapshot(ledger_path)
        ledger_info["ok"] = snap["ok"]
        ledger_info["rows"] = len(snap["rows"])
        ledger_info["broken_at"] = snap["broken_at"]
        ledger_info["reason"] = snap["reason"] or None
        if snap["ok"]:
            items = orina_notify.pending_findings(snap["rows"])
            pending = {
                "count": len(items),
                "deny": sum(1 for i in items
                            if i["verdict"] == policy.DENY),
                "boundary": sum(1 for i in items
                                if i["verdict"] == policy.BOUNDARY),
                "unknown": sum(
                    1 for i in items
                    if i["verdict"]
                    == orina_notify.UNKNOWN_VERDICT),
            }

    notify = {"ready": diagnosis["ready"],
              "ready_channels": diagnosis["ready_channels"],
              "both_channels_ready":
                  diagnosis["both_channels_ready"],
              "send_scope": diagnosis["send_scope"],
              "default_send_channel":
                  diagnosis["default_send_channel"],
              "blockers": ([] if diagnosis["ready"]
                           else diagnosis["blockers"]),
              "warnings": diagnosis["warnings"]}

    if ledger_info["ok"] is False:
        # 台帳が壊れていると分かれば、ベースライン欠けや設定
        # 破損が重なっても verify が先。init・反応・対処承認へ
        # 進ませない (台帳の置き場自体が不明なときは ok が
        # None なので、ここには来ず設定側の案内になる)
        next_action = "inspect_ledger"
    elif not config_info["loadable"]:
        next_action = "fix_config"
    elif baseline["loadable"] is False or baseline["empty"]:
        # 空のベースラインが既にあると init は上書きせず止まる
        # ため、無い場合だけ init へ案内する
        next_action = ("run_init" if baseline["present"] is False
                       else "fix_baseline")
    elif not ledger_info["rows"]:
        next_action = "run_check"
    elif pending["count"]:
        next_action = "review_pending"
    elif not notify["ready"]:
        next_action = "setup_notify"
    elif config_info["too_open"]:
        next_action = "chmod_config_600"
    else:
        next_action = "continue_checks"
    # 全部そろって未反応0件でも、送る下書きは無い。notify-check
    # と揃え、合成・テスト送信はせず実 boundary / deny / unknown が出る
    # まで初回送信を待ち、check の定期実行を続ける形を出す。
    # 未反応あり・不足あり・件数不明では待つ形を出さない
    waiting = None
    if next_action == "continue_checks":
        prefix = ["orina"]
        for flag in ("config", "ledger"):
            value = getattr(args, flag, "")
            if value:
                prefix += [f"--{flag}", value]
        check_prefix = ["orina"]
        for flag in ("config", "ledger", "state", "baseline"):
            value = getattr(args, flag, "")
            if value:
                check_prefix += [f"--{flag}", value]
        waiting = orina_notify.waiting_for_boundary(
            diagnosis, pending["count"],
            command_prefix=prefix, check_prefix=check_prefix,
            lang=getattr(args, "lang", "ja"))
    next_command = _doctor_next_command(args, next_action)
    # 不足が複数あっても最短経路は次に打つ1コマンドだけ。
    # 終わったら doctor を再実行して次を見る形にし、不足の
    # 一覧から利用者に順番を選ばせない。ready では出さない
    # (待機案内の check / notify-draft と競合させない)
    shortest_path = None
    if next_action != "continue_checks":
        shortest_path = {
            "only_next_command": True,
            "command": next_command,
            "rerun_doctor_after": True,
        }
    return {
        "read_only": True, "sent": False,
        "ready": next_action == "continue_checks",
        "config": config_info, "baseline": baseline,
        "ledger": ledger_info, "notify": notify,
        "pending": pending, "next_action": next_action,
        "next_command": next_command,
        "shortest_path": shortest_path,
        "next_command_note": (
            _DOCTOR_RUN_CHECK_NOTE.get(
                getattr(args, "lang", "ja"),
                _DOCTOR_RUN_CHECK_NOTE["ja"])
            if next_action == "run_check" else None),
        "waiting_for_boundary": waiting,
        "setup_notify_guide": (
            _doctor_setup_notify_guide(diagnosis, next_command)
            if next_action == "setup_notify" else None),
        "schedule_next_step": (
            _doctor_schedule_next_step(args)
            if next_action == "continue_checks" else None),
    }


def _render_doctor(payload, lang="ja") -> str:
    def _yn(value, yes, no, unknown):
        return unknown if value is None else (yes if value else no)

    config, baseline = payload["config"], payload["baseline"]
    ledger_info, notify = payload["ledger"], payload["notify"]
    pending = payload["pending"]
    if lang == "en":
        lines = ["Orina doctor (read-only; nothing sent or changed)"]
        lines.append(
            "config: "
            + _yn(config["present"], "present", "absent", "unknown")
            + " / " + _yn(config["loadable"], "loadable",
                          "not loadable", "unknown")
            + (f" ({config['error']})" if config["error"] else "")
            + (f" / {config['permissions']}"
               if config["permissions"] else "")
            + (" / permissions too open (use 0600)"
               if config["too_open"] else ""))
        if baseline["loadable"]:
            lines.append(
                "baseline: "
                + _yn(baseline["present"], "present", "absent",
                      "unknown")
                + f" / known sources {baseline['known_sources']}"
                + f" / known keys {baseline['known_fingerprints']}"
                + (f" / config known "
                   f"{baseline['config_known_sources']} sources, "
                   f"{baseline['config_known_fingerprints']} keys"
                   if baseline["config_known_sources"] is not None
                   else ""))
        else:
            lines.append(f"baseline: unknown ({baseline['error']})")
        if ledger_info["ok"] is None:
            lines.append(f"ledger: unknown ({ledger_info['reason']})")
        elif ledger_info["ok"]:
            lines.append(
                "ledger: "
                + _yn(ledger_info["present"], "present", "absent",
                      "unknown")
                + f" / chain ok / {ledger_info['rows']} rows")
        else:
            lines.append(
                f"ledger: chain mismatch at row "
                f"{ledger_info['broken_at']} ({ledger_info['reason']})")
        lines.append(
            "notify: "
            + ("ready (" + ", ".join(notify["ready_channels"]) + ")"
               if notify["ready"] else "not ready")
            + (f" / missing: {', '.join(notify['blockers'])}"
               if notify["blockers"] else "")
            + (" / one notify-send reaches only the channel "
               "named by --channel (default discord); the "
               "other channel receives nothing"
               if notify.get("both_channels_ready") else ""))
        lines.append(
            "unreacted: unknown" if pending["count"] is None else
            f"unreacted: {pending['count']} "
            f"(deny {pending['deny']} / "
            f"boundary {pending['boundary']} / "
            f"unknown {pending['unknown']})")
        waiting = payload.get("waiting_for_boundary")
        if waiting:
            lines.append(
                "waiting: no unreacted boundary / deny / unknown, so "
                "there is no draft to send. Do not send a "
                "synthetic or test message; the first send "
                "waits until a real boundary / deny / unknown is "
                f"recorded. Keep running check regularly "
                f"({waiting['check_command']}; if the source "
                "is not the journal, add the --log etc. used "
                "for init / check). When one appears, review "
                f"it with {waiting['draft_command']} and send "
                "only after the owner's approval")
        lines.append(f"next: {_DOCTOR_NEXT['en'][payload['next_action']]}")
        guide = payload.get("setup_notify_guide")
        if guide:
            kind_en = {
                "secret_destination_url":
                    "secret destination URL",
                "secret_token": "secret token",
                "recipient_identifier": "recipient identifier",
            }
            lines.append(
                "destination fields (one channel is enough; "
                "values are not shown):")
            for entry in guide["channels"]:
                parts = [
                    f"{f['field']} ({kind_en[f['kind']]}, config "
                    f"key {f['config_key']} or env {f['env_var']}, "
                    f"now {f['status']} from {f['source']})"
                    for f in entry["required_fields"]]
                lines.append(
                    f"  {entry['channel']}: " + "; ".join(parts))
            lines.append(
                "put values in the config file (permissions "
                "0600) or the environment (environment takes "
                "precedence; fix the environment side for fields "
                "whose source is environment). Entering values "
                "and the first send wait for the owner's "
                "approval. After setting, confirm with one "
                f"command: {guide['confirm_command']} "
                "(confirming sends nothing)")
        if payload.get("shortest_path"):
            lines.append(
                "shortest path (only the next command; rerun "
                f"doctor after): {payload['next_command']}"
                if payload["next_command"] else
                "shortest path: no command to run (fix the "
                "baseline contents by hand, then rerun doctor; "
                "init will not overwrite it)")
        else:
            lines.append(f"command: {payload['next_command']}")
        schedule = payload.get("schedule_next_step")
        if schedule:
            lines.append(
                "if regular runs are not installed yet "
                "(doctor does not verify the timer / cron), "
                "the only next command is: "
                f"{schedule['command']} (if the source is not "
                "the journal, add the --log etc. used for "
                "init / check; this only prints a draft, "
                "installing waits for the owner's approval "
                "and nothing is sent)")
    else:
        lines = ["Orina doctor (読み取りのみ。送信・変更していない)"]
        lines.append(
            "設定: "
            + _yn(config["present"], "あり", "なし", "不明")
            + " / " + _yn(config["loadable"], "読める",
                          "読めない", "不明")
            + (f" ({config['error']})" if config["error"] else "")
            + (f" / {config['permissions']}"
               if config["permissions"] else "")
            + (" / 権限が広すぎる (0600にする)"
               if config["too_open"] else ""))
        if baseline["loadable"]:
            lines.append(
                "ベースライン: "
                + _yn(baseline["present"], "あり", "なし", "不明")
                + f" / 既知接続元 {baseline['known_sources']} 件"
                + f" / 既知鍵 {baseline['known_fingerprints']} 件"
                + (f" / 設定内の既知 "
                   f"{baseline['config_known_sources']} 件・"
                   f"{baseline['config_known_fingerprints']} 件"
                   if baseline["config_known_sources"] is not None
                   else ""))
        else:
            lines.append(f"ベースライン: 不明 ({baseline['error']})")
        if ledger_info["ok"] is None:
            lines.append(f"台帳: 不明 ({ledger_info['reason']})")
        elif ledger_info["ok"]:
            lines.append(
                "台帳: "
                + _yn(ledger_info["present"], "あり", "なし", "不明")
                + f" / チェーン正常 / {ledger_info['rows']} 行")
        else:
            lines.append(
                f"台帳: チェーン不一致 {ledger_info['broken_at']} 行目 "
                f"({ledger_info['reason']})")
        lines.append(
            "通知: "
            + ("送れる形 (" + ", ".join(notify["ready_channels"]) + ")"
               if notify["ready"] else "まだ送れない")
            + (f" / 不足: {', '.join(notify['blockers'])}"
               if notify["blockers"] else "")
            + (" / 1回の送信は --channel で指定した1経路だけ"
               " (既定 discord、もう一方へは送らない)"
               if notify.get("both_channels_ready") else ""))
        lines.append(
            "未反応: 不明" if pending["count"] is None else
            f"未反応: {pending['count']} 件 "
            f"(deny {pending['deny']} / "
            f"boundary {pending['boundary']} / "
            f"unknown {pending['unknown']})")
        waiting = payload.get("waiting_for_boundary")
        if waiting:
            lines.append(
                "待機: 未反応の boundary / deny / unknown は0件で、送る"
                "下書きは無い。合成・テスト送信はせず、実 "
                "boundary / deny / unknown が記録されるまで初回送信は"
                f"待つ。check の定期実行を続ける "
                f"({waiting['check_command']}。取得先が "
                "journal でなければ init / check で使った "
                "--log 等を付ける)。出たら "
                f"{waiting['draft_command']} で本文を確認し、"
                "本人の承認後に送る")
        lines.append(f"次: {_DOCTOR_NEXT['ja'][payload['next_action']]}")
        guide = payload.get("setup_notify_guide")
        if guide:
            kind_ja = {
                "secret_destination_url": "秘密の送信先URL",
                "secret_token": "秘密トークン",
                "recipient_identifier": "宛先識別子",
            }
            lines.append(
                "送信先設定の入力欄 (どちらか1経路だけでよい。"
                "値は出さない):")
            for entry in guide["channels"]:
                parts = [
                    f"{f['field']} ({kind_ja[f['kind']]}、設定キー "
                    f"{f['config_key']} か環境変数 {f['env_var']}、"
                    f"現在 {f['status']} / {f['source']})"
                    for f in entry["required_fields"]]
                lines.append(
                    f"  {entry['channel']}: " + "、".join(parts))
            lines.append(
                "値は設定ファイル (権限0600) か環境変数へ入れる"
                " (環境変数が優先。取得元が environment の欄は"
                "環境変数側を直す)。値の入力と初回送信は本人の"
                "承認後。設定後の確認は1コマンド: "
                f"{guide['confirm_command']} (確認では送信しない)")
        if payload.get("shortest_path"):
            lines.append(
                "最短経路 (次に打つ1コマンドだけ。終わったら "
                f"doctor を再実行): {payload['next_command']}"
                if payload["next_command"] else
                "最短経路: 打てるコマンドはなし (ベースラインの"
                "中身を手で直してから doctor を再実行。"
                "init は上書きしない)")
        else:
            lines.append(f"コマンド: {payload['next_command']}")
        schedule = payload.get("schedule_next_step")
        if schedule:
            lines.append(
                "定期実行がまだ未設置なら (doctor はタイマー / "
                "cron の設置自体は確かめない)、次の手はこの"
                f"1コマンドだけ: {schedule['command']} "
                "(取得先が journal でなければ init / check で"
                "使った --log 等を付ける。下書きを出すだけで"
                "設置は本人の承認後、送信はしない)")
    return "\n".join(lines) + "\n"


def _doctor(args, out, err) -> int:
    payload = _doctor_payload(args)
    if args.json:
        out.write(json.dumps(payload, ensure_ascii=False,
                             indent=2) + "\n")
    else:
        out.write(_render_doctor(payload, lang=args.lang))
    return 0 if payload["ready"] else 1


def _systemd_quote(value: str) -> str:
    """systemd の ExecStart 用に1引数を引用する (% は指定子)。"""
    if value and all(c.isalnum() or c in "_@%+=:,./-" for c in value) \
            and "%" not in value:
        return value
    escaped = (value.replace("\\", "\\\\").replace('"', '\\"')
               .replace("%", "%%"))
    return f'"{escaped}"'


def _launchd_draft(label: str, argv: list, home_env: str,
                   interval: str, minute: int) -> dict:
    """macOS launchd (LaunchAgent) の下書き。設置はしない。

    ProgramArguments はシェルを介さない配列なので、空白や % を
    含むパスもそのまま渡る。plistlib で生成するため XML の
    エスケープ漏れは起きない。スリープ中に過ぎた時刻は
    起床時にまとめて1回実行される (launchd の仕様)。
    """
    calendar = {"Minute": minute}
    if interval != "hourly":
        calendar = {"Hour": 9, "Minute": minute}
    plist = {"Label": label,
             "ProgramArguments": list(argv),
             "StartCalendarInterval": calendar,
             "RunAtLoad": False}
    if home_env:
        plist["EnvironmentVariables"] = {"ORINA_HOME": home_env}
    return {
        "label": label,
        "plist_file": f"~/Library/LaunchAgents/{label}.plist",
        "plist": plistlib.dumps(plist).decode("utf-8"),
    }


def _windows_task_draft(task_name: str, argv: list, home_env: str,
                        interval: str, minute: int) -> dict:
    """Windows タスクスケジューラ XML の下書き。設置はしない。

    引数は list2cmdline で Windows の引用規則に合わせ、XML は
    ElementTree で生成するためエスケープ漏れは起きない。
    タスクには環境変数を直接書けないため、ORINA_HOME がある
    場合だけ PowerShell 経由で渡す (単一引用符内では $ も %
    も展開されず、引用符自体は二重化して逃がす)。ログオン中
    だけ回る InteractiveToken で、逃した時刻は StartWhenAvailable
    で次に使えるようになった時点で1回実行される。
    """
    ns = "http://schemas.microsoft.com/windows/2004/02/mit/task"
    ET.register_namespace("", ns)

    def el(parent, tag, text=None, **attrs):
        node = ET.SubElement(parent, f"{{{ns}}}{tag}", attrs)
        if text is not None:
            node.text = text
        return node

    task = ET.Element(f"{{{ns}}}Task", {"version": "1.2"})
    info = el(task, "RegistrationInfo")
    el(info, "Description",
       f"Orina {task_name.rsplit('-', 1)[-1]} (record only)")
    triggers = el(task, "Triggers")
    trigger = el(triggers, "CalendarTrigger")
    hour = 0 if interval == "hourly" else 9
    el(trigger, "StartBoundary",
       f"2026-01-01T{hour:02d}:{minute:02d}:00")
    el(trigger, "Enabled", "true")
    if interval == "hourly":
        repetition = el(trigger, "Repetition")
        el(repetition, "Interval", "PT1H")
        el(repetition, "Duration", "P1D")
        el(repetition, "StopAtDurationEnd", "false")
    schedule = el(trigger, "ScheduleByDay")
    el(schedule, "DaysInterval", "1")
    principals = el(task, "Principals")
    principal = el(principals, "Principal", id="Author")
    el(principal, "LogonType", "InteractiveToken")
    el(principal, "RunLevel", "LeastPrivilege")
    settings = el(task, "Settings")
    for tag, text in (
            ("MultipleInstancesPolicy", "IgnoreNew"),
            ("DisallowStartIfOnBatteries", "false"),
            ("StopIfGoingOnBatteries", "false"),
            ("AllowHardTerminate", "true"),
            ("StartWhenAvailable", "true"),
            ("RunOnlyIfNetworkAvailable", "false"),
            ("AllowStartOnDemand", "true"),
            ("Enabled", "true"),
            ("Hidden", "false"),
            ("RunOnlyIfIdle", "false"),
            ("WakeToRun", "false"),
            ("ExecutionTimeLimit", "PT2H"),
            ("Priority", "7")):
        el(settings, tag, text)
    actions = el(task, "Actions", Context="Author")
    action = el(actions, "Exec")
    if home_env:
        def ps_quote(value):
            return "'" + value.replace("'", "''") + "'"
        script = (
            f"$env:ORINA_HOME={ps_quote(home_env)}; "
            f"& {ps_quote(argv[0])} "
            + " ".join(ps_quote(v) for v in argv[1:])
            + "; if ($null -eq $LASTEXITCODE) { exit 1 }; "
              "exit $LASTEXITCODE")
        command = "powershell.exe"
        arguments = subprocess.list2cmdline(
            ["-NoProfile", "-NonInteractive", "-Command", script])
    else:
        command = argv[0]
        arguments = subprocess.list2cmdline(argv[1:])
    el(action, "Command", command)
    el(action, "Arguments", arguments)
    ET.indent(task)
    # schtasks /XML は UTF-16 の XML を受ける。宣言と保存形式を
    # そろえるため、宣言は UTF-16 とし設置手順でその保存を促す
    xml = ('<?xml version="1.0" encoding="UTF-16"?>\n'
           + ET.tostring(task, encoding="unicode") + "\n")
    return {
        "task_name": task_name,
        "xml_file": f"{task_name}.xml",
        "xml": xml,
        "orina_home_via_powershell_wrapper": bool(home_env),
    }


def _schedule_draft_payload(args) -> dict:
    """check の定期実行 (systemd / cron / launchd / Windows) の下書き。

    設置はしない。取得先 (--log / --journal / --since) と置き場
    (--config 等・ORINA_HOME) を引き継ぎ、設定内の windows_hosts は
    件数だけを見て接続先は出さない。設定が読めなければ、定期実行
    しても check が止まる形の下書きを出さず ConfigError で止める。
    """
    executable = os.path.expanduser(args.executable)
    patrol = getattr(args, "patrol", False)
    patrol_extras = [getattr(args, "patrol_restore_record", ""),
                     getattr(args, "patrol_revocation_inventory", ""),
                     *getattr(args, "patrol_secret_path", [])]
    if not patrol and (getattr(args, "patrol_tailnet", False)
                       or any(patrol_extras)):
        raise ConfigError(
            "--patrol-* は --patrol と一緒に指定する")
    values = [executable, args.since, args.config, args.ledger,
              args.state, args.baseline, *args.log, *patrol_extras]
    home_env = os.environ.get("ORINA_HOME", "")
    values.append(home_env)
    if any(any(c in v for c in "\n\r\0") for v in values):
        raise ConfigError("改行を含む値は定期実行の下書きに入れない")
    if not os.path.isabs(executable):
        raise ConfigError(
            "--executable は絶対パスで書く (既定は venv の orina)")
    config = _load_config(args)
    windows_hosts = len(config.get("windows_hosts") or [])
    windows_event_log = getattr(args, "windows_event_log", False)
    journal = args.journal or (
        not args.log and not windows_hosts
        and not windows_event_log)
    if args.since and not journal:
        raise ConfigError("--since は --journal と一緒に指定する")
    since = args.since or (
        "2 hours ago" if args.interval == "hourly"
        else "25 hours ago")
    # 置き場は check の前に置く全体引数として引き継ぐ
    argv = [executable]
    for flag, value in (("--config", args.config),
                        ("--ledger", args.ledger),
                        ("--state", args.state),
                        ("--baseline", args.baseline)):
        if value:
            argv += [flag, value]
    argv.append("check")
    for log in args.log:
        argv += ["--log", log]
    if journal:
        argv += ["--journal", "--since", since]
    if windows_event_log:
        argv.append("--windows-event-log")
    parts = (["log"] if args.log else []) + \
        (["journal"] if journal else []) + \
        (["windows_event_log"] if windows_event_log else [])
    source = "+".join(parts) if parts else "windows_hosts"
    on_calendar = "hourly" if args.interval == "hourly" else "daily"
    cron_when = "7 * * * *" if args.interval == "hourly" \
        else "7 9 * * *"
    env_line = ("Environment="
                + _systemd_quote(f"ORINA_HOME={home_env}") + "\n"
                if home_env else "")
    service = (
        "[Unit]\n"
        "Description=Orina SSH auth log check (record only)\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        + env_line
        + "ExecStart="
        + " ".join(_systemd_quote(v) for v in argv) + "\n")
    timer = (
        "[Unit]\n"
        "Description=Run Orina check regularly\n"
        "\n"
        "[Timer]\n"
        f"OnCalendar={on_calendar}\n"
        "Persistent=true\n"
        "RandomizedDelaySec=5min\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n")
    cron_command = shlex.join(argv)
    if home_env:
        cron_command = (f"ORINA_HOME={shlex.quote(home_env)} "
                        + cron_command)
    # crontab では % が改行に化けるため逃がす
    cron_line = f"{cron_when} " + cron_command.replace("%", "\\%")
    # 設置前に、タイマーと同じ取得先・置き場で check を1回手で
    # 回すコマンド。cron 用の % 逃がしは手打ちでは付けない
    # (付けると別のパスを読む)。これは下書き表示ではなく実 check
    # なので台帳・状態へ記録する。通知送信や設置はしない。
    before_check_command = shlex.join(argv)
    if home_env:
        before_check_command = (
            f"ORINA_HOME={shlex.quote(home_env)} "
            + before_check_command)
    # 設置後の確認は doctor 1コマンド。check と同じ実行ファイルと
    # 明示した置き場・ORINA_HOME を引き継がないと、別の置き場を
    # 見て「入っていない」と誤解する。doctor はタイマー自体の
    # 設置は確かめない (それは list-timers / crontab -l の手順)。
    doctor_argv = [executable]
    for flag, value in (("--config", args.config),
                        ("--ledger", args.ledger),
                        ("--state", args.state),
                        ("--baseline", args.baseline)):
        if value:
            doctor_argv += [flag, value]
    doctor_argv.append("doctor")
    if args.lang != "ja":
        doctor_argv += ["--lang", args.lang]
    doctor_command = shlex.join(doctor_argv)
    if home_env:
        doctor_command = (f"ORINA_HOME={shlex.quote(home_env)} "
                          + doctor_command)
    patrol_payload = None
    if patrol:
        # check と同じ置き場を引き継ぐ。接続先は設定から読むため
        # 下書きへは出さない。時刻は check (:07) とずらし、台帳への
        # 同時記録を避ける。tailnet は明示指定時だけ入れ、初回実行の
        # ベースライン受け入れを含むことを下書き側でも明記する。
        patrol_argv = [executable]
        for flag, value in (("--config", args.config),
                            ("--ledger", args.ledger),
                            ("--state", args.state),
                            ("--baseline", args.baseline)):
            if value:
                patrol_argv += [flag, value]
        patrol_argv.append("patrol")
        if getattr(args, "patrol_tailnet", False):
            patrol_argv.append("--tailnet")
        for path in getattr(args, "patrol_secret_path", []):
            patrol_argv += ["--secret-path", path]
        if getattr(args, "patrol_restore_record", ""):
            patrol_argv += ["--restore-record",
                            args.patrol_restore_record]
        if getattr(args, "patrol_revocation_inventory", ""):
            patrol_argv += ["--revocation-inventory",
                            args.patrol_revocation_inventory]
        patrol_on_calendar = ("*:37:00" if args.interval == "hourly"
                              else "*-*-* 09:37:00")
        patrol_cron_when = ("37 * * * *" if args.interval == "hourly"
                            else "37 9 * * *")
        patrol_service = (
            "[Unit]\n"
            "Description=Orina read-only patrol (record only)\n"
            "\n"
            "[Service]\n"
            "Type=oneshot\n"
            + env_line
            + "ExecStart="
            + " ".join(_systemd_quote(v) for v in patrol_argv) + "\n")
        patrol_timer = (
            "[Unit]\n"
            "Description=Run Orina patrol regularly\n"
            "\n"
            "[Timer]\n"
            f"OnCalendar={patrol_on_calendar}\n"
            "Persistent=true\n"
            "RandomizedDelaySec=5min\n"
            "\n"
            "[Install]\n"
            "WantedBy=timers.target\n")
        patrol_cron_command = shlex.join(patrol_argv)
        if home_env:
            patrol_cron_command = (
                f"ORINA_HOME={shlex.quote(home_env)} "
                + patrol_cron_command)
        patrol_before = patrol_cron_command
        patrol_payload = {
            "argv": patrol_argv,
            "tailnet": bool(getattr(args, "patrol_tailnet", False)),
            "tailnet_first_run_accepts_baseline": bool(
                getattr(args, "patrol_tailnet", False)),
            "systemd": {
                "service_file": "~/.config/systemd/user/"
                                "orina-patrol.service",
                "service": patrol_service,
                "timer_file": "~/.config/systemd/user/"
                              "orina-patrol.timer",
                "timer": patrol_timer,
            },
            "cron": {"line": f"{patrol_cron_when} "
                             + patrol_cron_command.replace("%", "\\%")},
            "launchd": _launchd_draft(
                "local.orina.patrol", patrol_argv, home_env,
                args.interval, 37),
            "windows": _windows_task_draft(
                "orina-patrol", patrol_argv, home_env,
                args.interval, 37),
            "before_install_patrol_command": patrol_before,
        }
    steps = {
        "ja": {
            "systemd": [
                "上の2ファイルを ~/.config/systemd/user/ へ"
                " orina-check.service / orina-check.timer として保存する",
                "systemctl --user daemon-reload",
                "systemctl --user enable --now orina-check.timer",
                "systemctl --user list-timers orina-check.timer で"
                "次回時刻を確かめる",
                "ログアウト中も回すなら loginctl enable-linger"
                " (要否は本人が決める)",
            ],
            "cron": [
                "crontab -e で上の1行を足す (既に orina check の行が"
                "あれば重ねず置き換える)",
                "crontab -l で入った行を確かめる",
            ],
            "launchd": [
                "上の plist を ~/Library/LaunchAgents/"
                "local.orina.check.plist として保存する"
                " (既にあれば重ねず置き換える)",
                "plutil -lint ~/Library/LaunchAgents/"
                "local.orina.check.plist で書式を確かめる",
                "launchctl bootstrap gui/$(id -u) "
                "~/Library/LaunchAgents/local.orina.check.plist",
                "launchctl print gui/$(id -u)/local.orina.check で"
                "登録と次回時刻を確かめる",
                "外すときは launchctl bootout gui/$(id -u)/"
                "local.orina.check してから plist を消す",
            ],
            "windows": [
                "上の XML を orina-check.xml として UTF-16 (Unicode) "
                "で保存する (既にあれば重ねず置き換える)",
                'schtasks /Create /TN "Orina\\orina-check" '
                "/XML orina-check.xml /F",
                'schtasks /Query /TN "Orina\\orina-check" /V /FO LIST '
                "で登録と次回時刻を確かめる (ログオン中だけ回る)",
                '外すときは schtasks /Delete /TN "Orina\\orina-check" '
                "/F してから XML を消す",
            ],
        },
        "en": {
            "systemd": [
                "Save the two files above as orina-check.service / "
                "orina-check.timer under ~/.config/systemd/user/",
                "systemctl --user daemon-reload",
                "systemctl --user enable --now orina-check.timer",
                "Check the next run with: systemctl --user "
                "list-timers orina-check.timer",
                "To keep it running while logged out: loginctl "
                "enable-linger (your call)",
            ],
            "cron": [
                "Add the line above with crontab -e (replace any "
                "existing orina check line instead of duplicating it)",
                "Verify with crontab -l",
            ],
            "launchd": [
                "Save the plist above as ~/Library/LaunchAgents/"
                "local.orina.check.plist (replace any existing one "
                "instead of duplicating it)",
                "Check the format: plutil -lint "
                "~/Library/LaunchAgents/local.orina.check.plist",
                "launchctl bootstrap gui/$(id -u) "
                "~/Library/LaunchAgents/local.orina.check.plist",
                "Verify registration and the next run: launchctl "
                "print gui/$(id -u)/local.orina.check",
                "To remove it: launchctl bootout gui/$(id -u)/"
                "local.orina.check, then delete the plist",
            ],
            "windows": [
                "Save the XML above as orina-check.xml in UTF-16 "
                "(Unicode) encoding (replace any existing one "
                "instead of duplicating it)",
                'schtasks /Create /TN "Orina\\orina-check" '
                "/XML orina-check.xml /F",
                'Verify registration and the next run: schtasks '
                '/Query /TN "Orina\\orina-check" /V /FO LIST '
                "(it runs only while you are logged on)",
                'To remove it: schtasks /Delete /TN '
                '"Orina\\orina-check" /F, then delete the XML',
            ],
        },
    }[args.lang]
    return {
        "installed": False,
        "interval": args.interval,
        "source": source,
        "windows_hosts_in_config": windows_hosts,
        "check_argv": argv,
        "systemd": {
            "service_file": "~/.config/systemd/user/"
                            "orina-check.service",
            "service": service,
            "timer_file": "~/.config/systemd/user/"
                          "orina-check.timer",
            "timer": timer,
            "install_steps": steps["systemd"],
        },
        "cron": {"line": cron_line,
                 "install_steps": steps["cron"]},
        # macOS には journald が無い。取得先が journal のまま
        # launchd へ入れると check が毎回止まるため、その場合は
        # --log 指定で下書きを取り直す必要があると明示する
        "launchd": {
            **_launchd_draft("local.orina.check", argv, home_env,
                             args.interval, 7),
            "journal_source_unavailable_on_macos": journal,
            "install_steps": steps["launchd"],
        },
        # Windows にも journald は無い。launchd と同じく、その
        # まま入れず --log で取り直す必要があると明示する
        "windows": {
            **_windows_task_draft("orina-check", argv, home_env,
                                  args.interval, 7),
            "journal_source_unavailable_on_windows": journal,
            "install_steps": steps["windows"],
        },
        "patrol": patrol_payload,
        "before_install_check_command": before_check_command,
        "after_install_doctor_command": doctor_command,
    }


def _render_schedule_draft(payload: dict, lang: str) -> str:
    en = lang == "en"
    lines = [
        ("Schedule draft only; nothing was installed. Install "
         "only one of systemd, cron, launchd (macOS), or the "
         "Windows Task Scheduler." if en else
         "定期実行の下書きだけを出した。設置はしていない。"
         "systemd・cron・launchd (macOS)・Windows "
         "タスクスケジューラのどれか一つだけを入れる。"),
    ]
    if payload["windows_hosts_in_config"]:
        lines.append(
            (f"check also reads the "
             f"{payload['windows_hosts_in_config']} Windows host(s) "
             "in the config (targets are not shown)." if en else
             f"check は設定内の Windows機 "
             f"{payload['windows_hosts_in_config']} 台も読む"
             " (接続先は出さない)。"))
    lines += [
        "",
        (("Before installing either one, run this one command "
          "once by hand. It is the same check the timer will run "
          "(same source and locations), so a wrong source or "
          "location fails here instead of on the first timer run. "
          "It records to the ledger/state like a normal check; "
          "it does not send a notification or install anything:")
         if en else
         ("どちらを設置する前にも、まずこの1コマンドを手で1回"
          "回す。タイマーが回すのと同じ check (同じ取得先・"
          "置き場) なので、取得先や置き場の誤りはタイマー初回"
          "ではなくここで分かる。通常の check と同じく台帳・"
          "状態へ記録するが、通知の送信や設置はしない:")),
        f"  {payload['before_install_check_command']}",
        "",
        ("[systemd user timer]" if en else "[systemd user timer]"),
        f"--- {payload['systemd']['service_file']}",
        payload["systemd"]["service"].rstrip(),
        f"--- {payload['systemd']['timer_file']}",
        payload["systemd"]["timer"].rstrip(),
        ("Install (you run these):" if en else "設置 (本人が行う):"),
    ]
    lines += [f"  {i}. {s}" for i, s in
              enumerate(payload["systemd"]["install_steps"], 1)]
    lines += [
        "",
        "[cron]",
        payload["cron"]["line"],
        ("Install (you run these):" if en else "設置 (本人が行う):"),
    ]
    lines += [f"  {i}. {s}" for i, s in
              enumerate(payload["cron"]["install_steps"], 1)]
    launchd = payload["launchd"]
    lines += [
        "",
        ("[launchd (macOS LaunchAgent)]" if en else
         "[launchd (macOS LaunchAgent)]"),
        f"--- {launchd['plist_file']}",
        launchd["plist"].rstrip(),
    ]
    if launchd["journal_source_unavailable_on_macos"]:
        lines.append(
            ("Note: this draft reads journald, which macOS does "
             "not have. On macOS, re-run schedule-draft with --log "
             "pointing at the SSH auth log instead of installing "
             "this plist as-is." if en else
             "注意: この下書きの取得先は journald で、macOS には"
             "無い。macOS ではこの plist をそのまま入れず、--log で"
             "SSH認証ログを指定して schedule-draft を取り直す。"))
    lines.append(("Install (you run these):" if en else
                  "設置 (本人が行う):"))
    lines += [f"  {i}. {s}" for i, s in
              enumerate(launchd["install_steps"], 1)]
    windows = payload["windows"]
    lines += [
        "",
        ("[Windows Task Scheduler]" if en else
         "[Windows タスクスケジューラ]"),
        f"--- {windows['xml_file']}",
        windows["xml"].rstrip(),
    ]
    if windows["journal_source_unavailable_on_windows"]:
        lines.append(
            ("Note: this draft reads journald, which Windows "
             "does not have. On Windows, re-run schedule-draft "
             "with --windows-event-log (reads the local "
             "OpenSSH/Operational event log) or --log pointing "
             "at the SSH auth log instead of installing this "
             "XML as-is." if en else
             "注意: この下書きの取得先は journald で、Windows "
             "には無い。Windows ではこの XML をそのまま入れず、"
             "--windows-event-log (ローカルの "
             "OpenSSH/Operational イベントログを読む) か "
             "--log でSSH認証ログを指定して schedule-draft を"
             "取り直す。"))
    lines.append(("Install (you run these):" if en else
                  "設置 (本人が行う):"))
    lines += [f"  {i}. {s}" for i, s in
              enumerate(windows["install_steps"], 1)]
    patrol = payload.get("patrol")
    if patrol:
        lines += [
            "",
            (("[patrol: read-only patrol on the same interval, "
              "offset from check so they do not record at the same "
              "time. Install it the same way as check (systemd, "
              "cron, launchd, or Windows, matching the one "
              "you chose); "
              "nothing was "
              "installed. Before installing, run this once by hand; "
              "it records findings to the ledger like a normal "
              "patrol and sends nothing:") if en else
             ("[patrol: check と同じ間隔で、同時記録を避けて時刻を"
              "ずらした読み取り巡回。設置は check と同じ方式 "
              "(systemd・cron・launchd・Windows の選んだもの) "
              "で行い、"
              "ここでは設置"
              "していない。設置前に手で1回回す。通常の patrol と"
              "同じく所見を台帳へ記録するが送信はしない:")),
            f"  {patrol['before_install_patrol_command']}",
        ]
        if patrol["tailnet"]:
            lines.append(
                ("Note: --tailnet is included, so the first patrol "
                 "run records the current devices as the baseline "
                 "(acceptance). Confirm there is no unknown device "
                 "before installing." if en else
                 "注意: --tailnet 入りのため初回 patrol で現構成が"
                 "ベースラインになる (受け入れを含む)。設置前に"
                 "覚えのない端末が無いか確かめる。"))
        lines += [
            f"--- {patrol['systemd']['service_file']}",
            patrol["systemd"]["service"].rstrip(),
            f"--- {patrol['systemd']['timer_file']}",
            patrol["systemd"]["timer"].rstrip(),
            ("[patrol cron]" if en else "[patrol cron]"),
            patrol["cron"]["line"],
            ("[patrol launchd (macOS)]" if en else
             "[patrol launchd (macOS)]"),
            f"--- {patrol['launchd']['plist_file']}",
            patrol["launchd"]["plist"].rstrip(),
            ("[patrol Windows Task Scheduler]" if en else
             "[patrol Windows タスクスケジューラ]"),
            f"--- {patrol['windows']['xml_file']}",
            patrol["windows"]["xml"].rstrip(),
        ]
    lines += [
        "",
        (("After installing either one, confirm the setup "
          "(baseline, ledger, notification settings, unreacted "
          "findings) with this one read-only command. It does "
          "not verify the timer itself; use list-timers / "
          "crontab -l / launchctl print / schtasks /Query "
          "above for that:")
         if en else
         ("どちらを設置した場合も、設置後に導入状態 "
          "(ベースライン・台帳・通知設定・未反応) を"
          "読み取りのみのこの1コマンドで確認する。"
          "タイマー自体の設置は確かめないので、それは上の "
          "list-timers / crontab -l / launchctl print / "
          "schtasks /Query で見る:")),
        f"  {payload['after_install_doctor_command']}",
    ]
    return "\n".join(lines) + "\n"


def _schedule_draft(args, out, err) -> int:
    # 台帳チェーンが切れている導入先では、定期実行の設置提示へ
    # 進まない。check / patrol は記録前に止まるため、設置しても
    # 毎回止まる下書きを承認提示として出さず、verify を先に出す
    # (doctor と同じ優先順位。台帳が無い新規導入は通る。設定が
    # 読めず台帳の置き場が不明なときは、明示した台帳か既定の
    # 台帳が壊れている場合だけここで止め、それ以外は設定側の
    # エラーへ落とす)
    try:
        ledger_path = _paths(args, _load_config(args))[0]
    except ConfigError:
        ledger_path = args.ledger or os.path.join(
            _home(), "ledger.jsonl")
    if not ledger.verify(ledger_path)["ok"]:
        prefix = ["orina"]
        for flag in ("config", "ledger"):
            value = getattr(args, flag, "")
            if value:
                prefix += [f"--{flag}", value]
        verify_command = shlex.join(prefix + ["verify"])
        if getattr(args, "lang", "ja") == "en":
            err.write(
                "The ledger chain is broken, so no schedule "
                "draft is shown. Run verify first: "
                f"{verify_command}\n")
        else:
            err.write(
                "台帳チェーンが切れているため定期実行の下書きを"
                f"出さない。先に verify を実行する: "
                f"{verify_command}\n")
        return 1
    try:
        payload = _schedule_draft_payload(args)
    except ConfigError as exc:
        err.write(f"{exc}\n")
        return 2
    if args.json:
        out.write(json.dumps(payload, ensure_ascii=False,
                             indent=2) + "\n")
    else:
        out.write(_render_schedule_draft(payload, args.lang))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="orina",
        description="Orina — SSH認証ログの見守り。記録のみで、"
                    "遮断や設定変更はしない。")
    parser.add_argument("--config", default="",
                        help="設定JSON (既定 ~/.orina/config.json、"
                             "無ければ既定値)")
    parser.add_argument("--ledger", default="",
                        help="台帳JSONL (既定 ~/.orina/ledger.jsonl)")
    parser.add_argument("--state", default="",
                        help="重複排除の状態ファイル")
    parser.add_argument("--baseline", default="",
                        help="既知接続元のベースラインJSON")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser(
        "init", help="直近の成功ログインと公開鍵から設定と"
                     "ベースラインを自動生成する (既存は上書きしない)")
    init.add_argument("--log", action="append", default=[],
                      help="SSHログファイル (複数可。無ければ journal)")
    init.add_argument("--journal", action="store_true",
                      help="journald の sshd ログを読む (既定)")
    init.add_argument("--windows-event-log", action="store_true",
                      help="Windows単体でローカルの "
                           "OpenSSH/Operational イベントログを"
                           "読む (読み取りのみ)")
    init.add_argument("--since", default="7 days ago",
                      help="journal の対象期間 (既定 7 days ago)")
    init.add_argument("--authorized-keys", action="append", default=[],
                      help="公開鍵ファイル (複数可。既定 "
                           "~/.ssh/authorized_keys があれば読む)")
    init.add_argument("--no-authorized-keys", action="store_true",
                      help="authorized_keys を読まない")
    init.add_argument("--user-unit-dir", action="append", default=[],
                      metavar="PATH",
                      help="登録する systemd user ユニットの置き場"
                           " (複数指定可。未指定なら "
                           "~/.config/systemd/user と "
                           "~/.local/share/systemd/user)")
    init.add_argument("--no-user-units", action="store_true",
                      help="systemd user ユニットを登録しない")
    init.add_argument("--no-crontab", action="store_true",
                      help="crontab を登録しない")
    init.add_argument("--no-shell-rc", action="store_true",
                      help="シェル起動ファイルを登録しない")
    init.add_argument("--no-autostart", action="store_true",
                      help="XDG autostart を登録しない")
    init.add_argument("--no-git-config", action="store_true",
                      help="git 設定の実行系キーを登録しない")
    init.add_argument("--no-environment-d", action="store_true",
                      help="environment.d の危険な環境変数を"
                           "登録しない")
    init.add_argument("--no-ssh-config", action="store_true",
                      help="SSH クライアント設定の実行系指令を"
                           "登録しない")
    init.add_argument("--no-dbus-services", action="store_true",
                      help="D-Bus ユーザーサービスの実行系行を"
                           "登録しない")
    init.add_argument("--no-desktop-entries", action="store_true",
                      help="デスクトップ項目の実行系行を"
                           "登録しない")
    init.add_argument("--no-python-startup", action="store_true",
                      help="Python 起動時実行 (.pth の import 行・"
                           "usercustomize.py 等) を登録しない")
    init.add_argument("--no-native-messaging",
                      action="store_true",
                      help="ブラウザ Native Messaging ホスト"
                           "定義を登録しない")
    init.add_argument("--no-fish-startup", action="store_true",
                      help="fish 起動ファイル (config.fish・"
                           "conf.d・functions) を登録しない")

    init.add_argument("--no-gradle-init", action="store_true",
                      help="Gradle 初期化スクリプト "
                           "(~/.gradle/init.gradle・init.d) を"
                           "登録しない")
    init.add_argument("--no-editor-startup",
                      action="store_true",
                      help="エディタ起動ファイル (.vimrc・"
                           "nvim init/plugin・Emacs init) を"
                           "登録しない")
    init.add_argument("--no-terminal-startup",
                      action="store_true",
                      help="tmux/screen 起動ファイル "
                           "(.tmux.conf・.screenrc) を"
                           "登録しない")
    init.add_argument("--no-credential-exec",
                      action="store_true",
                      help="クラウドCLI資格情報の実行系設定 "
                           "(AWS credential_process・"
                           "kubeconfig exec・Docker "
                           "credential helper) を登録しない")
    init.add_argument("--no-session-startup",
                      action="store_true",
                      help="ログイン時起動スクリプト "
                           "(.xprofile・.xinitrc・"
                           "plasma-workspace・"
                           "autostart-scripts) を登録しない")

    init.add_argument("--no-systemd-generators",
                      action="store_true",
                      help="systemd user generator "
                           "(user-generators・"
                           "user-environment-generators) を"
                           "登録しない")
    init.add_argument("--no-package-config",
                      action="store_true",
                      help="パッケージマネージャ取得先設定 "
                           "(pip・uv・npm・Cargo・RubyGems・"
                           "conda) を登録しない")
    init.add_argument("--no-alt-shell-startup",
                      action="store_true",
                      help="PowerShell・Nushell・xonsh・"
                           "Elvish 起動ファイルを登録しない")
    init.add_argument("--no-windows-autostart",
                      action="store_true",
                      help="Windows 自動起動項目 (レジストリ "
                           "Run/RunOnce・スタートアップ"
                           "フォルダ) を登録しない")
    init.add_argument("--no-windows-tasks",
                      action="store_true",
                      help="Windows タスクスケジューラ定義 "
                           "(System32\\Tasks) を登録しない")
    init.add_argument("--no-windows-services",
                      action="store_true",
                      help="Windows サービス登録 "
                           "(HKLM\\SYSTEM\\CurrentControlSet"
                           "\\Services) を登録しない")
    init.add_argument("--no-windows-registry-persistence",
                      action="store_true",
                      help="Windows レジストリ永続化項目 "
                           "(Winlogon・IFEO Debugger・"
                           "AppInit_DLLs・Active Setup・"
                           "BootExecute・LSA パッケージ) を"
                           "登録しない")
    init.add_argument("--no-windows-wmi-persistence",
                      action="store_true",
                      help="Windows WMI イベント購読 "
                           "(root\\subscription のフィルター・"
                           "コンシューマー・バインディング) を"
                           "登録しない")
    init.add_argument("--no-ld-preload",
                      action="store_true",
                      help="ld.so.preload・ld.so.conf 検索パス"
                           "を登録しない")
    init.add_argument("--no-system-cron",
                      action="store_true",
                      help="システム cron (/etc/crontab・"
                           "cron.d・cron.daily 等) を登録しない")
    init.add_argument("--no-system-units",
                      action="store_true",
                      help="システム systemd ユニット "
                           "(/etc/systemd/system 等) を"
                           "登録しない")
    init.add_argument("--no-pam-config",
                      action="store_true",
                      help="PAM 設定 (/etc/pam.d・"
                           "/etc/security) を登録しない")
    init.add_argument("--no-sudoers-config",
                      action="store_true",
                      help="sudoers (/etc/sudoers・"
                           "/etc/sudoers.d) を登録しない")
    init.add_argument("--no-privileged-accounts",
                      action="store_true",
                      help="特権アカウント (/etc/passwd・"
                           "/etc/group) を登録しない")
    init.add_argument("--no-udev-rules",
                      action="store_true",
                      help="udev ルール (udev/rules.d) を"
                           "登録しない")
    init.add_argument("--no-kernel-module-config",
                      action="store_true",
                      help="カーネルモジュール設定 "
                           "(modprobe.d・modules-load.d・"
                           "/etc/modules) を登録しない")
    init.add_argument("--no-apt-config",
                      action="store_true",
                      help="apt 設定 (/etc/apt/apt.conf・"
                           "apt.conf.d) を登録しない")
    init.add_argument("--no-system-shell-startup",
                      action="store_true",
                      help="システム共通シェル起動ファイル "
                           "(/etc/profile・profile.d・"
                           "bash.bashrc・zsh・fish) を"
                           "登録しない")
    init.add_argument("--no-ca-trust",
                      action="store_true",
                      help="ローカルCA信頼アンカー "
                           "(/usr/local/share/"
                           "ca-certificates 等) を登録しない")
    init.add_argument("--no-name-resolution",
                      action="store_true",
                      help="名前解決設定 (/etc/hosts・"
                           "resolv.conf・nsswitch.conf・"
                           "systemd-resolved) を登録しない")
    init.add_argument("--no-system-package-repos",
                      action="store_true",
                      help="システムパッケージ取得先 "
                           "(apt sources・dnf/yum・"
                           "pacman・apk 等) を登録しない")
    init.add_argument("--no-system-generators",
                      action="store_true",
                      help="システム systemd generator "
                           "(/etc/systemd の "
                           "system-generators・"
                           "system-environment-generators 等) "
                           "を登録しない")
    init.add_argument("--no-polkit-rules",
                      action="store_true",
                      help="polkit ルール "
                           "(/etc/polkit-1/rules.d・"
                           "localauthority 等) を登録しない")
    init.add_argument("--no-network-hooks",
                      action="store_true",
                      help="ネットワーク接続時フック "
                           "(/etc/NetworkManager/dispatcher.d・"
                           "ifupdown・dhclient・ppp 等) を"
                           "登録しない")
    init.add_argument("--no-logrotate-config",
                      action="store_true",
                      help="logrotate 設定 "
                           "(/etc/logrotate.conf・"
                           "logrotate.d) を登録しない")
    init.add_argument("--no-sysctl-config",
                      action="store_true",
                      help="sysctl 設定 "
                           "(/etc/sysctl.conf・"
                           "sysctl.d) を登録しない")
    init.add_argument("--no-sysv-init",
                      action="store_true",
                      help="SysV init スクリプト "
                           "(/etc/init.d・rc*.d・"
                           "rc.local) を登録しない")
    init.add_argument("--no-tmpfiles-sysusers",
                      action="store_true",
                      help="tmpfiles/sysusers 設定 "
                           "(tmpfiles.d・sysusers.d) を"
                           "登録しない")
    init.add_argument("--no-boot-hooks",
                      action="store_true",
                      help="起動イメージ生成フック "
                           "(initramfs-tools・dracut・"
                           "kernel-install) を登録しない")
    init.add_argument("--no-boot-loader",
                      action="store_true",
                      help="ブートローダー設定 "
                           "(grub.d・/etc/default/grub・"
                           "systemd-boot エントリ等) を"
                           "登録しない")
    init.add_argument("--no-motd-scripts",
                      action="store_true",
                      help="MOTD スクリプト "
                           "(/etc/update-motd.d) を"
                           "登録しない")
    init.add_argument("--no-binfmt-config",
                      action="store_true",
                      help="binfmt 設定 "
                           "(binfmt.d) を登録しない")
    init.add_argument("--no-scheduled-jobs",
                      action="store_true",
                      help="at ジョブと incron テーブルを"
                           "登録しない")
    init.add_argument("--no-launchd-jobs",
                      action="store_true",
                      help="macOS launchd ジョブ "
                           "(LaunchAgents/Daemons) を"
                           "登録しない")
    init.add_argument("--no-audit-config",
                      action="store_true",
                      help="Linux 監査設定 "
                           "(etc/audit・etc/audisp) を"
                           "登録しない")
    init.add_argument("--no-syslog-config",
                      action="store_true",
                      help="ログデーモン設定 "
                           "(etc/rsyslog.conf・etc/rsyslog.d・"
                           "etc/syslog-ng) を登録しない")
    init.add_argument("--no-firewall-config",
                      action="store_true",
                      help="ファイアウォール設定 "
                           "(etc/nftables.conf・etc/iptables・"
                           "etc/ufw・etc/firewalld) を登録しない")
    init.add_argument("--no-vpn-config",
                      action="store_true",
                      help="VPN 設定 "
                           "(etc/wireguard・etc/openvpn・"
                           "etc/ipsec.conf・etc/swanctl) を"
                           "登録しない")
    init.add_argument("--no-fail2ban-config",
                      action="store_true",
                      help="fail2ban 設定 "
                           "(etc/fail2ban の jail・"
                           "action・filter) を登録しない")
    init.add_argument("--no-cloud-init-config",
                      action="store_true",
                      help="cloud-init 設定 "
                           "(etc/cloud の cloud.cfg・"
                           "cloud.cfg.d) を登録しない")
    init.add_argument("--no-container-runtime-config",
                      action="store_true",
                      help="コンテナ実行基盤設定 "
                           "(etc/docker・etc/containerd・"
                           "etc/containers) を登録しない")
    init.add_argument("--no-mail-config",
                      action="store_true",
                      help="メール転送・配送設定 "
                           "(etc/aliases・etc/postfix・"
                           "etc/dovecot) を登録しない")
    init.add_argument("--no-web-server-config",
                      action="store_true",
                      help="Webサーバー設定 "
                           "(etc/nginx・etc/apache2・"
                           "etc/httpd・etc/caddy・"
                           "etc/lighttpd) を登録しない")
    init.add_argument("--no-database-config",
                      action="store_true",
                      help="DBサーバー設定 "
                           "(etc/redis・etc/postgresql・"
                           "etc/mysql・etc/mongod.conf・"
                           "etc/elasticsearch) を"
                           "登録しない")
    init.add_argument("--no-directory-service-config",
                      action="store_true",
                      help="ディレクトリ認証設定 "
                           "(etc/sssd・etc/krb5.conf・"
                           "etc/ldap.conf・etc/nslcd.conf) を"
                           "登録しない")
    init.add_argument("--no-display-manager-config",
                      action="store_true",
                      help="ディスプレイマネージャー設定 "
                           "(etc/gdm3・etc/sddm.conf・"
                           "etc/lightdm・etc/greetd) を"
                           "登録しない")
    init.add_argument("--no-file-sharing-config",
                      action="store_true",
                      help="ファイル共有設定 "
                           "(etc/exports・etc/samba・"
                           "etc/vsftpd.conf・etc/proftpd) を"
                           "登録しない")
    init.add_argument("--no-proxy-config",
                      action="store_true",
                      help="プロキシ設定 "
                           "(etc/squid・etc/haproxy・"
                           "etc/privoxy・etc/tinyproxy) を"
                           "登録しない")
    init.add_argument("--no-dns-server-config",
                      action="store_true",
                      help="DNSサーバー設定 "
                           "(etc/bind・etc/unbound・"
                           "etc/dnsmasq・etc/powerdns) を"
                           "登録しない")
    init.add_argument("--no-dhcp-server-config",
                      action="store_true",
                      help="DHCPサーバー設定 "
                           "(etc/dhcp・etc/kea) を"
                           "登録しない")
    init.add_argument("--no-time-sync-config",
                      action="store_true",
                      help="時刻同期設定 "
                           "(etc/chrony・etc/ntp.conf・etc/systemd/timesyncd.conf) を"
                           "登録しない")
    init.add_argument("--no-backup-config",
                      action="store_true",
                      help="バックアップ設定 "
                           "(etc/borgmatic・etc/rclone.conf・etc/rsnapshot.conf) を"
                           "登録しない")
    init.add_argument("--no-monitoring-config",
                      action="store_true",
                      help="監視設定 "
                           "(etc/snmp・etc/zabbix・etc/telegraf) を"
                           "登録しない")
    init.add_argument("--no-message-broker-config",
                      action="store_true",
                      help="メッセージ基盤設定 "
                           "(etc/mosquitto・etc/rabbitmq・"
                           "etc/kafka) を"
                           "登録しない")
    init.add_argument("--no-ci-runner-config",
                      action="store_true",
                      help="CIランナー設定 "
                           "(etc/gitlab-runner・"
                           "etc/buildkite-agent・"
                           "etc/circleci-runner) を"
                           "登録しない")
    init.add_argument("--no-mac-policy-config",
                      action="store_true",
                      help="強制アクセス制御設定 "
                           "(etc/apparmor.d・etc/selinux) を"
                           "登録しない")
    init.add_argument("--no-package-signing-keys",
                      action="store_true",
                      help="パッケージ署名鍵 "
                           "(etc/apt/trusted.gpg.d・"
                           "etc/apt/keyrings・"
                           "etc/pki/rpm-gpg) を"
                           "登録しない")
    init.add_argument("--no-account-defaults",
                      action="store_true",
                      help="アカウント作成時の既定値 "
                           "(etc/login.defs・"
                           "etc/default/useradd・"
                           "etc/adduser.conf・etc/skel) を"
                           "登録しない")
    init.add_argument("--no-mount-config",
                      action="store_true",
                      help="起動時マウント設定 "
                           "(etc/fstab・etc/crypttab) を"
                           "登録しない")
    init.add_argument("--no-openssl-config",
                      action="store_true",
                      help="OpenSSL設定 "
                           "(etc/ssl/openssl.cnf 等) を"
                           "登録しない")
    init.add_argument("--no-gnupg-config",
                      action="store_true",
                      help="GnuPG設定 "
                           "(~/.gnupg/*.conf・"
                           "etc/gnupg/*.conf 等) を"
                           "登録しない")
    init.add_argument("--no-ssh-host-trust",
                      action="store_true",
                      help="SSHホスト信頼 "
                           "(~/.ssh/known_hosts・"
                           "etc/ssh/ssh_known_hosts 等) を"
                           "登録しない")
    init.add_argument("--no-http-client-config",
                      action="store_true",
                      help="HTTPクライアント設定 "
                           "(~/.curlrc・~/.wgetrc・"
                           "etc/wgetrc) を登録しない")
    init.add_argument("--no-browser-extensions",
                      action="store_true",
                      help="ブラウザ拡張機能 "
                           "(Chromium系・Firefox の"
                           "プロファイル配下) を登録しない")
    init.add_argument("--no-ide-extensions",
                      action="store_true",
                      help="IDE拡張機能 "
                           "(VS Code系・JetBrains系の"
                           "拡張機能置き場) を登録しない")
    init.add_argument("--no-mcp-servers",
                      action="store_true",
                      help="MCPサーバー設定 "
                           "(Claude・Cursor・Codex等の"
                           "AIツール設定ファイル) を"
                           "登録しない")
    init.add_argument("--no-agent-hooks",
                      action="store_true",
                      help="AIエージェントhooks設定 "
                           "(Claude Code・Gemini CLI・"
                           "Cursor の設定ファイル) を"
                           "登録しない")
    init.add_argument("--no-agent-permissions",
                      action="store_true",
                      help="AIエージェント権限設定 "
                           "(Claude Code・Codex・Gemini CLI・"
                           "Cursor・OpenCode の設定ファイル) を"
                           "登録しない")
    init.add_argument("--no-agent-instructions",
                      action="store_true",
                      help="AIエージェント指示・スキル "
                           "(Claude Code・Codex・Gemini CLI・"
                           "Cursor・OpenCode の指示ファイルと"
                           "スキル置き場) を登録しない")
    init.add_argument("--no-dev-autoexec",
                      action="store_true",
                      help="開発ツール自動実行設定 "
                           "(direnv・mise・VS Code/Cursor の"
                           "ユーザータスク・git テンプレート "
                           "hooks) を登録しない")
    init.add_argument("--no-kubeconfig-trust",
                      action="store_true",
                      help="kubeconfig 接続先 "
                           "(~/.kube/config の server・"
                           "proxy-url・CA・TLS 検証) を"
                           "登録しない")
    init.add_argument("--no-helm-repos",
                      action="store_true",
                      help="Helm リポジトリ "
                           "(repositories.yaml の url・"
                           "CA・TLS 検証) を"
                           "登録しない")
    init.add_argument("--no-terraform-config",
                      action="store_true",
                      help="Terraform CLI 設定 "
                           "(~/.terraformrc の provider "
                           "ミラー・dev_overrides・資格情報"
                           "ヘルパー) を登録しない")
    init.add_argument("--no-ansible-config",
                      action="store_true",
                      help="Ansible 設定 "
                           "(~/.ansible.cfg の roles_path・"
                           "プラグイン置き場・"
                           "vault_password_file) を"
                           "登録しない")
    init.add_argument("--no-vagrant-config",
                      action="store_true",
                      help="Vagrant 設定 "
                           "(~/.vagrant.d/Vagrantfile・"
                           "plugins.json のプラグインと"
                           "取得先) を登録しない")
    init.add_argument("--no-packer-plugins",
                      action="store_true",
                      help="Packer プラグイン "
                           "(~/.config/packer/plugins 等の"
                           "実行ファイル) を登録しない")
    init.add_argument("--upgrade", action="store_true",
                      help="既存ベースラインへ不足している入口"
                           " (永続化・供給網) の登録だけを足す。"
                           "既存の登録は変えない。現在の状態を"
                           "既知として承認する操作")
    init.add_argument("--dry-run", action="store_true",
                      help="--upgrade で追加される件数だけを出し、"
                           "書き込まない")

    check = sub.add_parser(
        "check", help="ログを集計して判定し、台帳へ記録する")
    check.add_argument("--log", action="append", default=[],
                       help="SSHログファイル (複数可)")
    check.add_argument("--journal", action="store_true",
                       help="journald の sshd ログを読む "
                            "(取得先の指定が無ければ既定)")
    check.add_argument("--since", default="24 hours ago",
                       help="journal の対象期間")
    check.add_argument("--windows-event-log", action="store_true",
                       help="Windows単体でローカルの "
                            "OpenSSH/Operational イベントログを"
                            "読む (読み取りのみ)")
    check.add_argument("--windows-ssh", default="",
                       help="Windows機のSSH対象 (例: user@100.x.x.x)")
    check.add_argument("--ssh-known-hosts", default="")
    check.add_argument("--ssh-proxy", default="")
    check.add_argument("--ssh-identity", default="")
    check.add_argument("--known", action="append", default=[],
                       help="既知の接続元IP (複数可)")
    check.add_argument("--known-fingerprint", action="append",
                       default=[], help="既知の鍵指紋 (複数可)")
    check.add_argument("--off-hours", default="",
                       help="時間外の時をカンマ区切りで (例: 2,3,4,5)")

    schedule = sub.add_parser(
        "schedule-draft",
        help="check の定期実行 (systemd user timer と cron) の"
             "下書きを出す。取得先と置き場を引き継ぎ、設置はしない")
    schedule.add_argument("--log", action="append", default=[],
                          help="SSHログファイル (複数可。check と同じ)")
    schedule.add_argument("--journal", action="store_true",
                          help="journald の sshd ログを読む "
                               "(取得先の指定が無ければ既定。"
                               "設定に windows_hosts があれば"
                               "そちらだけ読む形になる)")
    schedule.add_argument("--windows-event-log",
                          action="store_true",
                          help="Windows単体でローカルの "
                               "OpenSSH/Operational "
                               "イベントログを読む形の下書き "
                               "(check と同じ)")
    schedule.add_argument("--since", default="",
                          help="journal の対象期間 (既定は間隔より"
                               "少し長く取る)")
    schedule.add_argument("--interval", choices=("hourly", "daily"),
                          default="hourly",
                          help="実行間隔 (既定 hourly)")
    schedule.add_argument(
        "--executable", default="~/.orina-venv/bin/orina",
        help="orina の絶対パス (既定は venv の orina)")
    schedule.add_argument("--patrol", action="store_true",
                          help="check に加え patrol (待ち受け・更新・"
                               "秘密権限等の読み取り巡回) の定期実行"
                               "下書きも出す。設置はしない")
    schedule.add_argument("--patrol-tailnet", action="store_true",
                          help="patrol 下書きへ --tailnet も入れる "
                               "(--patrol と一緒。初回実行で現構成が"
                               "ベースラインになる受け入れを含むため"
                               "明示指定時だけ)")
    schedule.add_argument("--patrol-secret-path", action="append",
                          default=[], metavar="PATH",
                          help="patrol 下書きへ入れる秘密情報ファイル "
                               "(権限のみ点検、複数可。--patrol と一緒)")
    schedule.add_argument("--patrol-restore-record", default="",
                          metavar="PATH",
                          help="patrol 下書きへ入れる復元テスト記録 "
                               "(--patrol と一緒)")
    schedule.add_argument("--patrol-revocation-inventory", default="",
                          metavar="PATH",
                          help="patrol 下書きへ入れる失効先"
                               "インベントリ (--patrol と一緒)")
    schedule.add_argument("--lang", choices=orina_notify.LANGUAGES,
                          default="ja", help="表示言語 (既定ja)")
    schedule.add_argument("--json", action="store_true",
                          help="下書きをJSONで出す")

    sub.add_parser("init-config",
                   help="設定JSONの雛形を書く (既存は上書きしない)")

    sub.add_parser("report", help="観測と誤報率の集計を表示する")

    react = sub.add_parser(
        "react", help="boundary への反応を記録する。"
                      "通知の8字コードか task_id 全文")
    react.add_argument("task_id",
                       help="通知の反応コード (8字) か task_id 全文")
    react.add_argument("reaction", choices=["ok", "fix", "stop"],
                       help="ok=問題なし fix=直し stop=本当にまずい")
    react.add_argument("--fix-kind", choices=list(feedback.FIX_KINDS),
                       default="",
                       help="fix の内訳: judgment=判定の問題 "
                            "wording=文面の問題 (fix のときだけ)")
    react.add_argument("--correct", action="store_true",
                       help="既存の反応への訂正として明示して記録する "
                            "(付けない重複記録は追記せず既存を出す)")

    sub.add_parser("verify", help="台帳チェーンを検証する")

    doctor = sub.add_parser(
        "doctor",
        help="ベースライン・台帳チェーン・通知設定・未反応を"
             "読み取りだけで1画面にまとめ、次の一手を1つ出す。"
             "送信・変更はしない")
    doctor.add_argument("--lang", choices=orina_notify.LANGUAGES,
                        default="ja", help="表示言語 (既定ja)")
    doctor.add_argument("--json", action="store_true",
                        help="結果をJSONで出す (値は含まない)")

    patrol = sub.add_parser(
        "patrol", help="巡回して所見と対処案を出す。実行はしない")
    patrol.add_argument("--windows-ssh", default="",
                        help="Windows機のSSH対象 (例: user@100.x.x.x)")
    patrol.add_argument("--ssh-known-hosts", default="")
    patrol.add_argument("--ssh-proxy", default="")
    patrol.add_argument("--ssh-identity", default="")
    patrol.add_argument("--tailnet", action="store_true",
                        help="tailnet端末の新規参加・消滅と到達範囲"
                             " (共有・出口・サブネット経路) も巡回する")
    patrol.add_argument("--accept-tailnet-changes",
                        action="store_true",
                        help="確認済みのtailnet端末の変化を"
                             "ベースラインへ受け入れる")
    patrol.add_argument("--secret-path", action="append",
                        default=[], metavar="PATH",
                        help="権限も点検する秘密情報ファイル"
                             " (中身は開かない。複数指定可)")
    patrol.add_argument("--authorized-keys", action="append",
                        default=[], metavar="PATH",
                        help="登録済み指紋と突き合わせる "
                             "authorized_keys (複数指定可。"
                             "未指定なら ~/.ssh/authorized_keys "
                             "と authorized_keys2)")
    patrol.add_argument("--user-unit-dir", action="append",
                        default=[], metavar="PATH",
                        help="登録済みと突き合わせる systemd user "
                             "ユニットの置き場 (複数指定可。未指定"
                             "なら ~/.config/systemd/user と "
                             "~/.local/share/systemd/user)")
    patrol.add_argument("--no-secret-check", action="store_true",
                        help="秘密情報ファイルの権限点検をしない")
    patrol.add_argument("--restore-record", default="",
                        metavar="PATH",
                        help="復元テスト記録からバックアップ鮮度も"
                             "見る (読み取りのみ。最終成功から"
                             "24時間超が記録上確定すれば所見)")
    patrol.add_argument("--revocation-inventory", default="",
                        metavar="PATH",
                        help="失効先インベントリの確認の古さも見る "
                             "(読み取りのみ。確認が90日超・未確認"
                             "なら所見。失効は実行しない)")

    drill = sub.add_parser(
        "drill",
        help="合成攻撃シナリオで検知率と誤報率を測る。"
             "実ログには触れず、台帳は検証のみで書き換えない")
    drill.add_argument("--json", action="store_true",
                       help="結果をJSONで出す")

    incident = sub.add_parser(
        "incident-drill",
        help="合成トレースで事故対応プレイブックの網羅と順序を測る。"
             "実ログには触れず、台帳は検証のみで書き換えず、"
             "対処も実行しない")
    incident.add_argument("--lang",
                          choices=orina_incident_drill.LANGUAGES,
                          default="ja",
                          help="表示言語 (既定ja。enでも場面と件数のみで、"
                               "対処は実行しない)")
    incident.add_argument("--json", action="store_true",
                          help="場面別集計をJSONで出す (分類と件数のみで"
                               "シナリオ名は含めず、synthetic と"
                               "executed を明示する)")

    rev_template = sub.add_parser(
        "revocation-template",
        help="失効先インベントリの雛形を出す。分類だけで値は持たない")
    rev_template.add_argument("--out", default="",
                              help="書き出し先 (既定は標準出力。"
                                   "既存ファイルは上書きしない)")
    rev_template.add_argument("--json", action="store_true",
                              help="雛形をJSONで出す")

    rev_check = sub.add_parser(
        "revocation-check",
        help="失効先インベントリを検証し、失効チェックリストを出す。"
             "失効は実行しない")
    rev_check.add_argument("--file", required=True,
                           help="インベントリJSON (読み取りのみ)")
    rev_check.add_argument("--json", action="store_true",
                           help="集計とチェックリストをJSONで出す")

    restore_template = sub.add_parser(
        "restore-record-template",
        help="復元テスト記録の雛形を出す。分類・合否・所要時間だけで"
             "値は持たない")
    restore_template.add_argument(
        "--out", default="",
        help="書き出し先 (既定は標準出力。既存ファイルは上書きしない)")
    restore_template.add_argument("--json", action="store_true",
                                  help="雛形をJSONで出す")

    restore_check = sub.add_parser(
        "restore-record-check",
        help="復元テスト記録を検証し、合否と期限切れ分類を出す。"
             "復元は実行しない")
    restore_check.add_argument("--file", required=True,
                               help="記録JSON (読み取りのみ)")
    restore_check.add_argument("--json", action="store_true",
                               help="集計をJSONで出す")
    restore_check.add_argument(
        "--lang", choices=orina_restore_record.PLAN_LANGUAGES,
        default="ja", help="表示言語")

    restore_plan = sub.add_parser(
        "restore-test-plan",
        help="対象分類1件の復旧テスト実施計画を出す。隔離先・合否・"
             "所要時間の記録と承認文つき。復元は実行しない")
    restore_plan.add_argument(
        "--category", choices=orina_restore_record.CATEGORIES,
        default="ledger_config",
        help="対象分類1件 (既定 ledger_config)")
    restore_plan.add_argument(
        "--lang", choices=orina_restore_record.PLAN_LANGUAGES,
        default="ja", help="表示言語")
    restore_plan.add_argument("--json", action="store_true",
                              help="計画をJSONで出す")

    partner_template = sub.add_parser(
        "partner-kit-template",
        help="design partner 導入チェックリストと詰まり記録の"
             "雛形を出す。分類と件数だけで値は持たない")
    partner_template.add_argument(
        "--out", default="",
        help="書き出し先 (既定は標準出力。既存ファイルは上書きしない)")
    partner_template.add_argument("--json", action="store_true",
                                  help="雛形をJSONで出す")

    partner_check = sub.add_parser(
        "partner-kit-check",
        help="design partner 導入記録を検証し、導入時間・詰まり・"
             "反応・通過条件を出す。送信はしない")
    partner_check.add_argument("--file", required=True,
                               help="記録JSON (読み取りのみ)")
    partner_check.add_argument(
        "--as-of", default="",
        help="基準日 YYYY-MM-DD (既定は今日。反応ゼロ継続日数の"
             "計算に使う)")
    partner_check.add_argument(
        "--lang", choices=orina_partner_kit.DRAFT_LANGUAGES,
        default="ja",
        help="反応ゼロ7日以上の声かけ下書きの言語 (既定ja。"
             "下書きのみで送信はしない)")
    partner_check.add_argument("--json", action="store_true",
                               help="集計をJSONで出す")

    partner_transcribe = sub.add_parser(
        "partner-kit-transcribe",
        help="partner の weekly-summary 集計から反応件数を"
             "導入記録へ転記する。加算ではなく置換で、"
             "同じ集計を重ねても増えない。送信はしない")
    partner_transcribe.add_argument("--file", required=True,
                                    help="導入記録JSON")
    partner_transcribe.add_argument(
        "--slot", required=True,
        help="転記先の匿名スロット (p1 等)")
    partner_transcribe.add_argument(
        "--weekly", required=True,
        help="partner の weekly-summary --json 出力JSON")
    partner_transcribe.add_argument(
        "--out", required=True,
        help="転記後の書き出し先 (既存ファイルは上書きしない)")

    partner_reminders = sub.add_parser(
        "partner-kit-reminders",
        help="design partner の Day 7 / 14 確認リマインドの"
             "下書きを slot と期限だけで作る。送信はしない")
    partner_reminders.add_argument("--file", required=True,
                                   help="記録JSON (読み取りのみ)")
    partner_reminders.add_argument(
        "--as-of", default="",
        help="基準日 YYYY-MM-DD (既定は今日)")
    partner_reminders.add_argument(
        "--within-days", type=int, default=2,
        help="何日先の期限まで出すか (0-14、既定2。"
             "期限切れは常に出す)")
    partner_reminders.add_argument(
        "--lang", choices=orina_partner_kit.REMINDER_LANGUAGES,
        default="ja", help="下書きの言語 (既定ja)")
    partner_reminders.add_argument("--json", action="store_true",
                                   help="下書きをJSONで出す")

    notify = sub.add_parser(
        "notify-draft",
        help="未反応のboundary/deny/unknownから通知の下書きを作り、"
             "Discord/LINE経路ごとの送れる形かどうかも併記する。"
             "送信はしない")
    notify.add_argument("--limit", type=int,
                        default=orina_notify.DEFAULT_LIMIT,
                        help="下書きに入れる観測の上限 (既定10)")
    notify.add_argument("--restore-record", default="",
                        help="復元テスト記録JSON。渡すと復元期限等の"
                             "保守要対応を併記する (読み取りのみ)")
    notify.add_argument("--revocation-inventory", default="",
                        help="失効先インベントリJSON。渡すと失効先確認の"
                             "古さ等の保守要対応を併記する "
                             "(読み取りのみ)")
    notify.add_argument("--lang", choices=orina_notify.LANGUAGES,
                        default="ja",
                        help="表示言語 (既定ja。enでも分類と件数のみで、"
                             "送信は承認後)")
    notify.add_argument("--json", action="store_true",
                        help="結果をJSONで出す")

    notify_check = sub.add_parser(
        "notify-check",
        help="Discord/LINE送信先設定を送信せず自己診断する。"
             "値・指紋は出さず、形と不足だけを出す")
    notify_check.add_argument(
        "--channel", choices=("discord", "line", "all"),
        default="all", help="診断する経路 (既定all)")
    notify_check.add_argument(
        "--restore-record", default="",
        help="復元テスト記録JSON。渡すと保守要対応だけの"
             "下書きを初回送信へ含めるか分けて出す (読み取りのみ)")
    notify_check.add_argument(
        "--revocation-inventory", default="",
        help="失効先インベントリJSON。渡すと保守要対応だけの"
             "下書きを初回送信へ含めるか分けて出す (読み取りのみ)")
    notify_check.add_argument("--lang", choices=orina_notify.LANGUAGES,
                              default="ja", help="表示言語 (既定ja)")
    notify_check.add_argument("--json", action="store_true",
                              help="結果をJSONで出す (値は含まない)")

    notify_send = sub.add_parser(
        "notify-send",
        help="下書きをDiscord webhookかLINEへ送る。"
             "--confirm-send が無ければ送らず件数だけ出す")
    notify_send.add_argument(
        "--channel", choices=("discord", "line"), default="discord",
        help="送信経路 (既定discord。lineはLINE Messaging API push)")
    notify_send.add_argument("--limit", type=int,
                             default=orina_notify.DEFAULT_LIMIT,
                             help="送る観測の上限 (既定10)")
    notify_send.add_argument("--restore-record", default="",
                             help="復元テスト記録JSON (読み取りのみ)")
    notify_send.add_argument("--revocation-inventory", default="",
                             help="失効先インベントリJSON "
                                  "(読み取りのみ)")
    notify_send.add_argument("--lang", choices=orina_notify.LANGUAGES,
                             default="ja", help="表示言語 (既定ja)")
    notify_send.add_argument(
        "--confirm-send", action="store_true",
        help="実際に送信する。notify-draft で確認した下書きの "
             "--draft-sha256 が一致するときだけ送る。送信先は"
             "discord なら設定 discord_webhook_url か環境変数 "
             "ORINA_DISCORD_WEBHOOK_URL、line なら設定 "
             "line_channel_access_token / line_to か環境変数 "
             "ORINA_LINE_CHANNEL_ACCESS_TOKEN / ORINA_LINE_TO")
    notify_send.add_argument(
        "--force-renotify", action="store_true",
        help="再通知の間隔内でも送る (打ち切り後は送らない)")
    notify_send.add_argument(
        "--draft-sha256", default="",
        help="notify-draft が表示した draft_sha256。確認した"
             "本文と送る本文が同じであることの照合に使う")

    weekly = sub.add_parser(
        "weekly-summary",
        help="直近の観測を前期間と比べた週次サマリを作る。"
             "変化が無ければ作らない。送信はしない")
    weekly.add_argument("--days", type=int,
                        default=orina_weekly.DEFAULT_DAYS,
                        help="対象日数 (既定7)")
    weekly.add_argument("--restore-record", default="",
                        help="復元テスト記録JSON。渡すとバックアップ"
                             "鮮度と復元テスト期限を併記する "
                             "(読み取りのみ)")
    weekly.add_argument("--revocation-inventory", default="",
                        help="失効先インベントリJSON。渡すと確認の"
                             "古さと失効手順不明を併記する "
                             "(読み取りのみ)")
    weekly.add_argument("--lang", choices=orina_weekly.LANGUAGES,
                        default="ja",
                        help="表示言語 (既定ja。enでも分類と件数のみで、"
                             "送信は承認後)")
    weekly.add_argument("--json", action="store_true",
                        help="結果をJSONで出す")

    export = sub.add_parser(
        "export-csv",
        help="集計特徴量と反応ラベルをCSVへ書き出す (Colab測定用)。"
             "生IP・ユーザー名は含まない。配置・送信はしない")
    export.add_argument("--out", default="",
                        help="書き出し先 (既定は標準出力。"
                             "既存ファイルは上書きしない)")

    dashboard = sub.add_parser(
        "dashboard",
        help="観測・boundary・誤報率の静的HTMLダッシュボードを作る。"
             "サーバーは立てず、公開・送信はしない")
    dashboard.add_argument("--days", type=int,
                           default=orina_dashboard.DEFAULT_DAYS,
                           help="対象日数 (既定7)")
    dashboard.add_argument("--lang", choices=orina_dashboard.LANGUAGES,
                           default="ja",
                           help="表示言語 (既定ja。enでも分類と件数のみで、"
                                "未測定と確認不能を区別する)")
    dashboard.add_argument("--restore-record", default="",
                           help="復元テスト記録JSON。渡すとバックアップ"
                                "鮮度と復元テスト期限を表示する "
                                "(読み取りのみ)")
    dashboard.add_argument("--revocation-inventory", default="",
                           help="失効先インベントリJSON。渡すと確認の"
                                "古さと失効手順不明を表示する "
                                "(読み取りのみ)")
    dashboard.add_argument("--out", default="",
                           help="書き出し先 (既定は標準出力。"
                                "既存ファイルは上書きしない)")
    dashboard.add_argument("--json", action="store_true",
                           help="集計値だけをJSONで出す")

    metrics = sub.add_parser(
        "metrics",
        help="効果指標スナップショットを1画面に出す。台帳と"
             "直近巡回の記録は読み取りのみで、記録が無ければ"
             "巡回カバー範囲は未測定、送信はしない")
    metrics.add_argument("--no-drill", action="store_true",
                         help="合成ドリルを回さず、合成区画も"
                              "未測定にする")
    metrics.add_argument("--lang", choices=orina_metrics.LANGUAGES,
                         default="ja",
                         help="表示言語 (既定ja。enでも分類と件数のみ)")
    metrics.add_argument("--json", action="store_true",
                         help="スナップショットをJSONで出す")
    return parser


def main(argv=None, out=None, err=None) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    args = build_parser().parse_args(argv)

    if args.command == "init":
        return _init(args, out, err)

    if args.command == "schedule-draft":
        # 下書きのみ。設置・設定変更はしない
        return _schedule_draft(args, out, err)

    if args.command == "notify-check":
        return _notify_check(args, out, err)

    if args.command == "doctor":
        # 読み取りのみ。設定が読めなくても診断として出し、
        # 置き場のディレクトリも作らない
        return _doctor(args, out, err)

    if args.command == "metrics":
        # 読み取りのみ。置き場のディレクトリも作らない
        try:
            config = _load_config(args)
        except ConfigError as exc:
            err.write(f"{exc}\n")
            return 2
        ledger_path = _paths(args, config)[0]
        # 設定内の ledger 指定先が壊れている導入先では、既定
        # 台帳が正常でもその正常さで誤報率を確定表示せず、
        # 設定を引き継いだ verify を先に出す
        # (weekly-summary と同じ fail-closed)
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            if args.lang == "en":
                err.write(
                    "The ledger chain is broken, so no metrics "
                    "are shown. Run verify first: "
                    f"{verify_command}\n")
            else:
                err.write(
                    "台帳チェーンが切れているため指標を"
                    f"出さない。先に verify を実行する: "
                    f"{verify_command}\n")
            return 1
        # 鮮度切れの読み直し案内は、明示した置き場を引き継ぐ
        # patrol 1コマンドだけにする (別の台帳を読み直さない)
        reread_prefix = ["orina"]
        for flag in ("config", "ledger", "state", "baseline"):
            value = getattr(args, flag, "")
            if value:
                reread_prefix += [f"--{flag}", value]
        try:
            snapshot = orina_metrics.snapshot_from_ledger(
                ledger_path,
                drill=None if args.no_drill
                else orina_drill.run_drill(),
                reread_command=shlex.join(
                    reread_prefix + ["patrol"]),
                draft_command=shlex.join(
                    reread_prefix + ["notify-draft"]),
                react_command=shlex.join(
                    reread_prefix + ["react"]))
        except orina_metrics.MetricsError as exc:
            err.write(f"{exc}\n")
            return 1
        if args.json:
            out.write(json.dumps(snapshot, ensure_ascii=False,
                                 indent=2) + "\n")
        else:
            out.write(orina_metrics.render_text(
                snapshot, lang=args.lang))
        return 0

    if args.command == "init-config":
        path = _config_path(args)
        # 台帳チェーンが切れている導入先では、設定の雛形を
        # 作り直さない。雛形は同じ置き場の ledger.jsonl を指す
        # ため、設定だけ消えた状態で作り直すと改変された台帳の
        # 横で導入が再開した形になる (init / schedule-draft と
        # 同じ fail-closed。台帳が無い新規導入は通る)。明示した
        # 台帳があればそちら、既存設定が読めればその台帳を見る
        if args.ledger:
            ledger_path = args.ledger
        elif os.path.exists(path):
            try:
                ledger_path = _paths(args, load_config(path))[0]
            except ConfigError:
                ledger_path = os.path.join(
                    os.path.dirname(os.path.abspath(path)),
                    "ledger.jsonl")
        else:
            ledger_path = os.path.join(
                os.path.dirname(os.path.abspath(path)),
                "ledger.jsonl")
        if not ledger.verify(ledger_path)["ok"]:
            verify_command = shlex.join(
                ["orina", "--ledger", ledger_path, "verify"])
            err.write(
                "台帳チェーンが切れているため設定の雛形を作らない。"
                f"先に verify を実行する: {verify_command}\n")
            return 1
        try:
            _write_config_template(path)
        except FileExistsError:
            err.write("設定ファイルが既にある。上書きしない\n")
            return 2
        except OSError:
            err.write("設定ファイルを固定できない\n")
            return 1
        out.write(f"設定の雛形を書いた: {path}\n")
        return 0

    if args.command == "drill":
        # 演習は合成データだけだが、設定内の ledger 指定先が
        # 壊れている導入先では、既定台帳の正常さで演習結果を
        # 確定として出さず、設定を引き継いだ verify を先に出す
        # (metrics と同じ fail-closed。台帳は検証のみで
        # 書き換えず、設定が無い新規導入は通る)
        try:
            config = _load_config(args)
        except ConfigError as exc:
            err.write(f"{exc}\n")
            return 2
        ledger_path = _paths(args, config)[0]
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            err.write(
                "台帳チェーンが切れているため演習結果を"
                f"出さない。先に verify を実行する: {verify_command}\n")
            return 1
        result = orina_drill.run_drill()
        if args.json:
            out.write(json.dumps(result, ensure_ascii=False,
                                 indent=2) + "\n")
        else:
            out.write(orina_drill.render_text(result))
        return 0

    if args.command == "incident-drill":
        # 演習は合成トレースだけだが、設定内の ledger 指定先が
        # 壊れている導入先では、既定台帳の正常さで演習結果を
        # 確定として出さず、設定を引き継いだ verify を先に出す
        # (drill と同じ fail-closed。台帳は検証のみで書き換えず、
        # 設定が無い新規導入は通る)。JSON は summary と同じ
        # 場面別集計だけを出し、シナリオ名・個別トレースは
        # 含めず synthetic / executed を明示する。
        try:
            config = _load_config(args)
        except ConfigError as exc:
            err.write(f"{exc}\n")
            return 2
        ledger_path = _paths(args, config)[0]
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            err.write(
                "台帳チェーンが切れているため演習結果を"
                f"出さない。先に verify を実行する: {verify_command}\n")
            return 1
        if args.json:
            out.write(json.dumps(orina_incident_drill.summary(),
                                 ensure_ascii=False, indent=2) + "\n")
        else:
            out.write(orina_incident_drill.render_text(
                orina_incident_drill.run_drill(), lang=args.lang))
        return 0

    if args.command == "revocation-template":
        # 雛形は分類だけだが、設定内の ledger 指定先が壊れている
        # 導入先では、既定台帳の正常さで雛形を作らず、設定を
        # 引き継いだ verify を先に出す (incident-drill と同じ
        # fail-closed。台帳は検証のみで書き換えず、設定が無い
        # 新規導入は通る)
        try:
            config = _load_config(args)
        except ConfigError as exc:
            err.write(f"{exc}\n")
            return 2
        ledger_path = _paths(args, config)[0]
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            err.write(
                "台帳チェーンが切れているため雛形を作らない。"
                f"先に verify を実行する: {verify_command}\n")
            return 1
        if args.out:
            try:
                orina_revocation.write_template(args.out)
            except FileExistsError:
                err.write("書き出し先が既にある。上書きしない\n")
                return 2
            step = orina_revocation.template_next_step(args.out)
            if args.json:
                out.write(json.dumps(
                    {"written": args.out, "next_step": step},
                    ensure_ascii=False, indent=2) + "\n")
                return 0
            out.write(f"失効先インベントリの雛形を書いた: {args.out}\n")
            out.write("分類だけを埋める。秘密情報の値は書かない\n")
            out.write("分類を埋めた後の次の手はこの1コマンドだけ: "
                      f"{step['command']}\n")
            out.write("検証のみで失効は実行しない。失効は承認後\n")
            return 0
        if args.json:
            out.write(json.dumps(orina_revocation.template(),
                                 ensure_ascii=False, indent=2) + "\n")
        else:
            out.write(orina_revocation.render_text(
                orina_revocation.template()))
        return 0

    if args.command == "revocation-check":
        # 設定内の ledger 指定先が壊れている導入先では、既定台帳の
        # 正常さで失効チェックリストを確定として出さず、設定を
        # 引き継いだ verify を先に出す (revocation-template と同じ
        # fail-closed。台帳は検証のみで書き換えず、設定が無い
        # 新規導入は通る)
        try:
            config = _load_config(args)
        except ConfigError as exc:
            err.write(f"{exc}\n")
            return 2
        ledger_path = _paths(args, config)[0]
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            err.write(
                "台帳チェーンが切れているため失効チェックリストを"
                f"出さない。先に verify を実行する: {verify_command}\n")
            return 1
        try:
            inventory = orina_revocation.load(args.file)
        except orina_revocation.InventoryError as exc:
            err.write(f"{exc}\n")
            return 1
        if args.json:
            payload = orina_revocation.summarize(inventory)
            payload["checklist"] = orina_revocation.checklist(
                inventory)
            payload.update(
                orina_revocation.next_review(inventory))
            out.write(json.dumps(payload, ensure_ascii=False,
                                 indent=2) + "\n")
        else:
            out.write(orina_revocation.render_text(inventory))
            out.write("検証のみ。失効は実行していない\n")
        return 0

    if args.command == "restore-record-template":
        # 雛形は分類だけだが、設定内の ledger 指定先が壊れている
        # 導入先では、既定台帳の正常さで雛形を作らず、設定を
        # 引き継いだ verify を先に出す (restore-record-check と
        # 同じ fail-closed。台帳は検証のみで書き換えず、設定が
        # 無い新規導入は通る)
        try:
            config = _load_config(args)
        except ConfigError as exc:
            err.write(f"{exc}\n")
            return 2
        ledger_path = _paths(args, config)[0]
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            err.write(
                "台帳チェーンが切れているため復元テスト記録の"
                f"雛形を作らない。先に verify を実行する: "
                f"{verify_command}\n")
            return 1
        if args.out:
            try:
                orina_restore_record.write_template(args.out)
            except FileExistsError:
                err.write("書き出し先が既にある。上書きしない\n")
                return 2
            out.write(f"復元テスト記録の雛形を書いた: {args.out}\n")
            out.write("分類・合否・所要時間だけを埋める。"
                      "秘密情報の値・パスは書かない\n")
            return 0
        if args.json:
            out.write(json.dumps(orina_restore_record.template(),
                                 ensure_ascii=False, indent=2) + "\n")
        else:
            out.write(orina_restore_record.render_text(
                orina_restore_record.template()))
        return 0

    if args.command == "restore-record-check":
        # 設定内の ledger 指定先が壊れている導入先では、既定台帳の
        # 正常さで復元記録の集計を確定として出さず、設定を
        # 引き継いだ verify を先に出す (revocation-check と同じ
        # fail-closed。台帳は検証のみで書き換えず、設定が無い
        # 新規導入は通る)
        try:
            config = _load_config(args)
        except ConfigError as exc:
            err.write(f"{exc}\n")
            return 2
        ledger_path = _paths(args, config)[0]
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            if args.lang == "en":
                err.write(
                    "The ledger chain is broken, so no "
                    "restore-record summary is shown. Run verify "
                    f"first: {verify_command}\n")
            else:
                err.write(
                    "台帳チェーンが切れているため復元記録の集計を"
                    f"出さない。先に verify を実行する: "
                    f"{verify_command}\n")
            return 1
        try:
            record = orina_restore_record.load(args.file)
        except orina_restore_record.RecordError as exc:
            err.write(f"{exc}\n")
            return 1
        if args.json:
            out.write(json.dumps(
                orina_restore_record.summarize(
                    record, lang=args.lang),
                ensure_ascii=False, indent=2) + "\n")
        else:
            out.write(orina_restore_record.render_text(
                record, lang=args.lang))
            out.write("検証のみ。復元は実行していない\n"
                      if args.lang == "ja" else
                      "Validation only; no restore executed\n")
        return 0

    if args.command == "restore-test-plan":
        # 計画のみ。復元・上書き・削除は実行しない。設定内の
        # ledger 指定先が壊れている導入先では、既定台帳の
        # 正常さで復旧テストの承認提示へ進まず、設定を
        # 引き継いだ verify を先に出す (restore-record-check と
        # 同じ fail-closed。台帳は検証のみで書き換えず、設定が
        # 無い新規導入は通る)
        try:
            config = _load_config(args)
        except ConfigError as exc:
            err.write(f"{exc}\n")
            return 2
        ledger_path = _paths(args, config)[0]
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            if args.lang == "en":
                err.write(
                    "The ledger chain is broken, so no "
                    "restore-test approval is shown. Run verify "
                    f"first: {verify_command}\n")
            else:
                err.write(
                    "台帳チェーンが切れているため復旧テストの"
                    "承認提示へ進まない。先に verify を実行する: "
                    f"{verify_command}\n")
            return 1
        if args.json:
            out.write(json.dumps(
                orina_restore_record.run_plan(args.category, args.lang),
                ensure_ascii=False, indent=2) + "\n")
        else:
            out.write(orina_restore_record.render_run_plan(
                args.category, args.lang))
        return 0

    if args.command == "partner-kit-template":
        # 雛形は分類だけ。ただし台帳チェーンが切れている
        # 導入先では、既定台帳の正常さで雛形を作らず verify
        # を先に出す (partner-kit-check と同じ fail-closed。
        # 台帳が無い新規導入は通る。設定が読めず台帳の置き場
        # が不明なときは、明示した台帳か既定の台帳が壊れて
        # いる場合だけここで止め、それ以外は設定側のエラー
        # へ落とす)
        config_error = None
        try:
            ledger_path = _paths(args, _load_config(args))[0]
        except ConfigError as exc:
            config_error = exc
            ledger_path = args.ledger or os.path.join(
                _home(), "ledger.jsonl")
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            err.write(
                "台帳チェーンが切れているため partner-kit "
                "の雛形を作らない。先に verify を実行する: "
                f"{verify_command}\n")
            return 1
        if config_error is not None:
            err.write(f"{config_error}\n")
            return 2
        if args.out:
            try:
                orina_partner_kit.write_template(args.out)
            except FileExistsError:
                err.write("書き出し先が既にある。上書きしない\n")
                return 2
            out.write(f"design partner 導入記録の雛形を書いた: "
                      f"{args.out}\n")
            out.write("分類・件数・分数だけを埋める。氏名・連絡先・"
                      "自由記述は書かない\n")
            # 生成直後に埋める順番と確認コマンドを出す。手順書を
            # 開き直さなくても Day 0 から始められるようにする。
            # 生成ファイル自体は雛形のまま変えない。
            out.write("埋める順番:\n")
            out.write("  1. partner ごとに slot と started_on "
                      "(開始日。未開始は null のまま)\n")
            out.write("  2. Day 0: checklist の必須3段階 "
                      "(install / init / first_check) の status と "
                      "minutes。詰まったら stuck に step・category・"
                      "minutes_lost・resolved・help_needed、必須が"
                      "済んだら setup_minutes\n")
            out.write("  3. Day 7 / 14: reactions と fix_kinds は "
                      "partner-kit-transcribe で転記し、day7 / day14 "
                      "の継続可否を書く (price_band は Day 14)\n")
            out.write("埋めたら次の1コマンドで確認する:\n")
            out.write("  " + shlex.join(
                ["orina", "partner-kit-check", "--file", args.out])
                + "\n")
            return 0
        if args.json:
            out.write(json.dumps(orina_partner_kit.template(),
                                 ensure_ascii=False, indent=2) + "\n")
        else:
            out.write(orina_partner_kit.render_text(
                orina_partner_kit.template()))
        return 0

    if args.command == "partner-kit-check":
        # 台帳チェーンが切れている導入先では、転記済みの反応
        # 集計 (誤報率・通過条件) を確定として出さず verify を
        # 先に出す (schedule-draft と同じ fail-closed。台帳が
        # 無い新規導入は通る。設定が読めず台帳の置き場が不明な
        # ときは、明示した台帳か既定の台帳が壊れている場合だけ
        # ここで止め、それ以外は設定側のエラーへ落とす)
        config_error = None
        try:
            ledger_path = _paths(args, _load_config(args))[0]
        except ConfigError as exc:
            config_error = exc
            ledger_path = args.ledger or os.path.join(
                _home(), "ledger.jsonl")
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            if getattr(args, "lang", "ja") == "en":
                err.write(
                    "The ledger chain is broken, so no "
                    "partner-kit summary is shown. Run verify "
                    f"first: {verify_command}\n")
            else:
                err.write(
                    "台帳チェーンが切れているため partner-kit "
                    "の集計を出さない。先に verify を実行する: "
                    f"{verify_command}\n")
            return 1
        if config_error is not None:
            err.write(f"{config_error}\n")
            return 2
        try:
            kit = orina_partner_kit.load(
                args.file, as_of=args.as_of or None)
            if args.json:
                payload = orina_partner_kit.summarize(
                    kit, as_of=args.as_of or None, lang=args.lang)
            else:
                text = orina_partner_kit.render_text(
                    kit, as_of=args.as_of or None, lang=args.lang,
                    file_path=args.file)
        except orina_partner_kit.KitError as exc:
            err.write(f"{exc}\n")
            return 1
        if args.json:
            out.write(json.dumps(
                payload, ensure_ascii=False, indent=2) + "\n")
        else:
            out.write(text)
            out.write("検証のみ。送信はしていない\n")
        return 0

    if args.command == "partner-kit-transcribe":
        # 台帳チェーンが切れている導入先では、weekly 集計を
        # 転記ファイルへ書き出さず verify を先に出す
        # (partner-kit-check と同じ fail-closed。台帳が無い
        # 新規導入は通る。設定が読めず台帳の置き場が不明な
        # ときは、明示した台帳か既定の台帳が壊れている場合
        # だけここで止め、それ以外は設定側のエラーへ落とす)
        config_error = None
        try:
            ledger_path = _paths(args, _load_config(args))[0]
        except ConfigError as exc:
            config_error = exc
            ledger_path = args.ledger or os.path.join(
                _home(), "ledger.jsonl")
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            err.write(
                "台帳チェーンが切れているため partner-kit "
                "へ転記しない。先に verify を実行する: "
                f"{verify_command}\n")
            return 1
        if config_error is not None:
            err.write(f"{config_error}\n")
            return 2
        # 転記は置換。元の記録は書き換えず、新しいファイルへ
        # 0600・上書き禁止で書く。送信はしない。
        try:
            kit = orina_partner_kit.apply_weekly_reactions(
                orina_partner_kit.load(args.file), args.slot,
                orina_partner_kit.load_weekly(args.weekly))
            orina_partner_kit.write_kit(args.out, kit)
        except FileExistsError:
            err.write("書き出し先が既にある。上書きしない\n")
            return 2
        except orina_partner_kit.KitError as exc:
            err.write(f"{exc}\n")
            return 1
        out.write(orina_partner_kit.render_text(
            kit, file_path=args.out))
        out.write(f"転記先: {args.out} (元の記録は不変、送信なし)\n")
        out.write(_transcribe_success_next_step(args.out))
        return 0

    if args.command == "partner-kit-reminders":
        # 下書きのみ。連絡先は持たず、送信は承認後。台帳
        # チェーンが切れている導入先では、既定台帳の正常さで
        # 確認リマインド下書きを作らず verify を先に出す
        # (partner-kit-check と同じ fail-closed。台帳が無い
        # 新規導入は通る。設定が読めず台帳の置き場が不明な
        # ときは、明示した台帳か既定の台帳が壊れている場合
        # だけここで止め、それ以外は設定側のエラーへ落とす)
        config_error = None
        try:
            ledger_path = _paths(args, _load_config(args))[0]
        except ConfigError as exc:
            config_error = exc
            ledger_path = args.ledger or os.path.join(
                _home(), "ledger.jsonl")
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            if getattr(args, "lang", "ja") == "en":
                err.write(
                    "The ledger chain is broken, so no "
                    "reminder draft is made. Run verify "
                    f"first: {verify_command}\n")
            else:
                err.write(
                    "台帳チェーンが切れているため確認"
                    "リマインドの下書きを作らない。先に "
                    f"verify を実行する: {verify_command}\n")
            return 1
        if config_error is not None:
            err.write(f"{config_error}\n")
            return 2
        try:
            kit = orina_partner_kit.load(args.file)
            result = orina_partner_kit.reminder_drafts(
                kit, as_of=args.as_of or None,
                within_days=args.within_days, lang=args.lang)
        except orina_partner_kit.KitError as exc:
            err.write(f"{exc}\n")
            return 1
        if args.json:
            out.write(json.dumps(result, ensure_ascii=False,
                                 indent=2) + "\n")
        else:
            out.write(orina_partner_kit.render_reminders(
                kit, as_of=args.as_of or None,
                within_days=args.within_days, lang=args.lang))
        return 0

    try:
        config = _load_config(args)
    except ConfigError as exc:
        err.write(f"{exc}\n")
        return 2
    ledger_path, state_path, baseline_path = _paths(args, config)
    os.makedirs(os.path.dirname(os.path.abspath(ledger_path)),
                exist_ok=True)

    if args.command == "verify":
        payload = ledger.verify(ledger_path)
        if payload["ok"]:
            out.write(f"台帳チェーン正常 ({payload['rows']} 行)\n")
            return 0
        out.write(f"台帳チェーン不一致: {payload['broken_at']} 行目 "
                  f"{payload['reason']}\n")
        return 1

    if args.command == "notify-draft":
        # 設定内の ledger 指定先が壊れている導入先では、既定
        # 台帳の正常さで下書き・初回送信承認提示を作らず、
        # 設定を引き継いだ verify を先に出す
        # (notify-check と同じ fail-closed)
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            if args.lang == "en":
                err.write(
                    "The ledger chain is broken, so no draft "
                    "is made. Run verify first: "
                    f"{verify_command}\n")
            else:
                err.write(
                    "台帳チェーンが切れているため下書きを"
                    f"作らない。先に verify を実行する: "
                    f"{verify_command}\n")
            return 1
        try:
            payload = orina_notify.draft_from_ledger(
                ledger_path, limit=args.limit,
                restore_record_path=args.restore_record,
                revocation_inventory_path=args.revocation_inventory,
                lang=args.lang)
        except orina_notify.NotifyDraftError as exc:
            err.write(f"{exc}\n")
            return 1
        # 承認前に、どの経路なら送れる形か分かるよう経路ごとの
        # ready を併記する (値・パスは出さず、送信もしない)。
        # 下書き本文と draft_sha256 には含めない
        payload["delivery"] = orina_notify.delivery_readiness(
            _delivery_diagnosis(args))
        # 下書きがあり ready な経路があるとき、承認後に使う
        # notify-send の形を経路ごとに draft_sha256 つきで
        # 併記する (表示自体は送信せず、承認前は打たない)
        commands, blocked = _notify_draft_approved_send(
            args, payload)
        payload["delivery"]["approved_send_commands"] = commands
        payload["delivery"]["approved_send_requires_approval"] = True
        payload["delivery"]["approved_send_blocked_reason"] = blocked
        maintenance_only = bool(
            payload["draft"] and not payload["pending"])
        payload["delivery"]["approved_send_maintenance_only"] = \
            maintenance_only
        payload["delivery"]["approved_send_reaction_code"] = \
            bool(payload["draft"] and payload["pending"])
        # 再通知予定は未反応集合 (boundary / deny / 判定不明) が
        # 上限まで送り切っていないときだけ。打ち切り後は集合が
        # 変わるまで再通知は来ないため予定ありとは言わない
        payload["delivery"]["approved_send_renotify_scheduled"] = \
            bool(payload["draft"] and payload["pending"]
                 and not (payload.get("renotify") or {}).get(
                     "exhausted"))
        # ready が2経路あるときは、初回送信をどちらか1経路
        # だけに絞る提示を添える (両経路への同時送信は初回に
        # 含めず、実送信は承認後)
        payload["delivery"][
            "approved_send_first_send_selection"] = \
            _notify_draft_first_send_selection(commands)
        # ready が1経路だけのときは、もう一方を初回送信にも
        # 初回の承認にも含めず、設定後に改めて承認する提示を
        # 添える (設定・実送信は承認後)
        payload["delivery"][
            "approved_send_single_ready_channel"] = \
            _notify_draft_single_ready_channel(commands)
        # 承認後コマンドがあるときは、送信後に届いたことを
        # 確かめる確認欄と、届かない場合に再送せず設定確認へ
        # 戻る条件を添える (実送信・再送は承認後)
        payload["delivery"][
            "approved_send_delivery_confirmation"] = \
            _notify_draft_delivery_confirmation(args, commands)
        # 下書きがあるのに送れる経路が無いときは、明示した
        # 置き場を引き継ぐ notify-check の1コマンドを添える
        # (診断のみ。設定と初回送信は承認後)
        payload["delivery"]["notify_check_command"] = \
            _notify_draft_setup_check(args, payload)
        # ready でも未反応0件で下書きも無ければ、合成・テスト
        # 送信はせず実 boundary 待ちと check 継続を明示する
        # (notify-check / doctor と同じ形。実送信は承認後)
        payload["waiting_for_boundary"] = \
            _notify_draft_waiting(args, payload)
        # 明示した置き場では本文の素の react が既定台帳を見て
        # 止まるため、ローカル表示・JSON にだけ置き場つきの
        # react を併記する (下書き本文と digest は変えない)
        payload["local_react_commands"] = \
            _notify_draft_local_react(args, payload)
        if args.json:
            out.write(json.dumps(payload, ensure_ascii=False,
                                 indent=2) + "\n")
        elif payload["draft"]:
            out.write(payload["draft"] + "\n")
            out.write(f"draft_sha256={payload['draft_sha256']}\n")
            out.write("(draft only; not sent)\n" if args.lang == "en"
                      else "(下書きのみ。送信していない)\n")
        elif args.lang == "en":
            out.write("No unreacted observations or maintenance "
                      "needing attention\n")
            if not os.path.exists(ledger_path):
                out.write("No observations yet. Run orina init, "
                          "then orina check first\n")
        else:
            out.write("通知する未反応の観測・保守要対応はない\n")
            if not os.path.exists(ledger_path):
                out.write("まだ観測が無い。先に orina init → "
                          "orina check を実行する\n")
        if not args.json:
            out.write(orina_notify.render_delivery_readiness(
                payload["delivery"], lang=args.lang))
            out.write(_render_notify_draft_approved_send(
                args, payload))
            out.write(_render_notify_draft_setup_check(
                args, payload))
            out.write(_render_notify_draft_local_react(
                args, payload))
            out.write(_render_notify_draft_waiting(
                args, payload))
        return 0

    if args.command == "notify-send":
        # 設定内の ledger 指定先が壊れている導入先では、既定
        # 台帳の未反応で送信・送信承認提示へ進まず、設定を
        # 引き継いだ verify を先に出す
        # (notify-draft と同じ fail-closed。送信はしない)
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            if args.lang == "en":
                err.write(
                    "The ledger chain is broken, so nothing "
                    "was sent and no send approval is shown. "
                    "Run verify first: "
                    f"{verify_command}\n")
            else:
                err.write(
                    "台帳チェーンが切れているため送信せず、"
                    "送信承認も提示しない。先に verify を"
                    f"実行する: {verify_command}\n")
            return 1
        # 1回の送信は --channel の1経路だけ。確認なし表示と
        # 送信結果で、送る/送った経路ともう一方へ送らない
        # ことを明示し、両方へ届いたと誤解させない
        send_label = "LINE" if args.channel == "line" else "Discord"
        other_label = "Discord" if args.channel == "line" else "LINE"
        try:
            payload = orina_notify.draft_from_ledger(
                ledger_path, limit=args.limit,
                restore_record_path=args.restore_record,
                revocation_inventory_path=args.revocation_inventory,
                lang=args.lang)
        except orina_notify.NotifyDraftError as exc:
            err.write(f"{exc}\n")
            return 1
        if not payload["draft"]:
            if args.lang == "en":
                out.write("No unreacted observations or maintenance "
                          "needing attention. Nothing was sent to "
                          "Discord or LINE\n")
            else:
                out.write("通知する未反応の観測・保守要対応はない。"
                          "DiscordにもLINEにも送信していない\n")
            return 0
        if not args.confirm_send:
            if args.lang == "en":
                out.write(
                    f"A draft for {payload['pending']} unreacted "
                    "item(s) exists. Nothing was sent. To send, "
                    "review it with orina notify-draft and pass "
                    "the shown draft_sha256 via --draft-sha256 "
                    f"with --channel {args.channel} "
                    "--confirm-send. That sends only to "
                    f"{send_label}; {other_label} receives "
                    "nothing. To reach both, approve and send "
                    "separately per channel\n")
            else:
                out.write(
                    f"未反応 {payload['pending']} 件の下書きがある。"
                    "送信していない。送る場合は内容を "
                    "orina notify-draft で確認し、表示された "
                    "draft_sha256 を --draft-sha256 に付けて "
                    f"--channel {args.channel} --confirm-send "
                    f"する。このとき送るのは{send_label}だけで、"
                    f"{other_label}へは送らない。両方へ送るには "
                    "channel を変えて別々に承認・送信する\n")
            return 0
        # 承認は確認した本文そのものへ束縛する。確認後に台帳が
        # 増えて下書きが変わっていたら、古い承認では送らない。
        # 現在のダイジェストはここでは出さない (本文を見ずに
        # ダイジェストだけ拾って送る形にしないため)
        if not args.draft_sha256 \
                or args.draft_sha256 != payload["draft_sha256"]:
            err.write(
                "確認した下書きと現在の下書きが一致しない。"
                "送信していない。orina notify-draft で内容を"
                "確認し直してから draft_sha256 を付ける\n")
            return 2
        # 反応ゼロの同じ未反応集合は間隔を空け、最大回数で
        # 打ち切る。間隔内は明示の --force-renotify だけ通し、
        # 打ち切り後は集合が変わるまで送らない
        renotify = payload.get("renotify") or {}
        if payload["pending"] and renotify.get("exhausted"):
            err.write(
                "同じ未反応集合への通知は上限"
                f"{renotify.get('max_notifications')}回に達したため"
                "打ち切る。送信していない。反応するか、新しい"
                "観測が出て集合が変われば送れる\n")
            return 2
        if payload["pending"] and not renotify.get("eligible", True) \
                and not args.force_renotify:
            err.write(
                "同じ未反応集合への再通知は間隔内。送信していない。"
                f"次は {renotify.get('next_eligible_at')} 以降"
                " (急ぐ場合は --force-renotify)\n")
            return 2
        # 経路ごとに送信先を解決する。承認のダイジェスト束縛と
        # 台帳記録 (intent/done/failed) は経路で共通にする
        if args.channel == "line":
            token = (os.environ.get(
                        "ORINA_LINE_CHANNEL_ACCESS_TOKEN")
                     or config.get("line_channel_access_token", ""))
            line_to = (os.environ.get("ORINA_LINE_TO")
                       or config.get("line_to", ""))
            if not token or not line_to:
                err.write(
                    "送信先が未設定。設定 "
                    "line_channel_access_token / line_to か環境変数 "
                    "ORINA_LINE_CHANNEL_ACCESS_TOKEN / ORINA_LINE_TO "
                    "を設定する\n")
                return 2
            try:
                fingerprint = orina_notify.line_fingerprint(
                    token, line_to)
            except orina_notify.NotifyDeliveryError as exc:
                err.write(f"{exc}\n")
                return 2
            channel_name, target, label = \
                "line_push", "line-push", "LINE"
            reason = "line push notification approved by draft digest"

            def _send(draft):
                return orina_notify.send_line_push(
                    draft, token, line_to)
        else:
            webhook = (os.environ.get("ORINA_DISCORD_WEBHOOK_URL")
                       or config.get("discord_webhook_url", ""))
            if not webhook:
                err.write("送信先が未設定。設定 discord_webhook_url か"
                          "環境変数 ORINA_DISCORD_WEBHOOK_URL を"
                          "設定する\n")
                return 2
            try:
                fingerprint = orina_notify.webhook_fingerprint(webhook)
            except orina_notify.NotifyDeliveryError as exc:
                err.write(f"{exc}\n")
                return 2
            channel_name, target, label = \
                "discord_webhook", "discord-webhook", "Discord"
            reason = ("discord webhook notification approved by "
                      "draft digest")

            def _send(draft):
                return orina_notify.send_discord_webhook(
                    draft, webhook)
        # 実作用配線: 直接送信せず、承認カード＋
        # gate.execute_with_approved の単一の口で送る。
        # 承認の証拠は従来どおり本人が付けた --confirm-send と
        # 確認済み本文の draft_sha256 一致で、それを本文・経路・
        # 送信先指紋へ束縛したカードとして記録し1回だけ消費する。
        # 送信失敗で消費済みになっても、再送は新しいカードと
        # 再承認 (--confirm-send の付け直し) で行う。
        # detail は台帳上限8件のうち gate の承認対応付け5件を
        # 除く3件だけ。送信先指紋は scope 欄、本文は input_hash
        # にも残るため detail へ重ねない。失敗分類は台帳へは
        # 入らず、従来どおり stderr と再送手順に出す
        detail = {"channel": channel_name,
                  "draft_sha256": payload["draft_sha256"],
                  "pending_fingerprint":
                      renotify.get("pending_fingerprint", "")}
        op = gate.Operation(
            action="external_send", scope=fingerprint,
            target=target, payload_text=payload["draft"])
        try:
            # root / agent 等、予約名と重なる OS 利用者名でも
            # 本人の --confirm-send が自己承認として止まらない
            # 形へ寄せる (identity.local_account_name)
            approver = identity.local_account_name(
                getpass.getuser())
        except Exception:
            approver = ""
        if not approver or len(approver) > 64:
            err.write(
                "承認者 (ローカル利用者) を特定できないため"
                "送信していない\n")
            return 2
        cards = approval_cards.ApprovalCards(os.path.join(
            os.path.dirname(os.path.abspath(ledger_path)),
            "approval_cards.json"))
        try:
            # request は同じ本文・経路・送信先への承認済み未消費
            # カードがあれば新カードを重ねずそれを返す。deny 化で
            # 送れなかった承認を boundary 復帰後の再送で消費し、
            # 古い承認を未消費のまま残さない。ただし draft_sha256
            # を証拠に持たない既存承認は notify-send の承認として
            # 使わず、新カードも重ねずに止める
            card = cards.request(
                op,
                summary=(f"{label}へ未反応{payload['pending']}件の"
                         "通知を送る"),
                reason=reason, requested_by="orina",
                evidence=[payload["draft_sha256"]],
                ttl_seconds=3600)
            if card.status == "approved" and payload["draft_sha256"] \
                    not in card.evidence:
                err.write(
                    "同じ送信への承認済みカードがあるが "
                    "draft_sha256 の証拠が無いため送信していない\n")
                return 2
            if card.status == "pending":
                card = cards.approve(
                    card.id, approver=approver,
                    reason="--confirm-send と draft_sha256 一致")
        except Exception as exc:
            err.write(
                "承認カードを作れないため送信していない "
                f"({type(exc).__name__})\n")
            return 1
        effect = gate.EffectExecutor(
            name="orina-notify", action="external_send",
            handler=lambda approved_op: _send(
                approved_op.payload_text))
        try:
            result = gate.execute_with_approved(
                op, effect, approval_cards=cards, card_id=card.id,
                consumer="orina-notify", tier="light",
                source="orina:notify", actor="orina",
                ledger_path=ledger_path, detail=detail)
        except orina_notify.NotifyDeliveryError as exc:
            err.write(f"{exc}\n")
            if args.lang == "en":
                err.write(f"Only {send_label} was attempted; "
                          f"nothing was sent to {other_label}\n")
            else:
                err.write(f"試行したのは{send_label}だけで、"
                          f"{other_label}へは送っていない\n")
            # 再試行してよい分類だけ、同じ draft-sha256 での
            # 再送手順を添える (直すまで再試行しない分類には
            # コマンドを出さない。再送時は新しい承認カードが
            # 作られ、消費済みカードは再利用されない)
            err.write(_notify_retry_guidance(
                args, exc, payload["draft_sha256"]))
            return 1
        except gate.DoneRecordError as exc:
            # 送信済み。再送させないよう未送信とは言わない
            if args.lang == "en":
                err.write(
                    f"Sent only to {label}, but the completion "
                    "record could not be written to the ledger "
                    f"({exc.cause_type}). Nothing was sent "
                    f"to {other_label}. Do not resend\n")
            else:
                err.write(
                    f"{label}だけへ送信したが台帳へ完了記録を"
                    f"書けなかった ({exc.cause_type})。"
                    f"{other_label}へは送っていない。"
                    "再送しないこと\n")
            err.write(_notify_success_react_note(
                args, payload, label))
            return 1
        except gate.GateBlocked as exc:
            # 承認が使えない・intent を書けない等。handler は
            # 呼ばれておらず未送信
            err.write(
                "承認済み実行として通らなかったため送信していない "
                f"({exc.decision.rule_id})\n")
            return 1
        if args.lang == "en":
            out.write(
                f"Sent only to {label} (HTTP {result['status']} / "
                f"{result['attempts']} attempt(s) / "
                f"{result['chars']} chars). Nothing was sent to "
                f"{other_label}\n")
        else:
            out.write(
                f"{label}だけへ送信した (HTTP {result['status']} / "
                f"試行 {result['attempts']} 回 / "
                f"{result['chars']} 字)。{other_label}へは"
                "送っていない\n")
        out.write(_notify_success_react_note(args, payload, label))
        out.write(_notify_success_renotify_note(args.lang, payload))
        return 0

    if args.command == "weekly-summary":
        # 設定内の ledger 指定先が壊れている導入先では、既定
        # 台帳が正常でもその正常さで誤報率を確定表示せず、
        # 設定を引き継いだ verify を先に出す
        # (export-csv と同じ fail-closed)
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            if args.lang == "en":
                err.write(
                    "The ledger chain is broken, so no weekly "
                    "summary is shown. Run verify first: "
                    f"{verify_command}\n")
            else:
                err.write(
                    "台帳チェーンが切れているため週次サマリを"
                    f"出さない。先に verify を実行する: "
                    f"{verify_command}\n")
            return 1
        try:
            payload = orina_weekly.summary_from_ledger(
                ledger_path, days=args.days,
                restore_record_path=args.restore_record,
                revocation_inventory_path=args.revocation_inventory,
                lang=args.lang)
        except orina_weekly.WeeklySummaryError as exc:
            err.write(f"{exc}\n")
            return 1
        if args.json:
            out.write(json.dumps(payload, ensure_ascii=False,
                                 indent=2) + "\n")
        elif payload["summary"]:
            out.write(payload["summary"] + "\n")
            out.write("(Generated only; not sent)\n"
                      if args.lang == "en"
                      else "(生成のみ。送信していない)\n")
        elif args.lang == "en":
            out.write("No change, so no weekly summary was made\n")
        else:
            out.write("変化はないため週次サマリは作らない\n")
        return 0

    if args.command == "export-csv":
        # 設定内の ledger 指定先が壊れている導入先では、既定
        # 台帳が正常でもその観測を正常な集計として出さず、
        # 設定を引き継いだ verify を先に出す
        # (partner-kit-check と同じ fail-closed)
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            err.write(
                "台帳チェーンが壊れているため書き出さない。"
                f"先に verify を実行する: {verify_command}\n")
            return 1
        try:
            text, count = orina_export.export_from_ledger(ledger_path)
        except orina_export.ExportError as exc:
            err.write(f"{exc}\n")
            return 1
        if not args.out:
            out.write(text)
            return 0
        try:
            orina_export.write_csv(args.out, text)
        except FileExistsError:
            err.write("書き出し先が既にある。上書きしない\n")
            return 2
        out.write(f"集計特徴量 {count} 件を書き出した: {args.out}\n")
        out.write("配置・送信はしていない。Colabへ置くのは承認後\n")
        return 0

    if args.command == "dashboard":
        # 設定内の ledger 指定先が壊れている導入先では、既定
        # 台帳が正常でもその正常さで誤報率入りの HTML を作らず、
        # 設定を引き継いだ verify を先に出す
        # (metrics と同じ fail-closed。--out も作らない)
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            if args.lang == "en":
                err.write(
                    "The ledger chain is broken, so no dashboard "
                    "is made. Run verify first: "
                    f"{verify_command}\n")
            else:
                err.write(
                    "台帳チェーンが切れているためダッシュボードを"
                    f"作らない。先に verify を実行する: "
                    f"{verify_command}\n")
            return 1
        try:
            payload, page = orina_dashboard.dashboard_from_ledger(
                ledger_path, days=args.days, lang=args.lang,
                restore_record_path=args.restore_record,
                revocation_inventory_path=args.revocation_inventory)
        except orina_dashboard.DashboardError as exc:
            err.write(f"{exc}\n")
            return 1
        if args.json:
            out.write(json.dumps(payload, ensure_ascii=False,
                                 indent=2) + "\n")
            return 0
        if not args.out:
            out.write(page)
            return 0
        try:
            orina_dashboard.write_html(args.out, page)
        except FileExistsError:
            err.write("書き出し先が既にある。上書きしない\n")
            return 2
        out.write(f"ダッシュボードを書き出した: {args.out}\n")
        out.write("公開・送信はしていない。手元で開く形のみ\n")
        return 0

    if args.command == "report":
        # 設定内の ledger 指定先が壊れている導入先では、既定
        # 台帳が正常でもその正常さで誤報率を確定表示せず、
        # 設定を引き継いだ verify を先に出す
        # (dashboard と同じ fail-closed)
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            if getattr(args, "lang", "ja") == "en":
                err.write(
                    "The ledger chain is broken, so no report "
                    "is shown. Run verify first: "
                    f"{verify_command}\n")
            else:
                err.write(
                    "台帳チェーンが切れているため集計を"
                    f"出さない。先に verify を実行する: "
                    f"{verify_command}\n")
            return 1
        payload = guardian.report(ledger_path)
        if not payload["chain_ok"]:
            err.write("台帳チェーンが切れているため集計を出さない\n")
            return 1
        rate = payload["false_positive_rate"]
        out.write(
            f"観測 {payload['observations']} 件 "
            f"(allow {payload['allow']} / "
            f"boundary {payload['boundary']} / "
            f"deny {payload['deny']} / "
            f"unknown {payload.get('unknown', 0)}) / "
            f"反応あり {payload['reacted']} 件 / "
            f"誤報 (ok) {payload['false_positives']} 件\n")
        if rate is None:
            out.write("誤報率: 標本不足のため非表示 "
                      f"(反応{guardian.MIN_RATE_SAMPLE}件未満)\n")
        else:
            out.write(f"誤報率: {rate:.3f}\n")
        kinds = payload.get("fix_kinds") or {}
        if payload["reactions"].get("fix"):
            out.write(
                f"fix の内訳: 判定 {kinds.get('judgment', 0)} 件 / "
                f"文面 {kinds.get('wording', 0)} 件 / "
                f"未分類 {kinds.get('unspecified', 0)} 件\n")
        out.write(f"ルール別: {payload['by_rule']}\n")
        return 0

    if args.command == "react":
        # 設定内の ledger 指定先が壊れている導入先では、既定
        # 台帳が正常でもそちらへ反応を記録せず、設定を
        # 引き継いだ verify を先に出す (report と同じ)
        ok, rows, _reason = ledger.verified_rows(ledger_path)
        if not ok:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            err.write(
                "台帳チェーンが切れているため記録しない。"
                f"先に verify を実行する: {verify_command}\n")
            return 1
        try:
            task_id = orina_notify.resolve_react_code(
                rows, args.task_id)
        except orina_notify.NotifyDraftError as exc:
            err.write(f"{exc}\n")
            return 2
        if args.fix_kind and args.reaction != "fix":
            err.write("--fix-kind は fix のときだけ指定できる\n")
            return 2
        before = len(orina_notify.pending_findings(rows))
        try:
            feedback.record_reaction(
                ledger_path, task_id=task_id,
                reaction=args.reaction, fix_kind=args.fix_kind,
                correct_existing=getattr(args, "correct", False))
        except feedback.DuplicateReactionError as exc:
            existing = exc.existing
            kind = (f" ({existing['fix_kind']})"
                    if existing["fix_kind"] else "")
            err.write(
                "記録していない: 同じ観測へ既存の反応あり "
                f"({existing['reaction']}{kind}、"
                f"申告{existing['count']}件)。既存が正しければ"
                "何もせず、訂正する場合だけ --correct を付けて"
                "記録し直す (催促・送信はしない)\n")
            return 1
        # 記録した反応を重ねて未反応を数え直す (集約所見への
        # 反応で繰り返しごと消える分も pending_findings が数える)
        after = len(orina_notify.pending_findings(rows + [{
            "action": feedback.FEEDBACK_ACTION,
            "result": args.reaction, "task_id": task_id}]))
        kind = f" ({args.fix_kind})" if args.fix_kind else ""
        out.write(f"反応を記録した: {args.reaction}{kind} "
                  f"({orina_notify.react_code(task_id)})\n")
        out.write(_react_success_next_step(args, before, after))
        return 0

    if args.command == "patrol":
        # 台帳チェーンが切れている導入先では、巡回を始める前に
        # 止める。追記側でも止まるが、ValueError として
        # Windows機の指定不正と誤表示せず、巡回記録も進めない。
        # 設定内の ledger 指定先が壊れている場合も、既定台帳が
        # 正常でもそちらへ所見を追記せず、設定を引き継いだ
        # verify を先に出す (check と同じ fail-closed)
        if not ledger.verify(ledger_path)["ok"]:
            prefix = ["orina"]
            for flag in ("config", "ledger"):
                value = getattr(args, flag, "")
                if value:
                    prefix += [f"--{flag}", value]
            verify_command = shlex.join(prefix + ["verify"])
            err.write(
                "台帳チェーンが切れているため記録しない。"
                f"先に verify を実行する: {verify_command}\n")
            return 1
        try:
            payload = orina_patrol.patrol(
                ledger_path=ledger_path, baseline_path=baseline_path,
                windows_ssh=args.windows_ssh,
                windows_hosts=config["windows_hosts"],
                ssh_known_hosts=args.ssh_known_hosts,
                ssh_proxy=args.ssh_proxy,
                ssh_identity=args.ssh_identity,
                tailnet_state_path=(
                    os.path.join(_home(), "tailnet-state.json")
                    if args.tailnet else ""),
                accept_tailnet_changes=args.accept_tailnet_changes,
                secret_paths=tuple(args.secret_path),
                authorized_keys_paths=tuple(args.authorized_keys),
                user_unit_dirs=tuple(args.user_unit_dir),
                check_secrets=not args.no_secret_check,
                restore_record_path=args.restore_record,
                revocation_inventory_path=args.revocation_inventory)
        except ValueError:
            err.write("Windows機の指定が不正か label が重複している\n")
            return 2
        try:
            # metrics が巡回を実行せずカバー範囲を実測で出せるよう、
            # timing.steps を分類と件数だけ台帳の隣へ残す
            orina_metrics.record_patrol_timing(
                ledger_path, payload["timing"])
        except (OSError, ValueError):
            err.write("直近巡回の記録を残せなかった"
                      " (metrics のカバー範囲は前回分まで)\n")
        out.write(
            f"巡回完了: boundary {payload['boundary']} / "
            f"deny {payload['deny']} / allow {payload['allow']}\n")
        timing = payload["timing"]
        failures = " / ".join(
            f"{step} {count}件"
            for step, count in timing["failures_by_step"].items())
        out.write(
            f"所要時間 {timing['total_ms']:.1f}ms "
            f"(確認 {timing['checks_ms']:.1f}ms / "
            f"記録 {timing['record_ms']:.1f}ms / "
            f"最遅 {timing['slowest_step']}) / "
            f"取得失敗 {timing['acquisition_failures']}件"
            + (f" ({failures})" if failures else "") + "\n")
        causes = timing.get("unknown_by_cause") or {}
        if causes:
            parts = " / ".join(
                f"{cause} {count}件"
                for cause, count in causes.items())
            out.write(f"  確認不能の原因: {parts}"
                      " (一覧なし・古さは取得失敗に数えない)\n")
        for row in timing["steps"]:
            if row.get("substeps"):
                parts = " / ".join(
                    f"{sub['part']} {sub['duration_ms']:.1f}ms"
                    f" ({sub['outcome']})"
                    for sub in row["substeps"])
                out.write(f"  {row['step']} 内訳: {parts}\n")
        for finding in payload["findings"]:
            out.write(f"- [{finding.verdict}] {finding.summary} "
                      f"({finding.rule_id}) "
                      f"task_id={finding.task_id}\n")
            if finding.proposal:
                out.write(f"  提案: {finding.proposal}\n")
                out.write(f"  戻し方: {finding.rollback}\n")
        out.write("実行はしていない。対処は承認後に行う\n")
        return 0

    # check
    hosts = list(config["windows_hosts"])
    if args.windows_ssh:
        if any(h.label == "windows" for h in hosts):
            err.write("Windows機の label が重複している\n")
            return 2
        try:
            hosts.append(orina_patrol.WindowsHost(
                "windows", args.windows_ssh, args.ssh_known_hosts,
                args.ssh_proxy, args.ssh_identity))
        except ValueError:
            err.write("Windows機の指定が不正\n")
            return 2
    # 取得先の指定が無ければ init と同じく journal を既定にする。
    # windows_hosts 設定済みの定期実行は従来どおり対象機だけ読む
    use_journal = args.journal or (
        not args.log and not hosts
        and not getattr(args, "windows_event_log", False))
    try:
        off_hours = tuple(
            int(h) for h in args.off_hours.split(",") if h.strip())
    except ValueError:
        err.write("--off-hours は 0-23 のカンマ区切り\n")
        return 2
    # 台帳チェーンが切れている導入先では、観測を集める前に
    # 止める。追記側でも止まるが、例外で落とさず、状態も
    # 進めない。設定内の ledger 指定先が壊れている場合も、
    # 既定台帳が正常でもそちらへ追記せず、設定を引き継いだ
    # verify を先に出す (react と同じ fail-closed)
    if not ledger.verify(ledger_path)["ok"]:
        prefix = ["orina"]
        for flag in ("config", "ledger"):
            value = getattr(args, flag, "")
            if value:
                prefix += [f"--{flag}", value]
        verify_command = shlex.join(prefix + ["verify"])
        err.write(
            "台帳チェーンが切れているため記録しない。"
            f"先に verify を実行する: {verify_command}\n")
        return 1
    try:
        events = guardian.collect_files(args.log)
    except (OSError, ValueError) as exc:
        err.write("--log の認証ログが読めない "
                  f"({type(exc).__name__})。ファイルの場所と"
                  "読み取り権限を確認する\n")
        return 1
    if getattr(args, "windows_event_log", False):
        try:
            events += guardian.collect_windows_event_log()
        except (OSError, ValueError) as exc:
            err.write("Windowsイベントログ "
                      "(OpenSSH/Operational) が読めない "
                      f"({type(exc).__name__})。Windows上で"
                      "実行しているか、OpenSSH Server の"
                      "イベントログが有効か確認する\n")
            return 1
    if use_journal:
        try:
            events += guardian.collect_journal(args.since)
        except (OSError, ValueError) as exc:
            err.write("journald の sshd ログが読めない "
                      f"({type(exc).__name__})。"
                      "orina check --log <認証ログ> で渡す"
                      " (Windows単体なら "
                      "--windows-event-log)\n")
            return 1
    # 1台が落ちていても他の機体の取り込みは続ける。停止中が
    # 想定内 (expected_offline) の機体は静かに飛ばし、それ以外
    # の取得失敗は記録後に失敗として返す。接続先は出さない。
    host_failures, host_offline = [], []
    for host in hosts:
        try:
            events += guardian.collect_windows_ssh(
                host.target, known_hosts=host.known_hosts,
                proxy_command=host.proxy_command,
                identity=host.identity)
        except (OSError, ValueError):
            if host.expected_offline:
                host_offline.append(host.label)
            else:
                host_failures.append(host.label)
    baseline = guardian.load_baseline(baseline_path)
    baseline_missing = (
        not os.path.exists(baseline_path)
        and not config["known_sources"]
        and not config["known_fingerprints"]
        and not args.known and not args.known_fingerprint)
    if baseline_missing:
        # init 前の check は全件 boundary になり、導入の詰まりに
        # 見える。記録は止めず、先に init する案内を出す。
        err.write("ベースラインがまだ無いため既知接続元は空。"
                  "先に orina init を実行すると普段のログインが"
                  "allow になる\n")
    payload = guardian.record_shadow(
        events, ledger_path=ledger_path, state_path=state_path,
        known_sources=(config["known_sources"]
                       + list(baseline["known_sources"]) + args.known),
        known_fingerprints=(config["known_fingerprints"]
                            + list(baseline["known_fingerprints"])
                            + args.known_fingerprint),
        off_hours=(tuple(config["off_hours"])
                   + tuple(baseline["off_hours"]) + off_hours))
    out.write(
        f"新規イベント {payload['new_events']} 件 / "
        f"接続元 {payload['sources']} 件 "
        f"(boundary {payload['boundary']} / "
        f"allow {payload['allow']})\n")
    out.write("影モード: 記録のみ。遮断・設定変更・外部送信は"
              "していない\n")
    for row in payload["rows"]:
        out.write(
            f"- {row['verdict']} {row['rule_id']} "
            f"src={row['source_hash']} 試行{row['attempts']} "
            f"成功{row['successes']} 失敗{row['failures']} "
            f"task_id={row['task_id']}\n")
    if payload["boundary"]:
        out.write(_check_boundary_next_step(
            args, payload["boundary"]))
    else:
        # boundary が無く通知 ready・未反応0件なら、合成・
        # テスト送信はせず実 boundary 待ちと定期実行継続を
        # 明示する (実送信は承認後)
        out.write(_check_waiting(
            args, payload, ledger_path,
            observation_complete=(
                not host_failures and not baseline_missing)))
    for label in host_offline:
        out.write(f"停止中として登録された機体を飛ばした: {label}\n")
    for label in host_failures:
        err.write(f"Windows機のログ取得に失敗した: {label}\n")
    return 1 if host_failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
