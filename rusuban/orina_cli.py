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
import shlex
import sys

from . import (approval_cards, feedback, gate, guardian, ledger, orina_dashboard, orina_drill,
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


def _no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ConfigError("設定ファイルに重複したキーがある")
        out[key] = value
    return out


def load_config(path: str) -> dict:
    """設定 JSON を検証して返す。相対パスは設定ファイルの場所基準。"""
    try:
        with open(path, "rb") as f:
            raw = f.read(CONFIG_MAX_BYTES + 1)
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
            "boundary / deny は0件で、通知は送れる形 "
            f"({labels})。合成・テスト送信はせず、実 "
            "boundary / deny が記録されるまで初回送信は"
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
        return ("waiting: no unreacted boundary / deny, so "
                "there is no draft to send. Do not send a "
                "synthetic or test message; the first send "
                "waits until a real boundary / deny is "
                f"recorded. Keep running check regularly "
                f"({waiting['check_command']}; if the source "
                "is not the journal, add the --log etc. used "
                "for init / check). When one appears, review "
                f"it with {waiting['draft_command']} and send "
                "only after the owner's approval\n")
    return ("待機: 未反応の boundary / deny は0件で、送る"
            "下書きは無い。合成・テスト送信はせず、実 "
            "boundary / deny が記録されるまで初回送信は"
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
        baseline_path = _paths(args, config)[2]
    else:
        # 雛形の相対パスは設定ファイルの場所基準になるため、
        # baseline も同じ場所へ置く
        baseline_path = args.baseline or os.path.join(
            os.path.dirname(os.path.abspath(config_path)),
            "guardian-baseline.json")
    if os.path.exists(baseline_path):
        err.write("ベースラインが既にある。上書きしない\n")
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
    if args.journal or not args.log:
        try:
            events += guardian.collect_journal(args.since)
        except (OSError, ValueError) as exc:
            err.write("journald の sshd ログが読めない "
                      f"({type(exc).__name__})。"
                      "orina init --log <認証ログ> で渡す\n")
            return 1
    key_paths = list(args.authorized_keys)
    if not key_paths and not args.no_authorized_keys:
        default_keys = os.path.expanduser(
            os.path.join("~", ".ssh", "authorized_keys"))
        if os.path.exists(default_keys):
            key_paths = [default_keys]
    try:
        fingerprints, skipped_keys = (
            guardian.authorized_key_fingerprints(key_paths)
            if key_paths else ([], 0))
        baseline, summary = guardian.build_baseline(
            events, authorized_fingerprints=fingerprints)
    except (OSError, ValueError) as exc:
        err.write("--authorized-keys の公開鍵ファイルが読めない "
                  f"({type(exc).__name__})。場所と読み取り権限を"
                  "確認するか、--no-authorized-keys で外す\n")
        return 1
    if not baseline["known_sources"] and not baseline[
            "known_fingerprints"]:
        err.write(_init_no_material_guidance(
            args, summary, skipped_keys))
        return 1
    if not config_exists:
        os.makedirs(os.path.dirname(os.path.abspath(config_path)),
                    exist_ok=True)
        try:
            fd = os.open(config_path,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            err.write("設定ファイルが既にある。上書きしない\n")
            return 2
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(CONFIG_TEMPLATE, f, ensure_ascii=False, indent=2)
            f.write("\n")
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
        f"(成功 {summary['successes']} 件)\n")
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
    if present:
        try:
            mode = os.stat(path).st_mode & 0o777
            permissions = f"0o{mode:03o}"
            too_open = bool(mode & 0o077)
        except OSError:
            permissions = None
        try:
            with open(path, "rb") as f:
                raw = f.read(CONFIG_MAX_BYTES + 1)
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
                "known": False, "reason": "ledger_path_unknown"}
    snap = ledger.snapshot(ledger_path)
    if not snap["ok"]:
        return {"count": None, "boundary": None, "deny": None,
                "known": False,
                "reason": snap["reason"] or "ledger_broken"}
    items = orina_notify.pending_findings(snap["rows"])
    return {
        "count": len(items),
        "boundary": sum(1 for i in items
                        if i["verdict"] == policy.BOUNDARY),
        "deny": sum(1 for i in items
                    if i["verdict"] == policy.DENY),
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
        as_of=datetime.now(orina_notify.JST).date())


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
    payload["pending"] = _notify_check_pending(args, payload)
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
            next_at = (sent_at + timedelta(hours=interval)) \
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
        next_at = (sent_at + timedelta(hours=interval)) \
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
    pending = {"count": None, "deny": None, "boundary": None}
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

    if not config_info["loadable"]:
        next_action = "fix_config"
    elif baseline["loadable"] is False or baseline["empty"]:
        # 空のベースラインが既にあると init は上書きせず止まる
        # ため、無い場合だけ init へ案内する
        next_action = ("run_init" if baseline["present"] is False
                       else "fix_baseline")
    elif ledger_info["ok"] is False:
        next_action = "inspect_ledger"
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
    # と揃え、合成・テスト送信はせず実 boundary / deny が出る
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
            f"boundary {pending['boundary']})")
        waiting = payload.get("waiting_for_boundary")
        if waiting:
            lines.append(
                "waiting: no unreacted boundary / deny, so "
                "there is no draft to send. Do not send a "
                "synthetic or test message; the first send "
                "waits until a real boundary / deny is "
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
            f"boundary {pending['boundary']})")
        waiting = payload.get("waiting_for_boundary")
        if waiting:
            lines.append(
                "待機: 未反応の boundary / deny は0件で、送る"
                "下書きは無い。合成・テスト送信はせず、実 "
                "boundary / deny が記録されるまで初回送信は"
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


def _schedule_draft_payload(args) -> dict:
    """check の定期実行 (systemd user timer / cron) の下書き。

    設置はしない。取得先 (--log / --journal / --since) と置き場
    (--config 等・ORINA_HOME) を引き継ぎ、設定内の windows_hosts は
    件数だけを見て接続先は出さない。設定が読めなければ、定期実行
    しても check が止まる形の下書きを出さず ConfigError で止める。
    """
    executable = os.path.expanduser(args.executable)
    values = [executable, args.since, args.config, args.ledger,
              args.state, args.baseline, *args.log]
    home_env = os.environ.get("ORINA_HOME", "")
    values.append(home_env)
    if any(any(c in v for c in "\n\r\0") for v in values):
        raise ConfigError("改行を含む値は定期実行の下書きに入れない")
    if not os.path.isabs(executable):
        raise ConfigError(
            "--executable は絶対パスで書く (既定は venv の orina)")
    config = _load_config(args)
    windows_hosts = len(config.get("windows_hosts") or [])
    journal = args.journal or (not args.log and not windows_hosts)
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
    source = ("log+journal" if args.log and journal else
              "log" if args.log else
              "journal" if journal else "windows_hosts")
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
        "before_install_check_command": before_check_command,
        "after_install_doctor_command": doctor_command,
    }


def _render_schedule_draft(payload: dict, lang: str) -> str:
    en = lang == "en"
    lines = [
        ("Schedule draft only; nothing was installed. Install "
         "either systemd or cron, not both." if en else
         "定期実行の下書きだけを出した。設置はしていない。"
         "systemd と cron のどちらか一方だけを入れる。"),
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
    lines += [
        "",
        (("After installing either one, confirm the setup "
          "(baseline, ledger, notification settings, unreacted "
          "findings) with this one read-only command. It does "
          "not verify the timer itself; use list-timers / "
          "crontab -l above for that:")
         if en else
         ("どちらを設置した場合も、設置後に導入状態 "
          "(ベースライン・台帳・通知設定・未反応) を"
          "読み取りのみのこの1コマンドで確認する。"
          "タイマー自体の設置は確かめないので、それは上の "
          "list-timers / crontab -l で見る:")),
        f"  {payload['after_install_doctor_command']}",
    ]
    return "\n".join(lines) + "\n"


def _schedule_draft(args, out, err) -> int:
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
    init.add_argument("--since", default="7 days ago",
                      help="journal の対象期間 (既定 7 days ago)")
    init.add_argument("--authorized-keys", action="append", default=[],
                      help="公開鍵ファイル (複数可。既定 "
                           "~/.ssh/authorized_keys があれば読む)")
    init.add_argument("--no-authorized-keys", action="store_true",
                      help="authorized_keys を読まない")

    check = sub.add_parser(
        "check", help="ログを集計して判定し、台帳へ記録する")
    check.add_argument("--log", action="append", default=[],
                       help="SSHログファイル (複数可)")
    check.add_argument("--journal", action="store_true",
                       help="journald の sshd ログを読む "
                            "(取得先の指定が無ければ既定)")
    check.add_argument("--since", default="24 hours ago",
                       help="journal の対象期間")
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
    schedule.add_argument("--since", default="",
                          help="journal の対象期間 (既定は間隔より"
                               "少し長く取る)")
    schedule.add_argument("--interval", choices=("hourly", "daily"),
                          default="hourly",
                          help="実行間隔 (既定 hourly)")
    schedule.add_argument(
        "--executable", default="~/.orina-venv/bin/orina",
        help="orina の絶対パス (既定は venv の orina)")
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
             "実ログ・台帳には触れない")
    drill.add_argument("--json", action="store_true",
                       help="結果をJSONで出す")

    incident = sub.add_parser(
        "incident-drill",
        help="合成トレースで事故対応プレイブックの網羅と順序を測る。"
             "実ログ・台帳には触れず、対処も実行しない")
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
        help="未反応のboundary/denyから通知の下書きを作り、"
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
                    reread_prefix + ["patrol"]))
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
        os.makedirs(os.path.dirname(os.path.abspath(path)),
                    exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
        except FileExistsError:
            err.write("設定ファイルが既にある。上書きしない\n")
            return 2
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(CONFIG_TEMPLATE, f, ensure_ascii=False, indent=2)
            f.write("\n")
        out.write(f"設定の雛形を書いた: {path}\n")
        return 0

    if args.command == "drill":
        # 演習は合成データだけ。設定・台帳・置き場に触れない。
        result = orina_drill.run_drill()
        if args.json:
            out.write(json.dumps(result, ensure_ascii=False,
                                 indent=2) + "\n")
        else:
            out.write(orina_drill.render_text(result))
        return 0

    if args.command == "incident-drill":
        # 演習は合成トレースだけ。設定・台帳・置き場に触れない。
        # JSON は summary と同じ場面別集計だけを出し、シナリオ名・
        # 個別トレースは含めず synthetic / executed を明示する。
        if args.json:
            out.write(json.dumps(orina_incident_drill.summary(),
                                 ensure_ascii=False, indent=2) + "\n")
        else:
            out.write(orina_incident_drill.render_text(
                orina_incident_drill.run_drill(), lang=args.lang))
        return 0

    if args.command == "revocation-template":
        # 雛形は分類だけ。設定・台帳・置き場に触れない。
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
        # 雛形は分類だけ。設定・台帳・置き場に触れない。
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
        # 計画のみ。復元・上書き・削除は実行しない。
        if args.json:
            out.write(json.dumps(
                orina_restore_record.run_plan(args.category, args.lang),
                ensure_ascii=False, indent=2) + "\n")
        else:
            out.write(orina_restore_record.render_run_plan(
                args.category, args.lang))
        return 0

    if args.command == "partner-kit-template":
        # 雛形は分類だけ。設定・台帳・置き場に触れない。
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
        # 下書きのみ。連絡先は持たず、送信は承認後。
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
        payload["delivery"]["approved_send_renotify_scheduled"] = \
            bool(payload["draft"] and payload["pending"])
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
            out.write(_render_notify_draft_waiting(
                args, payload))
        return 0

    if args.command == "notify-send":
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
            approver = "local:" + getpass.getuser().strip()
        except Exception:
            approver = ""
        if len(approver) <= len("local:") or len(approver) > 64:
            err.write(
                "承認者 (ローカル利用者) を特定できないため"
                "送信していない\n")
            return 2
        cards = approval_cards.ApprovalCards(os.path.join(
            os.path.dirname(os.path.abspath(ledger_path)),
            "approval_cards.json"))
        try:
            card = cards.request(
                op,
                summary=(f"{label}へ未反応{payload['pending']}件の"
                         "通知を送る"),
                reason=reason, requested_by="orina",
                evidence=[payload["draft_sha256"]],
                ttl_seconds=3600)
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
        payload = guardian.report(ledger_path)
        rate = payload["false_positive_rate"]
        out.write(
            f"観測 {payload['observations']} 件 / "
            f"boundary {payload['boundary']} 件 / "
            f"反応あり {payload['reacted']} 件 / "
            f"誤報 (ok) {payload['false_positives']} 件\n")
        if rate is None:
            out.write("誤報率: 標本不足のため非表示 "
                      f"(反応{feedback.MIN_RATE_SAMPLE}件未満)\n")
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
        ok, rows, _reason = ledger.verified_rows(ledger_path)
        if not ok:
            err.write("台帳チェーンが切れているため記録しない\n")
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
    use_journal = args.journal or (not args.log and not hosts)
    try:
        off_hours = tuple(
            int(h) for h in args.off_hours.split(",") if h.strip())
    except ValueError:
        err.write("--off-hours は 0-23 のカンマ区切り\n")
        return 2
    try:
        events = guardian.collect_files(args.log)
    except (OSError, ValueError) as exc:
        err.write("--log の認証ログが読めない "
                  f"({type(exc).__name__})。ファイルの場所と"
                  "読み取り権限を確認する\n")
        return 1
    if use_journal:
        try:
            events += guardian.collect_journal(args.since)
        except (OSError, ValueError) as exc:
            err.write("journald の sshd ログが読めない "
                      f"({type(exc).__name__})。"
                      "orina check --log <認証ログ> で渡す\n")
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
