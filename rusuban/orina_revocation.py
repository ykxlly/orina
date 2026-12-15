"""失効先インベントリの雛形と検証。

事故対応プレイブックの「失効先の一覧 (どの鍵・トークンがどこで
有効か)」を、値を持たない分類だけの JSON として持つための土台。
入れてよいのは用途・有効範囲・失効手順の分類だけで、秘密情報の
値、生のIP、ユーザー名、アカウント名、URL は入れない。検証は
未知キー・値らしき文字列・分類外の値を、値を文面へ出さずに
拒否する (fail-closed)。失効・差し替え・設定変更の実行はしない。
実行は本人の承認後に本人が行う。
"""

import datetime
import json
import os
import re
import shlex
import stat
from . import ledger

SCHEMA_VERSION = 1
MAX_BYTES = 64 * 1024
MAX_ENTRIES = 200
STALE_DAYS = 90
# 次回確認日 (最後の確認 + STALE_DAYS) がこの日数以内に来る分類
# だけを「近い」として次1件の候補にする。復元テストの期限が
# 近い分類と同じ7日。
REVIEW_DUE_SOON_DAYS = 7

JST = datetime.timezone(datetime.timedelta(hours=9))


def _today_date(moment=None):
    """日付のみ項目の「今日」はJST日付と端末現地日の遅い方。

    weekly期間・台帳時刻はJST基準のまま。開始日・実施日・確認日
    のような日付のみの入力は現地日付で書かれるため、JSTより先の
    地域 (UTC+14等) では現地の当日がJSTでは翌日になり、JSTだけで
    判定すると当日の入力が未来扱いになる。逆にJSTより遅れた地域
    ではJST当日が未来扱いにならないよう、遅い方を基準にする。
    moment を渡す場合はそのタイムゾーンを端末現地として扱う。
    """
    if moment is None:
        moment = datetime.datetime.now().astimezone()
    return max(moment.astimezone(JST).date(), moment.date())


# 旧名。基準はJST単独ではなくなったため新規コードでは使わない。
_jst_date = _today_date

# 分類は固定の語彙だけ。自由文を許すと値や生の識別子が混ざるため、
# 用途・範囲・手順はすべて分類名で書く。
KINDS = ("ssh_key", "api_token", "session", "oauth_app",
         "signing_key", "backup_encryption", "password", "mfa",
         "other")
PURPOSES = ("mail", "finance", "code_hosting", "cloud", "chat",
            "server_access", "backup", "signing", "automation",
            "other")
SCOPES = ("single_device", "single_service", "multiple_services",
          "account_wide", "unknown")
REVOKE_STEPS = ("remove_authorized_key", "revoke_token",
                "sign_out_all_sessions", "disconnect_app",
                "rotate_password", "reset_mfa", "reissue_key",
                "unknown")
STATUSES = ("active", "revoked", "unknown")

ENTRY_KEYS = ("entry_id", "kind", "purpose", "scope", "revoke_step",
              "priority", "status", "last_reviewed", "depends_on")
TOP_KEYS = ("schema_version", "entries")

_ENTRY_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
# 値らしき文字列の検出。分類名だけが入る想定なので、長すぎる・
# 空白や記号を含む文字列は、値を出さずに拒否する。
_SECRET_LIKE = (
    re.compile(r"-----BEGIN"),
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"),
    re.compile(r"https?://"),
    re.compile(r"\b[A-Za-z0-9+/=_-]{32,}\b"),
)


class InventoryError(ValueError):
    """インベントリが読めない・形が違う。値は文面へ出さない。"""


def template() -> dict:
    """分類だけの記入例。実在の鍵・先は含まない。"""
    return {
        "schema_version": SCHEMA_VERSION,
        "entries": [
            {"entry_id": "example-mail-password", "kind": "password",
             "purpose": "mail", "scope": "account_wide",
             "revoke_step": "rotate_password", "priority": 1,
             "status": "unknown", "last_reviewed": None,
             "depends_on": []},
            {"entry_id": "example-ssh-key", "kind": "ssh_key",
             "purpose": "server_access", "scope": "multiple_services",
             "revoke_step": "remove_authorized_key", "priority": 2,
             "status": "unknown", "last_reviewed": None,
             "depends_on": []},
            {"entry_id": "example-api-token", "kind": "api_token",
             "purpose": "automation", "scope": "single_service",
             "revoke_step": "revoke_token", "priority": 3,
             "status": "unknown", "last_reviewed": None,
             "depends_on": ["example-mail-password"]},
        ],
    }


def _check_no_secret_like(value, where: str) -> None:
    if isinstance(value, str):
        for pattern in _SECRET_LIKE:
            if pattern.search(value):
                raise InventoryError(
                    f"{where} に値らしき文字列がある。"
                    "分類だけを書く")


def validate(data) -> dict:
    """インベントリを検証して正規化した dict を返す。

    未知キー (value / secret 等を含む)、分類外の値、重複した
    entry_id、存在しない依存先、依存の循環は拒否する。
    """
    if not isinstance(data, dict) or set(data) - set(TOP_KEYS):
        raise InventoryError("インベントリの形が違う")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise InventoryError("schema_version が合わない")
    entries = data.get("entries")
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise InventoryError("entries は200件以下の配列で書く")
    out, seen = [], set()
    for item in entries:
        if not isinstance(item, dict) or set(item) - set(ENTRY_KEYS):
            raise InventoryError(
                "entry に未知のキーがある。値は持たない")
        for value in item.values():
            if isinstance(value, list):
                for v in value:
                    _check_no_secret_like(v, "entry")
            else:
                _check_no_secret_like(value, "entry")
        entry_id = item.get("entry_id")
        if not isinstance(entry_id, str) or not _ENTRY_ID.match(
                entry_id):
            raise InventoryError(
                "entry_id は小文字・数字・-・_ の分類名で書く")
        if entry_id in seen:
            raise InventoryError("entry_id が重複している")
        seen.add(entry_id)
        for key, vocab in (("kind", KINDS), ("purpose", PURPOSES),
                           ("scope", SCOPES),
                           ("revoke_step", REVOKE_STEPS),
                           ("status", STATUSES)):
            if item.get(key) not in vocab:
                raise InventoryError(f"{key} が分類の語彙にない")
        priority = item.get("priority")
        if (not isinstance(priority, int)
                or isinstance(priority, bool)
                or not 1 <= priority <= 5):
            raise InventoryError("priority は1-5の整数で書く")
        reviewed = item.get("last_reviewed")
        if reviewed is not None:
            try:
                datetime.date.fromisoformat(reviewed)
            except (TypeError, ValueError):
                raise InventoryError(
                    "last_reviewed は YYYY-MM-DD か null で書く"
                ) from None
        depends = item.get("depends_on", [])
        if (not isinstance(depends, list)
                or not all(isinstance(d, str) and _ENTRY_ID.match(d)
                           for d in depends)
                or len(set(depends)) != len(depends)):
            raise InventoryError("depends_on の形が違う")
        out.append({
            "entry_id": entry_id, "kind": item["kind"],
            "purpose": item["purpose"], "scope": item["scope"],
            "revoke_step": item["revoke_step"],
            "priority": priority, "status": item["status"],
            "last_reviewed": reviewed, "depends_on": list(depends),
        })
    for entry in out:
        for dep in entry["depends_on"]:
            if dep not in seen:
                raise InventoryError("depends_on に無い entry がある")
            if dep == entry["entry_id"]:
                raise InventoryError("depends_on が自分を指している")
    _check_acyclic(out)
    return {"schema_version": SCHEMA_VERSION, "entries": out}


def _check_acyclic(entries) -> None:
    deps = {e["entry_id"]: e["depends_on"] for e in entries}
    state = {}

    def visit(node):
        if state.get(node) == 1:
            raise InventoryError("depends_on が循環している")
        if state.get(node) == 2:
            return
        state[node] = 1
        for dep in deps[node]:
            visit(dep)
        state[node] = 2

    for node in deps:
        visit(node)


def summarize(data, as_of=None) -> dict:
    """検証済みインベントリの件数集計。分類と件数だけを出す。"""
    inv = validate(data)
    as_of = as_of or _today_date()
    by_kind, by_purpose, by_status = {}, {}, {}
    stale = unreviewed = unknown_step = 0
    for e in inv["entries"]:
        by_kind[e["kind"]] = by_kind.get(e["kind"], 0) + 1
        by_purpose[e["purpose"]] = by_purpose.get(
            e["purpose"], 0) + 1
        by_status[e["status"]] = by_status.get(e["status"], 0) + 1
        if e["revoke_step"] == "unknown":
            unknown_step += 1
        if e["last_reviewed"] is None:
            unreviewed += 1
        elif (as_of - datetime.date.fromisoformat(
                e["last_reviewed"])).days > STALE_DAYS:
            stale += 1
    return {
        "entries": len(inv["entries"]), "by_kind": by_kind,
        "by_purpose": by_purpose, "by_status": by_status,
        "unreviewed": unreviewed, "stale_review": stale,
        "unknown_revoke_step": unknown_step,
        "executed": False,
    }


def next_review(data, as_of=None) -> dict:
    """次回確認日が近い分類だけを期限順に並べ、次1件だけを出す。

    次回確認日は最後の確認 + STALE_DAYS 日 (その日はまだ古いと
    言わず、翌日から期限切れ)。候補は失効済み以外で、確認日が
    未記録・未来 (確認不能)、期限切れ、当日、REVIEW_DUE_SOON_DAYS
    日以内に来る分類だけ。順序は確認不能 → 期限日の古い順で、
    同じ日は priority の小さい順。次1件以外は件数だけを出し、
    遠い分類は次1件にしない。近い分類が無いときは、最も近い
    次回確認日と残り日数だけを分類名なしで出す (次回確認日を
    持つ分類が無ければ null)。確認・失効・更新は実行しない。
    """
    inv = validate(data)
    as_of = as_of or _today_date()
    queue = []
    far_dues = []
    for e in inv["entries"]:
        if e["status"] == "revoked":
            continue
        reviewed = e["last_reviewed"]
        if reviewed is None:
            reason, due, days_until = "unreviewed", None, None
        else:
            reviewed_date = datetime.date.fromisoformat(reviewed)
            if reviewed_date > as_of:
                reason, due, days_until = (
                    "future_review_date", None, None)
            else:
                due = reviewed_date + datetime.timedelta(
                    days=STALE_DAYS)
                days_until = (due - as_of).days
                if days_until < 0:
                    reason = "overdue"
                elif days_until == 0:
                    reason = "due_today"
                elif days_until <= REVIEW_DUE_SOON_DAYS:
                    reason = "due_soon"
                else:
                    far_dues.append((due, days_until))
                    continue
        queue.append((0 if due is None else 1,
                      due or datetime.date.min,
                      e["priority"], e["entry_id"], e, reason, due,
                      days_until))
    queue.sort(key=lambda row: row[:4])
    if not queue:
        # 近い分類が無いときは、最も近い次回確認日と残り日数
        # だけを出す。どの分類かは出さず、遠い分類を次1件にも
        # しない。失効済みは数えず、次回確認日を持つ分類が
        # 無ければ null。確認・失効・更新は承認後。
        nearest = None
        if far_dues:
            due, days_until = min(far_dues)
            nearest = {
                "next_review_on": due.isoformat(),
                "days_until": days_until,
                "classification_included": False,
                "requires_owner_approval": True,
            }
        return {"next_review": None, "next_review_queue_count": 0,
                "next_review_remaining_count": 0, "next_review_remaining_included": False,
                "next_review_due_soon_days": REVIEW_DUE_SOON_DAYS,
                "next_review_nearest_when_none": nearest,
                "next_review_verify_after_recording": None,
                "next_review_record_guide": None,
                "executed": False}
    _, _, _, _, e, reason, due, days_until = queue[0]
    # 今日確認して last_reviewed へ今日を記録した場合の進み方。
    # 次回確認日は今日+90日で近い分類から外れるので、近い分類は
    # 1件減り、次1件は残りの先頭へ進む (残り0件なら「なし」)。
    # 残りの分類名はここでも出さず、件数だけで確かめられる形。
    # ファイルの書き換え・失効はしない (承認後に本人が行う)。
    verify_after_recording = {
        "entry_id": e["entry_id"],
        "record_field": "last_reviewed",
        "record_value_if_reviewed_today": as_of.isoformat(),
        "queue_count_before": len(queue),
        "queue_count_after": len(queue) - 1,
        "remaining_count_after": max(len(queue) - 2, 0),
        "current_entry_leaves_near_queue": True,
        "advances_to": ("remaining_head" if len(queue) > 1
                        else "none"),
        # 同じ1件が残るのは、記録が反映されていないか、記録した
        # 日付が未来、または83日以上前 (次回確認日が7日以内に
        # 残る) のとき。83 = STALE_DAYS - REVIEW_DUE_SOON_DAYS。
        "if_same_entry_still_next": (
            "recording_not_reflected_or_date_future_or_"
            f"{STALE_DAYS - REVIEW_DUE_SOON_DAYS}_or_more_days_old"),
        "writes_file": False,
        "requires_owner_approval": True,
    }
    # 次1件には確認日を記録する欄を添える。確認不能 (未記録・
    # 未来) では直し方を、期限切れ・当日・7日以内では確認しても
    # 失効・更新はこの記録とは別の承認であることを添える。
    # 実際に確認した日だけを記録し、未来日付は推測で置き換え
    # ない。記録・失効・更新はしない。
    record_guide = {
        "entry_id": e["entry_id"],
        "reason": reason,
        "record_field": "last_reviewed",
        "current_last_reviewed": e["last_reviewed"],
        "next_review_on": due.isoformat() if due else None,
        "record_value_if_reviewed_today": as_of.isoformat(),
        "record_only_if_actually_reviewed": True,
        "if_not_reviewed_today": (
            "leave_null" if reason == "unreviewed"
            else "set_to_null_until_reviewed"
            if reason == "future_review_date"
            else "leave_current_date"),
        "future_date_fix": (
            None if reason != "future_review_date" else {
                "do_not_keep_future_date": True,
                "if_actual_review_date_known":
                    "correct_to_actual_past_date",
                "if_actual_review_date_unknown": "set_to_null",
                "do_not_guess_date": True,
                "do_not_record_today_unless_reviewed_today": True,
            }),
        # 確認日の記録は失効でも更新でもない。期限が近いことを
        # 理由にこの記録へ失効・更新を束ねず、どちらも別承認。
        "review_recording_is_not_revocation_or_renewal": True,
        "revocation_requires_separate_approval": True,
        "renewal_requires_separate_approval": True,
        "remaining_included": False,
        "writes_file": False,
        "revocation_included": False,
        "renewal_included": False,
        "requires_owner_approval": True,
    }
    return {
        "next_review": {
            "entry_id": e["entry_id"], "kind": e["kind"],
            "purpose": e["purpose"], "scope": e["scope"],
            "revoke_step": e["revoke_step"],
            "priority": e["priority"], "status": e["status"],
            "reason": reason, "last_reviewed": e["last_reviewed"],
            "next_review_on": due.isoformat() if due else None,
            "days_until": days_until,
            "days_overdue": (-days_until
                             if days_until is not None
                             and days_until < 0 else 0),
        },
        "next_review_queue_count": len(queue),
        "next_review_remaining_count": len(queue) - 1,
        "next_review_remaining_included": False,
        "next_review_due_soon_days": REVIEW_DUE_SOON_DAYS,
        "next_review_nearest_when_none": None,
        "next_review_verify_after_recording":
            verify_after_recording,
        "next_review_record_guide": record_guide,
        "executed": False,
    }


def checklist(data) -> list:
    """失効チェックリストを優先順 (priority 昇順) で返す。

    依存先 (例: メール) が先に来るよう、同じ priority では
    依存される側を前に置く。実行はせず、分類だけを示す。
    """
    inv = validate(data)
    entries = [e for e in inv["entries"] if e["status"] != "revoked"]
    depended = {d for e in entries for d in e["depends_on"]}
    entries.sort(key=lambda e: (
        e["priority"], 0 if e["entry_id"] in depended else 1,
        e["entry_id"]))
    return [{
        "entry_id": e["entry_id"], "kind": e["kind"],
        "purpose": e["purpose"], "scope": e["scope"],
        "revoke_step": e["revoke_step"], "priority": e["priority"],
        "status": e["status"],
    } for e in entries]


def render_text(data, as_of=None) -> str:
    summary = summarize(data, as_of=as_of)
    lines = [
        f"失効先インベントリ: {summary['entries']} 件"
        f" (未確認 {summary['unreviewed']} / "
        f"確認が古い {summary['stale_review']} / "
        f"失効手順が不明 {summary['unknown_revoke_step']})",
        "分類だけを持ち、秘密情報の値は持たない。"
        "失効の実行は本人の承認後に本人が行う。",
    ]
    upcoming = next_review(data, as_of=as_of)
    nxt = upcoming["next_review"]
    if nxt is None:
        nearest = upcoming["next_review_nearest_when_none"]
        if nearest is None:
            lines.append(
                f"次に確認する1件: なし (確認日が未記録・未来、"
                f"期限切れ、{REVIEW_DUE_SOON_DAYS}日以内に来る分類は"
                "無く、次回確認日を持つ分類も無い)")
        else:
            lines.append(
                f"次に確認する1件: なし (確認日が未記録・未来、"
                f"期限切れ、{REVIEW_DUE_SOON_DAYS}日以内に来る分類は"
                f"無い)。最も近い次回確認日は "
                f"{nearest['next_review_on']} (あと"
                f"{nearest['days_until']}日) で、分類名は出さない。"
                "確認・失効・更新は承認後に本人が行い、値は触れない")
    else:
        reason = {
            "unreviewed": "確認日が未記録",
            "future_review_date": "確認日が未来で確認不能",
            "overdue": f"次回確認日 {nxt['next_review_on']} を"
                       f"{nxt['days_overdue']}日過ぎている",
            "due_today": f"次回確認日 {nxt['next_review_on']} が今日",
            "due_soon": f"次回確認日 {nxt['next_review_on']} が"
                        f"{nxt['days_until']}日後",
        }[nxt["reason"]]
        lines.append(
            f"次に確認する1件: {nxt['entry_id']}"
            f" kind={nxt['kind']} purpose={nxt['purpose']}"
            f" ({reason})。近い分類は全部で"
            f"{upcoming['next_review_queue_count']}件で、残り"
            f"{upcoming['next_review_remaining_count']}件はこの1件に含めない。"
            "確認・失効・更新は承認後に本人が行い、値は触れない")
        guide = upcoming["next_review_record_guide"]
        if guide is not None:
            if guide["reason"] == "unreviewed":
                lines.append(
                    "確認日の記録欄: この1件を実際に確認したら、"
                    "その行の last_reviewed (現在 null) へ確認した日"
                    f" (今日確認したなら "
                    f"{guide['record_value_if_reviewed_today']}) を"
                    "記録する。確認していないのに今日を入れず、"
                    "未確認なら null のまま残す。"
                    "記録・失効は承認後に本人が行い、値は触れない")
            elif guide["reason"] == "future_review_date":
                lines.append(
                    "確認日の記録欄: この1件の last_reviewed は"
                    f"未来日付 {guide['current_last_reviewed']} で"
                    "確認不能。実際に確認した過去の日が分かるなら"
                    "その日に直し、分からなければ推測で日付を作らず"
                    " null へ戻して未記録として扱う。今日確認した"
                    f"場合だけ {guide['record_value_if_reviewed_today']}"
                    " を記録し、確認していないのに今日へ置き換えない。"
                    "記録・失効は承認後に本人が行い、値は触れない")
            else:
                lines.append(
                    "確認日の記録欄: この1件を実際に確認したら、"
                    f"その行の last_reviewed (現在 "
                    f"{guide['current_last_reviewed']}、次回確認日 "
                    f"{guide['next_review_on']}) へ確認した日"
                    f" (今日確認したなら "
                    f"{guide['record_value_if_reviewed_today']}) を"
                    "記録する。確認していないのに今日を入れず、"
                    "現在の日付のまま残す。確認日の記録は失効でも"
                    "更新でもなく、確認しても失効・更新はこの記録と"
                    "は別の承認が要る。記録は承認後に本人が行い、"
                    "値は触れない")
        verify = upcoming["next_review_verify_after_recording"]
        advances = ("残りの先頭へ進む"
                    if verify["advances_to"] == "remaining_head"
                    else "「なし」になる")
        lines.append(
            f"記録後の確認1行: この1件を今日確認して"
            f" last_reviewed へ {verify['record_value_if_reviewed_today']}"
            f" を記録したら、もう一度 revocation-check して、"
            f"この1件が近い分類から外れ、近い分類が"
            f"{verify['queue_count_before']}件→"
            f"{verify['queue_count_after']}件になり、次1件が"
            f"{advances}ことを確かめる。同じ1件が残るなら記録が"
            "反映されていないか、記録した日付が未来か83日以上前。"
            "ファイルの書き換え・失効は承認後に本人が行う")
    for item in checklist(data):
        lines.append(
            f"- [ ] P{item['priority']} {item['entry_id']}"
            f" kind={item['kind']} purpose={item['purpose']}"
            f" scope={item['scope']} step={item['revoke_step']}"
            f" status={item['status']}")
    return "\n".join(lines) + "\n"


def _no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise InventoryError("重複したキーがある")
        out[key] = value
    return out


def _read_raw(path: str) -> bytes:
    """インベントリの生バイトを読む。通常ファイル以外は読まない。

    置き場が FIFO・デバイスへ差し替わっていると素の open は
    書き手待ちで止まる (合成で実測: 3秒で戻らない)。止まらない
    開き方で通常ファイルか確かめてから上限+1まで読む。
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("インベントリが通常ファイルでない")
        chunks, total = [], 0
        while total <= MAX_BYTES:
            chunk = os.read(fd, MAX_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def load(path: str) -> dict:
    """ファイルを読み取り専用で検証する。書き換えない。"""
    try:
        raw = _read_raw(path)
    except OSError as exc:
        raise InventoryError(
            f"インベントリを読めない ({type(exc).__name__})"
        ) from None
    if len(raw) > MAX_BYTES:
        raise InventoryError("インベントリが大きすぎる (上限 64KiB)")
    try:
        data = json.loads(raw.decode("utf-8"),
                          object_pairs_hook=_no_duplicate_keys)
    except InventoryError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise InventoryError("JSON として読めない") from None
    return validate(data)


def template_next_step(path: str) -> dict:
    """雛形を書いた直後の次の手。分類を埋めた後の検証1コマンドだけ。

    書き出し先をそのまま --file へ引き継ぐ (空白入りは引用する)。
    値は書かず、検証は失効を実行しない。失効は本人の承認後。
    """
    return {
        "only_next_command": True,
        "command": shlex.join(
            ["orina", "revocation-check", "--file", path]),
        "run_after_filling_classifications": True,
        "write_values": False,
        "revocation_executed": False,
        "revocation_requires_owner_approval": True,
    }


def write_template(path: str) -> None:
    """雛形を 0600・上書き禁止で書く。

    本体を fsync し、親ディレクトリも固定してから完了とする。
    固定に失敗したら成功にしない (書き出し先は例外文に出さない)。
    """
    text = json.dumps(template(), ensure_ascii=False, indent=2) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    parent = os.path.dirname(os.path.abspath(path))
    try:
        ledger.fsync_directory(parent)
    except OSError:
        raise OSError("失効目録の書き出し先を固定できない") from None
