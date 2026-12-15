"""Orina 効果指標の定点観測スナップショット。

巡回所見の未対処件数と滞留日数、巡回カバー範囲、検知ドリルの
検知率と誤報率、実反応件数を1つの形にまとめる。実データ
(台帳・巡回ステップ) と合成 (ドリル) と外部ツール実測
(Lynis / Atomic Red Team) は混ぜず、区画ごとに分けて持つ。

測っていないものは None (未測定) のままにし、0件・0%・
100% とは書かない。外部ツールの値は呼び出し側が実測した
ものだけを受け取り、ここでは実行も推測もしない。入れるのは
分類と件数だけで、生の IP・ユーザー名・ログ本文・秘密情報の
値は写さない。送信・対処はしない。生成だけ。
"""
from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone

from . import (feedback, guardian, ledger, orina_notify,
               orina_patrol, policy)

LANGUAGES = ("ja", "en")
JST = timezone(timedelta(hours=9))


class MetricsError(ValueError):
    """台帳が信頼できないためスナップショットを作らない。"""

REACTIONS = ("ok", "fix", "stop")

# 直近巡回の timing.steps を残す置き場。台帳の隣に置き、分類と
# 件数だけ (step 名・取得失敗件数・例外の型名) を残す。所要時間や
# substeps の内訳、生の IP・ユーザー名・ログ本文は残さない。
PATROL_LAST_FILENAME = "patrol-last.json"
_STEP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_-]{0,63}\Z")
_ERROR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")


def patrol_last_path(ledger_path) -> str:
    """台帳の隣の patrol-last.json の置き場を返す。"""
    return os.path.join(
        os.path.dirname(os.path.abspath(ledger_path)),
        PATROL_LAST_FILENAME)


def _sanitize_steps(steps):
    if not isinstance(steps, list) or not steps:
        raise ValueError("巡回ステップが無い")
    out = []
    for step in steps:
        if not isinstance(step, dict) \
                or not isinstance(step.get("step"), str) \
                or not _STEP_NAME.match(step["step"]):
            raise ValueError("巡回ステップは step 名つきの dict で渡す")
        failures = _count(
            step.get("acquisition_failures", 0),
            "acquisition_failures")
        error = step.get("error") or ""
        if not isinstance(error, str) or (
                error and not _ERROR_NAME.match(error)):
            raise ValueError("error は例外の型名だけで渡す")
        out.append({"step": step["step"],
                    "acquisition_failures": failures,
                    "error": error})
    return out


def record_patrol_timing(ledger_path, timing, *, now=None) -> str:
    """巡回の timing.steps を分類と件数だけ台帳の隣へ残す。

    metrics が巡回を実行せずに直近巡回のカバー範囲を実測として
    出せるようにするための記録。0600 で原子的に置き換える。
    """
    if not isinstance(timing, dict):
        raise ValueError("timing は dict で渡す")
    steps = _sanitize_steps(timing.get("steps"))
    if now is None:
        now = datetime.now(JST).replace(microsecond=0)
    payload = {
        "measured_at": now.isoformat(timespec="seconds"),
        "steps": steps,
    }
    path = patrol_last_path(ledger_path)
    tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    fd = os.open(
        tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    # 本体の fsync と os.replace だけでは差し替え後の
    # ディレクトリ登録がクラッシュで旧記録へ戻り、巡回時刻が
    # 巻き戻って鮮度を誤認しうる。親も固定してから完了とし、
    # 固定失敗は成功にしない (差し替え済みの新記録は残る)。
    # 保存先は例外文に出さない
    try:
        ledger.fsync_directory(os.path.dirname(path))
    except OSError:
        raise OSError("直近巡回の記録先を固定できない") from None
    return path


def load_patrol_timing(ledger_path):
    """残された直近巡回を読む。無ければ None (未測定)。

    形が崩れていれば未測定と偽らず MetricsError で止める。
    """
    path = patrol_last_path(ledger_path)
    try:
        # 素の open だと FIFO・デバイスへ差し替えられた置き場で
        # 書き手待ちのまま止まり、巨大ファイルは上限なく入る。
        # guardian の通常ファイル確認＋64MiB上限つき読みへ寄せる
        # (無い場合は _MISSING、壊れたリンクは形の壊れ)
        payload = guardian._load_json_store(
            path, "直近巡回の記録が壊れている")
    except (OSError, ValueError) as exc:
        raise MetricsError(
            "直近巡回の記録が読めないため指標を作らない") from exc
    if payload is guardian._MISSING:
        return None
    try:
        if not isinstance(payload, dict):
            raise ValueError("dict でない")
        measured_at = payload.get("measured_at")
        if not isinstance(measured_at, str) \
                or datetime.fromisoformat(measured_at).tzinfo is None:
            raise ValueError("measured_at が不正")
        steps = _sanitize_steps(payload.get("steps"))
    except (ValueError, TypeError) as exc:
        raise MetricsError(
            "直近巡回の記録の形が違うため指標を作らない") from exc
    return {"measured_at": measured_at, "steps": steps}


def _count(value, name):
    if isinstance(value, bool) or not isinstance(value, int) \
            or value < 0:
        raise ValueError(f"{name} は0以上の整数で渡す")
    return value


def _reactions(rows):
    """boundary 観測 (SSH・巡回) への反応を最新申告で数える。

    weekly の誤報率と同じ物差し。対応する boundary が無い反応と
    allow / deny への反応は数えない。誤報率 (ok の割合) は反応が
    MIN_RATE_SAMPLE 件未満では出さず、未測定として残す。
    """
    boundary = set()
    latest = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        task_id = row.get("task_id")
        if not isinstance(task_id, str) or not task_id:
            continue
        if row.get("action") in (guardian.ACTION,
                                 orina_patrol.ACTION) \
                and row.get("decision") == policy.BOUNDARY:
            boundary.add(task_id)
        elif row.get("action") == feedback.FEEDBACK_ACTION \
                and row.get("result") in REACTIONS:
            latest[task_id] = row["result"]
    counts = {name: 0 for name in REACTIONS}
    for task_id, result in latest.items():
        if task_id in boundary:
            counts[result] += 1
    reacted = sum(counts.values())
    return {
        "reacted": reacted,
        "by_result": counts,
        "false_positive_rate": (
            counts["ok"] / reacted
            if reacted >= guardian.MIN_RATE_SAMPLE else None),
        "min_sample": guardian.MIN_RATE_SAMPLE,
        "needed_for_rate": max(
            0, guardian.MIN_RATE_SAMPLE - reacted),
    }


def _coverage(patrol_steps, measured_at=None):
    """巡回ステップのカバー範囲。渡されなければ未測定 (None)。

    error があるか取得失敗が1件でもあるステップは「見えた」と
    数えず、劣化として名前だけ残す。ステップ0件も未測定で、
    カバー率100%とは書かない。
    """
    if patrol_steps is None:
        return None
    if isinstance(patrol_steps, dict):
        if measured_at is None:
            measured_at = patrol_steps.get("measured_at")
        patrol_steps = patrol_steps.get(
            "timing", patrol_steps).get("steps")
        if patrol_steps is None:
            return None
    steps = list(patrol_steps)
    if not steps:
        return None
    degraded = []
    failures_total = 0
    for step in steps:
        if not isinstance(step, dict) \
                or not isinstance(step.get("step"), str):
            raise ValueError("巡回ステップは step 名つきの dict で渡す")
        failures = step.get("acquisition_failures", 0)
        _count(failures, "acquisition_failures")
        failures_total += failures
        if step.get("error") or failures:
            degraded.append(step["step"])
    ok = len(steps) - len(degraded)
    return {
        "steps_total": len(steps),
        "steps_ok": ok,
        "steps_degraded": degraded,
        "coverage_rate": ok / len(steps),
        "acquisition_failures": failures_total,
        "measured_at": measured_at,
    }


def _drill(drill):
    """合成ドリル結果の要約。渡されなければ未測定 (None)。"""
    if drill is None:
        return None
    if not isinstance(drill, dict):
        raise ValueError("ドリル結果は dict で渡す")
    out = {"synthetic": True}
    for key in ("scenarios", "attacks", "detected", "missed",
                "benign", "false_alarms"):
        out[key] = _count(drill.get(key), key)
    if out["detected"] + out["missed"] != out["attacks"] \
            or out["false_alarms"] > out["benign"]:
        raise ValueError("ドリル結果の件数が合わない")
    out["detection_rate"] = (
        out["detected"] / out["attacks"] if out["attacks"] else None)
    out["false_positive_rate"] = (
        out["false_alarms"] / out["benign"] if out["benign"] else None)
    return out


def _lynis(lynis):
    """Lynis 実測値の受け口。渡されなければ未測定 (None)。"""
    if lynis is None:
        return None
    if not isinstance(lynis, dict):
        raise ValueError("Lynis 実測は dict で渡す")
    index = _count(lynis.get("hardening_index"), "hardening_index")
    if index > 100:
        raise ValueError("hardening_index は100以下で渡す")
    return {
        "hardening_index": index,
        "tests": _count(lynis.get("tests"), "tests"),
        "warnings": _count(lynis.get("warnings"), "warnings"),
        "suggestions": _count(
            lynis.get("suggestions"), "suggestions"),
    }


def _atomic_red_team(result):
    """Atomic Red Team 実測の受け口。渡されなければ未測定 (None)。"""
    if result is None:
        return None
    if not isinstance(result, dict):
        raise ValueError("Atomic Red Team 実測は dict で渡す")
    tested = _count(
        result.get("techniques_tested"), "techniques_tested")
    detected = _count(result.get("detected"), "detected")
    if detected > tested:
        raise ValueError("detected が techniques_tested を超えている")
    return {
        "techniques_tested": tested,
        "detected": detected,
        "detection_rate": detected / tested if tested else None,
    }


def _pending_reconciliation(pending, by_verdict):
    """未対処件数と巡回所見の分類を照合する (分類と件数だけ)。

    metrics の未対処は巡回所見だけでなく SSH 接続元の guardian
    観測も含み、同じ巡回所見の繰り返しは1件に集約される。その
    ため「巡回所見の分類合計」や台帳の記録回数と件数が食い違う
    ことがあり、理由を分類コードで残す。subject や task_id は
    写さない。対処はせず、照合結果を出すだけ。
    """
    patrol = [i for i in pending
              if i.get("action") == orina_patrol.ACTION]
    non_patrol = [i for i in pending
                  if i.get("action") == guardian.ACTION]
    by_rule = {}
    for item in patrol:
        rule = item.get("rule_id") or "R-UNKNOWN"
        by_rule[rule] = by_rule.get(rule, 0) + 1
    by_rule = dict(sorted(by_rule.items()))
    unknown = by_rule.get("R-UNKNOWN", 0)
    repeats = sum(
        i["repeats"] for i in pending
        if isinstance(i.get("repeats"), int)
        and not isinstance(i.get("repeats"), bool))
    total = len(pending)
    reasons = []
    if non_patrol:
        reasons.append("non_patrol_included")
    if unknown:
        reasons.append("unknown_rule")
    if repeats > total:
        reasons.append("repeats_grouped")
    if len(patrol) + len(non_patrol) != total \
            or sum(by_verdict.values()) != total \
            or sum(by_rule.values()) != len(patrol):
        reasons.append("classification_sum_mismatch")
    return {
        "total": total,
        "patrol": len(patrol),
        "non_patrol": len(non_patrol),
        "patrol_by_rule": by_rule,
        "patrol_classified": len(patrol) - unknown,
        "patrol_unknown_rule": unknown,
        "repeats_total": repeats,
        "discrepancy_reasons": reasons,
    }


_REASON_TEXT = {
    "ja": {
        "non_patrol_included": "巡回以外 (SSH接続元) を含む",
        "unknown_rule": "ルール分類不明を含む",
        "repeats_grouped": "繰り返しを集約している",
        "classification_sum_mismatch": "分類合計が件数と合わない",
    },
    "en": {
        "non_patrol_included":
            "includes non-patrol (SSH source) findings",
        "unknown_rule": "includes findings with an unknown rule",
        "repeats_grouped": "repeats are grouped into one finding",
        "classification_sum_mismatch":
            "classification totals do not add up",
    },
}


# 未対処の仕分け。対処準備済みは手順・戻し方・実行後検証が
# 既にそろっている分類だけ (提示順は対処準備文書の実行順序に
# 寄せ、影響が小さく戻しやすいものから)。確認できていない・
# 意図した状態かどうか分からない分類は本人判断待ちへ倒し、
# 未知のルールも安全側で本人判断待ちにする。受け入れ候補は
# 期限前の案内だけで、受け入れ済みとは言わず未対処に数え続ける。
_REMEDIATION_READY_ORDER = (
    "R-ORINA-SECRET-PERMS",
    "R-ORINA-UPDATES-PENDING",
    "R-ORINA-REBOOT-REQUIRED",
    "R-ORINA-SSH-PASSWORD",
    "R-ORINA-PUBLIC-PORT",
    "R-ORINA-BACKUP-STALE",
    "R-ORINA-RESTORE-OVERDUE",
    "R-ORINA-REVOCATION-STALE",
)
_ACCEPTANCE_CANDIDATE_RULES = frozenset({"R-ORINA-RESTORE-DUE-SOON"})
# 承認提示に使える直近巡回の鮮度。巡回は毎時が既定なので、
# 1回分の遅れ・欠落までは許し、2時間を超えたら古いとして
# 提示しない。巡回時刻が無い・読めない場合も提示しない。
# 未来は台帳の時計ずれ許容 (ledger.CLOCK_SKEW_TOLERANCE_SECONDS)
# の範囲内だけ、時計が進んでいた巡回として提示可にする。
APPROVAL_PATROL_MAX_AGE_HOURS = 2
_TRIAGE_BUCKETS = (
    "remediation_ready", "owner_decision", "acceptance_candidate")


def _approval_freshness(now, patrol_measured_at):
    """承認提示に使える巡回鮮度を判定する (読み取りのみ)。

    直近巡回が APPROVAL_PATROL_MAX_AGE_HOURS 以内のときだけ
    presentable。古い・未測定・許容を超える未来・読めない時刻
    では提示せず、先に巡回で読み直す。許容内の未来は、巡回時に
    時計が進んでいて補正された場合として提示可にするが、提示
    期限は巡回時刻+上限ではなく今+上限にし、ずれの分だけ期限を
    延ばさない。ここでは巡回も提示も実行しない。
    """
    out = {
        "max_age_hours": APPROVAL_PATROL_MAX_AGE_HOURS,
        "patrol_measured_at": patrol_measured_at,
        "patrol_age_seconds": None,
        "status": "unknown",
        "presentable": False,
        "presentable_until": None,
        "do_not_present_if_stale": True,
        "clock_skew_tolerance_seconds":
            ledger.CLOCK_SKEW_TOLERANCE_SECONDS,
        "within_clock_skew": False,
    }
    if now is None or not isinstance(patrol_measured_at, str):
        return out
    try:
        measured = datetime.fromisoformat(patrol_measured_at)
    except ValueError:
        return out
    if measured.tzinfo is None:
        return out
    age = int((now - measured).total_seconds())
    out["patrol_age_seconds"] = age
    if age >= 0:
        # この承認文が使える期限。過ぎたら文面を使い回さず、
        # 巡回で読み直して提示し直す (許容超未来・未測定では
        # 出さない)
        out["presentable_until"] = (
            measured + timedelta(
                hours=APPROVAL_PATROL_MAX_AGE_HOURS)).isoformat()
    if age < 0:
        if age >= -ledger.CLOCK_SKEW_TOLERANCE_SECONDS:
            # 時計が進んだ状態で記録され補正された巡回。実経過は
            # ずれの分だけなので鮮度内だが、期限は今+上限までとし
            # 巡回時刻+上限へ延ばさない (実巡回時刻+上限の最悪値)
            out["status"] = "fresh"
            out["presentable"] = True
            out["within_clock_skew"] = True
            out["presentable_until"] = (
                now + timedelta(
                    hours=APPROVAL_PATROL_MAX_AGE_HOURS)).isoformat()
        else:
            out["status"] = "future"
    elif age <= APPROVAL_PATROL_MAX_AGE_HOURS * 3600:
        out["status"] = "fresh"
        out["presentable"] = True
    else:
        out["status"] = "stale"
    return out


def _approval_draft(rule, count, freshness):
    """鮮度内で提示可のときだけ、その1分類だけの承認文を返す。

    残りの分類名・件数は文面に含めない。鮮度切れ・未測定・
    許容を超える未来では None (承認文を出さず、先に巡回で
    読み直す)。文面を出すだけで提示・送信・実行はしない。
    実行は本人の承認後。
    """
    if not freshness.get("presentable"):
        return None
    until = freshness.get("presentable_until")
    age = freshness.get("patrol_age_seconds")
    remaining = None
    if isinstance(age, int):
        # 許容内の未来 (age<0) でも残りは上限までで、ずれの分
        # だけ増やさない (presentable_until=今+上限と揃える)
        remaining = max(
            0, APPROVAL_PATROL_MAX_AGE_HOURS * 3600 - max(0, age))
    return {
        "rule_id": rule,
        "count": count,
        "presentable_until": until,
        "presentable_remaining_seconds": remaining,
        "do_not_use_after_expiry": True,
        "re_present_after_expiry": True,
        "text_ja": (
            f"承認をお願いします: {rule} ({count}件) の対処だけを"
            "実行してよいですか。残りの分類はこの承認に含めず、"
            f"実行は承認後です。この承認文が使えるのは {until} "
            "までで、過ぎたらこの文面を使わず巡回で読み直して"
            "提示し直します。"),
        "text_en": (
            f"Please approve: may I carry out the response for "
            f"{rule} ({count}) only? The remaining classifications "
            "are not included in this approval, and execution "
            f"happens only after approval. This approval text is "
            f"usable until {until}; after that, do not use it, "
            "re-read with a patrol and present it again."),
        "only_this_classification": True,
        "others_included": False,
        "requires_owner_approval": True,
        "sent": False,
        "executed": False,
    }


def _pending_triage(pending, *, now=None, patrol_measured_at=None,
                    reread_command="orina patrol",
                    draft_command="orina notify-draft",
                    react_command="orina react"):
    """未対処を分類ごとに3区分へ分け、次の承認提示1件を出す。

    次に提示するのは対処準備済みの先頭分類だけで、残りは同じ
    承認に含めない。直近巡回が鮮度条件を満たすときだけ提示可
    とし、古ければ提示せず先に巡回で読み直す。実行は本人の
    承認後 (ここでは提示も実行もしない)。
    subject・task_id は写さない。
    """
    buckets = {name: {"count": 0, "by_rule": {}}
               for name in _TRIAGE_BUCKETS}
    for item in pending:
        rule = item.get("rule_id") or "R-UNKNOWN"
        # 判定不明はルール名が対処準備済みでも承認提示へ回さず
        # 本人判断待ちに倒す (判定が読めない分に対処を結び付けない)
        if item.get("verdict") == orina_notify.UNKNOWN_VERDICT:
            bucket = "owner_decision"
        elif item.get("action") == orina_patrol.ACTION \
                and rule in _REMEDIATION_READY_ORDER:
            bucket = "remediation_ready"
        elif item.get("action") == orina_patrol.ACTION \
                and rule in _ACCEPTANCE_CANDIDATE_RULES:
            bucket = "acceptance_candidate"
        else:
            bucket = "owner_decision"
        entry = buckets[bucket]
        entry["count"] += 1
        entry["by_rule"][rule] = entry["by_rule"].get(rule, 0) + 1
    for entry in buckets.values():
        entry["by_rule"] = dict(sorted(entry["by_rule"].items()))
    next_approval = None
    ready = buckets["remediation_ready"]["by_rule"]
    for rule in _REMEDIATION_READY_ORDER:
        if rule in ready:
            freshness = _approval_freshness(now, patrol_measured_at)
            next_approval = {
                "rule_id": rule,
                "count": ready[rule],
                "reread_patrol_before_presenting": True,
                "freshness": freshness,
                # 鮮度切れで提示不可のとき、次の手は読み直す
                # 巡回1コマンドだけ。提示・対処は含めず、読み
                # 直して鮮度内になってから改めて提示判断する
                "reread_next_step": None if freshness["presentable"]
                else {
                    "command": reread_command,
                    "only_next_command": True,
                    "do_not_present_before_reread": True,
                    "remediation_included": False,
                    "executed": False,
                },
                # 鮮度内で提示可のときだけ、その1分類だけの
                # 承認文。鮮度切れでは出さない (None)
                "approval_draft": _approval_draft(
                    rule, ready[rule], freshness),
                "requires_owner_approval": True,
                "others_included": False,
                "executed": False,
            }
            break
    # 対処承認の提示が無くても (SSH boundary のみ等)、未反応への
    # 反応が次の一手であることを切らさない。反応コードはここへ
    # 写さず、下書き確認の1コマンドだけを出す (送信しない)。
    reaction_next_step = None
    if pending:
        reaction_next_step = {
            "count": len(pending),
            "command": draft_command,
            # 明示した置き場では素の react が既定台帳を見て止まる
            # ため、反応コマンドも同じ置き場を引き継ぐ形で出す
            "react_command": react_command,
            "only_next_command": True,
            "reaction_recorded": False,
            "sent": False,
            "executed": False,
        }
    return {
        "total": len(pending),
        "buckets": buckets,
        "next_approval": next_approval,
        "reaction_next_step": reaction_next_step,
    }


_TRIAGE_TEXT = {
    "ja": {
        "remediation_ready": "対処準備済み",
        "owner_decision": "本人判断待ち",
        "acceptance_candidate": "受け入れ候補 (受け入れ済みではない)",
    },
    "en": {
        "remediation_ready": "remediation ready",
        "owner_decision": "waiting for owner decision",
        "acceptance_candidate":
            "acceptance candidate (not yet accepted)",
    },
}


def _triage_lines(triage, lang):
    if not isinstance(triage, dict) \
            or not isinstance(triage.get("buckets"), dict):
        return []
    parts = []
    for name in _TRIAGE_BUCKETS:
        entry = triage["buckets"].get(name) or {}
        rules = entry.get("by_rule") or {}
        if lang == "en":
            detail = ", ".join(
                f"{rule} {count}" for rule, count in rules.items())
            parts.append(
                f"{_TRIAGE_TEXT['en'][name]} {entry.get('count', 0)}"
                f" ({detail or 'none'})")
        else:
            detail = "、".join(
                f"{rule} {count}件" for rule, count in rules.items())
            parts.append(
                f"{_TRIAGE_TEXT['ja'][name]} {entry.get('count', 0)}件"
                f" ({detail or 'なし'})")
    nxt = triage.get("next_approval")
    if lang == "en":
        lines = ["Triage: " + " / ".join(parts)]
        if nxt:
            fresh = nxt.get("freshness") or {}
            limit = fresh.get(
                "max_age_hours", APPROVAL_PATROL_MAX_AGE_HOURS)
            if fresh.get("presentable"):
                gate = (f"latest patrol is within {limit} hours,"
                        " so it may be presented")
            elif fresh.get("status") == "stale":
                gate = (f"latest patrol is over {limit} hours old,"
                        " so do not present it yet; re-read with"
                        " a patrol first")
            else:
                gate = ("latest patrol time is not measured,"
                        " so do not present it yet; re-read with"
                        " a patrol first")
            lines.append(
                f"Next single approval to present: {nxt['rule_id']}"
                f" ({nxt['count']}; {gate}, execution only after"
                " owner approval, the rest are not included)")
            draft = nxt.get("approval_draft")
            if draft:
                lines.append(
                    "Approval text (this classification only): "
                    f"{draft['text_en']}")
            step = nxt.get("reread_next_step")
            if step:
                lines.append(
                    "Only next step: re-read with this one patrol"
                    f" command: {step['command']} (presentation and"
                    " remediation are not included; decide again"
                    " only after the re-read is fresh)")
        elif triage.get("total"):
            lines.append(
                "Next single approval to present: none"
                " (no remediation-ready finding; owner or"
                " acceptance decision comes first)")
        else:
            lines.append("Next single approval to present: none")
        step = triage.get("reaction_next_step")
        if step:
            lines.append(
                f"React to the {step['count']} unreacted finding(s):"
                f" check the 8-character codes with {step['command']}"
                f" and run {step.get('react_command') or 'orina react'}"
                " <code> ok|fix|stop for each"
                " (draft only; nothing is sent)")
        return lines
    lines = ["仕分け: " + " / ".join(parts)]
    if nxt:
        fresh = nxt.get("freshness") or {}
        limit = fresh.get(
            "max_age_hours", APPROVAL_PATROL_MAX_AGE_HOURS)
        if fresh.get("presentable"):
            gate = f"直近巡回は{limit}時間以内で提示可"
        elif fresh.get("status") == "stale":
            gate = (f"直近巡回が{limit}時間超古いためまだ提示せず、"
                    "先に巡回で読み直す")
        else:
            gate = "直近巡回時刻が未測定のためまだ提示せず、先に巡回で読み直す"
        lines.append(
            f"次に承認提示する1件: {nxt['rule_id']} ({nxt['count']}件、"
            f"{gate}、実行は承認後、残りは含めない)")
        draft = nxt.get("approval_draft")
        if draft:
            lines.append(
                f"承認文 (この1分類だけ): {draft['text_ja']}")
        step = nxt.get("reread_next_step")
        if step:
            lines.append(
                "次の手は読み直す巡回1コマンドだけ: "
                f"{step['command']} (提示・対処は含めず、読み直して"
                "鮮度内になってから改めて提示判断)")
    elif triage.get("total"):
        lines.append(
            "次に承認提示する1件: なし"
            " (対処準備済みが無く、本人判断・受け入れ判断が先)")
    else:
        lines.append("次に承認提示する1件: なし")
    step = triage.get("reaction_next_step")
    if step:
        lines.append(
            f"未反応{step['count']}件への反応: {step['command']} で"
            "8字コードを確認し、1件ずつ "
            f"{step.get('react_command') or 'orina react'} <コード>"
            " ok|fix|stop を打つ (下書きのみ。送信していない)")
    return lines


def _reconciliation_line(recon, lang):
    if not isinstance(recon, dict):
        return None
    reasons = [r for r in recon.get("discrepancy_reasons", [])
               if r in _REASON_TEXT[lang]]
    if lang == "en":
        rules = ", ".join(
            f"{rule} {count}"
            for rule, count in recon["patrol_by_rule"].items())
        line = (
            f"Reconciliation: {recon['total']} unaddressed = "
            f"{recon['patrol']} patrol"
            f" ({rules or 'no classification'}) + "
            f"{recon['non_patrol']} non-patrol")
        if reasons:
            line += ("; discrepancy reason: " + "; ".join(
                _REASON_TEXT["en"][r] for r in reasons))
        else:
            line += "; classification totals match"
        return line
    rules = "、".join(
        f"{rule} {count}件"
        for rule, count in recon["patrol_by_rule"].items())
    line = (
        f"照合: 未対処{recon['total']}件 = "
        f"巡回{recon['patrol']}件 ({rules or '分類なし'}) + "
        f"巡回以外{recon['non_patrol']}件")
    if reasons:
        line += "。食い違いの理由: " + "、".join(
            _REASON_TEXT["ja"][r] for r in reasons)
    else:
        line += "。分類合計と一致"
    return line


def build_snapshot(rows, *, now, patrol_steps=None, drill=None,
                   lynis=None, atomic_red_team=None,
                   reread_command="orina patrol",
                   draft_command="orina notify-draft",
                   react_command="orina react") -> dict:
    """定点観測スナップショットを返す。now は tz つき datetime。

    rows は台帳行 (実データ)。patrol_steps は patrol() の戻り値か
    timing.steps、drill は orina_drill.run_drill() の戻り値、
    lynis / atomic_red_team は外部ツールの実測値 dict。
    渡されなかった区画は None (未測定) で、0とは書かない。
    """
    rows = list(rows)
    pending = orina_notify.pending_findings(rows)
    age = orina_notify.pending_age_summary(pending, now)
    by_verdict = {
        verdict: age[verdict]["count"]
        for verdict in orina_notify.PENDING_VERDICTS}
    coverage = _coverage(patrol_steps)
    return {
        "as_of": now.isoformat(timespec="seconds"),
        "real": {
            "pending_findings": len(pending),
            "pending_by_verdict": by_verdict,
            "pending_reconciliation": _pending_reconciliation(
                pending, by_verdict),
            "pending_triage": _pending_triage(
                pending, now=now,
                patrol_measured_at=(
                    coverage.get("measured_at")
                    if coverage else None),
                reread_command=reread_command,
                draft_command=draft_command,
                react_command=react_command),
            "oldest_pending_age_days": age["oldest_age_days"],
            "pending_unknown_time": age["unknown_time"],
            "reactions": _reactions(rows),
            "patrol_coverage": coverage,
        },
        "synthetic_drill": _drill(drill),
        "external": {
            "lynis": _lynis(lynis),
            "atomic_red_team": _atomic_red_team(atomic_red_team),
        },
    }


def snapshot_from_ledger(path=ledger.DEFAULT_LEDGER, *, now=None,
                         drill=None,
                         reread_command="orina patrol",
                         draft_command="orina notify-draft",
                         react_command="orina react") -> dict:
    """検証済みの台帳行だけからスナップショットを作る (読み取りのみ)。

    チェーンが切れている間は信頼できない行から集計せず止める。
    巡回はここでは実行せず、台帳の隣に残された直近巡回の
    timing.steps (分類と件数だけ) を読み取り、カバー範囲を
    実測として出す。記録が無ければ未測定のまま。drill は合成
    ドリルの戻り値で、渡さなければ合成区画も未測定。
    送信・対処・書き込みはしない。
    """
    ok, rows, _reason = ledger.verified_rows(path)
    if not ok:
        raise MetricsError(
            "台帳チェーンが切れているため指標を作らない")
    if now is None:
        now = datetime.now(JST).replace(microsecond=0)
    snapshot = build_snapshot(
        rows, now=now, drill=drill,
        patrol_steps=load_patrol_timing(path),
        reread_command=reread_command,
        draft_command=draft_command,
        react_command=react_command)
    snapshot["ledger_rows"] = len(rows)
    snapshot["read_only"] = True
    snapshot["sent"] = False
    return snapshot


def _rate(value, lang="ja"):
    return ("not measured" if lang == "en" else "未測定") \
        if value is None else f"{value:.3f}"


def render_text(snapshot: dict, lang: str = "ja") -> str:
    """スナップショットを分類と件数だけの本文にする。"""
    if lang not in LANGUAGES:
        raise ValueError("lang は ja / en で渡す")
    if lang == "en":
        return _render_text_en(snapshot)
    real = snapshot["real"]
    reactions = real["reactions"]
    lines = [
        f"Orina 効果指標 ({snapshot['as_of']})",
        f"未対処の所見: {real['pending_findings']}件"
        f" (boundary {real['pending_by_verdict'][policy.BOUNDARY]}件 /"
        f" deny {real['pending_by_verdict'][policy.DENY]}件 /"
        f" unknown "
        f"{real['pending_by_verdict'].get('unknown', 0)}件)",
    ]
    recon = _reconciliation_line(
        real.get("pending_reconciliation"), "ja")
    if recon:
        lines.append(recon)
    lines.extend(_triage_lines(real.get("pending_triage"), "ja"))
    oldest = real["oldest_pending_age_days"]
    if real["pending_findings"] == 0:
        lines.append("滞留日数: 未対処なし")
    elif oldest is None:
        lines.append("滞留日数: 未測定 (記録時刻が読めない)")
    else:
        note = ("、時刻不明の分だけ実際は古い可能性あり"
                if real["pending_unknown_time"] else "")
        lines.append(f"滞留日数: 最古 {oldest}日{note}")
    coverage = real["patrol_coverage"]
    if coverage is None:
        lines.append("巡回カバー範囲: 未測定")
    else:
        degraded = "、".join(coverage["steps_degraded"]) or "なし"
        when = (f"、巡回時刻 {coverage['measured_at']}"
                if coverage.get("measured_at") else "")
        lines.append(
            f"巡回カバー範囲: {coverage['steps_ok']}/"
            f"{coverage['steps_total']} ステップ"
            f" (率 {_rate(coverage['coverage_rate'])}、"
            f"取得失敗 {coverage['acquisition_failures']}件、"
            f"劣化: {degraded}{when})")
    lines.append(
        f"実反応: {reactions['reacted']}件"
        f" (ok {reactions['by_result']['ok']} /"
        f" fix {reactions['by_result']['fix']} /"
        f" stop {reactions['by_result']['stop']})、"
        f"実誤報率: {_rate(reactions['false_positive_rate'])}"
        + ("" if reactions["false_positive_rate"] is not None
           else f" (反応あと{reactions['needed_for_rate']}件で表示)"))
    drill = snapshot["synthetic_drill"]
    if drill is None:
        lines.append("検知ドリル (合成): 未測定")
    else:
        lines.append(
            f"検知ドリル (合成 {drill['scenarios']}シナリオ):"
            f" 検知率 {_rate(drill['detection_rate'])}"
            f" ({drill['detected']}/{drill['attacks']})、"
            f"誤報率 {_rate(drill['false_positive_rate'])}"
            f" ({drill['false_alarms']}/{drill['benign']})")
    lynis = snapshot["external"]["lynis"]
    lines.append(
        "Lynis: 未測定" if lynis is None else
        f"Lynis: hardening index {lynis['hardening_index']}/100"
        f" (テスト{lynis['tests']}件、警告{lynis['warnings']}件、"
        f"提案{lynis['suggestions']}件)")
    art = snapshot["external"]["atomic_red_team"]
    lines.append(
        "Atomic Red Team: 未測定" if art is None else
        f"Atomic Red Team: 検知 {art['detected']}/"
        f"{art['techniques_tested']} 技法"
        f" (率 {_rate(art['detection_rate'])})")
    lines.append("読み取りのみ。送信していない")
    return "\n".join(lines) + "\n"


def _render_text_en(snapshot: dict) -> str:
    real = snapshot["real"]
    reactions = real["reactions"]
    lines = [
        f"Orina effectiveness metrics ({snapshot['as_of']})",
        f"Unaddressed findings: {real['pending_findings']}"
        f" (boundary {real['pending_by_verdict'][policy.BOUNDARY]} /"
        f" deny {real['pending_by_verdict'][policy.DENY]} /"
        f" unknown {real['pending_by_verdict'].get('unknown', 0)})",
    ]
    recon = _reconciliation_line(
        real.get("pending_reconciliation"), "en")
    if recon:
        lines.append(recon)
    lines.extend(_triage_lines(real.get("pending_triage"), "en"))
    oldest = real["oldest_pending_age_days"]
    if real["pending_findings"] == 0:
        lines.append("Age: no unaddressed findings")
    elif oldest is None:
        lines.append("Age: not measured (record time unreadable)")
    else:
        note = ("; some may be older where the time is unknown"
                if real["pending_unknown_time"] else "")
        lines.append(f"Age: oldest {oldest} day(s){note}")
    coverage = real["patrol_coverage"]
    if coverage is None:
        lines.append("Patrol coverage: not measured")
    else:
        degraded = ", ".join(coverage["steps_degraded"]) or "none"
        when = (f", patrolled at {coverage['measured_at']}"
                if coverage.get("measured_at") else "")
        lines.append(
            f"Patrol coverage: {coverage['steps_ok']}/"
            f"{coverage['steps_total']} steps"
            f" (rate {_rate(coverage['coverage_rate'], 'en')},"
            f" acquisition failures"
            f" {coverage['acquisition_failures']},"
            f" degraded: {degraded}{when})")
    lines.append(
        f"Real reactions: {reactions['reacted']}"
        f" (ok {reactions['by_result']['ok']} /"
        f" fix {reactions['by_result']['fix']} /"
        f" stop {reactions['by_result']['stop']}),"
        f" real false-positive rate:"
        f" {_rate(reactions['false_positive_rate'], 'en')}"
        + ("" if reactions["false_positive_rate"] is not None
           else f" ({reactions['needed_for_rate']} more reaction(s)"
                " needed to show it)"))
    drill = snapshot["synthetic_drill"]
    if drill is None:
        lines.append("Detection drill (synthetic): not measured")
    else:
        lines.append(
            f"Detection drill (synthetic,"
            f" {drill['scenarios']} scenarios):"
            f" detection rate {_rate(drill['detection_rate'], 'en')}"
            f" ({drill['detected']}/{drill['attacks']}),"
            f" false-alarm rate"
            f" {_rate(drill['false_positive_rate'], 'en')}"
            f" ({drill['false_alarms']}/{drill['benign']})")
    lynis = snapshot["external"]["lynis"]
    lines.append(
        "Lynis: not measured" if lynis is None else
        f"Lynis: hardening index {lynis['hardening_index']}/100"
        f" ({lynis['tests']} tests, {lynis['warnings']} warnings,"
        f" {lynis['suggestions']} suggestions)")
    art = snapshot["external"]["atomic_red_team"]
    lines.append(
        "Atomic Red Team: not measured" if art is None else
        f"Atomic Red Team: detected {art['detected']}/"
        f"{art['techniques_tested']} techniques"
        f" (rate {_rate(art['detection_rate'], 'en')})")
    lines.append("Read-only; nothing was sent")
    return "\n".join(lines) + "\n"
