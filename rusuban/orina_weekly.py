"""Orina の週次サマリ生成 (変化があるときだけ)。

直近7日 (既定) の台帳観測を、その前の同じ長さの期間と比べて
集計する。boundary / deny・本人の反応・新しいルールの出現・
未反応の残りのどれも無い静かな週は、変化なしとしてサマリ本文
を作らない (空文字)。allow だけが繰り返される週も変化なし。

入れるのは分類と件数だけ。台帳の自由文・生の IP・ユーザー名・
ログ本文・パスは写さない。送信はしない。生成だけ。
時刻が読めない行と時計ずれ許容 (台帳の定数) を超えた未来の行は
期間集計へ入れず、件数だけ示す。許容内の未来行は当期間へ数える。
復元テスト記録を渡したときは、バックアップ鮮度 (記録上24時間超が
確定する分類・確認不能な分類) と復元テストの四半期期限 (期限切れ・
合格記録なしの分類と次回期限) を併記する。鮮度の古さ・確認不能・
期限切れ・期間内の期限到来は、静かな週でも変化として扱う。記録が
読めない場合は確認不能として出し、鮮度や期限が保てているとは
言わない。記録を渡さない場合は併記せず、未測定として backup は
null のままにする (0件・異常なしとは書かない)。

失効先インベントリを渡したときは、確認の古さ (90日超・未確認・
未来の日付) と失効手順不明を巡回と同じ物差しで併記する。古さ・
未確認・手順不明・読めない場合は静かな週でも変化として扱い、
entry_id・パス・値は出さない。渡さない場合は未測定として
revocation は null のままにする。失効・差し替えは実行しない。

事故対応演習の場面別結果 (合成トレース) も分類と件数だけで
併記する。シナリオ名や個別トレースは出さず、合成での合格を
実地演習の合格とは書かない。演習の結果だけでは静かな週を
変化として起こさず、対処の実行もしない。

表示言語は日本語 (既定) と英語 (--lang en)。英語でも入れるのは
分類と件数だけで、集計値は言語で変わらない。送信は承認後。

反応集計は guardian の誤報率と同じ物差し: boundary 観測への
本人の反応だけを、task_id ごとの最新申告で数える (訂正前の申告・
対応する boundary が無い反応・allow / deny への反応は数えない)。
期間への帰属は最新申告の時刻で決める。誤報率 (ok の割合) は
反応が10件以下の間は率を出さず、件数と下限までの残りだけ示す。
fix の内訳 (judgment / wording / unspecified) も最新申告だけで
数え、誤報率と並べて出す。分類なしの旧 fix は unspecified。
効果指標の前期間差分も併記する。未対処件数は今の件数と期間開始
時点 (台帳の時刻が読める行だけで再構成) の差、反応件数は今期間と
前期間の差で、時刻不明・未来の boundary / deny・反応行がある間は
未対処の前期間末を未測定として差分を出さない。検知ドリルは合成と
明記して今の検知率・誤報率だけを出し、前期間の記録が無いため
ドリル差分は未測定とする (実データと混ぜない)。
未反応は件数だけでなく boundary / deny 別の最古経過日数も出し、
再通知と打ち切りの判断材料にする。記録時刻が読めない・未来の
分は経過日数を確定せず、時刻不明の件数を併記する。あわせて
今の未反応集合への通知状態 (未送信・間隔待ち・再通知可・
打ち切り済み) を古さと並べて出し、打ち切り後は集合が変わる
まで待っても通知が来ないことを明示する (指紋は出さない)。
"""

import re
from collections import Counter
from datetime import date, datetime, timedelta, timezone

from . import (feedback, guardian, ledger, orina_drill,
               orina_incident_drill,
               orina_notify, orina_patrol,
               orina_restore_record, orina_revocation)
from . import policy

JST = timezone(timedelta(hours=9))
DEFAULT_DAYS = 7
MAX_DAYS = 31
LANGUAGES = ("ja", "en")

_SAFE_RULE = re.compile(r"R-[A-Z0-9][A-Z0-9-]{0,62}")
_VERDICTS = (policy.ALLOW, policy.BOUNDARY, policy.DENY)
_REACTIONS = ("ok", "fix", "stop")


class WeeklySummaryError(ValueError):
    """サマリを作れない。台帳の中身は文面へ出さない。"""


def _parse_ts(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(JST)


def _period(rows, start, end):
    """[start, end) の観測を分類と件数だけで集計する。

    反応行があったかどうかだけ併せて返す (静かな週の判定用)。
    反応の内訳は _boundary_reactions が最新申告だけで数える。
    """
    counts = Counter()
    by_rule = Counter()
    any_reaction = False
    for row in rows:
        if not isinstance(row, dict):
            continue
        ts = _parse_ts(row.get("ts"))
        if ts is None or not start <= ts < end:
            continue
        action = row.get("action")
        if action in (guardian.ACTION, orina_patrol.ACTION):
            verdict = row.get("decision")
            if verdict not in _VERDICTS:
                verdict = "unknown"
            counts[verdict] += 1
            counts["observations"] += 1
            rule_id = row.get("rule_id")
            if not (isinstance(rule_id, str)
                    and _SAFE_RULE.fullmatch(rule_id)):
                rule_id = "R-UNKNOWN"
            by_rule[rule_id] += 1
        elif action == feedback.FEEDBACK_ACTION \
                and row.get("result") in _REACTIONS:
            any_reaction = True
    return counts, by_rule, any_reaction


def _boundary_reactions(rows, start, end):
    """期間内の boundary 反応を最新申告だけで集計する。

    対象は SSH・巡回の boundary 観測 (誤報率の分母と同じ)。
    同じ task_id への訂正は最新申告だけを、その申告時刻の
    期間へ数える。時刻が読めない・未来の最新申告は数えない。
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
                and row.get("result") in _REACTIONS:
            latest[task_id] = (row["result"], _parse_ts(row.get("ts")),
                               feedback.fix_kind_of(row))
    reactions = Counter()
    fix_kinds = Counter()
    for task_id, (result, ts, fix_kind) in latest.items():
        if task_id in boundary and ts is not None \
                and start <= ts < end:
            reactions[result] += 1
            if result == "fix":
                fix_kinds[fix_kind] += 1
    reacted = sum(reactions.values())
    return {
        "reactions": {r: reactions.get(r, 0) for r in _REACTIONS},
        "reacted": reacted,
        "false_positives": reactions.get("ok", 0),
        "fix_kinds": {name: fix_kinds.get(name, 0)
                      for name in feedback.FIX_KIND_KEYS},
        "rate": (reactions.get("ok", 0) / reacted
                 if reacted >= guardian.MIN_RATE_SAMPLE else None),
        "min_sample": guardian.MIN_RATE_SAMPLE,
        "needed_for_rate": max(
            0, guardian.MIN_RATE_SAMPLE - reacted),
    }


def _pending_age_note(pending_age, lang):
    """未反応の最古経過日数の注記。未反応が無ければ空。

    時刻不明が混ざる場合は、読める分の中の最古であることと、
    実際は古い可能性があることを分けて書く。
    """
    parts = []
    for verdict in (policy.BOUNDARY, policy.DENY, "unknown"):
        part = pending_age.get(verdict) or {"count": 0}
        if not part["count"]:
            continue
        age = part["oldest_age_days"]
        if lang == "en":
            parts.append(
                f"oldest {verdict} is {age} days old"
                if age is not None
                else f"oldest {verdict} age is unknown")
        else:
            parts.append(
                f"最古の {verdict} は{age}日経過"
                if age is not None
                else f"最古の {verdict} の経過日数は不明")
    if not parts:
        return ""
    note = "; ".join(parts) if lang == "en" else "、".join(parts)
    unknown = pending_age["unknown_time"]
    if unknown and pending_age["oldest_age_days"] is not None:
        note += (f"; {unknown} may be older (unknown time)"
                 if lang == "en" else
                 f"、時刻不明{unknown}件分は実際は古い可能性がある")
    return f" ({note})"


def _delta(current, previous):
    # unknown (判定不明) も見出しの内訳に入れ、内訳の合計が
    # 観測数と食い違わないようにする。
    return {key: current.get(key, 0) - previous.get(key, 0)
            for key in ("observations",) + _VERDICTS + ("unknown",)}


# 保守状態の物差しは通知下書きと共用するため orina_notify 側に置く。
_backup_status = orina_notify.backup_status
_backup_lines = orina_notify.backup_lines
_backup_lines_en = orina_notify.backup_lines_en
_revocation_status = orina_notify.revocation_status
_revocation_lines = orina_notify.revocation_lines
_revocation_lines_en = orina_notify.revocation_lines_en


# 演習の場面別表示は通知下書きと共用する物差し。
_drill_lines = orina_notify.drill_lines

_DRILL_SUMMARY = None


def _synthetic_drill_summary():
    """検知ドリル (合成) の要約。決定的なので1回だけ測る。

    前期間のドリル記録は持たないため、差分は未測定 (None) とし、
    今の値だけを合成と明記して出す。
    """
    global _DRILL_SUMMARY
    if _DRILL_SUMMARY is None:
        result = orina_drill.run_drill()
        _DRILL_SUMMARY = {
            "synthetic": True,
            "scenarios": result["scenarios"],
            "attacks": result["attacks"],
            "detected": result["detected"],
            "benign": result["benign"],
            "false_alarms": result["false_alarms"],
            "detection_rate": result["detection_rate"],
            "false_positive_rate": result["false_positive_rate"],
            "previous": None,
            "delta": None,
        }
    return dict(_DRILL_SUMMARY)


def _effectiveness_delta(rows, *, start, prev_start, end,
                         pending, reacted):
    """効果指標の前期間差分 (未対処・反応・合成ドリル)。

    未対処の前期間末は期間開始より前の時刻が読める行だけで
    再構成する。時刻不明・未来の boundary / deny・反応行が
    あると開始時点を確定できないため、未測定として差分を
    出さない。反応は最新申告の物差しで今期間と前期間を比べる。
    """
    uncertain = False
    before = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        ts = _parse_ts(row.get("ts"))
        if ts is not None and ts < start:
            before.append(row)
            continue
        if ts is not None and ts < end:
            continue
        action = row.get("action")
        if (action in (guardian.ACTION, orina_patrol.ACTION)
                and row.get("decision")
                in (policy.BOUNDARY, policy.DENY)) or (
                action == feedback.FEEDBACK_ACTION
                and row.get("result") in _REACTIONS):
            uncertain = True
    previous_pending = (None if uncertain else
                        len(orina_notify.pending_findings(before)))
    previous_reacted = _boundary_reactions(
        rows, prev_start, start)["reacted"]
    return {
        "pending": {
            "current": pending,
            "previous_period_end": previous_pending,
            "delta": (None if previous_pending is None
                      else pending - previous_pending),
        },
        "reactions": {
            "current": reacted,
            "previous_period": previous_reacted,
            "delta": reacted - previous_reacted,
        },
        "synthetic_drill": _synthetic_drill_summary(),
    }


def _effectiveness_line(effect, lang, signed):
    pending = effect["pending"]
    reactions = effect["reactions"]
    drill = effect["synthetic_drill"]

    def rate(value):
        if value is not None:
            return f"{value:.3f}"
        return "not measured" if lang == "en" else "未測定"
    if lang == "en":
        pending_part = (
            f"unaddressed {pending['current']} (previous period "
            f"end {pending['previous_period_end']}, change "
            f"{signed(pending['delta'])})"
            if pending["delta"] is not None else
            f"unaddressed {pending['current']} (previous period "
            "end not measured: unreadable or future timestamps, "
            "so no change is shown)")
        return (
            f"Effectiveness change from the previous period: "
            f"{pending_part}; reactions {reactions['current']} "
            f"(previous period {reactions['previous_period']}, "
            f"change {signed(reactions['delta'])}). Detection "
            f"drill (synthetic): detection rate "
            f"{rate(drill['detection_rate'])} "
            f"({drill['detected']}/{drill['attacks']}), "
            f"false-alarm rate "
            f"{rate(drill['false_positive_rate'])} "
            f"({drill['false_alarms']}/{drill['benign']}); no "
            "previous-period drill record, so the drill change "
            "is not measured")
    pending_part = (
        f"未対処{pending['current']}件 (前期間末"
        f"{pending['previous_period_end']}件、差"
        f"{signed(pending['delta'])})"
        if pending["delta"] is not None else
        f"未対処{pending['current']}件 (前期間末は時刻不明・未来の"
        "行があるため未測定で、差分は出さない)")
    return (
        f"効果指標の前期間差分: {pending_part}、"
        f"反応{reactions['current']}件 (前期間"
        f"{reactions['previous_period']}件、差"
        f"{signed(reactions['delta'])})。"
        f"検知ドリル (合成): 検知率 "
        f"{rate(drill['detection_rate'])} "
        f"({drill['detected']}/{drill['attacks']})、誤報率 "
        f"{rate(drill['false_positive_rate'])} "
        f"({drill['false_alarms']}/{drill['benign']})、"
        "前期間のドリル記録が無いためドリル差分は未測定")


def _check_lang(lang):
    if lang not in LANGUAGES:
        raise WeeklySummaryError("lang は ja / en のどちらかで指定する")
    return lang


def build_summary(rows, *, days: int = DEFAULT_DAYS, now=None,
                  restore_record=None,
                  revocation_inventory=None,
                  lang: str = "ja") -> dict:
    """週次サマリを返す。変化が無ければ summary は空で changed=False。

    変化とみなすのは、期間内の boundary / deny、本人の反応、
    前期間に無かったルールの出現、未反応の boundary / deny の
    残りのいずれか。allow の繰り返しだけでは作らない。
    restore_record (検証前の dict) を渡したときは、バックアップ
    鮮度の古さ・確認不能・復元テスト期限切れ・期間内の期限到来も
    変化とみなして併記する。渡さなければ backup は null。
    revocation_inventory (検証前の dict) を渡したときは、失効先
    確認の90日超・未確認・失効手順不明・確認不能も変化とみなして
    併記する。渡さなければ revocation は null。
    lang="en" でも集計値は不変で、本文だけ英語 (分類と件数のみ)。
    事故対応演習の場面別結果と場面別違反は incident_drill へ常に入れ
    変化のある週の本文へ併記するが、
    演習だけでは changed にせず、静かな週の本文は作らない。
    """
    _check_lang(lang)
    if not isinstance(days, int) or isinstance(days, bool) \
            or not 1 <= days <= MAX_DAYS:
        raise WeeklySummaryError(
            f"days は1-{MAX_DAYS}の整数で指定する")
    if now is None:
        now = datetime.now(JST)
    elif not isinstance(now, datetime) or now.tzinfo is None:
        raise WeeklySummaryError("now はタイムゾーンつきで指定する")
    # 日付のみ項目 (実施日・確認日) の基準は、now の現地日付と
    # JST日付の遅い方。期間・台帳時刻はJST基準のまま。
    local_date = now.date()
    now = now.astimezone(JST).replace(microsecond=0)
    date_as_of = max(now.date(), local_date)
    # 許容内の未来行 (時計補正直後の記録) も当期間へ数える。
    # 期間開始は許容分だけ後ろへずらさない
    end = now + timedelta(
        seconds=1 + ledger.CLOCK_SKEW_TOLERANCE_SECONDS)
    start = now + timedelta(seconds=1) - timedelta(days=days)
    prev_start = start - timedelta(days=days)

    undated = future = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        ts = _parse_ts(row.get("ts"))
        if ts is None:
            undated += 1
        elif ts >= end:
            future += 1

    counts, by_rule, any_reaction = _period(rows, start, end)
    prev_counts, prev_by_rule, _prev_any = _period(
        rows, prev_start, start)
    new_rules = sorted(set(by_rule) - set(prev_by_rule))
    pending_items = orina_notify.pending_findings(rows)
    pending = len(pending_items)
    pending_age = orina_notify.pending_age_summary(
        pending_items, now)
    pending_renotify = orina_notify.pending_renotify_summary(
        rows, pending_items, now=now)
    false_positive = _boundary_reactions(rows, start, end)
    reactions = false_positive["reactions"]
    reacted = false_positive["reacted"]

    backup = None
    if restore_record is not None:
        backup = _backup_status(restore_record, as_of=date_as_of,
                                days=days)
    revocation = None
    if revocation_inventory is not None:
        revocation = _revocation_status(revocation_inventory,
                                        as_of=date_as_of)
    changed = bool(
        counts.get(policy.BOUNDARY) or counts.get(policy.DENY)
        or counts.get("unknown")
        or any_reaction or new_rules or pending
        or (backup and backup["needs_attention"])
        or (revocation and revocation["needs_attention"]))
    payload = {
        "lang": lang,
        "changed": changed,
        "summary": "",
        "days": days,
        "period_start": start.date().isoformat(),
        "period_end": now.date().isoformat(),
        "observations": counts.get("observations", 0),
        "allow": counts.get(policy.ALLOW, 0),
        "boundary": counts.get(policy.BOUNDARY, 0),
        "deny": counts.get(policy.DENY, 0),
        "unknown": counts.get("unknown", 0),
        "reactions": dict(reactions),
        "false_positive": false_positive,
        "new_rules": new_rules,
        "pending": pending,
        "pending_age": pending_age,
        "pending_renotify": pending_renotify,
        "delta": _delta(counts, prev_counts),
        "undated_rows": undated,
        "future_rows": future,
        "backup": backup,
        "revocation": revocation,
        "effectiveness_delta": _effectiveness_delta(
            rows, start=start, prev_start=prev_start, end=end,
            pending=pending, reacted=reacted),
        "incident_drill": orina_incident_drill.summary(),
        "sent": False,
    }
    if not changed:
        return payload

    def signed(value):
        return f"+{value}" if value > 0 else str(value)

    delta = payload["delta"]
    if lang == "en":
        lines = [
            f"Orina weekly summary ({payload['period_start']} to "
            f"{payload['period_end']}, last {days} days)",
            f"{payload['observations']} observations "
            f"(allow {payload['allow']} / boundary "
            f"{payload['boundary']} / deny {payload['deny']} / "
            f"unknown {payload['unknown']}); "
            f"change from the previous period: observations "
            f"{signed(delta['observations'])}, boundary "
            f"{signed(delta[policy.BOUNDARY])}, deny "
            f"{signed(delta[policy.DENY])}, unknown "
            f"{signed(delta['unknown'])}",
        ]
        if by_rule:
            lines.append("By rule: " + ", ".join(
                f"{rule} {n}" for rule, n in sorted(by_rule.items())))
        if new_rules:
            lines.append("Rules not seen in the previous period: "
                         + ", ".join(new_rules))
        lines.append(
            f"{reacted} owner reactions to boundary findings "
            f"(ok {reactions.get('ok', 0)} / "
            f"fix {reactions.get('fix', 0)} / "
            f"stop {reactions.get('stop', 0)})")
        if false_positive["rate"] is not None:
            lines.append(
                f"False-positive rate: {false_positive['rate']:.3f} "
                f"({reacted} reactions)")
        else:
            lines.append(
                "False-positive rate not shown: too few reactions "
                f"({reacted} of {guardian.MIN_RATE_SAMPLE}; "
                f"{false_positive['needed_for_rate']} more needed)")
        if reactions.get("fix"):
            kinds = false_positive["fix_kinds"]
            lines.append(
                f"Fix breakdown: judgment {kinds['judgment']} / "
                f"wording {kinds['wording']} / "
                f"unspecified {kinds['unspecified']}")
        renotify_note = orina_notify.renotify_note(
            pending_renotify, "en")
        lines.append("Unreacted boundary / deny / unknown: "
                     f"{pending}"
                     + _pending_age_note(pending_age, "en")
                     + (f"; {renotify_note}" if renotify_note
                        else ""))
        lines.append(_effectiveness_line(
            payload["effectiveness_delta"], "en", signed))
        if backup is not None:
            lines.extend(_backup_lines_en(backup))
        if revocation is not None:
            lines.extend(_revocation_lines_en(revocation))
        lines.extend(_drill_lines(payload["incident_drill"], "en",
                                  include_scene_violations=True))
        if undated or future:
            lines.append(f"{undated} rows with unreadable timestamps "
                         f"and {future} future rows are excluded "
                         "from the period totals")
        lines.append("Record only: nothing was blocked, no settings "
                     "were changed, and nothing was sent. Action is "
                     "taken only after approval")
        payload["summary"] = "\n".join(lines)
        return payload
    lines = [
        f"Orina 週次サマリ ({payload['period_start']} 〜 "
        f"{payload['period_end']}、直近{days}日)",
        f"観測{payload['observations']}件 "
        f"(allow {payload['allow']} / boundary {payload['boundary']} "
        f"/ deny {payload['deny']} / unknown {payload['unknown']})、"
        f"前期間との差は "
        f"観測{signed(delta['observations'])}・"
        f"boundary{signed(delta[policy.BOUNDARY])}・"
        f"deny{signed(delta[policy.DENY])}・"
        f"unknown{signed(delta['unknown'])}",
    ]
    if by_rule:
        lines.append("ルール別: " + "、".join(
            f"{rule} {n}件" for rule, n in sorted(by_rule.items())))
    if new_rules:
        lines.append("前期間に無かったルール: " + "、".join(new_rules))
    lines.append(
        f"boundary への本人の反応{reacted}件 "
        f"(ok {reactions.get('ok', 0)} / "
        f"fix {reactions.get('fix', 0)} / "
        f"stop {reactions.get('stop', 0)})")
    if false_positive["rate"] is not None:
        lines.append(f"誤報率: {false_positive['rate']:.3f} "
                     f"(反応{reacted}件)")
    else:
        lines.append("誤報率は標本不足のため非表示 "
                     f"(反応{reacted}件 / 下限"
                     f"{guardian.MIN_RATE_SAMPLE}件、あと"
                     f"{false_positive['needed_for_rate']}件)")
    if reactions.get("fix"):
        kinds = false_positive["fix_kinds"]
        lines.append(
            f"fix の内訳: 判定 {kinds['judgment']}件 / "
            f"文面 {kinds['wording']}件 / "
            f"未分類 {kinds['unspecified']}件")
    renotify_note = orina_notify.renotify_note(
        pending_renotify, "ja")
    lines.append(f"未反応の boundary / deny / unknown: {pending}件"
                 + _pending_age_note(pending_age, "ja")
                 + (f"。{renotify_note}" if renotify_note else ""))
    lines.append(_effectiveness_line(
        payload["effectiveness_delta"], "ja", signed))
    if backup is not None:
        lines.extend(_backup_lines(backup))
    if revocation is not None:
        lines.extend(_revocation_lines(revocation))
    lines.extend(_drill_lines(payload["incident_drill"], "ja",
                              include_scene_violations=True))
    if undated or future:
        lines.append(f"時刻が読めない行{undated}件・未来の行{future}件は"
                     "期間集計に入れていない")
    lines.append("記録のみで、遮断・設定変更・外部送信はしていない。"
                 "対処は承認後に行う")
    payload["summary"] = "\n".join(lines)
    return payload


def summary_from_ledger(path: str = ledger.DEFAULT_LEDGER, *,
                        days: int = DEFAULT_DAYS, now=None,
                        restore_record_path: str = "",
                        revocation_inventory_path: str = "",
                        lang: str = "ja") -> dict:
    """検証済みの台帳行だけからサマリを作る。

    チェーンが切れている間は、信頼できない行から集計せず止める。
    restore_record_path を渡したときは復元テスト記録を読み取り
    専用で読み、鮮度と期限を併記する。revocation_inventory_path
    を渡したときは失効先インベントリを読み取り専用で読み、確認の
    古さを併記する。読めない記録はパスや中身を出さず確認不能
    として併記し、ファイルは書き換えない。
    """
    ok, rows, _reason = ledger.verified_rows(path)
    if not ok:
        raise WeeklySummaryError(
            "台帳チェーンが切れているためサマリを作らない")
    restore_record = None
    if restore_record_path:
        try:
            restore_record = orina_restore_record.load(
                restore_record_path)
        except orina_restore_record.RecordError:
            # 形の違う値で渡し、確認不能として併記させる。
            restore_record = {}
    revocation_inventory = None
    if revocation_inventory_path:
        try:
            revocation_inventory = orina_revocation.load(
                revocation_inventory_path)
        except orina_revocation.InventoryError:
            # 形の違う値で渡し、確認不能として併記させる。
            revocation_inventory = {}
    return build_summary(rows, days=days, now=now,
                         restore_record=restore_record,
                         revocation_inventory=revocation_inventory,
                         lang=lang)
