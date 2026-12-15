"""バックアップ復元テスト記録の雛形と検証。

docs/orina-backup-restore-test.md の記録欄を、値を持たない
分類・合否・所要時間・件数だけの JSON として持つための土台。
入れてよいのは対象の分類、世代と最終成功からの経過時間、
結果 (合格 / 不合格 / 未確認)、所要時間、確認件数、止まった
段階と次の一手の分類、実施前チェック4項目の確認済み/未確認
だけで、秘密情報の値、生のIP、ユーザー名、
パス、ファイル本文は入れない。検証は未知キー・値らしき文字列・
分類外の値・合否と中身の食い違いを、値を文面へ出さずに拒否する
(fail-closed)。未確認と未実施 (雛形の placeholder) は合格に
数えない。復元・上書き・削除の実行はしない。実行は本人の
承認後に本人が行う。
"""

import datetime
import json
import os
import re
import stat
from . import ledger

SCHEMA_VERSION = 1
MAX_BYTES = 64 * 1024
MAX_RECORDS = 400
# 四半期ごとの復元テスト (security-plan) と、バックアップ最終
# 成功から24時間以内という鮮度の目安。
QUARTER_DAYS = 92
FRESH_HOURS = 24
PLAN_LANGUAGES = ("ja", "en")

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

# 分類は固定の語彙だけ。自由文を許すと値や生の識別子が混ざる。
CATEGORIES = ("account_recovery", "work_data", "ledger_config",
              "revocation_inventory")
RESULTS = ("pass", "fail", "unverified")
FAILURE_STAGES = ("none", "generation_selection", "precheck",
                  "restore", "content_check", "timing", "cleanup",
                  "unknown")
NEXT_ACTIONS = ("none", "cleanup_proposal", "schedule_test",
                "fix_backup", "fix_access", "fix_decryption",
                "investigate_mismatch", "escalate_to_owner")

RECORD_KEYS = ("tested_on", "category", "generation_age_hours",
               "last_success_age_hours", "result", "duration_seconds",
               "checked_count", "mismatch_count", "failure_stage",
               "next_action", "precheck")
# 実施前チェックの記録欄。本人が実際に確かめた項目だけ
# "confirmed" とし、確かめていない・分からない項目は
# "unconfirmed" のまま残す。欄自体が無い旧記録は未記録で、
# 確認済みとは扱わない。
PRECHECK_KEYS = ("generation", "isolated_target",
                 "expected_count", "decryption")
PRECHECK_STATUSES = ("confirmed", "unconfirmed")
TOP_KEYS = ("schema_version", "records")

_SECRET_LIKE = (
    re.compile(r"-----BEGIN"),
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"),
    re.compile(r"https?://"),
    re.compile(r"\b[A-Za-z0-9+/=_-]{32,}\b"),
)


class RecordError(ValueError):
    """記録が読めない・形が違う。値は文面へ出さない。"""


def template() -> dict:
    """分類だけの記入例。実在の対象・実績は含まない。

    tested_on が null の行は未実施の placeholder で、集計では
    合格・不合格・未確認のどれにも数えない。
    """
    return {
        "schema_version": SCHEMA_VERSION,
        "records": [
            {"tested_on": None, "category": "work_data",
             "generation_age_hours": None,
             "last_success_age_hours": None,
             "result": "unverified", "duration_seconds": None,
             "checked_count": 0, "mismatch_count": 0,
             "failure_stage": "precheck",
             "next_action": "schedule_test",
             "precheck": {key: "unconfirmed"
                          for key in PRECHECK_KEYS}},
        ],
    }


def _check_no_secret_like(value) -> None:
    if isinstance(value, str):
        for pattern in _SECRET_LIKE:
            if pattern.search(value):
                raise RecordError(
                    "record に値らしき文字列がある。分類だけを書く")


def _int_or_none(value, key, low, high):
    if value is None:
        return None
    if (not isinstance(value, int) or isinstance(value, bool)
            or not low <= value <= high):
        raise RecordError(f"{key} は{low}-{high}の整数か null で書く")
    return value


def validate(data, as_of=None) -> dict:
    """記録を検証して正規化した dict を返す。

    未知キー (value / path 等を含む)、分類外の値、合否と
    件数・所要時間・段階の食い違い、未来の実施日は拒否する。
    """
    if not isinstance(data, dict) or set(data) - set(TOP_KEYS):
        raise RecordError("記録の形が違う")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise RecordError("schema_version が合わない")
    records = data.get("records")
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        raise RecordError("records は400件以下の配列で書く")
    as_of = as_of or _today_date()
    out = []
    for item in records:
        if not isinstance(item, dict) or set(item) - set(RECORD_KEYS):
            raise RecordError("record に未知のキーがある。値は持たない")
        for value in item.values():
            _check_no_secret_like(value)
        for key, vocab in (("category", CATEGORIES),
                           ("result", RESULTS),
                           ("failure_stage", FAILURE_STAGES),
                           ("next_action", NEXT_ACTIONS)):
            if item.get(key) not in vocab:
                raise RecordError(f"{key} が分類の語彙にない")
        tested_on = item.get("tested_on")
        if tested_on is not None:
            try:
                tested = datetime.date.fromisoformat(tested_on)
            except (TypeError, ValueError):
                raise RecordError(
                    "tested_on は YYYY-MM-DD か null で書く") from None
            if tested > as_of:
                raise RecordError("tested_on が未来になっている")
        generation_age = _int_or_none(
            item.get("generation_age_hours"),
            "generation_age_hours", 0, 24 * 365 * 10)
        last_success_age = _int_or_none(
            item.get("last_success_age_hours"),
            "last_success_age_hours", 0, 24 * 365 * 10)
        duration = _int_or_none(
            item.get("duration_seconds"), "duration_seconds",
            0, 7 * 24 * 3600)
        checked = _int_or_none(
            item.get("checked_count"), "checked_count", 0, 10 ** 9)
        mismatch = _int_or_none(
            item.get("mismatch_count"), "mismatch_count", 0, 10 ** 9)
        if checked is None or mismatch is None:
            raise RecordError("checked_count と mismatch_count は"
                              "整数で書く")
        if mismatch > checked:
            raise RecordError("mismatch_count が checked_count を"
                              "超えている")
        precheck = item.get("precheck")
        if precheck is not None:
            if (not isinstance(precheck, dict)
                    or set(precheck) != set(PRECHECK_KEYS)
                    or any(v not in PRECHECK_STATUSES
                           for v in precheck.values())):
                raise RecordError(
                    "precheck は世代・隔離先・想定件数・復号手段の"
                    "4項目を confirmed / unconfirmed で書く")
            precheck = {key: precheck[key] for key in PRECHECK_KEYS}
        result = item["result"]
        stage = item["failure_stage"]
        action = item["next_action"]
        if tested_on is None:
            # 未実施の placeholder。実績の形を取らせない。
            if (result != "unverified" or checked or mismatch
                    or duration is not None):
                raise RecordError(
                    "tested_on が null の行は未実施として"
                    "unverified・件数0・所要時間 null で書く")
        elif result == "pass":
            # 合格は手順書どおり、確認が通り所要時間と世代の
            # 古さが記録できた場合だけ。
            if (stage != "none" or mismatch or not checked
                    or duration is None or generation_age is None):
                raise RecordError(
                    "pass は failure_stage=none・不一致0・確認1件"
                    "以上・所要時間と世代の古さの記録が要る")
            if precheck is not None and "unconfirmed" in (
                    precheck.values()):
                # 世代・隔離先・想定件数・復号手段のどれか1つでも
                # 未確認のままなら合格にしない。分からない項目は
                # unconfirmed で残し、unverified / fail で記録する。
                raise RecordError(
                    "pass は precheck の4項目すべて confirmed が"
                    "要る。未確認が残る場合は合格にしない")
            if action not in ("none", "cleanup_proposal"):
                raise RecordError(
                    "pass の next_action は none か "
                    "cleanup_proposal で書く")
        elif result == "fail":
            if stage == "none" or action in ("none",
                                             "cleanup_proposal"):
                raise RecordError(
                    "fail は止まった段階と是正の次の一手を書く")
        else:  # unverified (実施したが確認が取れなかった)
            if stage == "none" or action == "none":
                raise RecordError(
                    "unverified は確認できなかった段階と"
                    "次の一手を書く")
        out.append({
            "tested_on": tested_on, "category": item["category"],
            "generation_age_hours": generation_age,
            "last_success_age_hours": last_success_age,
            "result": result, "duration_seconds": duration,
            "checked_count": checked, "mismatch_count": mismatch,
            "failure_stage": stage, "next_action": action,
            "precheck": precheck,
        })
    return {"schema_version": SCHEMA_VERSION, "records": out}


def _next_test_queue(doc, as_of):
    """期限切れ分類を期限順に並べる。分類・日付・合否だけ。

    期限は最後の合格 + 92日。合格記録が無い分類は期限が
    立てられないため最優先とし、その中では直近の試行が
    fail → unverified → 試行なしの順、同順位は分類の
    固定順。合格済みで期限切れの分類は期限日の古い順。
    """
    last_pass, last_attempt = {}, {}
    for r in doc["records"]:
        if r["tested_on"] is None:
            continue
        cat = r["category"]
        if r["result"] == "pass" and (
                cat not in last_pass or r["tested_on"] > last_pass[cat]):
            last_pass[cat] = r["tested_on"]
        prev = last_attempt.get(cat)
        if prev is None or r["tested_on"] >= prev["tested_on"]:
            last_attempt[cat] = r
    queue = []
    for idx, category in enumerate(CATEGORIES):
        passed = last_pass.get(category)
        due = None
        if passed is not None:
            due = (datetime.date.fromisoformat(passed)
                   + datetime.timedelta(days=QUARTER_DAYS))
            if as_of <= due:
                continue
        attempt = last_attempt.get(category)
        severity = {"fail": 0, "unverified": 1}.get(
            attempt["result"] if attempt else None, 2)
        queue.append({
            "category": category,
            "state": ("never_passed" if passed is None
                      else "overdue_pass"),
            "last_pass_on": passed,
            "due_on": due.isoformat() if due else None,
            "days_overdue": (as_of - due).days if due else None,
            "last_tested_on": attempt["tested_on"] if attempt else None,
            "last_result": attempt["result"] if attempt else None,
            "_sort": (0, severity, idx) if passed is None
                     else (1, due.isoformat(), idx),
        })
    queue.sort(key=lambda e: e["_sort"])
    for entry in queue:
        del entry["_sort"]
    return queue


def summarize(data, as_of=None, lang="ja") -> dict:
    """検証済み記録の集計。分類・合否・件数・時間だけを出す。

    placeholder (未実施) と未確認は合格に数えない。分類ごとに
    最後に合格した日を出し、四半期 (92日) 以内に合格が無い
    分類を overdue として示す。あわせて期限切れ分類を期限順
    (next_test_queue) に並べ、次に実施する1分類だけを
    承認文と実施前チェック (precheck: 隔離先・世代・想定件数・
    復号手段・中止条件) つき (next_test) で出す。残りは承認に含めない。
    実復元・削除は実行せず、本人の承認後。
    """
    if lang not in PLAN_LANGUAGES:
        raise RecordError("lang は ja か en で書く")
    doc = validate(data, as_of=as_of)
    as_of = as_of or _today_date()
    by_result = {r: 0 for r in RESULTS}
    by_category = {}
    last_pass = {}
    placeholders = stale_backup = unmeasured = 0
    durations = []
    for r in doc["records"]:
        if r["tested_on"] is None:
            placeholders += 1
            continue
        by_result[r["result"]] += 1
        by_category[r["category"]] = by_category.get(
            r["category"], 0) + 1
        if (r["last_success_age_hours"] is not None
                and r["last_success_age_hours"] > FRESH_HOURS):
            stale_backup += 1
        if r["duration_seconds"] is None:
            unmeasured += 1
        else:
            durations.append(r["duration_seconds"])
        if r["result"] == "pass":
            prev = last_pass.get(r["category"])
            if prev is None or r["tested_on"] > prev:
                last_pass[r["category"]] = r["tested_on"]
    queue = _next_test_queue(doc, as_of)
    overdue = [e["category"] for e in queue]
    next_test = None
    if queue:
        first = queue[0]
        plan = run_plan(first["category"], lang)
        # 実施前チェック1画面分。次1分類について、承認前に
        # 本人が確かめる隔離先・世代・想定件数・復号手段と、
        # 承認文・中止条件を同じ場所へそろえる。確認済みとは
        # 言わず、全項目 owner_to_confirm のまま出す。残りの
        # 分類は含めず、実復元・削除は承認後。
        check_keys = PRECHECK_KEYS
        # 確認済みの記録として効くのは、次分類の未実施
        # (placeholder) 行に本人が書いた precheck だけ。実施済み
        # 記録の確認は次回へ引き継がず、複数の未実施行で食い
        # 違う項目は未確認へ倒す (fail-closed)。欄が無い行は
        # 未記録で、確認済みとは扱わない。
        recorded = [r["precheck"] for r in doc["records"]
                    if r["tested_on"] is None
                    and r["category"] == first["category"]
                    and r["precheck"] is not None]
        confirmed = {
            key: bool(recorded) and all(
                entry[key] == "confirmed" for entry in recorded)
            for key in check_keys}
        leave_when = _PRECHECK_LEAVE_UNCONFIRMED[lang]
        all_confirmed = all(confirmed.values())
        # 承認提示は precheck 4項目すべて確認済みのときだけ、
        # 次1分類分を1件として出す。未確認が残る間は出さず
        # (approval_presentation=None)、残りの分類は提示に
        # 含めない。提示しても実復元・削除は承認後で未実行。
        approval_presentation = None
        if all_confirmed:
            approval_presentation = {
                "category": first["category"],
                "approval_text": plan["approval_text"],
                "remaining_categories": len(queue) - 1,
                "remaining_included": False,
                "precheck_confirmed_count": len(check_keys),
                "precheck_all_confirmed": True,
                "scope_note": (
                    "承認提示はこの1分類だけ。残りの分類は含めず、"
                    "実復元・削除は本人の承認後で、この表示では"
                    "実行していない"
                    if lang == "ja" else
                    "This approval presentation covers this one "
                    "category only; the remaining categories are "
                    "not included, and the actual restore and any "
                    "deletion wait for owner approval and are not "
                    "executed here"),
                "executed": False,
                "requires_approval": True,
                # 見送りは承認でも実施でもない。見送ったら次1分類
                # 分だけ記録欄 (見送り日・理由の分類・次に提示し
                # 直す日) を空欄で出し、自由記述や値は書かない。
                # 再提示は指定日に達し、同じ分類が先頭のままで
                # precheck 4/4 が保たれたときだけ。日付が無ければ
                # 次回に自動で提示し直さず、古い提示は流用しない。
                "deferral_record": {
                    "category": first["category"],
                    "record_fields": ["deferred_on",
                                      "reason_class",
                                      "re_present_on"],
                    "deferred_on": None,
                    "reason_class": None,
                    "reason_classes": [
                        "no_time", "generation_not_ready",
                        "isolated_target_unavailable",
                        "decryption_unavailable",
                        "other_classification_only"],
                    "re_present_on": None,
                    "free_text": False,
                    "remaining_included": False,
                    "deferral_is_not_approval": True,
                    "deferral_is_not_execution": True,
                    "category_stays_next": True,
                    "re_present_conditions": (
                        ["記録した re_present_on の日に達した"
                         " (日付が無ければ自動で提示し直さない)",
                         "同じ分類が次1分類の先頭のまま",
                         "precheck 4項目すべて確認済みのまま"
                         " (世代・隔離先が変われば未確認へ戻す)",
                         "残りの分類は含めず、改めて承認を取る"
                         " (見送り前の提示は流用しない)"]
                        if lang == "ja" else
                        ["the recorded re_present_on date is "
                         "reached (with no date, do not "
                         "re-present automatically)",
                         "the same category is still the next "
                         "category",
                         "all four precheck items stay confirmed "
                         "(reset to unconfirmed if the generation "
                         "or isolated target changed)",
                         "the remaining categories stay excluded "
                         "and approval is asked afresh (never "
                         "reuse the pre-deferral presentation)"]),
                    "executed": False,
                },
            }
        next_test = {
            **first,
            "remaining_categories": len(queue) - 1,
            "approval_text": plan["approval_text"],
            "plan_command": (
                "orina restore-test-plan --category "
                + first["category"]
                + ("" if lang == "ja" else " --lang en")),
            "precheck": {
                "category": first["category"],
                "checks": [
                    {"key": key,
                     "status": ("confirmed" if confirmed[key]
                                else "owner_to_confirm"),
                     "detail": detail,
                     "leave_unconfirmed_when": leave_when[key]}
                    for key, detail in zip(
                        check_keys, plan["owner_decisions"])],
                "approval_text": plan["approval_text"],
                "abort_conditions": plan["abort_conditions"],
                "recorded": bool(recorded),
                "confirmed_count": sum(confirmed.values()),
                "unconfirmed_keys": [key for key in check_keys
                                     if not confirmed[key]],
                "record_instruction": (
                    "本人が実際に確かめた項目だけ、未実施行の "
                    "precheck.<項目> を confirmed と書く。"
                    "確かめていない・分からない項目は "
                    "unconfirmed のまま残し、推測や前回の確認で"
                    "埋めない。4項目すべて確認済みでも実復元・"
                    "削除は承認後で、この表示では実行しない"
                    if lang == "ja" else
                    "Mark precheck.<item> as confirmed on the "
                    "not-yet-run row only for items the owner "
                    "actually checked. Leave unchecked or unknown "
                    "items unconfirmed; never fill them from a "
                    "guess or a previous run. Even with all four "
                    "confirmed, the actual restore and any "
                    "deletion wait for approval and nothing is "
                    "executed here"),
                "all_confirmed": all_confirmed,
                "executed": False,
                "requires_approval": True,
            },
            "approval_presentation": approval_presentation,
            "executed": False,
            "requires_approval": True,
        }
    return {
        "records": len(doc["records"]) - placeholders,
        "placeholders": placeholders,
        "by_result": by_result,
        "by_category": by_category,
        "last_pass_on": last_pass,
        "overdue_categories": overdue,
        "next_test_queue": queue,
        "next_test": next_test,
        "stale_backup_records": stale_backup,
        "unmeasured_duration": unmeasured,
        "max_duration_seconds": max(durations) if durations else None,
        "executed": False,
    }


def render_text(data, as_of=None, lang="ja") -> str:
    summary = summarize(data, as_of=as_of, lang=lang)
    by = summary["by_result"]
    ja = lang == "ja"
    lines = [
        (f"復元テスト記録: {summary['records']} 件"
         f" (合格 {by['pass']} / 不合格 {by['fail']} / "
         f"未確認 {by['unverified']} / "
         f"未実施の雛形 {summary['placeholders']})" if ja else
         f"Restore-test records: {summary['records']} "
         f"(pass {by['pass']} / fail {by['fail']} / "
         f"unverified {by['unverified']} / "
         f"not-yet-run templates {summary['placeholders']})"),
        ("分類・合否・所要時間・件数だけを持ち、秘密情報の値・"
         "パス・本文は持たない。未確認と未実施は合格に数えない。"
         if ja else
         "Holds only classifications, results, durations, and "
         "counts; never secret values, paths, or contents. "
         "Unverified and not-yet-run rows never count as passes."),
        ("復元・上書き・削除の実行は本人の承認後に本人が行う。"
         if ja else
         "Restore, overwrite, and deletion are done by the owner "
         "only after approval."),
    ]
    if summary["next_test_queue"]:
        lines.append(
            "期限切れ分類 (期限順。合格記録なしが最優先、"
            "次いで期限日の古い順):" if ja else
            "Overdue categories (deadline order; never-passed "
            "first, then oldest due date):")
        for i, e in enumerate(summary["next_test_queue"], 1):
            if e["state"] == "never_passed":
                detail = ("合格記録なし" if ja else "never passed")
                if e["last_result"]:
                    detail += (f"、直近 {e['last_tested_on']} "
                               f"{e['last_result']}" if ja else
                               f", last {e['last_tested_on']} "
                               f"{e['last_result']}")
            else:
                detail = (f"期限 {e['due_on']} "
                          f"({e['days_overdue']}日超過、"
                          f"最後の合格 {e['last_pass_on']})" if ja else
                          f"due {e['due_on']} "
                          f"({e['days_overdue']} days overdue, "
                          f"last pass {e['last_pass_on']})")
            lines.append(f"{i}. {e['category']}: {detail}")
        nxt = summary["next_test"]
        lines.append(
            (f"次に実施する1分類: {nxt['category']}"
             f" (残り {nxt['remaining_categories']} 分類は"
             "この承認に含めない)" if ja else
             f"Next category to test: {nxt['category']} "
             f"(the remaining {nxt['remaining_categories']} "
             "categories are not part of this approval)"))
        lines.append(("承認文: " if ja else "Approval text: ")
                     + nxt["approval_text"])
        lines.append(("実施計画: " if ja else "Plan: ")
                     + nxt["plan_command"])
        labels = ({"generation": "世代", "isolated_target": "隔離先",
                   "expected_count": "想定件数",
                   "decryption": "復号手段"} if ja else
                  {"generation": "Generation",
                   "isolated_target": "Isolated target",
                   "expected_count": "Expected count",
                   "decryption": "Decryption means"})
        lines.append(
            "実施前チェック (次1分類だけ。本人が確かめて記録した"
            "項目だけ確認済み、それ以外は未確認。実復元・削除は"
            "承認後):" if ja else
            "Pre-run check (next category only; only items the "
            "owner checked and recorded count as confirmed, the "
            "rest stay unconfirmed; the actual restore and any "
            "deletion wait for approval):")
        for check in nxt["precheck"]["checks"]:
            if check["status"] == "confirmed":
                mark = (" [確認済みとして記録]" if ja
                        else " [recorded as confirmed]")
            else:
                mark = (" [本人が確認]" if ja
                        else " [owner to confirm]")
            lines.append(
                f"- {labels[check['key']]}: {check['detail']}"
                + mark
                + (f" (未確認のまま残す条件: "
                   f"{check['leave_unconfirmed_when']})" if ja else
                   f" (leave unconfirmed when: "
                   f"{check['leave_unconfirmed_when']})"))
        lines.append(nxt["precheck"]["record_instruction"])
        lines.append("中止条件:" if ja else "Abort conditions:")
        lines += [f"- {a}"
                  for a in nxt["precheck"]["abort_conditions"]]
        presentation = nxt["approval_presentation"]
        if presentation is not None:
            lines.append(
                (f"承認提示 (1件だけ): precheck 4/4 確認済み。"
                 f"上の承認文は {presentation['category']} だけが"
                 f"対象で、残り {presentation['remaining_categories']}"
                 " 分類は含めない。実復元・削除は承認後で未実行。"
                 if ja else
                 "Approval presentation (one item only): precheck "
                 "4/4 confirmed. The approval text above covers "
                 f"{presentation['category']} only; the remaining "
                 f"{presentation['remaining_categories']} categories "
                 "are not included. The actual restore and any "
                 "deletion wait for approval and are not executed."))
            lines.append(
                ("見送る場合の記録欄 (この1分類だけ。見送りは承認"
                 "でも実施でもなく、自由記述は書かない): "
                 "deferred_on / reason_class (no_time・"
                 "generation_not_ready・"
                 "isolated_target_unavailable・"
                 "decryption_unavailable・"
                 "other_classification_only) / re_present_on。"
                 "次に提示し直す条件: re_present_on の日に達し"
                 " (無ければ自動で提示し直さない)、同じ分類が"
                 "先頭のままで precheck 4/4 が保たれたときだけ。"
                 "残りは含めず改めて承認を取り、見送り前の提示は"
                 "流用しない。" if ja else
                 "Deferral record fields (this category only; "
                 "deferring is neither approval nor execution, "
                 "and no free text is recorded): deferred_on / "
                 "reason_class (no_time, generation_not_ready, "
                 "isolated_target_unavailable, "
                 "decryption_unavailable, "
                 "other_classification_only) / re_present_on. "
                 "Re-present only when the re_present_on date "
                 "is reached (with no date, do not re-present "
                 "automatically), the same category is still "
                 "next, and all four precheck items stay "
                 "confirmed. The rest stay excluded, approval "
                 "is asked afresh, and the pre-deferral "
                 "presentation is never reused."))
        else:
            pre = nxt["precheck"]
            lines.append(
                (f"承認提示: まだ出さない (precheck "
                 f"{pre['confirmed_count']}/4 確認済み、未確認: "
                 + "、".join(pre["unconfirmed_keys"]) + ")。"
                 if ja else
                 "Approval presentation: not yet (precheck "
                 f"{pre['confirmed_count']}/4 confirmed; "
                 "unconfirmed: "
                 + ", ".join(pre["unconfirmed_keys"]) + ")."))
    else:
        lines.append(
            "期限切れ分類なし。次に実施する分類はない。" if ja else
            "No overdue categories; nothing to test next.")
    if summary["stale_backup_records"]:
        lines.append(
            (f"最終成功から{FRESH_HOURS}時間超の世代で測った記録: "
             f"{summary['stale_backup_records']} 件" if ja else
             f"Records measured on a generation over "
             f"{FRESH_HOURS}h past last success: "
             f"{summary['stale_backup_records']}"))
    if summary["max_duration_seconds"] is not None:
        lines.append(
            (f"所要時間の最大: {summary['max_duration_seconds']} 秒"
             f" (未測定 {summary['unmeasured_duration']} 件)" if ja else
             f"Longest duration: "
             f"{summary['max_duration_seconds']}s "
             f"(unmeasured {summary['unmeasured_duration']})"))
    return "\n".join(lines) + "\n"


def _no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise RecordError("重複したキーがある")
        out[key] = value
    return out


def _read_raw(path: str) -> bytes:
    """記録の生バイトを読む。通常ファイル以外は読まない。

    置き場が FIFO・デバイスへ差し替わっていると素の open は
    書き手待ちで止まる (合成で実測: 3秒で戻らない)。止まらない
    開き方で通常ファイルか確かめてから上限+1まで読む。
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("記録が通常ファイルでない")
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
        raise RecordError(
            f"記録を読めない ({type(exc).__name__})") from None
    if len(raw) > MAX_BYTES:
        raise RecordError("記録が大きすぎる (上限 64KiB)")
    try:
        data = json.loads(raw.decode("utf-8"),
                          object_pairs_hook=_no_duplicate_keys)
    except RecordError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise RecordError("JSON として読めない") from None
    return validate(data)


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
        raise OSError("復元記録の書き出し先を固定できない") from None


# 未確認のまま残す条件。どれか1つでも当てはまれば、その項目は
# confirmed と書かず unconfirmed で残し、合格にもしない。
_PRECHECK_LEAVE_UNCONFIRMED = {
    "ja": {
        "generation": "使う世代の日時・最終成功からの経過が"
                      "分からない",
        "isolated_target": "隔離先が空か、本番・同期先・保管先と"
                           "重ならないか分からない",
        "expected_count": "想定する確認件数が分からない",
        "decryption": "暗号化の有無、または復号手段が使える"
                      "状態か分からない (値は開かない)",
    },
    "en": {
        "generation": "the generation date or time since last "
                      "success is unknown",
        "isolated_target": "whether the isolated target is empty "
                           "and separate from production, sync, "
                           "and the store is unknown",
        "expected_count": "the expected checked count is unknown",
        "decryption": "whether it is encrypted, or whether "
                      "decryption means are available, is "
                      "unknown (never open the value)",
    },
}


# --- 対象分類1件の実施計画 (実復元は承認後) ---

_CATEGORY_CHECK = {
    "ja": {
        "account_recovery": "別経路で本人確認できるかを見る。"
                            "復旧コードの値は開かず記録しない",
        "work_data": "件数が想定と合い、代表ファイルが開けるかを見る。"
                     "本文は記録しない",
        "ledger_config": "台帳は orina verify でチェーン検証が通り、"
                         "件数が想定と合うかを見る",
        "revocation_inventory": "失効手順の分類が現行かを見る。"
                                "鍵・トークンの値は持たない",
    },
    "en": {
        "account_recovery": "Confirm identity can be verified via an "
                            "alternate route. Never open or record "
                            "recovery-code values",
        "work_data": "Check the count matches expectations and a "
                     "representative file opens. Never record contents",
        "ledger_config": "Check the ledger chain verifies with "
                         "orina verify and the count matches",
        "revocation_inventory": "Check the revocation-procedure "
                                "classifications are current. Hold no "
                                "key or token values",
    },
}


def run_plan(category="ledger_config", lang="ja") -> dict:
    """対象分類1件の復旧テスト実施計画を返す。復元は実行しない。

    承認すればそのまま実施できる形に、隔離先の条件、計測の
    開始・終了点、合否と記録欄への対応、承認文、片付け
    (削除は別承認) をそろえる。値・パス・本文は持たない。
    """
    if category not in CATEGORIES:
        raise RecordError("category が分類の語彙にない")
    if lang not in PLAN_LANGUAGES:
        raise RecordError("lang は ja か en で書く")
    ja = lang == "ja"
    check = _CATEGORY_CHECK[lang][category]
    if ja:
        approval = (
            f"対象分類 {category} の復旧テストを、空の隔離先への"
            "復元と中身の確認・所要時間の記録まで実施してよい。"
            "本番への上書き、バックアップの削除、隔離コピーの"
            "削除は含まない。")
        decisions = [
            "使う世代 (日時と分類だけ。最終成功から24時間超なら"
            "テスト前に所見として記録する)",
            "隔離先の分類 (空で、本番・同期先・バックアップ保管先"
            "そのものと共有しない場所)",
            "想定する確認件数 (分からなければ未確認として残し、"
            "合格にしない)",
            "暗号化されている場合、復号手段が使える状態か"
            " (値は開かない)",
        ]
        steps = [
            ("generation_selection",
             "世代を1つ選ぶ。原則は最新、事故時は汚染が疑われる"
             "期間より前。世代の古さと最終成功からの経過を記録する"),
            ("precheck",
             "保管先の読み取り権限、復号手段の有無、想定件数と"
             "容量が隔離先に収まるか、隔離先が空かを見る。"
             "分からないものは未確認と記録する"),
            ("restore",
             "計測開始時刻を記録してから空の隔離先へ復元する。"
             "本番・同期先・バックアップ保管先へは書かない。"
             "途中で止まったら部分復元を成功と数えない"),
            ("content_check", check),
            ("timing",
             "復元開始から中身の確認完了までを所要時間として"
             "記録する。測れなければ推定で埋めず未測定とする"),
            ("cleanup",
             "隔離コピーは放置せず、権限を広げない。削除は"
             "この承認に含めず、別途本人の承認後に行う"),
        ]
        abort = [
            "隔離先が空でない、本番・同期先・保管先と重なる場合は"
            "開始しない",
            "復号手段が使えない・権限が確認できない場合は"
            "unverified として止まった段階を記録する",
            "件数が合わない・検証が壊れている場合は fail とし、"
            "次の四半期まで待たず是正を提案する",
        ]
        criteria = {
            "pass": "隔離先へ復元でき、確認が通り (不一致0・確認"
                    "1件以上)、所要時間と世代の古さが記録できた"
                    "場合だけ",
            "fail": "復元できない、復号手段が使えない、件数が"
                    "合わない、検証が壊れている、のいずれか",
            "unverified": "権限や復号手段の確認が取れず最後まで"
                          "行えなかった場合。合格にも不合格にも"
                          "数えない",
        }
    else:
        approval = (
            f"You may run a recovery test for category {category}: "
            "restore into an empty isolated target, check the "
            "contents, and record the duration. This does not "
            "include overwriting production, deleting backups, or "
            "deleting the isolated copy.")
        decisions = [
            "The generation to use (date and classification only; "
            "if the last success is over 24 hours old, record that "
            "as a finding before the test)",
            "The isolated target's classification (empty, shared "
            "with neither production, a sync target, nor the "
            "backup store itself)",
            "The expected checked count (if unknown, leave it "
            "unverified and do not call it a pass)",
            "Whether decryption means are available, if encrypted "
            "(never open the value)",
        ]
        steps = [
            ("generation_selection",
             "Pick one generation: normally the latest, or one "
             "from before a suspected contamination window. "
             "Record its age and time since last success"),
            ("precheck",
             "Check read access to the store, decryption means, "
             "that the expected count and size fit the isolated "
             "target, and that the target is empty. Record "
             "anything unknown as unverified"),
            ("restore",
             "Record the start time, then restore into the empty "
             "isolated target. Never write to production, a sync "
             "target, or the backup store. A partial restore is "
             "not a success"),
            ("content_check", check),
            ("timing",
             "Record the duration from restore start to content "
             "check completion. If it cannot be measured, record "
             "it as unmeasured, never as an estimate"),
            ("cleanup",
             "Do not leave the isolated copy unattended or widen "
             "its permissions. Deletion is not part of this "
             "approval and needs separate owner approval"),
        ]
        abort = [
            "Do not start if the isolated target is not empty or "
            "overlaps production, a sync target, or the store",
            "If decryption means or access cannot be confirmed, "
            "stop as unverified and record the stage",
            "If counts mismatch or verification fails, record "
            "fail and propose a fix without waiting a quarter",
        ]
        criteria = {
            "pass": "Only when the restore into isolation "
                    "succeeds, checks pass (zero mismatches, at "
                    "least one checked), and duration and "
                    "generation age are recorded",
            "fail": "Restore impossible, decryption means "
                    "unavailable, count mismatch, or broken "
                    "verification",
            "unverified": "Access or decryption could not be "
                          "confirmed and the run could not "
                          "finish; counts as neither pass nor fail",
        }
    skeleton = {"schema_version": SCHEMA_VERSION, "records": [
        {"tested_on": None, "category": category,
         "generation_age_hours": None, "last_success_age_hours": None,
         "result": "unverified", "duration_seconds": None,
         "checked_count": 0, "mismatch_count": 0,
         "failure_stage": "precheck", "next_action": "schedule_test",
         "precheck": {key: "unconfirmed" for key in PRECHECK_KEYS}}]}
    validate(skeleton)
    return {
        "category": category,
        "lang": lang,
        "executed": False,
        "requires_approval": True,
        "approval_text": approval,
        "owner_decisions": decisions,
        "steps": [{"stage": stage, "action": action}
                  for stage, action in steps],
        "abort_conditions": abort,
        "criteria": criteria,
        "record_skeleton": skeleton,
        "after": (
            "orina restore-record-check --file restore-record.json"),
        "note": (
            "1分類の合格は他の分類・世代が戻せる証明にならない。"
            "合格した分類だけ四半期期限切れから外れる"
            if ja else
            "A pass for one category proves nothing about other "
            "categories or generations; only that category leaves "
            "the quarterly overdue list"),
    }


def render_run_plan(category="ledger_config", lang="ja") -> str:
    plan = run_plan(category, lang)
    ja = lang == "ja"
    lines = [
        (f"復旧テスト実施計画 (対象分類1件: {category})"
         if ja else
         f"Recovery test plan (one category: {category})"),
        ("計画のみ。復元は実行していない。実復元は本人の承認後に"
         "本人が行う。" if ja else
         "Plan only; no restore has been executed. The actual "
         "restore is done by the owner after approval."),
        ("承認文: " if ja else "Approval text: ")
        + plan["approval_text"],
        "本人が決めること:" if ja else "Owner decisions:",
    ]
    lines += [f"- {d}" for d in plan["owner_decisions"]]
    lines.append("手順:" if ja else "Steps:")
    lines += [f"{i}. [{s['stage']}] {s['action']}"
              for i, s in enumerate(plan["steps"], 1)]
    lines.append("中止条件:" if ja else "Abort conditions:")
    lines += [f"- {a}" for a in plan["abort_conditions"]]
    lines.append("合否:" if ja else "Criteria:")
    lines += [f"- {k}: {v}" for k, v in plan["criteria"].items()]
    lines.append(
        ("記録は分類・合否・所要時間・件数だけ。実施後に "
         if ja else
         "Record only classification, result, duration, and "
         "counts. After the run: ") + plan["after"])
    lines.append(plan["note"])
    return "\n".join(lines) + "\n"
