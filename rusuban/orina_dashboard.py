"""Orina のローカルダッシュボード試作 (静的 HTML 1枚)。

検証済み台帳から、観測件数・allow / boundary / deny / unknown・未反応の残り・
誤報率を1枚の HTML にまとめる。サーバーは立てず、外部リソース
も読み込まず、スクリプトも入れない。生成したファイルを本人が
手元で開く形だけを想定し、公開・送信はしない。

入れるのは分類と件数と task_id だけ。台帳の自由文・生の IP・
ユーザー名・ログ本文・パスは、台帳にあっても写さない。
誤報率は反応が下限未満の間は率を出さず件数だけ示す
(feedback と同じ物差し)。チェーンが切れている間は作らない。
反応は期間内・全期間とも ok / fix / stop の内訳を出し、
boundary への最新申告だけで数える (週次サマリと同じ物差し)。
未反応は boundary / deny / unknown 別の最古経過日数と各件の経過日数も
出し、再通知と打ち切りの判断材料にする。記録時刻が読めない・
未来の分は経過日数を確定せず不明として出す。今の未反応集合への
通知状態 (未送信・間隔待ち・再通知可・打ち切り済み) も古さと
並べて出し、打ち切り後は集合が変わるまで待っても通知が来ない
ことを明示する。集計が無い旧い形は未測定とし、通知が来るとは
言わない。

復元テスト記録を渡したときは、バックアップ鮮度と復元テストの
四半期期限を週次サマリと同じ物差しで併記する。失効先
インベントリを渡したときは、確認の古さ (90日超・未確認・未来の
日付) と失効手順不明を週次サマリ・巡回と同じ物差しで併記する。どちらも
分類と件数だけで、entry_id・パス・値は出さない。読めない記録は
確認不能として出し、保てているとは言わない。渡さない場合は
未測定として null のままにし、異常なしとは書かない。
復元・失効・差し替えの実行はしない。

事故対応演習の場面別結果 (合成トレース) も分類と件数だけで
併記する。シナリオ名や個別トレースは出さず、合成での合格を
実地演習の合格とは書かない。対処の実行はしない。

表示言語は日本語 (既定) と英語 (--lang en)。英語表示でも
入れるのは分類と件数と task_id だけで、未測定 (not measured)
と確認不能 (unknown) は区別して書き、どちらも異常なしとは
書かない。英語表示では ASCII でない対象分類・件数名・task_id
は出さず withheld とする。集計値そのものは言語で変わらない。
"""

import html
import os
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

from . import (feedback, guardian, ledger, orina_incident_drill,
               orina_notify, orina_patrol,
               orina_restore_record, orina_revocation, orina_weekly,
               policy)

JST = timezone(timedelta(hours=9))
DEFAULT_DAYS = orina_weekly.DEFAULT_DAYS
MAX_DAYS = orina_weekly.MAX_DAYS
MAX_PENDING_SHOWN = 50
LANGUAGES = ("ja", "en")

_SAFE_RULE = re.compile(r"R-[A-Z0-9][A-Z0-9-]{0,62}")


class DashboardError(ValueError):
    """ダッシュボードを作れない。台帳の中身は文面へ出さない。"""


def _check_lang(lang):
    if lang not in LANGUAGES:
        raise DashboardError("lang は ja / en のどちらかで指定する")
    return lang


def _daily(rows, days, now):
    """期間内の日別観測件数 (allow / boundary / deny / unknown)。

    対象 (SSH・巡回)・期間の窓・時計ずれ許容は週次サマリと
    同じ物差しにし、日別合計が期間の観測数と一致するように
    する。窓の端が日付をまたぐ分は、その日付の行として出す
    (初日・最終日は部分日になる)。判定が読めない観測は
    unknown へ入れ、観測数から落とさない。
    """
    start = now + timedelta(seconds=1) - timedelta(days=days)
    end = now + timedelta(
        seconds=1 + ledger.CLOCK_SKEW_TOLERANCE_SECONDS)
    dates = []
    date = start.date()
    last_date = (end - timedelta(microseconds=1)).date()
    while date <= last_date:
        dates.append(date)
        date += timedelta(days=1)
    buckets = {date: Counter() for date in dates}
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get("action") not in (guardian.ACTION,
                                     orina_patrol.ACTION):
            continue
        ts = orina_weekly._parse_ts(row.get("ts"))
        if ts is None or not start <= ts < end:
            continue
        verdict = row.get("decision")
        if verdict not in (policy.ALLOW, policy.BOUNDARY,
                           policy.DENY):
            verdict = "unknown"
        buckets[ts.date()][verdict] += 1
    return [{"date": date.isoformat(),
             "allow": buckets[date].get(policy.ALLOW, 0),
             "boundary": buckets[date].get(policy.BOUNDARY, 0),
             "deny": buckets[date].get(policy.DENY, 0),
             "unknown": buckets[date].get("unknown", 0)}
            for date in dates]


# 演習の場面別集計は週次サマリと共用するため演習側に置く。
_incident_drill_summary = orina_incident_drill.summary


def build_dashboard(rows, *, days: int = DEFAULT_DAYS, now=None,
                    restore_record=None,
                    revocation_inventory=None, lang: str = "ja") -> dict:
    """ダッシュボードの集計値を返す (HTML は含まない)。

    期間集計は週次サマリと同じ物差し、誤報率は guardian の
    集計 (全期間) と同じ物差しを使う。数字の作り直しはしない。
    lang は表示言語の記録だけで、集計値は変えない。
    """
    _check_lang(lang)
    if now is None:
        now = datetime.now(JST)
    elif not isinstance(now, datetime) or now.tzinfo is None:
        raise DashboardError("now はタイムゾーンつきで指定する")
    now = now.astimezone(JST).replace(microsecond=0)
    try:
        weekly = orina_weekly.build_summary(
            rows, days=days, now=now, restore_record=restore_record,
            revocation_inventory=revocation_inventory)
    except orina_weekly.WeeklySummaryError as exc:
        raise DashboardError(str(exc)) from None
    report = guardian.false_positive_report(rows, chain_ok=True)
    pending = orina_notify.pending_findings(rows)
    return {
        "generated_at": now.isoformat(),
        "lang": lang,
        "days": days,
        "period_start": weekly["period_start"],
        "period_end": weekly["period_end"],
        "observations": weekly["observations"],
        "allow": weekly["allow"],
        "boundary": weekly["boundary"],
        "deny": weekly["deny"],
        "unknown": weekly.get("unknown", 0),
        "delta": weekly["delta"],
        "reactions": weekly["reactions"],
        "period_false_positive": weekly["false_positive"],
        "new_rules": [rule for rule in weekly["new_rules"]
                      if _SAFE_RULE.fullmatch(rule)],
        "pending": len(pending),
        "pending_age": weekly["pending_age"],
        "pending_renotify": weekly["pending_renotify"],
        "pending_shown": [
            {"verdict": item["verdict"], "rule_id": item["rule_id"],
             "subject": item["subject"], "task_id": item["task_id"],
             "repeats": item["repeats"], "counts": item["counts"],
             "age_days": orina_notify.pending_age_days(item, now)}
            for item in pending[:MAX_PENDING_SHOWN]],
        "daily": _daily(rows, days, now),
        "false_positive": {
            "observations": report["observations"],
            "allow": report.get("allow", 0),
            "boundary": report["boundary"],
            "deny": report.get("deny", 0),
            "unknown": report.get("unknown", 0),
            "reacted": report["reacted"],
            "reactions": report["reactions"],
            "false_positives": report["false_positives"],
            "fix_kinds": dict(report.get("fix_kinds") or {}),
            "needed_for_rate": max(
                0, guardian.MIN_RATE_SAMPLE - report["reacted"]),
            "rate": report["false_positive_rate"],
            "min_sample": guardian.MIN_RATE_SAMPLE,
            "by_rule": {
                rule: dict(counts)
                for rule, counts in report["by_rule"].items()
                if _SAFE_RULE.fullmatch(rule)},
        },
        "incident_drill": _incident_drill_summary(),
        "backup": weekly["backup"],
        "revocation": weekly["revocation"],
        "undated_rows": weekly["undated_rows"],
        "future_rows": weekly["future_rows"],
        "sent": False,
        "published": False,
    }


def _esc(value) -> str:
    return html.escape(str(value), quote=True)


def _signed(value) -> str:
    return f"+{value}" if value > 0 else str(value)



_backup_lines_en = orina_notify.backup_lines_en
_revocation_lines_en = orina_notify.revocation_lines_en

def _maintenance_lines(payload, lang="ja"):
    """復元テスト・失効先確認の表示行。未測定は未測定と書く。

    英語でも未測定 (not measured) と確認不能 (unknown) を分け、
    どちらも異常なしとは書かない。
    """
    lines = []
    backup = payload.get("backup")
    if backup is None:
        lines.append(
            "Restore test and backup freshness: not measured "
            "(no record was passed, so freshness and the deadline "
            "are not claimed to be met)" if lang == "en" else
            "復元テスト・バックアップ鮮度: 未測定 "
            "(記録を渡していないため、鮮度・期限が保てているとは"
            "言わない)")
    elif lang == "en":
        lines.extend(_backup_lines_en(backup))
    else:
        lines.extend(orina_weekly._backup_lines(backup))
    revocation = payload.get("revocation")
    if revocation is None:
        lines.append(
            "Revocation review: not measured (no inventory was "
            "passed, so coverage of revocation targets is not "
            "claimed)" if lang == "en" else
            "失効先確認: 未測定 (インベントリを渡していないため、"
            "失効先を把握できているとは言わない)")
    elif lang == "en":
        lines.extend(_revocation_lines_en(revocation))
    else:
        lines.extend(orina_weekly._revocation_lines(revocation))
    return lines


_TEXT = {
    "ja": {
        "title": "Orina ダッシュボード",
        "generated": "生成", "period": "対象", "days": "直近{days}日",
        "note": "記録のみで、遮断・設定変更・外部送信はしていない。"
                "対処は承認後に行う。このファイルは公開していない。",
        "observations": "観測", "vs_prev": "前期間比",
        "pending_card": "未反応の boundary / deny / unknown",
        "fp_heading": "誤報率 (全期間)", "fp_rate": "誤報率",
        "fp_detail": "boundary {boundary}件のうち反応あり {reacted}件、"
                     "誤報 (ok) {false_positives}件。反応は",
        "fp_record": "で記録する。",
        "fp_all_reactions": "全期間の反応: ok {ok}件 / fix {fix}件 / "
                            "stop {stop}件 / 未反応 {none}件",
        "fp_period": "直近{days}日の反応: ok {ok}件 / fix {fix}件 / "
                     "stop {stop}件。期間の誤報率: {rate}",
        "fp_fix_kinds": "fix の内訳 (全期間): 判定 {judgment}件 / "
                        "文面 {wording}件 / 未分類 {unspecified}件",
        "rule": "ルール", "no_reaction": "未反応",
        "daily_heading": "日別観測 (SSH・巡回)", "date": "日付",
        "total": "合計",
        "new_rules": "前期間に無かったルール", "none": "なし",
        "undated": "時刻が読めない行{undated}件・未来の行{future}件は"
                   "期間集計に入れていない。",
        "drill_heading": "事故対応演習 (合成トレース)",
        "drill_note": "合成トレースでの測定であり、実地演習の合格"
                      "ではない。対処は実行しておらず、実行は承認後。",
        "drill_summary": "シナリオ{scenarios}件 / 合格{passed}件 / "
                         "平均網羅率{mean_coverage:.3f}",
        "drill_scene": "場面", "drill_passed": "合格",
        "drill_scene_violations": "場面別違反",
        "drill_unmeasured": "事故対応演習: 未測定 (集計が無いため、"
                            "対応できるとは言わない)",
        "maintenance_heading": "復元テスト・失効先確認",
        "maintenance_note": "復元・失効・差し替えの実行はしていない。"
                            "対処は承認後に行う。",
        "pending_heading": "未反応の boundary / deny / unknown",
        "pending_oldest": "未反応{pending}件{note}",
        "pending_age_unmeasured": "未反応の経過日数: 未測定 "
                                  "(集計が無いため、古くないとは言わない)",
        "pending_renotify_unmeasured": "通知状態: 未測定 "
                                  "(集計が無いため、通知が来るとは"
                                  "言わない)",
        "age_days": "経過日数", "age_unknown": "不明",
        "verdict": "判定", "subject": "対象分類", "counts": "件数",
        "repeats": "記録回数",
        "no_pending": "未反応の boundary / deny / unknown はない",
        "hidden": "ほか{hidden}件は表示していない。",
        "no_boundary": "boundary の記録はまだない",
        "footer": "表示は分類・件数・task_id だけ。生の IP・"
                  "ユーザー名・ログ本文は含まない。",
        "rate_hidden": "標本不足のため非表示 (反応{reacted}件 / "
                       "下限{min_sample}件)",
        "rate_shown": "{rate:.3f} (反応{reacted}件)",
        "joiner": "、",
    },
    "en": {
        "title": "Orina dashboard",
        "generated": "Generated", "period": "Period",
        "days": "last {days} days",
        "note": "Recording only: nothing was blocked, no settings "
                "were changed, and nothing was sent. Actions are "
                "taken only after approval. This file is not "
                "published.",
        "observations": "Observations", "vs_prev": "vs previous period",
        "pending_card": "Unreacted boundary / deny / unknown",
        "fp_heading": "False-positive rate (all time)",
        "fp_rate": "False-positive rate",
        "fp_detail": "{reacted} of {boundary} boundary findings have "
                     "a reaction; {false_positives} were false "
                     "positives (ok). Record a reaction with",
        "fp_record": ".",
        "fp_all_reactions": "All-time reactions: ok {ok} / "
                            "fix {fix} / stop {stop} / "
                            "no reaction {none}",
        "fp_period": "Reactions in the last {days} days: "
                     "ok {ok} / fix {fix} / stop {stop}. "
                     "Period false-positive rate: {rate}",
        "fp_fix_kinds": "Fix breakdown (all time): "
                        "judgment {judgment} / wording {wording} / "
                        "unspecified {unspecified}",
        "rule": "Rule", "no_reaction": "No reaction",
        "daily_heading": "Daily observations (SSH and patrol)",
        "date": "Date", "total": "Total",
        "new_rules": "Rules not seen in the previous period",
        "none": "none",
        "undated": "{undated} rows with an unreadable time and "
                   "{future} future rows are excluded from the "
                   "period totals.",
        "drill_heading": "Incident-response drill (synthetic traces)",
        "drill_note": "Measured on synthetic traces only; this is not "
                      "a pass in a live exercise. No response action "
                      "was executed; execution requires approval.",
        "drill_summary": "scenarios {scenarios} / passed {passed} / "
                         "mean coverage {mean_coverage:.3f}",
        "drill_scene": "Scene", "drill_passed": "Passed",
        "drill_scene_violations": "Violations by scene",
        "drill_unmeasured": "Incident-response drill: not measured "
                            "(no totals, so response readiness is not "
                            "claimed)",
        "maintenance_heading": "Restore test and revocation review",
        "maintenance_note": "No restore, revocation, or replacement "
                            "was executed. Actions are taken only "
                            "after approval.",
        "pending_heading": "Unreacted boundary / deny / unknown",
        "pending_oldest": "{pending} unreacted{note}",
        "pending_age_unmeasured": "Age of unreacted findings: "
                                  "not measured (no totals, so they "
                                  "are not claimed to be recent)",
        "pending_renotify_unmeasured": "Notification state: "
                                  "not measured (no totals, so a "
                                  "notification is not claimed to "
                                  "be coming)",
        "age_days": "Age (days)", "age_unknown": "unknown",
        "verdict": "Verdict", "subject": "Subject class",
        "counts": "Counts", "repeats": "Times recorded",
        "no_pending": "No unreacted boundary / deny / unknown findings",
        "hidden": "{hidden} more are not shown.",
        "no_boundary": "No boundary findings recorded yet",
        "footer": "Classifications, counts, and task IDs only. No "
                  "raw IP addresses, user names, or log text.",
        "rate_hidden": "not shown: too few reactions "
                       "({reacted} reactions / minimum {min_sample})",
        "rate_shown": "{rate:.3f} ({reacted} reactions)",
        "joiner": ", ",
    },
}


def _ascii_token(value):
    """英語表示用。ASCII でない分類・ID は出さず withheld とする。"""
    text = str(value)
    return text if text and text.isascii() else "withheld"


def _drill_html(payload, t, lang):
    """演習の場面別結果。集計が無ければ未測定と書き、合格と書かない。"""
    drill = payload.get("incident_drill")
    if not isinstance(drill, dict) or not drill.get("by_scene"):
        return f"<p>{_esc(t['drill_unmeasured'])}</p>"
    labels = (orina_incident_drill.SCENE_LABELS_EN if lang == "en"
              else orina_incident_drill.SCENE_LABELS_JA)
    scenes = [scene for scene in orina_incident_drill.REQUIRED
              if scene in drill["by_scene"]]
    scenes += sorted(set(drill["by_scene"]) - set(scenes))
    rows = []
    for scene in scenes:
        bucket = drill["by_scene"][scene]
        label = labels.get(scene, scene)
        if lang == "en":
            label = _ascii_token(label)
            scene_text = _ascii_token(scene)
        else:
            scene_text = scene
        scene_violations = orina_incident_drill.scene_violations_text(
            bucket, lang)
        if not scene_violations:
            # 旧い集計は場面別違反が無いので 0 件と偽らず未測定と出す。
            scene_violations = ("not measured" if lang == "en"
                                else "未測定")
        rows.append(
            f"<tr><td>{_esc(label)} ({_esc(scene_text)})</td>"
            f"<td>{_esc(bucket['passed'])}/{_esc(bucket['scenarios'])}"
            f"</td><td>{_esc(scene_violations)}</td></tr>")
    # 全体の違反ラベルは演習側の正本から出す (書き写してずらさない)。
    violation_text = orina_incident_drill.violations_text(
        drill.get("violations"), lang)
    summary = t["drill_summary"].format(
        scenarios=drill["scenarios"], passed=drill["passed"],
        mean_coverage=drill["mean_coverage"])
    return (f"<p>{_esc(summary)}</p>"
            f"<table><tr><th>{_esc(t['drill_scene'])}</th>"
            f"<th>{_esc(t['drill_passed'])}</th>"
            f"<th>{_esc(t['drill_scene_violations'])}</th></tr>"
            f"{''.join(rows)}</table>"
            f"<p>{_esc(violation_text)}</p>"
            f'<p class="note">{_esc(t["drill_note"])}</p>')


def render_html(payload: dict, lang=None) -> str:
    """集計値を自己完結の HTML 1枚にする。

    外部参照・スクリプト・フォームは入れない。値はすべて
    エスケープし、分類と件数と task_id だけを表示する。
    lang を省くと payload の lang (既定 ja) を使う。
    """
    lang = _check_lang(payload.get("lang", "ja") if lang is None
                       else lang)
    t = _TEXT[lang]
    fp = payload["false_positive"]
    if fp["rate"] is None:
        rate_text = t["rate_hidden"].format(
            reacted=fp["reacted"], min_sample=fp["min_sample"])
    else:
        rate_text = t["rate_shown"].format(
            rate=fp["rate"], reacted=fp["reacted"])
    all_reactions = fp.get("reactions") or {
        name: sum(counts.get(name, 0)
                  for counts in fp["by_rule"].values())
        for name in ("ok", "fix", "stop", "none")}
    period_fp = payload.get("period_false_positive") or {
        "reactions": payload.get("reactions", {}),
        "reacted": sum(payload.get("reactions", {}).values()),
        "rate": None, "min_sample": fp["min_sample"]}
    period_reactions = period_fp.get("reactions", {})
    if period_fp.get("rate") is None:
        period_rate_text = t["rate_hidden"].format(
            reacted=period_fp.get("reacted", 0),
            min_sample=period_fp.get("min_sample",
                                      fp["min_sample"]))
    else:
        period_rate_text = t["rate_shown"].format(
            rate=period_fp["rate"],
            reacted=period_fp.get("reacted", 0))
    max_daily = max(
        (day["allow"] + day["boundary"] + day["deny"]
         + day.get("unknown", 0)
         for day in payload["daily"]), default=0)
    daily_rows = []
    for day in payload["daily"]:
        total = (day["allow"] + day["boundary"] + day["deny"]
                 + day.get("unknown", 0))
        width = round(100 * total / max_daily) if max_daily else 0
        daily_rows.append(
            f"<tr><td>{_esc(day['date'])}</td>"
            f"<td>{day['allow']}</td><td>{day['boundary']}</td>"
            f"<td>{day['deny']}</td>"
            f"<td>{day.get('unknown', 0)}</td>"
            f'<td><span class="bar" style="width:{width}%"></span>'
            f"</td></tr>")
    pending_rows = []
    for item in payload["pending_shown"]:
        if lang == "en":
            subject = _ascii_token(item["subject"] or "-")
            task_id = _ascii_token(item["task_id"])
            counts = " / ".join(
                f"{_esc(_ascii_token(key))} {value}"
                for key, value in sorted(item["counts"].items()))
        else:
            subject = item["subject"] or "-"
            task_id = item["task_id"]
            counts = " / ".join(
                f"{_esc(key)} {value}"
                for key, value in sorted(item["counts"].items()))
        age = item.get("age_days")
        age_text = str(age) if isinstance(age, int) \
            and not isinstance(age, bool) else t["age_unknown"]
        pending_rows.append(
            f"<tr><td>{_esc(item['verdict'])}</td>"
            f"<td>{_esc(item['rule_id'])}</td>"
            f"<td>{_esc(subject)}</td>"
            f"<td>{_esc(counts or '-')}</td>"
            f"<td>{item['repeats']}</td>"
            f"<td>{_esc(age_text)}</td>"
            f"<td><code>{_esc(task_id)}</code></td></tr>")
    if not pending_rows:
        pending_rows.append(
            f'<tr><td colspan="7">{_esc(t["no_pending"])}</td></tr>')
    pending_age = payload.get("pending_age")
    if isinstance(pending_age, dict) \
            and isinstance(pending_age.get(policy.BOUNDARY), dict) \
            and isinstance(pending_age.get(policy.DENY), dict):
        pending_oldest_text = t["pending_oldest"].format(
            pending=payload["pending"],
            note=orina_weekly._pending_age_note(pending_age, lang))
    else:
        pending_oldest_text = t["pending_age_unmeasured"]
    renotify = payload.get("pending_renotify")
    if isinstance(renotify, dict) and "state" in renotify:
        renotify_text = orina_notify.renotify_note(renotify, lang)
    elif payload["pending"]:
        renotify_text = t["pending_renotify_unmeasured"]
    else:
        renotify_text = ""
    renotify_html = (f"<p>{_esc(renotify_text)}</p>"
                     if renotify_text else "")
    hidden = payload["pending"] - len(payload["pending_shown"])
    hidden_text = (f"<p>{_esc(t['hidden'].format(hidden=hidden))}</p>"
                   if hidden > 0 else "")
    rule_rows = []
    for rule, counts in sorted(fp["by_rule"].items()):
        rule_rows.append(
            f"<tr><td>{_esc(rule)}</td>"
            f"<td>{counts.get('ok', 0)}</td>"
            f"<td>{counts.get('fix', 0)}</td>"
            f"<td>{counts.get('stop', 0)}</td>"
            f"<td>{counts.get('none', 0)}</td></tr>")
    if not rule_rows:
        rule_rows.append(
            f'<tr><td colspan="5">{_esc(t["no_boundary"])}</td></tr>')
    new_rules = (t["joiner"].join(
        _esc(rule) for rule in payload["new_rules"]) or t["none"])
    maintenance = "".join(
        f"<p>{_esc(line)}</p>"
        for line in _maintenance_lines(payload, lang))
    delta = payload["delta"]
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(t['title'])}</title>
<style>
body {{ font-family: sans-serif; margin: 2rem auto; max-width: 56rem;
  padding: 0 1rem; color: #1a1a1a; background: #fff; }}
table {{ border-collapse: collapse; margin: 0.5rem 0 1.5rem; }}
th, td {{ border: 1px solid #ccc; padding: 0.3rem 0.6rem;
  text-align: left; font-size: 0.9rem; }}
.cards {{ display: flex; gap: 1rem; flex-wrap: wrap; }}
.card {{ border: 1px solid #ccc; border-radius: 0.5rem;
  padding: 0.8rem 1rem; min-width: 8rem; }}
.card .num {{ font-size: 1.6rem; font-weight: bold; }}
.bar {{ display: inline-block; height: 0.7rem; background: #666;
  min-width: 0; vertical-align: middle; }}
td:last-child {{ min-width: 10rem; }}
.note {{ color: #444; font-size: 0.9rem; }}
</style>
</head>
<body>
<h1>{_esc(t['title'])}</h1>
<p class="note">{_esc(t['generated'])}: {_esc(payload['generated_at'])} /
{_esc(t['period'])}: {_esc(payload['period_start'])} - {_esc(payload['period_end'])}
({_esc(t['days'].format(days=payload['days']))}). {_esc(t['note'])}</p>
<div class="cards">
<div class="card"><div class="num">{payload['observations']}</div>
{_esc(t['observations'])} ({_esc(t['vs_prev'])} {_signed(delta['observations'])})</div>
<div class="card"><div class="num">{payload.get('allow', 0)}</div>
allow ({_esc(t['vs_prev'])} {_signed(delta.get(policy.ALLOW, 0))})</div>
<div class="card"><div class="num">{payload['boundary']}</div>
boundary ({_esc(t['vs_prev'])} {_signed(delta[policy.BOUNDARY])})</div>
<div class="card"><div class="num">{payload['deny']}</div>
deny ({_esc(t['vs_prev'])} {_signed(delta[policy.DENY])})</div>
<div class="card"><div class="num">{payload.get('unknown', 0)}</div>
unknown ({_esc(t['vs_prev'])} {_signed(delta.get('unknown', 0))})</div>
<div class="card"><div class="num">{payload['pending']}</div>
{_esc(t['pending_card'])}</div>
</div>
<h2>{_esc(t['fp_heading'])}</h2>
<p>{_esc(t['fp_rate'])}: {_esc(rate_text)}. {_esc(t['fp_detail'].format(boundary=fp['boundary'], reacted=fp['reacted'], false_positives=fp['false_positives']))}
<code>orina react &lt;task_id&gt; ok|fix|stop</code>{_esc(t['fp_record'])}</p>
<p>{_esc(t['fp_all_reactions'].format(ok=all_reactions.get('ok', 0), fix=all_reactions.get('fix', 0), stop=all_reactions.get('stop', 0), none=all_reactions.get('none', 0)))}</p>
<p>{_esc(t['fp_fix_kinds'].format(judgment=(fp.get('fix_kinds') or {}).get('judgment', 0), wording=(fp.get('fix_kinds') or {}).get('wording', 0), unspecified=(fp.get('fix_kinds') or {}).get('unspecified', 0)))}</p>
<p>{_esc(t['fp_period'].format(days=payload['days'], ok=period_reactions.get('ok', 0), fix=period_reactions.get('fix', 0), stop=period_reactions.get('stop', 0), rate=period_rate_text))}</p>
<table>
<tr><th>{_esc(t['rule'])}</th><th>ok</th><th>fix</th><th>stop</th><th>{_esc(t['no_reaction'])}</th></tr>
{''.join(rule_rows)}
</table>
<h2>{_esc(t['daily_heading'])}</h2>
<table>
<tr><th>{_esc(t['date'])}</th><th>allow</th><th>boundary</th><th>deny</th><th>unknown</th><th>{_esc(t['total'])}</th></tr>
{''.join(daily_rows)}
</table>
<p class="note">{_esc(t['new_rules'])}: {new_rules}.
{_esc(t['undated'].format(undated=payload['undated_rows'], future=payload['future_rows']))}</p>
<h2>{_esc(t['maintenance_heading'])}</h2>
{maintenance}
<p class="note">{_esc(t['maintenance_note'])}</p>
<h2>{_esc(t['drill_heading'])}</h2>
{_drill_html(payload, t, lang)}
<h2>{_esc(t['pending_heading'])}</h2>
<p>{_esc(pending_oldest_text)}</p>
{renotify_html}
<table>
<tr><th>{_esc(t['verdict'])}</th><th>{_esc(t['rule'])}</th><th>{_esc(t['subject'])}</th><th>{_esc(t['counts'])}</th>
<th>{_esc(t['repeats'])}</th><th>{_esc(t['age_days'])}</th><th>task_id</th></tr>
{''.join(pending_rows)}
</table>
{hidden_text}
<p class="note">{_esc(t['footer'])}</p>
</body>
</html>
"""


def dashboard_from_ledger(path: str = ledger.DEFAULT_LEDGER, *,
                          days: int = DEFAULT_DAYS, now=None,
                          restore_record_path: str = "",
                          revocation_inventory_path: str = "",
                          lang: str = "ja"):
    """検証済みの台帳行だけから (集計値, HTML) を作る。

    復元テスト記録・失効先インベントリのパスを渡したときは
    読み取り専用で読み、状態を併記する。読めないものはパスや
    中身を出さず確認不能として併記し、ファイルは書き換えない。
    """
    ok, rows, _reason = ledger.verified_rows(path)
    if not ok:
        raise DashboardError(
            "台帳チェーンが切れているためダッシュボードを作らない")
    restore_record = None
    if restore_record_path:
        try:
            restore_record = orina_restore_record.load(
                restore_record_path)
        except orina_restore_record.RecordError:
            restore_record = {}
    revocation_inventory = None
    if revocation_inventory_path:
        try:
            revocation_inventory = orina_revocation.load(
                revocation_inventory_path)
        except orina_revocation.InventoryError:
            revocation_inventory = {}
    payload = build_dashboard(
        rows, days=days, now=now, restore_record=restore_record,
        revocation_inventory=revocation_inventory, lang=lang)
    return payload, render_html(payload)


def write_html(path: str, text: str) -> None:
    """0600 で書き出す。既存ファイルは上書きしない。

    本体を fsync し、親ディレクトリも固定してから完了とする。
    固定に失敗したら成功にしない (書き出し先は例外文に出さない)。
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    parent = os.path.dirname(os.path.abspath(path))
    try:
        ledger.fsync_directory(parent)
    except OSError:
        raise OSError("ダッシュボード書き出し先を固定できない") from None
