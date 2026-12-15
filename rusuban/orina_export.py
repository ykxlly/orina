"""集計特徴量の CSV 書き出し (Colab 実データ測定用)。

データ境界は docs/security-agent-design.md のとおり: 生の SSH
ログ・接続元 IP・ユーザー名・ホスト名は出さない。出してよいのは
接続元ハッシュ (先頭16桁)・集計件数・時刻帯・判定・本人の反応
ラベルだけ。列は notebooks/guardian_anomaly_lab.ipynb の特徴量
(known / successes / failures / invalid_users / users / attempts /
failure_ratio / success_hour) と label_anomaly に合わせる。

ラベルは guardian の誤報率と同じ物差し: boundary への反応
ok (問題なし) = 0、fix / stop (本物) = 1。反応が無い観測と
allow は未ラベル (空欄) で、正常として数えない。反応が10件
未満の間は率を出さない運用は測定側 (ノートブック) の約束。

台帳チェーンが壊れている場合と、集計行の形が崩れている場合は
部分的な CSV を作らず止める (fail-closed)。deny と判定不明の
観測が混ざった場合も全体を止め、分類と件数だけを出す
(生の判定文字列は出さない)。書き出し先への
配置 (Drive 等) と外部送信はここではしない。本人の承認後。
"""
from __future__ import annotations

import csv
import io
import os
import re
from datetime import date

from . import feedback, guardian, ledger, policy

COLUMNS = (
    "source_hash", "observed_date", "known", "successes",
    "failures", "invalid_users", "users", "hosts", "attempts",
    "failure_ratio", "success_hour", "success_hours_count",
    "decision", "rule_id", "reaction", "label_anomaly",
)

_HASH16 = re.compile(r"^[0-9a-f]{16}$")
_RULE_ID = re.compile(r"^R-[A-Z0-9-]{1,60}$")
_COUNT_KEYS = ("attempts", "successes", "failures",
               "invalid_users", "users", "hosts")


class ExportError(ValueError):
    """書き出せない。生の値は文面へ出さない。"""


def _count(detail: dict, key: str) -> int:
    value = detail.get(key)
    if not isinstance(value, int) or isinstance(value, bool) \
            or value < 0:
        raise ExportError("集計行の件数が不正なため書き出さない")
    return value


def _success_hours(detail: dict) -> list:
    # 旧い集計行には無い。その場合は空 (時刻帯不明) として出し、
    # 0時などと偽らない。値は24ビットのマスク。
    mask = detail.get("success_hour_mask", 0)
    if not isinstance(mask, int) or isinstance(mask, bool) \
            or not 0 <= mask < (1 << 24):
        raise ExportError("集計行の成功時刻帯が不正なため書き出さない")
    return [h for h in range(24) if mask & (1 << h)]


def feature_rows(rows) -> list:
    """検証済み台帳行から集計特徴量の行を作る。"""
    reactions = {}
    observations = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        task_id = row.get("task_id")
        if row.get("action") == guardian.ACTION and task_id:
            observations.append(row)
        elif row.get("action") == feedback.FEEDBACK_ACTION \
                and task_id \
                and row.get("result") in feedback.REACTIONS:
            reactions[task_id] = row["result"]
    # deny / 判定不明は特徴量の物差し (allow / boundary) の外。
    # 一部だけ落とすと集計が偏るため全体を止め、分類と件数だけ出す
    deny = sum(1 for row in observations
               if row.get("decision") == policy.DENY)
    unknown = sum(1 for row in observations
                  if row.get("decision") not in (
                      policy.ALLOW, policy.BOUNDARY, policy.DENY))
    if deny or unknown:
        raise ExportError(
            f"判定が deny {deny} 件・判定不明 {unknown} 件の観測が"
            "あるため書き出さない (部分CSVは作らない)")
    out = []
    for row in observations:
        detail = row.get("detail")
        target = row.get("target")
        decision = row.get("decision")
        rule_id = row.get("rule_id")
        if not isinstance(detail, dict) \
                or not isinstance(target, str) \
                or not _HASH16.match(target) \
                or decision not in (policy.ALLOW, policy.BOUNDARY) \
                or not isinstance(rule_id, str) \
                or not _RULE_ID.match(rule_id):
            raise ExportError("集計行の形が崩れているため書き出さない")
        counts = {key: _count(detail, key) for key in _COUNT_KEYS}
        if counts["attempts"] != (counts["successes"]
                                  + counts["failures"]
                                  + counts["invalid_users"]):
            raise ExportError("集計行の件数が合わないため書き出さない")
        known = detail.get("known")
        if not isinstance(known, bool):
            raise ExportError("集計行の既知判定が不正なため書き出さない")
        ts = row.get("ts")
        observed = ts[:10] if isinstance(ts, str) else ""
        try:
            date.fromisoformat(observed)
        except ValueError:
            raise ExportError(
                "集計行の日付が読めないため書き出さない") from None
        hours = _success_hours(detail)
        reaction = reactions.get(row["task_id"], "")
        if decision == policy.BOUNDARY and reaction == "ok":
            label = 0
        elif decision == policy.BOUNDARY \
                and reaction in ("fix", "stop"):
            label = 1
        else:
            label = ""
        failed = counts["failures"] + counts["invalid_users"]
        out.append({
            "source_hash": target,
            "observed_date": observed,
            "known": int(known),
            "successes": counts["successes"],
            "failures": counts["failures"],
            "invalid_users": counts["invalid_users"],
            "users": counts["users"],
            "hosts": counts["hosts"],
            "attempts": counts["attempts"],
            "failure_ratio": (
                f"{failed / counts['attempts']:.6f}"
                if counts["attempts"] else ""),
            # 複数の時刻帯で成功した場合は最も早い帯を代表とし、
            # 帯の数を併記して単一時刻と誤読させない
            "success_hour": hours[0] if hours else "",
            "success_hours_count": len(hours),
            "decision": decision,
            "rule_id": rule_id,
            "reaction": reaction if reaction != "none" else "",
            "label_anomaly": label,
        })
    return out


def render_csv(rows) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS,
                            lineterminator="\n")
    writer.writeheader()
    writer.writerows(feature_rows(rows))
    return buffer.getvalue()


def export_from_ledger(path: str) -> tuple:
    """(CSV文字列, 行数) を返す。チェーン破損時は止める。"""
    ok, rows, _reason = ledger.verified_rows(path)
    if not ok:
        raise ExportError(
            "台帳チェーンが壊れているため書き出さない")
    features = feature_rows(rows)
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS,
                            lineterminator="\n")
    writer.writeheader()
    writer.writerows(features)
    return buffer.getvalue(), len(features)


def write_csv(path: str, text: str) -> None:
    """0600 で書く。既存ファイルは上書きしない。

    本体を fsync し、親ディレクトリも固定してから完了とする。
    固定に失敗したら成功にしない (書き出し先は例外文に出さない)。
    """
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    try:
        ledger.fsync_directory(parent)
    except OSError:
        raise OSError("CSV書き出し先を固定できない") from None
