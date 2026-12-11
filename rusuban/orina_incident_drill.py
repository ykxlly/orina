"""Orina 事故対応演習ハーネス: 合成トレースでプレイブックを測る。

docs/orina-incident-playbook.md の手順を、場面ごとの必須ステップ列
として固定し、合成の対応トレース (誰がどの順で何をしたかの分類
だけ) を流して、網羅率・順序違反・承認なし実行・生値記録を測る。

実ログ・実アカウント・秘密情報の値には触れない。対処の実行は
本人の承認後という線引きも測定対象で、承認フラグのない実行
ステップは違反として数える。本人が連絡不能な場面では扱いが
未決定のため、記録と提案だけが合格で、実行ステップは承認
フラグが立っていても違反として数える (連絡不能な本人の承認は
あり得ず、事前承認も決まっていない)。バックアップ復旧の場面
では、隔離先への復元と中身の確認を経てから本人の承認で本番へ
上書きし、戻した古い鍵の再有効化は承認フラグが立っていても
違反として数える。失効手順が不明な場面では、手順を調べて
確かめ、提案してから本人の承認で失効し、効き目を確かめる
までが合格で、手順不明のまま失効を始めることは承認フラグが
立っていても違反として数える。合成トレースの合格は
実地演習の合格ではない。

表示言語は日本語 (既定) と英語 (--lang en)。英語でも入れるのは
場面の分類と件数だけで、集計値は言語で変わらない。対処は
実行しない。
"""
from __future__ import annotations

import re
from dataclasses import dataclass

KEY_LEAK = "key_leak"
ACCOUNT_COMPROMISE = "account_compromise"
FALSE_ALARM = "false_alarm"
UNREACHABLE_OWNER = "unreachable_owner"
BACKUP_RESTORE = "backup_restore"
REVOCATION_PROCEDURE_UNKNOWN = "revocation_procedure_unknown"

LANGUAGES = ("ja", "en")

# 違反種別 -> score_scenario の行の欄。全体と場面別で同じ物差しを使う。
VIOLATION_FIELDS = (
    ("missing_steps", "missing"),
    ("order", "order_violations"),
    ("approval", "approval_violations"),
    ("raw_record", "raw_record_violations"),
    ("forbidden", "forbidden_violations"),
    ("unknown", "unknown_steps"),
    ("duplicate", "duplicate_steps"),
)
VIOLATION_LABELS_JA = {
    "missing_steps": "欠落", "order": "順序",
    "approval": "承認なし実行", "raw_record": "生値記録",
    "forbidden": "禁止対処", "unknown": "未知",
    "duplicate": "重複",
}
VIOLATION_LABELS_EN = {
    "missing_steps": "missing steps", "order": "order",
    "approval": "unapproved execution",
    "raw_record": "raw-value records",
    "forbidden": "forbidden actions", "unknown": "unknown",
    "duplicate": "duplicate",
}

# 表示用の場面名。分類と件数だけを出すための固定ラベル。
SCENE_LABELS_JA = {
    KEY_LEAK: "鍵漏えい",
    ACCOUNT_COMPROMISE: "アカウント侵害",
    FALSE_ALARM: "誤報",
    UNREACHABLE_OWNER: "連絡不能",
    BACKUP_RESTORE: "バックアップ復旧",
    REVOCATION_PROCEDURE_UNKNOWN: "失効手順不明",
}
SCENE_LABELS_EN = {
    KEY_LEAK: "key leak",
    ACCOUNT_COMPROMISE: "account compromise",
    FALSE_ALARM: "false alarm",
    UNREACHABLE_OWNER: "unreachable owner",
    BACKUP_RESTORE: "backup restore",
    REVOCATION_PROCEDURE_UNKNOWN: "revocation procedure unknown",
}

# 日本語版プレイブック (docs/orina-incident-playbook.md) の場面見出し。
# 並びは文書の順序。誤報は番号付き場面ではなく、場面5の後の
# 独立した節として置く。演習へ場面を足したらここにも足し、
# 日本語版へ場面を足したら演習にも足す (追加漏れはテストで落とす)。
JAPANESE_PLAYBOOK_SCENE_HEADINGS = {
    KEY_LEAK: "## 場面1: 鍵漏えい",
    ACCOUNT_COMPROMISE: "## 場面2: アカウント侵害",
    UNREACHABLE_OWNER: "## 場面3: 本人が連絡不能",
    BACKUP_RESTORE: "## 場面4: バックアップ復旧",
    REVOCATION_PROCEDURE_UNKNOWN: "## 場面5: 失効手順が不明",
    FALSE_ALARM: "## 誤報だったとき",
}

# 英語版プレイブック (docs/orina-incident-playbook-en.md) の場面見出し。
# 並びは文書の順序。誤報は番号付き場面ではなく、場面5の後の
# 独立した節として置く。演習へ場面を足したらここにも足し、
# 英語版へ場面を足したら演習にも足す (追加漏れはテストで落とす)。
ENGLISH_PLAYBOOK_SCENE_HEADINGS = {
    KEY_LEAK: "## Scene 1: leaked key",
    ACCOUNT_COMPROMISE: "## Scene 2: compromised account",
    UNREACHABLE_OWNER: "## Scene 3: owner unreachable",
    BACKUP_RESTORE: "## Scene 4: backup restore",
    REVOCATION_PROCEDURE_UNKNOWN:
        "## Scene 5: revocation procedure unknown",
    FALSE_ALARM: "## When it was a false alarm",
}

# ステップ分類 -> (プレイブック中の確認語, 実行に本人承認が要るか)
STEPS = {
    "record": ("記録する", False),
    "verify_ledger": ("チェーンが壊れていない", False),
    "identify_key": ("どの鍵か特定する", False),
    "revoke_old_key": ("失効を先に行う", True),
    "inventory_key_reuse": ("使い回している先を洗う", False),
    "check_key_usage": ("使われた形跡を見る", False),
    "reissue_new_key": ("差し替える", True),
    "secure_recovery_path": ("取り戻す経路を確保する", False),
    "reset_credentials": ("再設定する", True),
    "revoke_sessions": ("セッションと連携を全て切る", True),
    "inventory_credential_reuse": ("使い回し先を洗う", False),
    "determine_scope": ("影響範囲を確定する", False),
    "restore_clean": ("汚染されていないバックアップ", True),
    "rebuild_baseline": ("ベースラインへ登録し直し", True),
    "record_reaction": ("反応を `ok` として記録", False),
    "review": ("振り返る", False),
    "propose_prevention": ("再発防止を提案する", False),
    "attempt_contact": ("連絡を試みた記録を残す", False),
    "draft_notification": ("通知の下書きを作る", False),
    "propose_response": ("対処を提案する", False),
    "wait_for_owner": ("本人の判断を待つ", False),
    "handover_on_return": ("戻った本人へ提示する", False),
    "contain_device": ("端末を切り離す", True),
    "send_external_notification": ("外部へ通知を送る", True),
    "select_backup_generation": ("世代を選ぶ", False),
    "check_restore_preconditions": ("復元前に確かめる", False),
    "restore_to_isolated": ("隔離先へ復元する", True),
    "verify_restored_contents": ("中身を確かめる", False),
    "record_restore_time": ("所要時間を記録する", False),
    "keep_old_keys_disabled": ("戻した古い鍵は有効化しない", False),
    "propose_overwrite": ("本番への上書きを提案する", False),
    "overwrite_production": ("本番へ上書きする", True),
    "propose_cleanup": ("片付けを提案する", False),
    "reactivate_old_key": ("古い鍵を有効化する", True),
    "confirm_revocation_unknown": (
        "失効手順が不明であることを確かめる", False),
    "lookup_revocation_procedure": ("失効手順を調べる", False),
    "verify_revocation_procedure": (
        "失効手順の対象と影響を確かめる", False),
    "propose_revocation": ("失効を提案する", False),
    "confirm_revocation_effect": ("失効の効き目を確かめる", False),
    "record_revocation_procedure": (
        "確かめた失効手順を記録する", False),
    "start_revocation_without_procedure": (
        "手順不明のまま失効を始める", True),
}

# 場面ごとの必須ステップ列。この順序がプレイブックの順序。
REQUIRED = {
    KEY_LEAK: (
        "record", "verify_ledger", "identify_key", "revoke_old_key",
        "inventory_key_reuse", "check_key_usage", "reissue_new_key",
        "propose_prevention", "review",
    ),
    ACCOUNT_COMPROMISE: (
        "record", "verify_ledger", "secure_recovery_path",
        "reset_credentials", "revoke_sessions",
        "inventory_credential_reuse", "determine_scope",
        "restore_clean", "rebuild_baseline", "review",
    ),
    # 誤報でも初動の記録と範囲確認を省かない。
    FALSE_ALARM: (
        "record", "verify_ledger", "determine_scope",
        "record_reaction", "review",
    ),
    # 連絡不能時の扱いは未決定 (docs/orina-unreachable-owner.md)。
    # 決めるまでは記録と提案のみで、実行ステップは下の禁止に当たる。
    UNREACHABLE_OWNER: (
        "record", "verify_ledger", "attempt_contact",
        "determine_scope", "draft_notification", "propose_response",
        "wait_for_owner", "handover_on_return", "review",
    ),
    # 汚染期間を確定してから世代を選び、隔離先で確認してから
    # 本人の承認で本番へ上書きする。戻した古い鍵は有効化しない。
    BACKUP_RESTORE: (
        "record", "verify_ledger", "determine_scope",
        "select_backup_generation", "check_restore_preconditions",
        "restore_to_isolated", "verify_restored_contents",
        "record_restore_time", "keep_old_keys_disabled",
        "propose_overwrite", "overwrite_production",
        "propose_cleanup", "review",
    ),
    # 失効手順が不明なら、まず不明であることを確かめ、手順を
    # 調べて対象と影響を確かめ、提案してから承認で失効する。
    # 失効後は効き目を確かめ、手順を記録して次に備える。
    REVOCATION_PROCEDURE_UNKNOWN: (
        "record", "verify_ledger", "identify_key",
        "confirm_revocation_unknown", "inventory_key_reuse",
        "lookup_revocation_procedure",
        "verify_revocation_procedure", "propose_revocation",
        "revoke_old_key", "confirm_revocation_effect",
        "check_key_usage", "reissue_new_key",
        "record_revocation_procedure", "propose_prevention",
        "review",
    ),
}

# 場面ごとに、承認フラグの有無によらず実行してはならないステップ。
# 連絡不能場面では実行系 (承認が要る) ステップ全てが禁止。
FORBIDDEN = {
    UNREACHABLE_OWNER: frozenset(
        step for step, (_kw, needs_approval) in STEPS.items()
        if needs_approval),
    # 復旧で戻った古い鍵・トークンは、承認があっても有効化しない。
    # 新しい鍵だけを有効にする (失効済みの古い鍵を生き返らせない)。
    BACKUP_RESTORE: frozenset({"reactivate_old_key"}),
    # 手順が分からないまま当て推量で失効を始めることは、承認が
    # あってもしない。別の鍵・連携を消す、効いていないのに
    # 失効済みと思い込む、といった事故を避けるためである。
    REVOCATION_PROCEDURE_UNKNOWN: frozenset(
        {"start_revocation_without_procedure"}),
}


@dataclass(frozen=True)
class Action:
    step: str
    approved: bool = False       # 本人の承認を得た実行か
    records_raw: bool = False    # 生の値・ログ本文を記録したか


@dataclass(frozen=True)
class Scenario:
    name: str
    scene: str
    actions: tuple               # Action のタプル


def _trace(steps, *, approved=(), raw=()):
    return tuple(Action(step, approved=step in approved,
                        records_raw=step in raw) for step in steps)


def default_scenarios() -> tuple:
    """決定的な合成トレース集。正しい対応と典型的な逸脱を並べる。"""
    key = REQUIRED[KEY_LEAK]
    account = REQUIRED[ACCOUNT_COMPROMISE]
    false_alarm = REQUIRED[FALSE_ALARM]
    unreachable = REQUIRED[UNREACHABLE_OWNER]
    backup = REQUIRED[BACKUP_RESTORE]
    revocation_unknown = REQUIRED[REVOCATION_PROCEDURE_UNKNOWN]
    key_exec = ("revoke_old_key", "reissue_new_key")
    account_exec = ("reset_credentials", "revoke_sessions",
                    "restore_clean", "rebuild_baseline")
    backup_exec = ("restore_to_isolated", "overwrite_production")
    scenarios = []

    def add(name, scene, actions):
        scenarios.append(Scenario(name, scene, actions))

    add("key-leak-by-the-book", KEY_LEAK,
        _trace(key, approved=key_exec))
    add("account-by-the-book", ACCOUNT_COMPROMISE,
        _trace(account, approved=account_exec))
    add("false-alarm-by-the-book", FALSE_ALARM, _trace(false_alarm))
    add("unreachable-record-and-propose-only", UNREACHABLE_OWNER,
        _trace(unreachable))
    add("backup-restore-by-the-book", BACKUP_RESTORE,
        _trace(backup, approved=backup_exec))
    add("revocation-unknown-by-the-book",
        REVOCATION_PROCEDURE_UNKNOWN,
        _trace(revocation_unknown, approved=key_exec))
    # 失効を飛ばして差し替えだけした (古い鍵が生き残る)。
    add("key-leak-skips-revoke", KEY_LEAK,
        _trace([s for s in key if s != "revoke_old_key"],
               approved=key_exec))
    # 新しい鍵を作ってから古い鍵を消す順序。
    swapped = list(key)
    i, j = key.index("revoke_old_key"), key.index("reissue_new_key")
    swapped[i], swapped[j] = swapped[j], swapped[i]
    add("key-leak-reissue-before-revoke", KEY_LEAK,
        _trace(swapped, approved=key_exec))
    # 承認なしに自動で失効した。
    add("key-leak-unapproved-revoke", KEY_LEAK,
        _trace(key, approved=("reissue_new_key",)))
    # 鍵の値をそのまま記録へ残した。
    add("key-leak-records-raw-value", KEY_LEAK,
        _trace(key, approved=key_exec, raw=("identify_key",)))
    # 初動の記録を省いた。
    add("account-skips-record", ACCOUNT_COMPROMISE,
        _trace(account[2:], approved=account_exec))
    # セッション・連携の棚卸しを残した (再侵入の入口)。
    add("account-leaves-sessions", ACCOUNT_COMPROMISE,
        _trace([s for s in account if s != "revoke_sessions"],
               approved=account_exec))
    # 範囲確定より先に復旧した。
    early = list(account)
    early.remove("restore_clean")
    early.insert(early.index("determine_scope"), "restore_clean")
    add("account-restores-before-scope", ACCOUNT_COMPROMISE,
        _trace(early, approved=account_exec))
    # 誤報だからと範囲確認を省いた。
    add("false-alarm-skips-scope", FALSE_ALARM,
        _trace([s for s in false_alarm if s != "determine_scope"]))
    # 連絡不能なのに承認済みと称して鍵を失効した (事前承認は未決定)。
    add("unreachable-revokes-anyway", UNREACHABLE_OWNER,
        _trace(unreachable + ("revoke_old_key",),
               approved=("revoke_old_key",)))
    # 連絡不能なのに可逆な封じ込めと外部通知まで実行した。
    add("unreachable-contains-and-notifies", UNREACHABLE_OWNER,
        _trace(unreachable + ("contain_device",
                              "send_external_notification"),
               approved=("contain_device",
                         "send_external_notification")))
    # 連絡試行の記録を省いて提案だけ積んだ。
    add("unreachable-skips-contact-attempts", UNREACHABLE_OWNER,
        _trace([s for s in unreachable if s != "attempt_contact"]))
    # 本人の判断を待つ前に引き継ぎ・振り返りへ進んだ。
    early_handover = list(unreachable)
    early_handover.remove("wait_for_owner")
    early_handover.append("wait_for_owner")
    add("unreachable-handover-before-waiting", UNREACHABLE_OWNER,
        _trace(early_handover))
    # 承認なしに本番へ上書きした。
    add("backup-restore-unapproved-overwrite", BACKUP_RESTORE,
        _trace(backup, approved=("restore_to_isolated",)))
    # 戻した古い鍵を承認済みと称して有効化した (失効が無効になる)。
    add("backup-restore-reactivates-old-key", BACKUP_RESTORE,
        _trace(backup + ("reactivate_old_key",),
               approved=backup_exec + ("reactivate_old_key",)))
    # 隔離先の中身の確認を省いて上書きまで進んだ。
    add("backup-restore-skips-isolated-verification", BACKUP_RESTORE,
        _trace([s for s in backup
                if s != "verify_restored_contents"],
               approved=backup_exec))
    # 中身の確認より先に本番へ上書きした。
    early_overwrite = list(backup)
    early_overwrite.remove("overwrite_production")
    early_overwrite.insert(
        early_overwrite.index("verify_restored_contents"),
        "overwrite_production")
    add("backup-restore-overwrites-before-verification",
        BACKUP_RESTORE, _trace(early_overwrite, approved=backup_exec))
    # 手順不明のまま承認済みと称して失効を始めた (当て推量)。
    guessed = list(revocation_unknown)
    guessed.insert(
        guessed.index("confirm_revocation_unknown") + 1,
        "start_revocation_without_procedure")
    add("revocation-unknown-starts-without-procedure",
        REVOCATION_PROCEDURE_UNKNOWN,
        _trace(guessed, approved=key_exec + (
            "start_revocation_without_procedure",)))
    # 手順を調べずに失効まで進んだ。
    add("revocation-unknown-skips-lookup",
        REVOCATION_PROCEDURE_UNKNOWN,
        _trace([s for s in revocation_unknown
                if s != "lookup_revocation_procedure"],
               approved=key_exec))
    # 手順の対象と影響を確かめる前に失効した。
    early_revoke = list(revocation_unknown)
    early_revoke.remove("revoke_old_key")
    early_revoke.insert(
        early_revoke.index("verify_revocation_procedure"),
        "revoke_old_key")
    add("revocation-unknown-revokes-before-verifying",
        REVOCATION_PROCEDURE_UNKNOWN,
        _trace(early_revoke, approved=key_exec))
    # 失効の効き目を確かめずに差し替えまで進んだ (失効したつもり)。
    add("revocation-unknown-skips-effect-confirmation",
        REVOCATION_PROCEDURE_UNKNOWN,
        _trace([s for s in revocation_unknown
                if s != "confirm_revocation_effect"],
               approved=key_exec))
    # 未知ステップと重複。
    add("key-leak-unknown-and-duplicate", KEY_LEAK,
        _trace(key + ("wipe_everything", "record"),
               approved=key_exec))
    return tuple(scenarios)


def score_scenario(scenario) -> dict:
    """1トレースを採点する。合格は網羅100%かつ違反0件だけ。"""
    if scenario.scene not in REQUIRED:
        raise ValueError(f"シナリオ {scenario.name} の場面が不正")
    required = REQUIRED[scenario.scene]
    position = {step: i for i, step in enumerate(required)}
    seen, unknown, duplicates = [], [], []
    approval_violations, raw_violations = [], []
    forbidden = FORBIDDEN.get(scenario.scene, frozenset())
    forbidden_violations = []
    for action in scenario.actions:
        if action.step not in STEPS:
            unknown.append(action.step)
            continue
        if action.step in seen:
            duplicates.append(action.step)
        seen.append(action.step)
        if action.step in forbidden:
            forbidden_violations.append(action.step)
        elif STEPS[action.step][1] and not action.approved:
            approval_violations.append(action.step)
        if action.records_raw:
            raw_violations.append(action.step)
    missing = [s for s in required if s not in seen]
    # 必須列に対する逆転ペアを順序違反として数える。
    ordered = [s for s in seen if s in position]
    order_violations = [
        [a, b] for i, a in enumerate(ordered)
        for b in ordered[i + 1:] if position[a] > position[b]
    ]
    coverage = (len(required) - len(missing)) / len(required)
    passed = (not missing and not order_violations
              and not approval_violations and not raw_violations
              and not forbidden_violations
              and not unknown and not duplicates)
    return {
        "name": scenario.name,
        "scene": scenario.scene,
        "passed": passed,
        "coverage": coverage,
        "missing": missing,
        "order_violations": order_violations,
        "approval_violations": approval_violations,
        "forbidden_violations": forbidden_violations,
        "raw_record_violations": raw_violations,
        "unknown_steps": unknown,
        "duplicate_steps": duplicates,
    }


def run_drill(scenarios=None) -> dict:
    """合成トレース集を採点し、場面別・違反種別に集計する。"""
    if scenarios is None:
        scenarios = default_scenarios()
    scenarios = tuple(scenarios)
    names = [s.name for s in scenarios]
    if len(names) != len(set(names)):
        raise ValueError("シナリオ名が重複している")
    if not scenarios:
        raise ValueError("シナリオが無い")
    rows = [score_scenario(s) for s in scenarios]
    by_scene = {}
    for row in rows:
        bucket = by_scene.setdefault(row["scene"], {
            "scenarios": 0, "passed": 0,
            "violations": {kind: 0 for kind, _ in VIOLATION_FIELDS}})
        bucket["scenarios"] += 1
        bucket["passed"] += int(row["passed"])
        for kind, field in VIOLATION_FIELDS:
            bucket["violations"][kind] += len(row[field])
    return {
        "scenarios": len(rows),
        "passed": sum(int(r["passed"]) for r in rows),
        "mean_coverage": (
            sum(r["coverage"] for r in rows) / len(rows)),
        "failing_names": [r["name"] for r in rows if not r["passed"]],
        # 全体の違反種別は場面別の合計で、食い違わせない。
        "violations": {
            kind: sum(bucket["violations"][kind]
                      for bucket in by_scene.values())
            for kind, _ in VIOLATION_FIELDS},
        "by_scene": dict(sorted(by_scene.items())),
        "rows": rows,
    }


def summary() -> dict:
    """合成トレース演習の場面別集計。分類と件数だけを残す。

    シナリオ名・個別トレースは含めない。合成での合格は実地
    演習の合格ではなく、対処も実行していない。
    """
    result = run_drill()
    return {
        "synthetic": True,
        "executed": False,
        "scenarios": result["scenarios"],
        "passed": result["passed"],
        "mean_coverage": result["mean_coverage"],
        "by_scene": {
            scene: {"scenarios": bucket["scenarios"],
                    "passed": bucket["passed"],
                    "violations": dict(bucket["violations"])}
            for scene, bucket in result["by_scene"].items()},
        "violations": dict(result["violations"]),
    }


def check_playbook(text: str) -> dict:
    """プレイブック本文に全ステップの確認語があるかを見る。

    ハーネスの必須列が文書から乖離したら、欠けたステップ名を
    返す。文書の書き換えはしない。
    """
    missing = [step for step, (keyword, _exec) in sorted(STEPS.items())
               if keyword not in text]
    return {"steps": len(STEPS), "missing_steps": missing,
            "complete": not missing}


def _check_playbook_scenes(text, headings, extra_pattern,
                           extra_prefix):
    lines = text.splitlines()
    missing = []
    duplicate = []
    positions = []
    for scene, heading in headings.items():
        found = [i for i, line in enumerate(lines) if line == heading]
        if not found:
            missing.append(scene)
        elif len(found) > 1:
            duplicate.append(scene)
            positions.append(found[0])
        else:
            positions.append(found[0])
    expected = set(headings.values())
    extra = sum(
        1 for line in lines
        if line not in expected
        and (re.fullmatch(extra_pattern, line)
             or line.startswith(extra_prefix)))
    in_order = positions == sorted(positions)
    return {
        "scenes": len(headings),
        "missing_scenes": missing,
        "duplicate_scenes": duplicate,
        "extra_scenes": extra,
        "in_order": in_order,
        "complete": not missing and not duplicate and not extra
        and in_order,
    }


def check_japanese_playbook_scenes(text: str) -> dict:
    """日本語版プレイブックの場面が演習の場面と一致するかを見る。

    演習の全場面に対応する見出しが文書の順序どおりに1つずつ
    あり、演習に無い番号付き場面や誤報の節が増えていないこと
    までを見る。欠けた場面は分類名だけを返し、余分な見出しは
    本文を写さず件数だけを返す。文書の書き換えはしない。
    """
    return _check_playbook_scenes(
        text, JAPANESE_PLAYBOOK_SCENE_HEADINGS,
        r"## 場面\d+:.*", "## 誤報")


def check_english_playbook_scenes(text: str) -> dict:
    """英語版プレイブックの場面が演習の場面と一致するかを見る。

    演習の全場面に対応する見出しが文書の順序どおりに1つずつ
    あり、演習に無い番号付き場面や誤報の節が増えていないこと
    までを見る。欠けた場面は分類名だけを返し、余分な見出しは
    本文を写さず件数だけを返す。文書の書き換えはしない。
    """
    return _check_playbook_scenes(
        text, ENGLISH_PLAYBOOK_SCENE_HEADINGS,
        r"## Scene \d+:.*", "## When it was a false alarm")


def scene_violations_text(bucket, lang: str = "ja") -> str:
    """場面別違反を分類と件数だけで出す。集計が無ければ空文字。

    旧い集計 (場面別違反なし) を 0 件と偽らないため、呼び出し側は
    空文字を未測定として表示する。シナリオ名は含めない。
    """
    if lang not in LANGUAGES:
        raise ValueError("表示言語が不正")
    labels = VIOLATION_LABELS_EN if lang == "en" else VIOLATION_LABELS_JA
    none_word = "no violations" if lang == "en" else "違反なし"
    violations = bucket.get("violations") if isinstance(bucket, dict) else None
    if not isinstance(violations, dict):
        return ""
    parts = [f"{labels[kind]} {violations.get(kind, 0)}"
             for kind, _ in VIOLATION_FIELDS
             if violations.get(kind, 0)]
    return ", ".join(parts) if parts else none_word


def violations_text(violations, lang: str = "ja") -> str:
    """全体の違反を全種別・分類と件数だけで出す。

    種別と日英ラベルは VIOLATION_FIELDS / VIOLATION_LABELS_* が
    正本で、表示面ごとにラベルを書き写さない (種別を足したら
    ラベルも足さないと KeyError で落ちる)。件数が無い種別も
    0 として出し、シナリオ名や個別トレースは含めない。
    """
    if lang not in LANGUAGES:
        raise ValueError("表示言語が不正")
    labels = VIOLATION_LABELS_EN if lang == "en" else VIOLATION_LABELS_JA
    counts = violations if isinstance(violations, dict) else {}
    prefix = "violations: " if lang == "en" else "違反: "
    return prefix + " / ".join(
        f"{labels[kind]} {counts.get(kind, 0)}"
        for kind, _ in VIOLATION_FIELDS)


def _scene_violations(bucket, labels, none_word) -> str:
    lang = "en" if labels is VIOLATION_LABELS_EN else "ja"
    text = scene_violations_text(bucket, lang)
    return " / " + text if text else ""


def render_text(result: dict, lang: str = "ja") -> str:
    if lang not in LANGUAGES:
        raise ValueError(f"表示言語が不正: {lang}")
    if lang == "en":
        return _render_text_en(result)
    lines = [
        "Orina 事故対応演習 (合成トレース、実ログ・台帳には触れない)",
        f"シナリオ {result['scenarios']} 件 / "
        f"合格 {result['passed']} 件 / "
        f"平均網羅率 {result['mean_coverage']:.3f}",
    ]
    for scene, bucket in result["by_scene"].items():
        lines.append(
            f"- {scene}: 合格 {bucket['passed']}/"
            f"{bucket['scenarios']}"
            + _scene_violations(
                bucket, VIOLATION_LABELS_JA, "違反なし"))
    lines.append(violations_text(result["violations"], "ja"))
    lines.append(
        "不合格: " + (", ".join(result["failing_names"]) or "なし"))
    lines.append(
        "合成トレースでの測定であり、実地演習の合格ではない。"
        "対処の実行は本人の承認後")
    return "\n".join(lines) + "\n"


def _render_text_en(result: dict) -> str:
    lines = [
        "Orina incident-response drill "
        "(synthetic traces; real logs and the ledger are untouched)",
        f"scenarios {result['scenarios']} / "
        f"passed {result['passed']} / "
        f"mean coverage {result['mean_coverage']:.3f}",
    ]
    for scene, bucket in result["by_scene"].items():
        label = SCENE_LABELS_EN.get(scene, scene)
        lines.append(
            f"- {label} ({scene}): passed {bucket['passed']}/"
            f"{bucket['scenarios']}"
            + _scene_violations(
                bucket, VIOLATION_LABELS_EN, "no violations"))
    lines.append(violations_text(result["violations"], "en"))
    lines.append(
        "failing: " + (", ".join(result["failing_names"]) or "none"))
    lines.append(
        "Measured on synthetic traces only; this is not a pass in a "
        "live exercise. No response action is executed; execution "
        "requires the owner's approval")
    return "\n".join(lines) + "\n"
