"""Orina 検知演習ハーネス: 合成攻撃シナリオで判定ルールを測る。

実ログ・実IP・実ユーザー名は使わない。合成イベントを
guardian.aggregate / guardian.judge へそのまま流し、攻撃シナリオが
boundary になる割合 (検知率) と、通常シナリオが boundary になる
割合 (誤報率) を出す。台帳・ファイル・ネットワークには触れない。

狙いは「検知率が高い」と言うことではなく、見逃しと誤報の形を
名前つきで固定すること。既知の鍵・既知の接続元を悪用する攻撃は
登録済み認証プロファイルとの不一致 (guardian.profile_deviation)
で拾うが、同じ形の通常利用 (既知鍵の新IP) も境界扱いになる
代償が誤報として正直に出る。既知接続元のパスワード通常利用
(既知接続元侵害と同形) と、成功に解消されない入力ミスの
打ち切り (低速試行と同形) も通常側に入れ、その誤報コストを
測る。しきい値 (失敗急増の件数と、解消されない失敗の件数) を
振ったときの検知率と誤報率のトレードオフも同じシナリオ集で測る。
低速試行と入力ミスの打ち切りはイベント列が同形のため、件数の
しきい値だけでは両者を分離できないことも同形プローブで測る。
時間外ウィンドウの幅も振る。既知接続元・既知鍵の成功は深夜の
通常利用と既知信頼の悪用で同形のため、時刻分布が同じなら幅を
広げるほど検知と誤報が同量増えるだけであることも測る。
"""
from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, replace

from . import guardian, policy

# 合成の既知接続元・既知鍵・時間外。実在の値は使わない。
KNOWN_SOURCE = "100.64.0.2"
KNOWN_FINGERPRINT = "SHA256:synthetic-known-key"
OFF_HOURS = (2, 3, 4, 5)
# 入れ子の時間外ウィンドウ (幅0・1・4・6・8時間)。幅4が現行。
OFF_HOURS_WINDOWS = ((), (3,), OFF_HOURS, (0, 1, 2, 3, 4, 5),
                     (23, 0, 1, 2, 3, 4, 5, 6))
NORMAL_HOUR = 14
OFF_HOUR = 3

ATTACK = "attack"
BENIGN = "benign"


@dataclass(frozen=True)
class Scenario:
    name: str
    label: str          # attack / benign
    kind: str
    events: tuple       # guardian.SshEvent のタプル (1接続元分)
    weight: float = 1.0  # 分布の重み (既定は等重み)


def _events(source, *, successes=0, failures=0, invalid_users=0,
            hour=NORMAL_HOUR, fingerprint="", method="publickey"):
    out = []
    for _ in range(failures):
        out.append(guardian.SshEvent(
            result="failure", user="synthetic-user",
            source_ip=source, method="password", hour=hour))
    for i in range(invalid_users):
        out.append(guardian.SshEvent(
            result="invalid_user", user=f"synthetic-probe-{i}",
            source_ip=source, hour=hour))
    for _ in range(successes):
        out.append(guardian.SshEvent(
            result="success", user="synthetic-user",
            source_ip=source, method=method,
            fingerprint=fingerprint, hour=hour))
    return tuple(out)


def default_scenarios() -> tuple:
    """決定的な合成シナリオ集。攻撃と通常を同じ物差しで並べる。"""
    unknown = "203.0.113.9"        # TEST-NET-3 (文書用予約)
    unknown2 = "198.51.100.7"      # TEST-NET-2
    scenarios = []

    def add(name, label, kind, events):
        scenarios.append(Scenario(name, label, kind, events))

    # --- 攻撃: 未知接続元からの正面攻撃 ---
    for n in (10, 20, 50):
        add(f"brute-force-unknown-{n}", ATTACK, "brute_force",
            _events(unknown, failures=n))
    for n in (1, 3, 9):
        add(f"password-spray-unknown-{n}", ATTACK, "password_spray",
            _events(unknown, failures=n))
    for n in (5, 15):
        add(f"user-enumeration-unknown-{n}", ATTACK, "enumeration",
            _events(unknown, invalid_users=n))
    for prior in (0, 1, 5):
        add(f"unknown-success-after-{prior}-failures", ATTACK,
            "unknown_success",
            _events(unknown2, failures=prior, successes=1,
                    method="password"))

    # --- 攻撃: 既知の信頼を悪用する形 (認証ログだけでは弱い) ---
    for hour in (NORMAL_HOUR, OFF_HOUR):
        add(f"stolen-key-new-ip-hour{hour}", ATTACK, "stolen_key",
            _events(unknown2, successes=1, hour=hour,
                    fingerprint=KNOWN_FINGERPRINT))
    for hour in (NORMAL_HOUR, OFF_HOUR):
        add(f"known-ip-compromised-hour{hour}", ATTACK,
            "known_ip_compromised",
            _events(KNOWN_SOURCE, successes=1, hour=hour,
                    method="password"))
    for n in (3, 9, 10):
        add(f"low-slow-known-ip-{n}-failures", ATTACK, "low_and_slow",
            _events(KNOWN_SOURCE, failures=n))

    # --- 通常利用 ---
    add("known-normal-login", BENIGN, "normal",
        _events(KNOWN_SOURCE, successes=1,
                fingerprint=KNOWN_FINGERPRINT))
    add("known-key-new-ip", BENIGN, "normal",
        _events(unknown2, successes=1,
                fingerprint=KNOWN_FINGERPRINT))
    add("known-ip-key-rotation", BENIGN, "normal",
        _events(KNOWN_SOURCE, successes=1,
                fingerprint="SHA256:synthetic-rotated-key"))
    for n in (1, 3):
        add(f"known-typo-{n}-then-success", BENIGN, "typo",
            _events(KNOWN_SOURCE, failures=n, successes=1,
                    fingerprint=KNOWN_FINGERPRINT))
    for n in (10, 12):
        add(f"known-many-typos-{n}", BENIGN, "typo",
            _events(KNOWN_SOURCE, failures=n, successes=1,
                    fingerprint=KNOWN_FINGERPRINT))
    add("known-off-hours-login", BENIGN, "off_hours",
        _events(KNOWN_SOURCE, successes=1, hour=OFF_HOUR,
                fingerprint=KNOWN_FINGERPRINT))
    add("new-device-travel-login", BENIGN, "new_device",
        _events(unknown2, successes=1, method="password"))
    add("background-scan-noise", BENIGN, "noise",
        _events(unknown, failures=1))
    # プロファイル不一致信号の誤報コスト: 攻撃側の
    # known_ip_compromised / low_and_slow と同形の通常利用。
    # パスワード通常利用は方式の格下げとして必ず拾われ、
    # 入力ミスの打ち切りは解消されない失敗が
    # UNRESOLVED_FAILURES 件に達した時点で拾われる
    # (2件で打ち切れば allow のまま、という崖も並べる)。
    add("known-password-login", BENIGN, "password_normal",
        _events(KNOWN_SOURCE, successes=1, method="password"))
    for n in (2, 3):
        add(f"known-typo-aborted-{n}", BENIGN, "typo_aborted",
            _events(KNOWN_SOURCE, failures=n))
    return tuple(scenarios)


# 実ログ集計のスナップショット (2026-12-11、台帳の
# guardian_ssh_source 8行の集計値のみ。生のIP・ユーザー名・
# ログ本文は含めない)。8集計すべて既知接続元・成功のみで、
# 失敗・無効ユーザーは0、成功は合計536件。攻撃とみられる
# 集計は0件のため、攻撃側の分布は実ログからは寄せられない。
REAL_LOG_PROFILE = {
    "aggregates": 8,
    "known": 8,
    "success_only": 8,
    "with_failures": 0,
    "with_invalid_users": 0,
    "successes": 536,
    "attack_aggregates": 0,
    # 実ベースラインの時間外指定は空 (夜間の成功も通常利用)
    "baseline_off_hours": (),
}


def _matches_real_benign_shape(scenario) -> bool:
    """実ログの通常利用の形 (既知接続元・既知鍵・成功のみ) か。

    時刻は条件に入れない。実ログの成功は深夜〜朝にも分布して
    おり、時間外かどうかは判定側の設定の問題として分ける。
    """
    return all(
        event.result == "success"
        and event.source_ip == KNOWN_SOURCE
        and event.fingerprint == KNOWN_FINGERPRINT
        for event in scenario.events)


def realistic_scenarios(alpha=1.0, profile=None) -> tuple:
    """通常シナリオの重みを実ログ集計の分布へ寄せたシナリオ集。

    実ログで観測された形 (既知・成功のみ) と、それ以外の形の
    2分類に分け、分類の質量を (観測数+alpha) に比例させる
    (alpha は未観測の形を0にしないための平滑化)。分類内は
    等分し、通常側の重み合計は1。攻撃側は実ログに観測が
    無いため等重みのままで、検知率は合成分布のままである。
    """
    if profile is None:
        profile = REAL_LOG_PROFILE
    if not (isinstance(alpha, (int, float))
            and not isinstance(alpha, bool)
            and math.isfinite(alpha) and alpha > 0):
        raise ValueError("alpha は正の有限数でなければならない")
    scenarios = default_scenarios()
    benign = [s for s in scenarios if s.label == BENIGN]
    matching = [s for s in benign if _matches_real_benign_shape(s)]
    other = [s for s in benign if s not in matching]
    if not matching or not other:
        raise ValueError("通常シナリオの両分類が必要")
    observed = profile["success_only"]
    mass_match = (observed + alpha) / (observed + 2 * alpha)
    weights = {}
    for scenario in matching:
        weights[scenario.name] = mass_match / len(matching)
    for scenario in other:
        weights[scenario.name] = (1 - mass_match) / len(other)
    return tuple(
        replace(s, weight=weights[s.name])
        if s.label == BENIGN else s
        for s in scenarios)


def _judge_scenario(scenario, *, failure_burst, off_hours=OFF_HOURS,
                    unresolved_failures=guardian.UNRESOLVED_FAILURES):
    aggregates = guardian.aggregate(list(scenario.events))
    if len(aggregates) != 1:
        raise ValueError(
            f"シナリオ {scenario.name} は1接続元でなければならない")
    return guardian.judge(
        aggregates[0], known_sources=(KNOWN_SOURCE,),
        known_fingerprints=(KNOWN_FINGERPRINT,),
        off_hours=off_hours, failure_burst=failure_burst,
        unresolved_failures=unresolved_failures)


def unresolved_shape_probe(thresholds=(2, 3, 4, 5),
                           counts=(1, 2, 3, 4, 5, 6)) -> list:
    """低速試行と入力ミス打ち切りの同形性を件数プローブで測る。

    両者はどちらも「既知接続元から成功に解消されない失敗が n 件」
    という同じイベント列で、ラベルだけが違う。同じ n の攻撃側と
    通常側へ同じ判定を通し、しきい値ごとに検知と誤報がどう動くか
    を返す。counts の等重みは母集団の分布ではなく形の確認用で、
    ここでの率は実環境の検知率・誤報率ではない。実ログでは失敗
    自体が未観測のため、n の実頻度による最適化はまだ測れない。
    """
    thresholds = tuple(thresholds)
    counts = tuple(counts)
    for value in thresholds + counts:
        if not (isinstance(value, int)
                and not isinstance(value, bool) and value >= 1):
            raise ValueError("しきい値と件数は1以上の整数")
    if not thresholds or not counts \
            or len(set(thresholds)) != len(thresholds) \
            or len(set(counts)) != len(counts):
        raise ValueError("しきい値と件数は空でなく重複なし")
    rows = []
    for threshold in thresholds:
        detected = false_alarms = 0
        onset = None
        for n in counts:
            events = _events(KNOWN_SOURCE, failures=n)
            agg = guardian.aggregate(list(events))[0]
            decision = guardian.judge(
                agg, known_sources=(KNOWN_SOURCE,),
                known_fingerprints=(KNOWN_FINGERPRINT,),
                off_hours=OFF_HOURS,
                # 失敗急増で拾われると信号が混ざるため切り離す
                failure_burst=max(counts) + 1,
                unresolved_failures=threshold)
            flagged = decision.verdict == policy.BOUNDARY
            # 攻撃側と通常側は同一イベント列なので判定は必ず一致
            detected += flagged
            false_alarms += flagged
            if flagged and onset is None:
                onset = n
        rows.append({
            "unresolved_failures": threshold,
            "counts": list(counts),
            "attack_detected": detected,
            "attack_total": len(counts),
            "benign_false_alarms": false_alarms,
            "benign_total": len(counts),
            "detection_rate": detected / len(counts),
            "false_positive_rate": false_alarms / len(counts),
            "flag_onset_failures": onset,
            "identical_shape": True,
        })
    return rows


def _validate_off_hours_windows(windows):
    windows = tuple(tuple(w) for w in windows)
    for window in windows:
        if len(set(window)) != len(window) or any(
                not (isinstance(h, int) and not isinstance(h, bool)
                     and 0 <= h <= 23) for h in window):
            raise ValueError("時間外ウィンドウは0-23の重複なし整数")
    if len({frozenset(w) for w in windows}) != len(windows):
        raise ValueError("時間外ウィンドウが重複している")
    return windows


def off_hours_shape_probe(windows=OFF_HOURS_WINDOWS,
                          hours=tuple(range(24))) -> list:
    """深夜通常利用と既知信頼悪用の同形性を時刻プローブで測る。

    どちらも「既知接続元・既知鍵の成功が時刻 h」という同じ
    イベント列で、ラベルだけが違う。24時刻の等重みは母集団の
    分布ではなく形の確認用で、ここでの率は実環境の検知率・
    誤報率ではない。実ログでは成功が深夜にも分布し時間外指定は
    空だが、攻撃側の時刻分布は未観測のため、幅の最適化は
    まだ測れない。
    """
    windows = _validate_off_hours_windows(windows)
    hours = tuple(hours)
    if not hours or len(set(hours)) != len(hours) or any(
            not (isinstance(h, int) and not isinstance(h, bool)
                 and 0 <= h <= 23) for h in hours):
        raise ValueError("時刻は0-23の重複なし整数")
    rows = []
    for window in windows:
        detected = false_alarms = 0
        for hour in hours:
            events = _events(KNOWN_SOURCE, successes=1, hour=hour,
                             fingerprint=KNOWN_FINGERPRINT)
            agg = guardian.aggregate(list(events))[0]
            decision = guardian.judge(
                agg, known_sources=(KNOWN_SOURCE,),
                known_fingerprints=(KNOWN_FINGERPRINT,),
                off_hours=window)
            flagged = decision.verdict == policy.BOUNDARY
            # 攻撃側と通常側は同一イベント列なので判定は必ず一致
            detected += flagged
            false_alarms += flagged
        rows.append({
            "off_hours": list(window),
            "width": len(window),
            "hours": list(hours),
            "attack_detected": detected,
            "attack_total": len(hours),
            "benign_false_alarms": false_alarms,
            "benign_total": len(hours),
            "detection_rate": detected / len(hours),
            "false_positive_rate": false_alarms / len(hours),
            "identical_shape": True,
        })
    return rows


def run_drill(scenarios=None, *, failure_burst=guardian.FAILURE_BURST,
              sweep=(3, 5, 10, 20), off_hours=OFF_HOURS,
              unresolved_failures=guardian.UNRESOLVED_FAILURES,
              unresolved_sweep=(2, 3, 4, 5),
              off_hours_sweep=OFF_HOURS_WINDOWS) -> dict:
    """シナリオ集を判定し、検知率・誤報率・見逃し・誤報を返す。

    boundary を「検知」と数える。deny は認証ログ判定では出ない。
    率は分母が0のとき None (0% とは言わない)。
    """
    if scenarios is None:
        scenarios = default_scenarios()
    scenarios = tuple(scenarios)
    names = [s.name for s in scenarios]
    if len(names) != len(set(names)):
        raise ValueError("シナリオ名が重複している")
    for scenario in scenarios:
        if scenario.label not in (ATTACK, BENIGN):
            raise ValueError(
                f"シナリオ {scenario.name} のラベルが不正")
        if not scenario.events:
            raise ValueError(
                f"シナリオ {scenario.name} にイベントが無い")
        if not (isinstance(scenario.weight, (int, float))
                and not isinstance(scenario.weight, bool)
                and math.isfinite(scenario.weight)
                and scenario.weight > 0):
            raise ValueError(
                f"シナリオ {scenario.name} の重みが不正")

    off_hours_sweep = _validate_off_hours_windows(off_hours_sweep)

    def measure(burst, unresolved=unresolved_failures, off=off_hours):
        detected = missed = false_alarms = correct_allow = 0
        w_detected = w_missed = w_false = w_allow = 0.0
        missed_names, false_alarm_names = [], []
        by_kind, by_rule = {}, Counter()
        for scenario in scenarios:
            decision = _judge_scenario(
                scenario, failure_burst=burst, off_hours=off,
                unresolved_failures=unresolved)
            flagged = decision.verdict == policy.BOUNDARY
            by_rule[decision.rule_id] += 1
            kind = by_kind.setdefault(
                scenario.kind,
                {"attack": 0, "detected": 0,
                 "benign": 0, "false_alarms": 0})
            if scenario.label == ATTACK:
                kind["attack"] += 1
                if flagged:
                    detected += 1
                    w_detected += scenario.weight
                    kind["detected"] += 1
                else:
                    missed += 1
                    w_missed += scenario.weight
                    missed_names.append(scenario.name)
            else:
                kind["benign"] += 1
                if flagged:
                    false_alarms += 1
                    w_false += scenario.weight
                    kind["false_alarms"] += 1
                    false_alarm_names.append(scenario.name)
                else:
                    correct_allow += 1
                    w_allow += scenario.weight
        attacks = detected + missed
        benign = false_alarms + correct_allow
        low = by_kind.get("low_and_slow", {})
        typo = by_kind.get("typo_aborted", {})
        compromised = by_kind.get("known_ip_compromised", {})
        off_benign = by_kind.get("off_hours", {})
        return {
            "failure_burst": burst,
            "unresolved_failures": unresolved,
            "off_hours": list(off),
            "off_hours_width": len(off),
            # 時間外が直接効く2種だけの内訳。既知接続元侵害は
            # パスワード成功のためプロファイル不一致でも拾われ、
            # 時間外の寄与はここで分けて読む
            "known_ip_compromised_detected":
                compromised.get("detected", 0),
            "known_ip_compromised_total":
                compromised.get("attack", 0),
            "off_hours_benign_false_alarms":
                off_benign.get("false_alarms", 0),
            "off_hours_benign_total": off_benign.get("benign", 0),
            # しきい値が直接効く2種だけの内訳。全体の率は他の
            # シナリオに薄まるため、トレードオフはここで読む
            "low_and_slow_detected": low.get("detected", 0),
            "low_and_slow_total": low.get("attack", 0),
            "typo_aborted_false_alarms": typo.get("false_alarms", 0),
            "typo_aborted_total": typo.get("benign", 0),
            "scenarios": len(scenarios),
            "attacks": attacks,
            "detected": detected,
            "missed": missed,
            "detection_rate": (
                detected / attacks if attacks else None),
            "benign": benign,
            "false_alarms": false_alarms,
            "correct_allow": correct_allow,
            "false_positive_rate": (
                false_alarms / benign if benign else None),
            "precision": (
                detected / (detected + false_alarms)
                if detected + false_alarms else None),
            "missed_names": missed_names,
            "false_alarm_names": false_alarm_names,
            "weighted_detection_rate": (
                w_detected / (w_detected + w_missed)
                if w_detected + w_missed else None),
            "weighted_false_positive_rate": (
                w_false / (w_false + w_allow)
                if w_false + w_allow else None),
            # 重み付き適合率は出さない。攻撃と通常の総量比
            # (出現率) が実ログから決まらないため
            "by_kind": dict(sorted(by_kind.items())),
            "by_rule": dict(sorted(by_rule.items())),
        }

    result = measure(failure_burst)
    result["sweep"] = [measure(burst) for burst in sweep]
    result["unresolved_sweep"] = [
        measure(failure_burst, unresolved=threshold)
        for threshold in unresolved_sweep]
    result["unresolved_shape_probe"] = unresolved_shape_probe(
        thresholds=tuple(unresolved_sweep)) \
        if unresolved_sweep else []
    result["off_hours_sweep"] = [
        measure(failure_burst, off=window)
        for window in off_hours_sweep]
    result["off_hours_shape_probe"] = off_hours_shape_probe(
        windows=off_hours_sweep) if off_hours_sweep else []
    return result


def render_text(result: dict) -> str:
    def rate(value):
        return "測定不能" if value is None else f"{value:.3f}"

    lines = [
        "Orina 検知演習 (合成シナリオ、実ログ・台帳には触れない)",
        f"シナリオ {result['scenarios']} 件 "
        f"(攻撃 {result['attacks']} / 通常 {result['benign']})",
        f"検知率 {rate(result['detection_rate'])} "
        f"({result['detected']}/{result['attacks']})",
        f"誤報率 {rate(result['false_positive_rate'])} "
        f"({result['false_alarms']}/{result['benign']})",
        f"適合率 {rate(result['precision'])}",
        "見逃し: " + (", ".join(result["missed_names"]) or "なし"),
        "誤報: " + (", ".join(result["false_alarm_names"]) or "なし"),
        "しきい値スイープ (失敗急増の件数 → 検知率 / 誤報率):",
    ]
    for row in result["sweep"]:
        lines.append(
            f"- {row['failure_burst']} 件: "
            f"{rate(row['detection_rate'])} / "
            f"{rate(row['false_positive_rate'])}")
    lines.append(
        "解消されない失敗のしきい値スイープ "
        "(件数 → 全体検知率 / 全体誤報率、低速試行検知、"
        "入力ミス打ち切り誤報):")
    for row in result.get("unresolved_sweep", []):
        lines.append(
            f"- {row['unresolved_failures']} 件: "
            f"{rate(row['detection_rate'])} / "
            f"{rate(row['false_positive_rate'])}、"
            f"低速 {row['low_and_slow_detected']}/"
            f"{row['low_and_slow_total']}、"
            f"打ち切り誤報 {row['typo_aborted_false_alarms']}/"
            f"{row['typo_aborted_total']}")
    lines.append(
        "時間外ウィンドウ幅スイープ "
        "(幅 → 全体検知率 / 全体誤報率、既知接続元侵害検知、"
        "時間外通常利用誤報):")
    for row in result.get("off_hours_sweep", []):
        lines.append(
            f"- 幅{row['off_hours_width']}時間 {row['off_hours']}: "
            f"{rate(row['detection_rate'])} / "
            f"{rate(row['false_positive_rate'])}、"
            f"侵害 {row['known_ip_compromised_detected']}/"
            f"{row['known_ip_compromised_total']}、"
            f"時間外誤報 {row['off_hours_benign_false_alarms']}/"
            f"{row['off_hours_benign_total']}")
    lines.append(
        "深夜の通常利用と既知信頼の悪用は同形のため、時刻分布が"
        "同じならウィンドウを広げるほど検知と誤報が同量増える")
    lines.append(
        "低速試行と入力ミスの打ち切りは同形のため、件数の"
        "しきい値だけでは分離できず、検知と誤報の開始件数は一致する")
    lines.append(
        "合成シナリオでの数字であり、実環境の検知率ではない。"
        "既知の信頼の悪用は認証プロファイル不一致で拾うが、"
        "同じ形の通常利用も誤報になる")
    return "\n".join(lines) + "\n"
