"""Guardian 第一段: SSH 認証ログの収集と接続元集計 (影モード)。

設計は docs/security-agent-design.md。ここでやるのは記録だけ。
- ログを読み、接続元ごとに成功・失敗を集計し、決定的ルールで
  allow / boundary を付けて Orin 台帳へ残す
- 遮断・設定変更・外部送信はしない。deny は成功ログイン後の
  危険操作の兆候用で、認証ログだけでは出さない
- 生のログ本文・接続元 IP・ユーザー名は台帳へ残さず、
  ハッシュと分類値だけを残す
- 同じイベントを二重に数えないよう、記録済みイベントの
  ハッシュを状態ファイルに持つ。台帳へ書けなかった場合は
  状態を進めない (次回に再試行できる)
- 誤報率は feedback と同じ物差し: boundary 行へ本人が
  ok (問題なし) と反応した割合。反応の記録は feedback の
  owner_feedback をそのまま使い、集計だけここで行う
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import statistics
import subprocess
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from . import feedback, ledger, policy

ACTION = "guardian_ssh_source"
SOURCE = "guardian:ssh"
ACTOR = "orin-guardian"

DEFAULT_STATE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "guardian-state.json")

# 失敗がこの件数以上たまった接続元は、既知でも boundary
FAILURE_BURST = 10
# 成功で解消されないまま残った失敗がこの件数以上なら、既知の
# 接続元でも認証プロファイルの不一致として boundary
UNRESOLVED_FAILURES = 3
# 誤報率を率として出す下限。feedback と同じ物差し
MIN_RATE_SAMPLE = feedback.MIN_RATE_SAMPLE

# OpenSSH (Linux / Windows 共通) の認証結果行。
# 例: Accepted publickey for user from 100.64.0.1 port 51234 ssh2: RSA SHA256:xxxx
#     Failed password for invalid user admin from 203.0.113.9 port 22 ssh2
#     Invalid user admin from 203.0.113.9 port 22
_ACCEPTED = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from "
    r"(?P<ip>\S+) port \d+")
_FAILED = re.compile(
    r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+")
_INVALID = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\S+) port \d+")
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/=]+")
# syslog 形式の時刻とホスト名 (年なし)。ISO 形式も拾う
_SYSLOG_HEAD = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) "
    r"(?P<hms>\d{2}:\d{2}:\d{2}) (?P<host>\S+) ")
_ISO_HEAD = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?) (?P<host>\S+) ")
_MONTHS = {name: i + 1 for i, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"))}


@dataclass(frozen=True)
class SshEvent:
    result: str            # success / failure / invalid_user
    user: str
    source_ip: str
    method: str = ""       # publickey / password 等
    fingerprint: str = ""  # SHA256:... (公開鍵の指紋そのもの)
    host: str = ""
    ts: str = ""           # ISO 文字列。年なし syslog は月日時刻のみ
    hour: int | None = None

    def identity(self) -> str:
        """二重記録を避けるためのイベント同一性。生値は残さない。"""
        canonical = json.dumps(
            [self.ts, self.host, self.result, self.user,
             self.source_ip, self.method, self.fingerprint],
            ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def parse_line(line: str) -> SshEvent | None:
    """認証結果の行だけを構造化する。関係ない行は None。"""
    if not isinstance(line, str):
        return None
    match = _ACCEPTED.search(line)
    result = "success"
    if match is None:
        match = _FAILED.search(line)
        result = "failure"
    if match is None:
        match = _INVALID.search(line)
        result = "invalid_user"
    if match is None:
        return None
    groups = match.groupdict()
    ts, host, hour = "", "", None
    head = _ISO_HEAD.match(line)
    if head:
        ts, host = head.group("ts"), head.group("host")
        try:
            hour = datetime.fromisoformat(
                ts.replace("Z", "+00:00")).hour
        except ValueError:
            hour = None
    else:
        head = _SYSLOG_HEAD.match(line)
        if head and head.group("mon") in _MONTHS:
            host = head.group("host")
            ts = (f"{_MONTHS[head.group('mon')]:02d}-"
                  f"{int(head.group('day')):02d}T{head.group('hms')}")
            hour = int(head.group("hms")[:2])
    fingerprint = ""
    found = _FINGERPRINT.search(line)
    if found:
        fingerprint = found.group(0)
    return SshEvent(
        result=result, user=groups["user"],
        source_ip=groups["ip"], method=groups.get("method") or "",
        fingerprint=fingerprint, host=host, ts=ts, hour=hour)


def parse_lines(lines) -> list:
    events = []
    for line in lines:
        event = parse_line(line)
        if event is not None:
            events.append(event)
    return events


@dataclass
class SourceAggregate:
    source_ip: str
    attempts: int = 0
    successes: int = 0
    failures: int = 0
    invalid_users: int = 0
    users: set = field(default_factory=set)
    methods: set = field(default_factory=set)
    fingerprints: set = field(default_factory=set)
    hosts: set = field(default_factory=set)
    success_hours: set = field(default_factory=set)
    success_methods: set = field(default_factory=set)
    success_fingerprints: set = field(default_factory=set)
    # 最後の成功より後に残った失敗・無効ユーザー試行の件数。
    # 入力順が時系列である前提 (ログ解析・演習ともその順)
    trailing_failures: int = 0
    first_ts: str = ""
    last_ts: str = ""

    @property
    def source_hash(self) -> str:
        return _hash(self.source_ip)


def aggregate(events) -> list:
    """接続元ごとに集計する。並びは接続元ハッシュ順で決定的に。"""
    by_source = {}
    for event in events:
        agg = by_source.get(event.source_ip)
        if agg is None:
            agg = by_source[event.source_ip] = SourceAggregate(
                source_ip=event.source_ip)
        agg.attempts += 1
        if event.result == "success":
            agg.successes += 1
            agg.trailing_failures = 0
            if event.method:
                agg.success_methods.add(event.method)
            if event.fingerprint:
                agg.success_fingerprints.add(event.fingerprint)
            if event.hour is not None:
                agg.success_hours.add(event.hour)
        elif event.result == "failure":
            agg.failures += 1
            agg.trailing_failures += 1
        else:
            agg.invalid_users += 1
            agg.trailing_failures += 1
        agg.users.add(event.user)
        if event.method:
            agg.methods.add(event.method)
        if event.fingerprint:
            agg.fingerprints.add(event.fingerprint)
        if event.host:
            agg.hosts.add(event.host)
        if event.ts:
            if not agg.first_ts or event.ts < agg.first_ts:
                agg.first_ts = event.ts
            if event.ts > agg.last_ts:
                agg.last_ts = event.ts
    return sorted(by_source.values(), key=lambda a: a.source_hash)


def profile_deviation(agg: SourceAggregate, *, known_sources=(),
                      known_fingerprints=(),
                      unresolved_failures: int = UNRESOLVED_FAILURES
                      ) -> str:
    """登録済み認証プロファイルとの不一致を1信号として返す。

    既知の信頼 (接続元・鍵) を悪用する形は、個々の値が既知でも
    組み合わせ・方式・解消の有無が登録プロファイルとずれる。
    戻り値は理由コードのみで、生の値は含めない。不一致が
    無ければ空文字。判定に要る登録が欠けている形は不一致と
    言わない (測れないものを異常と呼ばない)。
    - key-source-mismatch: 既知鍵の成功だが接続元が既知でない
      (接続元と鍵の両方が登録されている場合のみ)
    - password-on-known-source: 鍵が登録されているのに既知
      接続元からパスワードで成功した (方式の格下げ)
    - unresolved-failures: 既知の接続元・鍵で、成功に解消され
      ない失敗が unresolved_failures 件以上残った (低速試行。
      既定は UNRESOLVED_FAILURES。演習でしきい値を振るために
      引数化し、実運用の既定値は変えない)
    """
    if not (isinstance(unresolved_failures, int)
            and not isinstance(unresolved_failures, bool)
            and unresolved_failures >= 1):
        raise ValueError(
            "unresolved_failures は1以上の整数でなければならない")
    sources = set(known_sources)
    fingerprints = set(known_fingerprints)
    source_known = agg.source_ip in sources
    key_known = bool(agg.success_fingerprints & fingerprints)
    if sources and fingerprints and key_known and not source_known:
        return "key-source-mismatch"
    if fingerprints and source_known \
            and "password" in agg.success_methods:
        return "password-on-known-source"
    known = source_known or bool(agg.fingerprints & fingerprints)
    if known and agg.trailing_failures >= unresolved_failures:
        return "unresolved-failures"
    return ""


def judge(agg: SourceAggregate, *, known_sources=(),
          known_fingerprints=(), off_hours=(),
          failure_burst: int = FAILURE_BURST,
          unresolved_failures: int = UNRESOLVED_FAILURES
          ) -> policy.Decision:
    """接続元集計1件を決定的ルールで判定する。実行はしない。

    優先順: 失敗の急増 > 認証プロファイル不一致 >
    未知接続元の成功 > 未知接続元 >
    既知接続元の時間外成功 > 既知接続元。
    既知の判定は接続元 IP か鍵指紋のどちらかが一致すればよい
    (Tailscale の IP が変わっても鍵で追える) が、組み合わせが
    登録プロファイルとずれれば boundary で記録する。
    """
    known = (agg.source_ip in set(known_sources)
             or bool(agg.fingerprints & set(known_fingerprints)))
    failed = agg.failures + agg.invalid_users
    if failed >= failure_burst:
        return policy.Decision(
            policy.BOUNDARY, "R-GUARDIAN-BURST",
            "認証失敗の急増は境界扱いで記録し、遮断はしない",
            f"failures={failed}")
    deviation = profile_deviation(
        agg, known_sources=known_sources,
        known_fingerprints=known_fingerprints,
        unresolved_failures=unresolved_failures)
    if deviation:
        return policy.Decision(
            policy.BOUNDARY, "R-GUARDIAN-PROFILE",
            "登録済み認証プロファイルとの不一致は境界扱いで"
            "記録し、遮断はしない",
            f"profile={deviation}")
    if agg.successes and not known:
        return policy.Decision(
            policy.BOUNDARY, "R-GUARDIAN-UNKNOWN-SUCCESS",
            "未知の接続元からの成功ログインは境界扱い",
            f"successes={agg.successes}")
    if not known:
        return policy.Decision(
            policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
            "初出の接続元は境界扱いで記録し、遮断はしない",
            f"attempts={agg.attempts}")
    if agg.success_hours & set(off_hours):
        return policy.Decision(
            policy.BOUNDARY, "R-GUARDIAN-OFF-HOURS",
            "既知の接続元でも通常と違う時刻帯の成功は境界扱い",
            "off-hours success")
    return policy.Decision(
        policy.ALLOW, "R-GUARDIAN-KNOWN",
        "既知の接続元・既知の鍵は記録のみ",
        f"attempts={agg.attempts}")



def _synthetic_profile_events(events, events_per_source):
    """プロファイル不一致測定用の合成イベント列と登録簿を作る。

    接続元を5形へ等分する: 既知正常 / 既知鍵×未知接続元 /
    既知接続元×パスワード / 既知で未解消失敗3件 /
    未知接続元×パスワード。生値は測定内だけに置き、
    集計へは件数しか持ち込まない。
    """
    sources = events // events_per_source
    rows, known_sources, known_fingerprints = [], [], []
    for index in range(sources):
        shape = index % 5
        source = f"10.{index // 65536 % 256}.{index // 256 % 256}." \
            f"{index % 256}"
        fingerprint = f"SHA256:synthetic{index:06d}"
        if shape in (0, 2, 3):
            known_sources.append(source)
        if shape in (0, 1, 3):
            known_fingerprints.append(fingerprint)
        for position in range(events_per_source):
            if shape == 3 and position >= events_per_source - 3:
                rows.append(SshEvent(
                    "failure", "synthetic", source, "password", "",
                    "synthetic", "2026-12-11T01:00:00", 1))
            elif shape in (2, 4):
                rows.append(SshEvent(
                    "success", "synthetic", source, "password", "",
                    "synthetic", "2026-12-11T01:00:00", 1))
            else:
                rows.append(SshEvent(
                    "success", "synthetic", source, "publickey",
                    fingerprint, "synthetic",
                    "2026-12-11T01:00:00", 1))
    return rows, known_sources, known_fingerprints


def measure_profile_deviation_throughput(
        lengths=(100, 1000, 10000, 20000), repeats=10, *,
        events_per_source=10, small_registry=8,
        wall_clock=time.perf_counter, cpu_clock=time.process_time,
        between_rounds=None, load_fn=os.getloadavg) -> dict:
    """プロファイル不一致判定のスループットを合成列で実測する。

    イベント列の長さを振り、接続元あたりの件数を固定して
    aggregate / profile_deviation / judge / 集計+判定の
    CPU時間と壁時計を測る。登録簿は2条件: 件数が接続元数に
    比例する条件と、small_registry 件に固定した条件。
    profile_deviation は呼び出しごとに登録簿を set 化する
    ため、比例条件では接続元数×登録件数の仕事になるかを
    指数 (長さ比に対するCPU中央値比の対数比) で見る。
    合成データのみで、実ログ・台帳には触れず対処もしない。
    負荷の時間変化が特定条件へ寄らないよう順序は回ごとに回す。
    """
    if (not isinstance(lengths, (list, tuple)) or not lengths
            or any(type(n) is not int or n <= 0 for n in lengths)
            or list(lengths) != sorted(set(lengths))):
        raise ValueError("lengths が不正")
    if type(repeats) is not int or repeats <= 0:
        raise ValueError("repeats が不正")
    if type(events_per_source) is not int or events_per_source < 4:
        raise ValueError("events_per_source が不正")
    if type(small_registry) is not int or small_registry < 0:
        raise ValueError("small_registry が不正")
    if any(n % (events_per_source * 5) for n in lengths):
        raise ValueError("lengths は接続元5形へ等分できなければならない")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    def read_load():
        try:
            value = float(load_fn()[0])
        except Exception:
            return None
        return round(value, 3) if value == value else None

    prepared = []
    for events in lengths:
        rows, known_sources, known_fingerprints = \
            _synthetic_profile_events(events, events_per_source)
        aggregates = aggregate(rows)
        sources = events // events_per_source
        if len(rows) != events or len(aggregates) != sources:
            raise ValueError("合成イベント列が不正")
        deviation_counts = Counter(
            profile_deviation(
                agg, known_sources=known_sources,
                known_fingerprints=known_fingerprints)
            for agg in aggregates)
        expected = {
            "": sources * 2 // 5,
            "key-source-mismatch": sources // 5,
            "password-on-known-source": sources // 5,
            "unresolved-failures": sources // 5,
        }
        if dict(deviation_counts) != expected:
            raise ValueError("合成イベント列の判定内訳が不正")
        small_sources = known_sources[:small_registry]
        small_fingerprints = known_fingerprints[:small_registry]

        def run_aggregate(rows=rows):
            return len(aggregate(rows))

        def run_profile_small(aggregates=aggregates,
                              small_sources=small_sources,
                              small_fingerprints=small_fingerprints):
            return sum(1 for agg in aggregates if profile_deviation(
                agg, known_sources=small_sources,
                known_fingerprints=small_fingerprints) is not None)

        def run_profile_proportional(
                aggregates=aggregates, known_sources=known_sources,
                known_fingerprints=known_fingerprints):
            return sum(1 for agg in aggregates if profile_deviation(
                agg, known_sources=known_sources,
                known_fingerprints=known_fingerprints) is not None)

        def run_judge_small(aggregates=aggregates,
                            small_sources=small_sources,
                            small_fingerprints=small_fingerprints):
            return sum(1 for agg in aggregates if judge(
                agg, known_sources=small_sources,
                known_fingerprints=small_fingerprints) is not None)

        def run_end_to_end(rows=rows, small_sources=small_sources,
                           small_fingerprints=small_fingerprints):
            return sum(1 for agg in aggregate(rows) if judge(
                agg, known_sources=small_sources,
                known_fingerprints=small_fingerprints) is not None)

        prepared.append({
            "events": events,
            "sources": sources,
            "known_sources_proportional": len(known_sources),
            "known_fingerprints_proportional": len(known_fingerprints),
            "deviation_counts_proportional": dict(
                sorted(deviation_counts.items())),
            "passes": [
                ("aggregate", run_aggregate),
                ("profile_small_registry", run_profile_small),
                ("profile_proportional_registry",
                 run_profile_proportional),
                ("judge_small_registry", run_judge_small),
                ("aggregate_judge_small_registry", run_end_to_end),
            ],
            "samples": {},
        })
        for name, _run in prepared[-1]["passes"]:
            prepared[-1]["samples"][name] = {"wall": [], "cpu": []}

    load_before = read_load()
    started_all = wall_clock()
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
        jobs = [(entry, name, run) for entry in prepared
                for name, run in entry["passes"]]
        shift = round_index % len(jobs)
        for entry, name, run in jobs[shift:] + jobs[:shift]:
            wall_started = wall_clock()
            cpu_started = cpu_clock()
            count = run()
            cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
            wall_ms = max(0.0, wall_clock() - wall_started) * 1000
            if count != entry["sources"]:
                raise ValueError("合成イベント列の判定件数が不正")
            entry["samples"][name]["cpu"].append(cpu_ms)
            entry["samples"][name]["wall"].append(wall_ms)
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load()

    def stats(values):
        mean = statistics.fmean(values)
        return {
            "median": round(statistics.median(values), 4),
            "min": round(min(values), 4),
            "max": round(max(values), 4),
            "mean": round(mean, 4),
            "cv": round(statistics.pstdev(values) / mean, 4)
            if mean > 0 else None,
        }

    out_lengths = []
    for entry in prepared:
        passes = {}
        for name, _run in entry["passes"]:
            cpu = stats(entry["samples"][name]["cpu"])
            wall = stats(entry["samples"][name]["wall"])
            passes[name] = {
                "cpu_ms": cpu,
                "wall_ms": wall,
                "cpu_us_per_event_median": round(
                    cpu["median"] * 1000 / entry["events"], 4),
                "cpu_us_per_source_median": round(
                    cpu["median"] * 1000 / entry["sources"], 4),
                "events_per_cpu_second_median": round(
                    entry["events"] / (cpu["median"] / 1000), 1)
                if cpu["median"] > 0 else None,
                "sources_per_cpu_second_median": round(
                    entry["sources"] / (cpu["median"] / 1000), 1)
                if cpu["median"] > 0 else None,
                "events_per_wall_second_median": round(
                    entry["events"] / (wall["median"] / 1000), 1)
                if wall["median"] > 0 else None,
            }
        out_lengths.append({
            "events": entry["events"],
            "sources": entry["sources"],
            "known_sources_proportional":
                entry["known_sources_proportional"],
            "known_fingerprints_proportional":
                entry["known_fingerprints_proportional"],
            "known_small_registry": min(
                    small_registry,
                    entry["known_sources_proportional"]),
            "deviation_counts_proportional":
                entry["deviation_counts_proportional"],
            "passes": passes,
        })

    scaling = []
    for before, after in zip(out_lengths, out_lengths[1:]):
        length_ratio = after["events"] / before["events"]
        for name in before["passes"]:
            cpu_before = before["passes"][name]["cpu_ms"]["median"]
            cpu_after = after["passes"][name]["cpu_ms"]["median"]
            ratio = cpu_after / cpu_before if cpu_before > 0 else None
            scaling.append({
                "from_events": before["events"],
                "to_events": after["events"],
                "pass": name,
                "cpu_median_ratio": round(ratio, 4)
                if ratio is not None else None,
                "exponent": round(
                    math.log(ratio) / math.log(length_ratio), 4)
                if ratio and ratio > 0 else None,
            })

    return {
        "synthetic": True,
        "events_per_source": events_per_source,
        "repeats": repeats,
        "load_before": load_before,
        "load_after": load_after,
        "elapsed_wall_ms": round(elapsed_ms, 3),
        "lengths": out_lengths,
        "scaling": scaling,
    }


def _profile_deviation_frozenset(agg: SourceAggregate, *,
                                 known_sources: frozenset,
                                 known_fingerprints: frozenset,
                                 unresolved_failures: int
                                 = UNRESOLVED_FAILURES) -> str:
    """set 化を外へ出した試作。実運用へは組み込まない。

    profile_deviation と同じ理由コードを返すが、登録簿は
    呼び出し側で一度だけ作った frozenset を受け取り、
    呼び出しごとの set 再構築をしない。list 等を渡すと
    黙って変換せず止める (再構築が紛れ込むのを防ぐ)。
    ロジックは試作のため複製であり、組み込むなら本体と
    一本化が要る。
    """
    if not (isinstance(unresolved_failures, int)
            and not isinstance(unresolved_failures, bool)
            and unresolved_failures >= 1):
        raise ValueError(
            "unresolved_failures は1以上の整数でなければならない")
    if type(known_sources) is not frozenset \
            or type(known_fingerprints) is not frozenset:
        raise ValueError("登録簿は frozenset でなければならない")
    source_known = agg.source_ip in known_sources
    key_known = bool(agg.success_fingerprints & known_fingerprints)
    if known_sources and known_fingerprints and key_known \
            and not source_known:
        return "key-source-mismatch"
    if known_fingerprints and source_known \
            and "password" in agg.success_methods:
        return "password-on-known-source"
    known = source_known or bool(
        agg.fingerprints & known_fingerprints)
    if known and agg.trailing_failures >= unresolved_failures:
        return "unresolved-failures"
    return ""


def measure_profile_deviation_frozenset_trial(
        lengths=(100, 1000, 10000, 20000), repeats=10, *,
        events_per_source=10,
        wall_clock=time.perf_counter, cpu_clock=time.process_time,
        between_rounds=None, load_fn=os.getloadavg) -> dict:
    """frozenset 試作で比例登録簿の二乗項が消える量を実測する。

    接続元数に比例する登録簿 (既知接続元・鍵とも接続元数の
    60%) の合成列で、現行 (呼び出しごとに set 再構築) と
    試作 (frozenset を一度作って使い回す) のCPU時間を比べる。
    試作は構築を除いた形と、構築1回込みの形の両方を測り、
    構築費が接続元数で償却されるかを見る。判定理由が
    全接続元で現行と一致することを測定前に確かめる。
    合成データのみで実ログ・台帳には触れず、実運用の
    判定経路は変えない。順序は回ごとに回す。
    """
    if (not isinstance(lengths, (list, tuple)) or not lengths
            or any(type(n) is not int or n <= 0 for n in lengths)
            or list(lengths) != sorted(set(lengths))):
        raise ValueError("lengths が不正")
    if type(repeats) is not int or repeats <= 0:
        raise ValueError("repeats が不正")
    if type(events_per_source) is not int or events_per_source < 4:
        raise ValueError("events_per_source が不正")
    if any(n % (events_per_source * 5) for n in lengths):
        raise ValueError("lengths は接続元5形へ等分できなければならない")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    def read_load():
        try:
            value = float(load_fn()[0])
        except Exception:
            return None
        return round(value, 3) if value == value else None

    prepared = []
    for events in lengths:
        rows, known_sources, known_fingerprints = \
            _synthetic_profile_events(events, events_per_source)
        aggregates = aggregate(rows)
        sources = events // events_per_source
        frozen_sources = frozenset(known_sources)
        frozen_fingerprints = frozenset(known_fingerprints)
        current_reasons = [profile_deviation(
            agg, known_sources=known_sources,
            known_fingerprints=known_fingerprints)
            for agg in aggregates]
        trial_reasons = [_profile_deviation_frozenset(
            agg, known_sources=frozen_sources,
            known_fingerprints=frozen_fingerprints)
            for agg in aggregates]
        if current_reasons != trial_reasons:
            raise ValueError("試作の判定が現行と一致しない")
        deviation_counts = Counter(current_reasons)
        expected = {
            "": sources * 2 // 5,
            "key-source-mismatch": sources // 5,
            "password-on-known-source": sources // 5,
            "unresolved-failures": sources // 5,
        }
        if dict(deviation_counts) != expected:
            raise ValueError("合成イベント列の判定内訳が不正")

        def run_current(aggregates=aggregates,
                        known_sources=known_sources,
                        known_fingerprints=known_fingerprints):
            return sum(1 for agg in aggregates if profile_deviation(
                agg, known_sources=known_sources,
                known_fingerprints=known_fingerprints) is not None)

        def run_trial(aggregates=aggregates,
                      frozen_sources=frozen_sources,
                      frozen_fingerprints=frozen_fingerprints):
            return sum(1 for agg in aggregates
                       if _profile_deviation_frozenset(
                           agg, known_sources=frozen_sources,
                           known_fingerprints=frozen_fingerprints)
                       is not None)

        def run_trial_with_build(aggregates=aggregates,
                                 known_sources=known_sources,
                                 known_fingerprints=known_fingerprints):
            built_sources = frozenset(known_sources)
            built_fingerprints = frozenset(known_fingerprints)
            return sum(1 for agg in aggregates
                       if _profile_deviation_frozenset(
                           agg, known_sources=built_sources,
                           known_fingerprints=built_fingerprints)
                       is not None)

        def run_build_only(known_sources=known_sources,
                           known_fingerprints=known_fingerprints,
                           sources=sources):
            built = (frozenset(known_sources),
                     frozenset(known_fingerprints))
            return sources if all(built) else -1

        prepared.append({
            "events": events,
            "sources": sources,
            "known_sources": len(known_sources),
            "known_fingerprints": len(known_fingerprints),
            "deviation_counts": dict(sorted(deviation_counts.items())),
            "passes": [
                ("current_list", run_current),
                ("frozenset_trial", run_trial),
                ("frozenset_trial_with_build", run_trial_with_build),
                ("frozenset_build_only", run_build_only),
            ],
            "samples": {},
        })
        for name, _run in prepared[-1]["passes"]:
            prepared[-1]["samples"][name] = {"wall": [], "cpu": []}

    load_before = read_load()
    started_all = wall_clock()
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
        jobs = [(entry, name, run) for entry in prepared
                for name, run in entry["passes"]]
        shift = round_index % len(jobs)
        for entry, name, run in jobs[shift:] + jobs[:shift]:
            wall_started = wall_clock()
            cpu_started = cpu_clock()
            count = run()
            cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
            wall_ms = max(0.0, wall_clock() - wall_started) * 1000
            if count != entry["sources"]:
                raise ValueError("合成イベント列の判定件数が不正")
            entry["samples"][name]["cpu"].append(cpu_ms)
            entry["samples"][name]["wall"].append(wall_ms)
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load()

    def stats(values):
        mean = statistics.fmean(values)
        return {
            "median": round(statistics.median(values), 4),
            "min": round(min(values), 4),
            "max": round(max(values), 4),
            "mean": round(mean, 4),
            "cv": round(statistics.pstdev(values) / mean, 4)
            if mean > 0 else None,
        }

    out_lengths = []
    for entry in prepared:
        passes = {}
        for name, _run in entry["passes"]:
            cpu = stats(entry["samples"][name]["cpu"])
            wall = stats(entry["samples"][name]["wall"])
            passes[name] = {
                "cpu_ms": cpu,
                "wall_ms": wall,
                "cpu_us_per_source_median": round(
                    cpu["median"] * 1000 / entry["sources"], 4),
                "sources_per_cpu_second_median": round(
                    entry["sources"] / (cpu["median"] / 1000), 1)
                if cpu["median"] > 0 else None,
            }
        current = passes["current_list"]["cpu_ms"]["median"]
        trial = passes["frozenset_trial"]["cpu_ms"]["median"]
        with_build = passes["frozenset_trial_with_build"][
            "cpu_ms"]["median"]
        out_lengths.append({
            "events": entry["events"],
            "sources": entry["sources"],
            "known_sources": entry["known_sources"],
            "known_fingerprints": entry["known_fingerprints"],
            "deviation_counts": entry["deviation_counts"],
            "reasons_match_current": True,
            "passes": passes,
            "current_over_trial_cpu_ratio": round(
                current / trial, 4) if trial > 0 else None,
            "current_over_trial_with_build_cpu_ratio": round(
                current / with_build, 4) if with_build > 0 else None,
            "trial_cpu_reduction_pct": round(
                (1 - trial / current) * 100, 2)
            if current > 0 else None,
            "build_share_of_current_pct": round(
                passes["frozenset_build_only"]["cpu_ms"]["median"]
                / current * 100, 4) if current > 0 else None,
        })

    scaling = []
    for before, after in zip(out_lengths, out_lengths[1:]):
        length_ratio = after["events"] / before["events"]
        for name in before["passes"]:
            cpu_before = before["passes"][name]["cpu_ms"]["median"]
            cpu_after = after["passes"][name]["cpu_ms"]["median"]
            ratio = cpu_after / cpu_before if cpu_before > 0 else None
            scaling.append({
                "from_events": before["events"],
                "to_events": after["events"],
                "pass": name,
                "cpu_median_ratio": round(ratio, 4)
                if ratio is not None else None,
                "exponent": round(
                    math.log(ratio) / math.log(length_ratio), 4)
                if ratio and ratio > 0 else None,
            })

    return {
        "synthetic": True,
        "trial_only": True,
        "events_per_source": events_per_source,
        "repeats": repeats,
        "load_before": load_before,
        "load_after": load_after,
        "elapsed_wall_ms": round(elapsed_ms, 3),
        "lengths": out_lengths,
        "scaling": scaling,
    }


def measure_judge_proportional_breakdown(
        lengths=(100, 1000, 10000, 20000), repeats=10, *,
        events_per_source=10,
        wall_clock=time.perf_counter, cpu_clock=time.process_time,
        between_rounds=None, load_fn=os.getloadavg) -> dict:
    """judge の比例登録簿条件のCPU内訳を合成列で実測する。

    judge は既知判定で set(known_sources) を作り、接続元が
    既知なら短絡して鍵集合は作らない。未知のときだけ
    set(known_fingerprints) も作る。その後 profile_deviation
    が両集合を無条件に作り直す。この二重構築が judge 全体の
    どれだけかを、judge 全体・profile 単体・judge の既知判定
    1行の複製・構築だけ (judge の短絡形 / profile 形 /
    両方を続けた形) の6パスで切り分ける。構築だけのパスの
    短絡条件は事前に計算した既知フラグで再現し、所属判定や
    積集合は含めない。合成列は接続元5形等分で、既知接続元は
    60%・judge の既知は80% (既知鍵×未知接続元を含む)。
    構築費を引いた残りは、frozenset 化で消える量の近似
    (所属判定は残るため上限寄り)。合成データのみで
    実ログ・台帳には触れず、実運用の判定経路は変えない。
    順序は回ごとに回す。
    """
    if (not isinstance(lengths, (list, tuple)) or not lengths
            or any(type(n) is not int or n <= 0 for n in lengths)
            or list(lengths) != sorted(set(lengths))):
        raise ValueError("lengths が不正")
    if type(repeats) is not int or repeats <= 0:
        raise ValueError("repeats が不正")
    if type(events_per_source) is not int or events_per_source < 4:
        raise ValueError("events_per_source が不正")
    if any(n % (events_per_source * 5) for n in lengths):
        raise ValueError("lengths は接続元5形へ等分できなければならない")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    def read_load():
        try:
            value = float(load_fn()[0])
        except Exception:
            return None
        return round(value, 3) if value == value else None

    prepared = []
    for events in lengths:
        rows, known_sources, known_fingerprints = \
            _synthetic_profile_events(events, events_per_source)
        aggregates = aggregate(rows)
        sources = events // events_per_source
        frozen_sources = frozenset(known_sources)
        frozen_fingerprints = frozenset(known_fingerprints)
        source_known_flags = [agg.source_ip in frozen_sources
                              for agg in aggregates]
        source_known_count = sum(source_known_flags)
        known_count = sum(
            1 for agg in aggregates
            if agg.source_ip in frozen_sources
            or agg.fingerprints & frozen_fingerprints)
        if source_known_count != sources * 3 // 5 \
                or known_count != sources * 4 // 5:
            raise ValueError("合成イベント列の既知内訳が不正")
        decision_counts = Counter(
            judge(agg, known_sources=known_sources,
                  known_fingerprints=known_fingerprints).rule_id
            for agg in aggregates)
        expected_decisions = {
            "R-GUARDIAN-KNOWN": sources // 5,
            "R-GUARDIAN-PROFILE": sources * 3 // 5,
            "R-GUARDIAN-UNKNOWN-SUCCESS": sources // 5,
        }
        if dict(decision_counts) != expected_decisions:
            raise ValueError("合成イベント列の判定内訳が不正")
        judge_build_elements = (
            sources * len(known_sources)
            + (sources - source_known_count)
            * len(known_fingerprints))
        profile_build_elements = sources * (
            len(known_sources) + len(known_fingerprints))

        def run_judge(aggregates=aggregates,
                      known_sources=known_sources,
                      known_fingerprints=known_fingerprints):
            return sum(1 for agg in aggregates if judge(
                agg, known_sources=known_sources,
                known_fingerprints=known_fingerprints) is not None)

        def run_profile(aggregates=aggregates,
                        known_sources=known_sources,
                        known_fingerprints=known_fingerprints):
            return sum(1 for agg in aggregates if profile_deviation(
                agg, known_sources=known_sources,
                known_fingerprints=known_fingerprints) is not None)

        def run_judge_known_line(aggregates=aggregates,
                                 known_sources=known_sources,
                                 known_fingerprints=known_fingerprints,
                                 known_count=known_count,
                                 sources=sources):
            known = 0
            for agg in aggregates:
                if (agg.source_ip in set(known_sources)
                        or bool(agg.fingerprints
                                & set(known_fingerprints))):
                    known += 1
            return sources if known == known_count else -1

        def run_judge_build(flags=source_known_flags,
                            known_sources=known_sources,
                            known_fingerprints=known_fingerprints,
                            expected=judge_build_elements,
                            sources=sources):
            built = 0
            for source_known in flags:
                built += len(set(known_sources))
                if not source_known:
                    built += len(set(known_fingerprints))
            return sources if built == expected else -1

        def run_profile_build(aggregates=aggregates,
                              known_sources=known_sources,
                              known_fingerprints=known_fingerprints,
                              expected=profile_build_elements,
                              sources=sources):
            built = 0
            for _agg in aggregates:
                built += len(set(known_sources))
                built += len(set(known_fingerprints))
            return sources if built == expected else -1

        def run_double_build(flags=source_known_flags,
                             known_sources=known_sources,
                             known_fingerprints=known_fingerprints,
                             expected=judge_build_elements
                             + profile_build_elements,
                             sources=sources):
            built = 0
            for source_known in flags:
                built += len(set(known_sources))
                if not source_known:
                    built += len(set(known_fingerprints))
                built += len(set(known_sources))
                built += len(set(known_fingerprints))
            return sources if built == expected else -1

        prepared.append({
            "events": events,
            "sources": sources,
            "known_sources": len(known_sources),
            "known_fingerprints": len(known_fingerprints),
            "source_known_count": source_known_count,
            "known_count": known_count,
            "decision_counts": dict(sorted(decision_counts.items())),
            "judge_build_elements": judge_build_elements,
            "profile_build_elements": profile_build_elements,
            "passes": [
                ("judge_proportional", run_judge),
                ("profile_proportional", run_profile),
                ("judge_known_line", run_judge_known_line),
                ("judge_set_build_pattern", run_judge_build),
                ("profile_set_build_pattern", run_profile_build),
                ("double_set_build_pattern", run_double_build),
            ],
            "samples": {},
        })
        for name, _run in prepared[-1]["passes"]:
            prepared[-1]["samples"][name] = {"wall": [], "cpu": []}

    load_before = read_load()
    started_all = wall_clock()
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
        jobs = [(entry, name, run) for entry in prepared
                for name, run in entry["passes"]]
        shift = round_index % len(jobs)
        for entry, name, run in jobs[shift:] + jobs[:shift]:
            wall_started = wall_clock()
            cpu_started = cpu_clock()
            count = run()
            cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
            wall_ms = max(0.0, wall_clock() - wall_started) * 1000
            if count != entry["sources"]:
                raise ValueError("合成イベント列の判定件数が不正")
            entry["samples"][name]["cpu"].append(cpu_ms)
            entry["samples"][name]["wall"].append(wall_ms)
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load()

    def stats(values):
        mean = statistics.fmean(values)
        return {
            "median": round(statistics.median(values), 4),
            "min": round(min(values), 4),
            "max": round(max(values), 4),
            "mean": round(mean, 4),
            "cv": round(statistics.pstdev(values) / mean, 4)
            if mean > 0 else None,
        }

    def share(part, whole):
        return round(part / whole * 100, 2) if whole > 0 else None

    out_lengths = []
    for entry in prepared:
        passes = {}
        for name, _run in entry["passes"]:
            cpu = stats(entry["samples"][name]["cpu"])
            wall = stats(entry["samples"][name]["wall"])
            passes[name] = {
                "cpu_ms": cpu,
                "wall_ms": wall,
                "cpu_us_per_source_median": round(
                    cpu["median"] * 1000 / entry["sources"], 4),
                "sources_per_cpu_second_median": round(
                    entry["sources"] / (cpu["median"] / 1000), 1)
                if cpu["median"] > 0 else None,
            }
        med = {name: passes[name]["cpu_ms"]["median"]
               for name in passes}
        judge_cpu = med["judge_proportional"]
        residual = (judge_cpu - med["profile_proportional"]
                    - med["judge_known_line"])
        out_lengths.append({
            "events": entry["events"],
            "sources": entry["sources"],
            "known_sources": entry["known_sources"],
            "known_fingerprints": entry["known_fingerprints"],
            "source_known_count": entry["source_known_count"],
            "known_count": entry["known_count"],
            "judge_fingerprint_set_builds":
                entry["sources"] - entry["source_known_count"],
            "decision_counts": entry["decision_counts"],
            "judge_build_elements": entry["judge_build_elements"],
            "profile_build_elements":
                entry["profile_build_elements"],
            "judge_over_profile_build_elements_ratio": round(
                entry["judge_build_elements"]
                / entry["profile_build_elements"], 4),
            "passes": passes,
            "judge_over_profile_cpu_ratio": round(
                judge_cpu / med["profile_proportional"], 4)
            if med["profile_proportional"] > 0 else None,
            "profile_share_of_judge_pct": share(
                med["profile_proportional"], judge_cpu),
            "judge_known_line_share_of_judge_pct": share(
                med["judge_known_line"], judge_cpu),
            "judge_build_share_of_judge_pct": share(
                med["judge_set_build_pattern"], judge_cpu),
            "profile_build_share_of_judge_pct": share(
                med["profile_set_build_pattern"], judge_cpu),
            "double_build_share_of_judge_pct": share(
                med["double_set_build_pattern"], judge_cpu),
            "judge_build_over_profile_build_cpu_ratio": round(
                med["judge_set_build_pattern"]
                / med["profile_set_build_pattern"], 4)
            if med["profile_set_build_pattern"] > 0 else None,
            "residual_judge_minus_profile_minus_known_line_ms":
                round(residual, 4),
            "residual_share_of_judge_pct": share(residual, judge_cpu),
            "estimated_judge_cpu_without_judge_build_ms": round(
                judge_cpu - med["judge_set_build_pattern"], 4),
            "estimated_judge_cpu_without_profile_build_ms": round(
                judge_cpu - med["profile_set_build_pattern"], 4),
            "estimated_judge_cpu_without_double_build_ms": round(
                judge_cpu - med["double_set_build_pattern"], 4),
        })

    scaling = []
    for before, after in zip(out_lengths, out_lengths[1:]):
        length_ratio = after["events"] / before["events"]
        for name in before["passes"]:
            cpu_before = before["passes"][name]["cpu_ms"]["median"]
            cpu_after = after["passes"][name]["cpu_ms"]["median"]
            ratio = cpu_after / cpu_before if cpu_before > 0 else None
            scaling.append({
                "from_events": before["events"],
                "to_events": after["events"],
                "pass": name,
                "cpu_median_ratio": round(ratio, 4)
                if ratio is not None else None,
                "exponent": round(
                    math.log(ratio) / math.log(length_ratio), 4)
                if ratio and ratio > 0 else None,
            })

    return {
        "synthetic": True,
        "events_per_source": events_per_source,
        "repeats": repeats,
        "load_before": load_before,
        "load_after": load_after,
        "elapsed_wall_ms": round(elapsed_ms, 3),
        "lengths": out_lengths,
        "scaling": scaling,
    }



def _synthetic_aggregate_events(events, events_per_source):
    """aggregate 内訳測定用の合成イベント列を作る。

    結果の内訳は (接続元番号+位置) % 10 で決め、密度
    (1接続元あたり件数) を変えても全体の成功7割・失敗2割・
    無効1割が保たれるようにする。生値は測定内だけに置く。
    """
    sources = events // events_per_source
    rows = []
    set_add_calls = 0
    for index in range(sources):
        source = f"10.{index // 65536 % 256}.{index // 256 % 256}." \
            f"{index % 256}"
        fingerprint = f"SHA256:synthetic{index:06d}"
        for position in range(events_per_source):
            kind = (index + position) % 10
            ts = f"2026-12-11T{position % 24:02d}:" \
                f"{position % 60:02d}:00"
            if kind < 7:
                rows.append(SshEvent(
                    "success", f"synthetic{(index + position) % 3}",
                    source, "publickey", fingerprint, "synthetic",
                    ts, position % 24))
                # users/methods/fingerprints/hosts +
                # success_methods/success_fingerprints/success_hours
                set_add_calls += 7
            elif kind < 9:
                rows.append(SshEvent(
                    "failure", f"synthetic{(index + position) % 3}",
                    source, "password", "", "synthetic", ts,
                    position % 24))
                set_add_calls += 3
            else:
                rows.append(SshEvent(
                    "invalid", f"synthetic{(index + position) % 3}",
                    source, "", "", "synthetic", ts,
                    position % 24))
                set_add_calls += 2
    return rows, set_add_calls


def _aggregate_no_sort(events):
    """aggregate の集計ループだけの複製 (末尾ソートなし)。"""
    by_source = {}
    for event in events:
        agg = by_source.get(event.source_ip)
        if agg is None:
            agg = by_source[event.source_ip] = SourceAggregate(
                source_ip=event.source_ip)
        agg.attempts += 1
        if event.result == "success":
            agg.successes += 1
            agg.trailing_failures = 0
            if event.method:
                agg.success_methods.add(event.method)
            if event.fingerprint:
                agg.success_fingerprints.add(event.fingerprint)
            if event.hour is not None:
                agg.success_hours.add(event.hour)
        elif event.result == "failure":
            agg.failures += 1
            agg.trailing_failures += 1
        else:
            agg.invalid_users += 1
            agg.trailing_failures += 1
        agg.users.add(event.user)
        if event.method:
            agg.methods.add(event.method)
        if event.fingerprint:
            agg.fingerprints.add(event.fingerprint)
        if event.host:
            agg.hosts.add(event.host)
        if event.ts:
            if not agg.first_ts or event.ts < agg.first_ts:
                agg.first_ts = event.ts
            if event.ts > agg.last_ts:
                agg.last_ts = event.ts
    return list(by_source.values())


def measure_aggregate_breakdown(
        lengths=(2000, 20000), densities=(1, 10, 100), repeats=10, *,
        wall_clock=time.perf_counter, cpu_clock=time.process_time,
        between_rounds=None, load_fn=os.getloadavg) -> dict:
    """aggregate の内訳を接続元密度で振って合成列で実測する。

    総イベント数を固定し、1接続元あたり件数 (密度) を変える。
    パスは aggregate 全体 / ソートなし集計ループの複製 /
    件数と時刻だけ数える集計 (集合追加なし・集計オブジェクト
    生成なし) / 集合追加だけ (事前に満たした集合への再追加で、
    接続元引き当てを含む) / 集計オブジェクト生成だけ
    (接続元ごとに集合7個) / source_hash ソートだけ /
    source_hash 計算だけ、の7つ。全体から各部を引いた残差は
    集計オブジェクト生成 (接続元ごとに集合7個) や工程間の
    干渉を含む近似で、シェアの合計が100%になる保証はない。
    合成データのみで実ログ・台帳には触れず、集計経路は変えない。
    順序は回ごとに回す。
    """
    if (not isinstance(lengths, (list, tuple)) or not lengths
            or any(type(n) is not int or n <= 0 for n in lengths)
            or list(lengths) != sorted(set(lengths))):
        raise ValueError("lengths が不正")
    if (not isinstance(densities, (list, tuple)) or not densities
            or any(type(n) is not int or n <= 0 for n in densities)
            or list(densities) != sorted(set(densities))):
        raise ValueError("densities が不正")
    if type(repeats) is not int or repeats <= 0:
        raise ValueError("repeats が不正")
    if any(n % (d * 10) for n in lengths for d in densities):
        raise ValueError(
            "lengths は各密度で結果内訳へ等分できなければならない")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    def read_load():
        try:
            value = float(load_fn()[0])
        except Exception:
            return None
        return round(value, 3) if value == value else None

    set_fields = ("users", "methods", "fingerprints", "hosts",
                  "success_hours", "success_methods",
                  "success_fingerprints")
    prepared = []
    for events in lengths:
        for density in densities:
            rows, set_add_calls = _synthetic_aggregate_events(
                events, density)
            sources = events // density
            full = aggregate(rows)
            no_sort = _aggregate_no_sort(rows)
            if len(rows) != events or len(full) != sources \
                    or len(no_sort) != sources:
                raise ValueError("合成イベント列が不正")
            full_by_ip = {agg.source_ip: agg for agg in full}
            for agg in no_sort:
                other = full_by_ip[agg.source_ip]
                if (agg.attempts, agg.successes, agg.failures,
                        agg.invalid_users, agg.trailing_failures,
                        agg.first_ts, agg.last_ts) != (
                        other.attempts, other.successes,
                        other.failures, other.invalid_users,
                        other.trailing_failures, other.first_ts,
                        other.last_ts) or any(
                        getattr(agg, name) != getattr(other, name)
                        for name in set_fields):
                    raise ValueError("ソートなし複製が全体と一致しない")
            result_counts = Counter(event.result for event in rows)
            if result_counts != Counter({
                    "success": events * 7 // 10,
                    "failure": events * 2 // 10,
                    "invalid": events // 10}):
                raise ValueError("合成イベント列の結果内訳が不正")
            set_elements = sum(
                len(getattr(agg, name))
                for agg in full for name in set_fields)
            # 集合追加だけのパスの事前構築。1回流して全体と
            # 集合が一致することを確かめてから測る (再追加の測定)。
            preset = {agg.source_ip: SourceAggregate(
                source_ip=agg.source_ip) for agg in no_sort}

            def run_set_adds(rows=rows, preset=preset,
                             sources=sources):
                for event in rows:
                    agg = preset[event.source_ip]
                    if event.result == "success":
                        if event.method:
                            agg.success_methods.add(event.method)
                        if event.fingerprint:
                            agg.success_fingerprints.add(
                                event.fingerprint)
                        if event.hour is not None:
                            agg.success_hours.add(event.hour)
                    agg.users.add(event.user)
                    if event.method:
                        agg.methods.add(event.method)
                    if event.fingerprint:
                        agg.fingerprints.add(event.fingerprint)
                    if event.host:
                        agg.hosts.add(event.host)
                return sources

            run_set_adds()
            for ip, agg in preset.items():
                if any(getattr(agg, name)
                       != getattr(full_by_ip[ip], name)
                       for name in set_fields):
                    raise ValueError("集合追加だけの複製が一致しない")

            def run_full(rows=rows):
                return len(aggregate(rows))

            def run_no_sort(rows=rows):
                return len(_aggregate_no_sort(rows))

            def run_counting(rows=rows, sources=sources):
                counts = {}
                for event in rows:
                    entry = counts.get(event.source_ip)
                    if entry is None:
                        entry = counts[event.source_ip] = \
                            [0, 0, 0, 0, 0, "", ""]
                    entry[0] += 1
                    if event.result == "success":
                        entry[1] += 1
                        entry[4] = 0
                    elif event.result == "failure":
                        entry[2] += 1
                        entry[4] += 1
                    else:
                        entry[3] += 1
                        entry[4] += 1
                    if event.ts:
                        if not entry[5] or event.ts < entry[5]:
                            entry[5] = event.ts
                        if event.ts > entry[6]:
                            entry[6] = event.ts
                return sources if len(counts) == sources else -1

            def run_creation(sources=sources):
                return len([SourceAggregate(source_ip="synthetic")
                            for _ in range(sources)])

            def run_sort(aggregates=no_sort):
                return len(sorted(
                    aggregates, key=lambda a: a.source_hash))

            def run_hash(aggregates=no_sort, sources=sources):
                total = sum(len(agg.source_hash)
                            for agg in aggregates)
                return sources if total > 0 else -1

            prepared.append({
                "events": events,
                "density": density,
                "sources": sources,
                "result_counts": dict(sorted(result_counts.items())),
                "set_add_calls": set_add_calls,
                "set_elements": set_elements,
                "passes": [
                    ("aggregate_full", run_full),
                    ("aggregate_no_sort", run_no_sort),
                    ("counting_only", run_counting),
                    ("set_adds_only", run_set_adds),
                    ("aggregate_creation_only", run_creation),
                    ("sort_by_source_hash", run_sort),
                    ("source_hash_only", run_hash),
                ],
                "samples": {},
            })
            for name, _run in prepared[-1]["passes"]:
                prepared[-1]["samples"][name] = {"wall": [], "cpu": []}

    load_before = read_load()
    started_all = wall_clock()
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
        jobs = [(entry, name, run) for entry in prepared
                for name, run in entry["passes"]]
        shift = round_index % len(jobs)
        for entry, name, run in jobs[shift:] + jobs[:shift]:
            wall_started = wall_clock()
            cpu_started = cpu_clock()
            count = run()
            cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
            wall_ms = max(0.0, wall_clock() - wall_started) * 1000
            if count != entry["sources"]:
                raise ValueError("合成イベント列の集計件数が不正")
            entry["samples"][name]["cpu"].append(cpu_ms)
            entry["samples"][name]["wall"].append(wall_ms)
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load()

    def stats(values):
        mean = statistics.fmean(values)
        return {
            "median": round(statistics.median(values), 4),
            "min": round(min(values), 4),
            "max": round(max(values), 4),
            "mean": round(mean, 4),
            "cv": round(statistics.pstdev(values) / mean, 4)
            if mean > 0 else None,
        }

    def share(part, whole):
        return round(part / whole * 100, 2) if whole > 0 else None

    out_rows = []
    for entry in prepared:
        passes = {}
        for name, _run in entry["passes"]:
            cpu = stats(entry["samples"][name]["cpu"])
            wall = stats(entry["samples"][name]["wall"])
            passes[name] = {
                "cpu_ms": cpu,
                "wall_ms": wall,
                "cpu_us_per_event_median": round(
                    cpu["median"] * 1000 / entry["events"], 4),
                "cpu_us_per_source_median": round(
                    cpu["median"] * 1000 / entry["sources"], 4),
                "events_per_cpu_second_median": round(
                    entry["events"] / (cpu["median"] / 1000), 1)
                if cpu["median"] > 0 else None,
            }
        med = {name: passes[name]["cpu_ms"]["median"]
               for name in passes}
        full_cpu = med["aggregate_full"]
        residual_sort = full_cpu - med["aggregate_no_sort"] \
            - med["sort_by_source_hash"]
        residual_loop = med["aggregate_no_sort"] \
            - med["counting_only"] - med["set_adds_only"]
        residual_loop_creation = residual_loop \
            - med["aggregate_creation_only"]
        out_rows.append({
            "events": entry["events"],
            "events_per_source": entry["density"],
            "sources": entry["sources"],
            "result_counts": entry["result_counts"],
            "set_add_calls": entry["set_add_calls"],
            "set_add_calls_per_event": round(
                entry["set_add_calls"] / entry["events"], 4),
            "set_elements": entry["set_elements"],
            "set_elements_per_source": round(
                entry["set_elements"] / entry["sources"], 4),
            "passes": passes,
            "no_sort_share_of_full_pct": share(
                med["aggregate_no_sort"], full_cpu),
            "counting_share_of_full_pct": share(
                med["counting_only"], full_cpu),
            "set_adds_share_of_full_pct": share(
                med["set_adds_only"], full_cpu),
            "creation_share_of_full_pct": share(
                med["aggregate_creation_only"], full_cpu),
            "sort_share_of_full_pct": share(
                med["sort_by_source_hash"], full_cpu),
            "hash_share_of_full_pct": share(
                med["source_hash_only"], full_cpu),
            "hash_share_of_sort_pct": share(
                med["source_hash_only"], med["sort_by_source_hash"]),
            "residual_full_minus_no_sort_minus_sort_ms":
                round(residual_sort, 4),
            "residual_full_minus_no_sort_minus_sort_pct":
                share(residual_sort, full_cpu),
            "residual_no_sort_minus_counting_minus_set_adds_ms":
                round(residual_loop, 4),
            "residual_no_sort_minus_counting_minus_set_adds_pct":
                share(residual_loop, full_cpu),
            "residual_after_creation_ms":
                round(residual_loop_creation, 4),
            "residual_after_creation_pct":
                share(residual_loop_creation, full_cpu),
        })

    return {
        "synthetic": True,
        "repeats": repeats,
        "load_before": load_before,
        "load_after": load_after,
        "elapsed_wall_ms": round(elapsed_ms, 3),
        "rows": out_rows,
    }


def _synthetic_parse_lines(count, mix, target_chars, placement):
    """parse_lines 測定用の合成ログ行を作る。

    mix は (成功, 失敗, 無関係) の比率で、合計で割り切れる
    件数だけ作る。行長は filler 語で target_chars へそろえる。
    placement="suffix" は認証文の後ろ、"prefix" は syslog
    ヘッドと認証文の間へ filler を置く。長さの効き方は
    filler の位置で変わるため両方を分けて測る。生値は
    測定内だけに置き、集計へは件数と長さしか持ち込まない。
    """
    kinds = ("success", "failure", "unrelated")
    slots = []
    for kind, share in zip(kinds, mix):
        for index in range(share):
            slots.append(((index + 0.5) / share, kind))
    pattern = [kind for _pos, kind in sorted(slots)]
    rows = []
    for index in range(count):
        kind = pattern[index % len(pattern)]
        user = f"synthetic{index % 1000:03d}"
        source = f"10.0.{index // 256 % 256}.{index % 256}"
        port = 40000 + index % 20000
        head = "Dec 11 01:00:00 synthetic"
        if kind == "success":
            body = (f"sshd[123]: Accepted publickey for {user} "
                    f"from {source} port {port} ssh2: RSA "
                    f"SHA256:synthetic{index % 1000000:06d}")
        elif kind == "failure":
            body = (f"sshd[123]: Failed password for {user} "
                    f"from {source} port {port} ssh2")
        else:
            body = (f"sshd[123]: Connection closed by "
                    f"authenticating user {user} {source} "
                    f"port {port} [preauth]")
        base = f"{head} {body}"
        if len(base) > target_chars:
            raise ValueError(
                "target_chars が合成行の素の長さより短い")
        filler_unit = " filler"
        need = target_chars - len(base)
        filler = (filler_unit * (need // len(filler_unit) + 1))[:need]
        if placement == "suffix":
            rows.append(base + filler)
        else:
            rows.append(head + filler + " " + body)
    return rows


def measure_parse_lines_throughput(
        mixes=((10, 0, 0), (0, 10, 0), (0, 0, 10),
               (5, 2, 3), (1, 1, 8)),
        line_chars=(160, 512, 2048),
        placements=("suffix", "prefix"),
        lines=5000, repeats=7, *,
        wall_clock=time.perf_counter, cpu_clock=time.process_time,
        between_rounds=None, load_fn=os.getloadavg) -> dict:
    """parse_lines のスループットを比率と行長で振って実測する。

    成功・失敗・無関係行の比率 (mixes) と1行の長さ
    (line_chars) と filler の位置 (placements) を振り、
    条件ごとに CPU時間・壁時計・行/秒を出す。純粋な比率
    (10,0,0) 等が mixes にあれば、混在条件の単価が純粋条件の
    加重平均で予測できるか (measured_over_predicted_ratio)
    も出す。行長の効き方は filler の位置で変わる: 末尾の
    filler は成功行では認証文と指紋の一致より後ろにあるため
    走査されにくく、失敗・無関係行では一致しない正規表現が
    末尾まで走査する。合成データのみで実ログ・台帳には
    触れず、解析経路は変えない。順序は回ごとに回す。
    """
    if (not isinstance(mixes, (list, tuple)) or not mixes
            or any(not isinstance(mix, (list, tuple))
                   or len(mix) != 3
                   or any(type(n) is not int or n < 0 for n in mix)
                   or sum(mix) <= 0 for mix in mixes)
            or len({tuple(mix) for mix in mixes}) != len(mixes)):
        raise ValueError("mixes が不正")
    if (not isinstance(line_chars, (list, tuple)) or not line_chars
            or any(type(n) is not int or n <= 0 for n in line_chars)
            or list(line_chars) != sorted(set(line_chars))):
        raise ValueError("line_chars が不正")
    if (not isinstance(placements, (list, tuple)) or not placements
            or any(p not in ("suffix", "prefix") for p in placements)
            or len(set(placements)) != len(placements)):
        raise ValueError("placements が不正")
    if type(lines) is not int or lines <= 0:
        raise ValueError("lines が不正")
    if any(lines % sum(mix) for mix in mixes):
        raise ValueError("lines は各 mix の合計で割り切れなければならない")
    if type(repeats) is not int or repeats <= 0:
        raise ValueError("repeats が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    def read_load():
        try:
            value = float(load_fn()[0])
        except Exception:
            return None
        return round(value, 3) if value == value else None

    prepared = []
    for placement in placements:
        for target in line_chars:
            for mix in mixes:
                mix = tuple(mix)
                rows = _synthetic_parse_lines(
                    lines, mix, target, placement)
                if any(len(row) != target for row in rows):
                    raise ValueError("合成行の長さが不正")
                events = parse_lines(rows)
                result_counts = Counter(
                    event.result for event in events)
                expected = Counter()
                unit = lines // sum(mix)
                if mix[0]:
                    expected["success"] = mix[0] * unit
                if mix[1]:
                    expected["failure"] = mix[1] * unit
                if result_counts != expected:
                    raise ValueError("合成行の解析結果が比率と一致しない")
                if any(not event.fingerprint for event in events
                       if event.result == "success"):
                    raise ValueError("合成成功行に指紋がない")

                def run(rows=rows):
                    return len(parse_lines(rows))

                prepared.append({
                    "placement": placement,
                    "target_chars": target,
                    "mix": mix,
                    "events": len(events),
                    "result_counts": dict(sorted(
                        result_counts.items())),
                    "run": run,
                    "samples": {"wall": [], "cpu": []},
                })

    load_before = read_load()
    started_all = wall_clock()
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
        shift = round_index % len(prepared)
        for entry in prepared[shift:] + prepared[:shift]:
            wall_started = wall_clock()
            cpu_started = cpu_clock()
            count = entry["run"]()
            cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
            wall_ms = max(0.0, wall_clock() - wall_started) * 1000
            if count != entry["events"]:
                raise ValueError("合成行の解析件数が不正")
            entry["samples"]["cpu"].append(cpu_ms)
            entry["samples"]["wall"].append(wall_ms)
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load()

    def stats(values):
        mean = statistics.fmean(values)
        return {
            "median": round(statistics.median(values), 4),
            "min": round(min(values), 4),
            "max": round(max(values), 4),
            "mean": round(mean, 4),
            "cv": round(statistics.pstdev(values) / mean, 4)
            if mean > 0 else None,
        }

    out_rows = []
    for entry in prepared:
        cpu = stats(entry["samples"]["cpu"])
        wall = stats(entry["samples"]["wall"])
        out_rows.append({
            "placement": entry["placement"],
            "target_line_chars": entry["target_chars"],
            "mix": {"success": entry["mix"][0],
                    "failure": entry["mix"][1],
                    "unrelated": entry["mix"][2]},
            "lines": lines,
            "events": entry["events"],
            "result_counts": entry["result_counts"],
            "cpu_ms": cpu,
            "wall_ms": wall,
            "cpu_us_per_line_median": round(
                cpu["median"] * 1000 / lines, 4),
            "lines_per_cpu_second_median": round(
                lines / (cpu["median"] / 1000), 1)
            if cpu["median"] > 0 else None,
            "cpu_us_per_event_median": round(
                cpu["median"] * 1000 / entry["events"], 4)
            if entry["events"] else None,
        })

    # 純粋条件の単価から混在条件を予測し、加算性を見る
    pure = {}
    for row in out_rows:
        mix = row["mix"]
        kinds = [name for name, share in mix.items() if share]
        if len(kinds) == 1:
            pure[(row["placement"], row["target_line_chars"],
                  kinds[0])] = row["cpu_us_per_line_median"]
    for row in out_rows:
        mix = row["mix"]
        total = sum(mix.values())
        costs = [pure.get((row["placement"],
                           row["target_line_chars"], name))
                 for name in ("success", "failure", "unrelated")]
        if any(cost is None for cost, share
               in zip(costs, mix.values()) if share):
            row["predicted_us_per_line_from_pure"] = None
            row["measured_over_predicted_ratio"] = None
        else:
            predicted = sum(
                cost * share for cost, share
                in zip(costs, mix.values()) if share) / total
            row["predicted_us_per_line_from_pure"] = round(
                predicted, 4)
            row["measured_over_predicted_ratio"] = round(
                row["cpu_us_per_line_median"] / predicted, 4) \
                if predicted > 0 else None

    scaling = []
    by_key = {}
    for row in out_rows:
        by_key.setdefault(
            (row["placement"], tuple(row["mix"].values())),
            []).append(row)
    for (placement, mix), rows in by_key.items():
        rows = sorted(rows, key=lambda r: r["target_line_chars"])
        for before, after in zip(rows, rows[1:]):
            chars = (after["target_line_chars"]
                     - before["target_line_chars"])
            scaling.append({
                "placement": placement,
                "mix": {"success": mix[0], "failure": mix[1],
                        "unrelated": mix[2]},
                "from_line_chars": before["target_line_chars"],
                "to_line_chars": after["target_line_chars"],
                "cpu_us_per_line_ratio": round(
                    after["cpu_us_per_line_median"]
                    / before["cpu_us_per_line_median"], 4)
                if before["cpu_us_per_line_median"] > 0 else None,
                "slope_us_per_1000_chars": round(
                    (after["cpu_us_per_line_median"]
                     - before["cpu_us_per_line_median"])
                    / chars * 1000, 4),
            })

    return {
        "synthetic": True,
        "repeats": repeats,
        "lines_per_run": lines,
        "load_before": load_before,
        "load_after": load_after,
        "elapsed_wall_ms": round(elapsed_ms, 3),
        "rows": out_rows,
        "scaling": scaling,
    }


def _synthetic_identity_events(events):
    """同一性ハッシュ測定用の合成イベント列を作る。

    結果内訳は成功7割・失敗2割・無効1割で、時刻を1秒ずつ
    ずらして全件を一意にする。接続元・鍵は100組を回し、
    生値は測定内だけに置く。
    """
    rows = []
    for index in range(events):
        slot = index % 10
        source_index = index % 100
        source = f"10.{source_index // 256}.{source_index % 256}.1"
        day = 1 + index // 86400
        rest = index % 86400
        ts = (f"2026-12-{day:02d}T{rest // 3600:02d}:"
              f"{rest // 60 % 60:02d}:{rest % 60:02d}")
        if slot < 7:
            rows.append(SshEvent(
                "success", "synthetic-user", source, "publickey",
                f"SHA256:synthetic{source_index:06d}"
                "syntheticfingerprintvalue0123456789",
                "synthetic-host", ts, rest // 3600))
        elif slot < 9:
            rows.append(SshEvent(
                "failure", "synthetic-user", source, "password", "",
                "synthetic-host", ts, rest // 3600))
        else:
            rows.append(SshEvent(
                "invalid_user", "synthetic-user", source, "", "",
                "synthetic-host", ts, rest // 3600))
    return rows


def _identity_canonical(event) -> str:
    """SshEvent.identity と同じ canonical 文字列 (測定の内訳用)。

    identity 本体は変えず、測定前に sha256(canonical) が
    identity と全件一致することを確かめてから使う。
    """
    return json.dumps(
        [event.ts, event.host, event.result, event.user,
         event.source_ip, event.method, event.fingerprint],
        ensure_ascii=False, separators=(",", ":"))


def measure_record_shadow_identity_hash(
        lengths=(100, 1000, 10000, 20000), repeats=10, *,
        wall_clock=time.perf_counter, cpu_clock=time.process_time,
        between_rounds=None, load_fn=os.getloadavg) -> dict:
    """record_shadow の同一性ハッシュ計算だけを合成列で実測する。

    台帳追記・状態ファイル読み書きは除き、イベント数に対する
    CPU時間の伸びを5パスで見る: identity 全体 / canonical
    (JSON) 生成だけ / 事前生成した canonical の sha256 だけ /
    identity+新規重複判定 (seen 空、record_shadow の前半複製) /
    identity+既見照合 (seen がイベント数と同規模で全件 hit)。
    合成データのみで、実ログ・台帳・状態ファイルには触れない。
    負荷の時間変化が特定条件へ寄らないよう順序は回ごとに回す。
    """
    if (not isinstance(lengths, (list, tuple)) or not lengths
            or any(type(n) is not int or n <= 0 for n in lengths)
            or list(lengths) != sorted(set(lengths))):
        raise ValueError("lengths が不正")
    if any(n % 10 for n in lengths):
        raise ValueError("lengths は結果内訳7:2:1へ分けられなければならない")
    if type(repeats) is not int or repeats <= 0:
        raise ValueError("repeats が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    def read_load():
        try:
            value = float(load_fn()[0])
        except Exception:
            return None
        return round(value, 3) if value == value else None

    prepared = []
    for events in lengths:
        rows = _synthetic_identity_events(events)
        canonicals = [_identity_canonical(event) for event in rows]
        identities = [event.identity() for event in rows]
        if len(set(identities)) != events:
            raise ValueError("合成イベント列が一意でない")
        if any(hashlib.sha256(c.encode("utf-8")).hexdigest() != i
               for c, i in zip(canonicals, identities)):
            raise ValueError("canonical 複製が identity と一致しない")
        result_counts = Counter(event.result for event in rows)
        if dict(result_counts) != {
                "success": events * 7 // 10,
                "failure": events * 2 // 10,
                "invalid_user": events // 10}:
            raise ValueError("合成イベント列の結果内訳が不正")
        canonical_bytes = [c.encode("utf-8") for c in canonicals]
        seen_all = set(identities)

        def run_identity(rows=rows):
            total = 0
            for event in rows:
                total += len(event.identity())
            return total // 64

        def run_canonical(rows=rows, events=events):
            total = 0
            for event in rows:
                total += len(_identity_canonical(event))
            return events if total > 0 else 0

        def run_sha256(canonical_bytes=canonical_bytes):
            total = 0
            for blob in canonical_bytes:
                total += len(hashlib.sha256(blob).hexdigest())
            return total // 64

        def run_fresh_dedup(rows=rows):
            seen, fresh, fresh_hashes = set(), [], set()
            for event in rows:
                identity = event.identity()
                if identity in seen or identity in fresh_hashes:
                    continue
                fresh.append(event)
                fresh_hashes.add(identity)
            return len(fresh)

        def run_seen_hit(rows=rows, seen_all=seen_all):
            fresh_hashes, hits = set(), 0
            for event in rows:
                identity = event.identity()
                if identity in seen_all or identity in fresh_hashes:
                    hits += 1
                    continue
                fresh_hashes.add(identity)
            return hits

        prepared.append({
            "events": events,
            "result_counts": dict(sorted(result_counts.items())),
            "canonical_chars_mean": round(
                statistics.fmean(len(c) for c in canonicals), 2),
            "canonical_chars_min": min(len(c) for c in canonicals),
            "canonical_chars_max": max(len(c) for c in canonicals),
            "passes": [
                ("identity_only", run_identity),
                ("canonical_only", run_canonical),
                ("sha256_only", run_sha256),
                ("identity_fresh_dedup", run_fresh_dedup),
                ("identity_seen_hit", run_seen_hit),
            ],
            "samples": {},
        })
        for name, _run in prepared[-1]["passes"]:
            prepared[-1]["samples"][name] = {"wall": [], "cpu": []}

    load_before = read_load()
    started_all = wall_clock()
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
        jobs = [(entry, name, run) for entry in prepared
                for name, run in entry["passes"]]
        shift = round_index % len(jobs)
        for entry, name, run in jobs[shift:] + jobs[:shift]:
            wall_started = wall_clock()
            cpu_started = cpu_clock()
            count = run()
            cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
            wall_ms = max(0.0, wall_clock() - wall_started) * 1000
            if count != entry["events"]:
                raise ValueError("合成イベント列の処理件数が不正")
            entry["samples"][name]["cpu"].append(cpu_ms)
            entry["samples"][name]["wall"].append(wall_ms)
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load()

    def stats(values):
        mean = statistics.fmean(values)
        return {
            "median": round(statistics.median(values), 4),
            "min": round(min(values), 4),
            "max": round(max(values), 4),
            "mean": round(mean, 4),
            "cv": round(statistics.pstdev(values) / mean, 4)
            if mean > 0 else None,
        }

    out_lengths = []
    for entry in prepared:
        passes = {}
        for name, _run in entry["passes"]:
            cpu = stats(entry["samples"][name]["cpu"])
            wall = stats(entry["samples"][name]["wall"])
            passes[name] = {
                "cpu_ms": cpu,
                "wall_ms": wall,
                "cpu_us_per_event_median": round(
                    cpu["median"] * 1000 / entry["events"], 4),
                "events_per_cpu_second_median": round(
                    entry["events"] / (cpu["median"] / 1000), 1)
                if cpu["median"] > 0 else None,
            }
        identity_cpu = passes["identity_only"]["cpu_ms"]["median"]

        def share(name):
            return round(
                passes[name]["cpu_ms"]["median"] / identity_cpu * 100, 2) \
                if identity_cpu > 0 else None

        out_lengths.append({
            "events": entry["events"],
            "result_counts": entry["result_counts"],
            "canonical_chars_mean": entry["canonical_chars_mean"],
            "canonical_chars_min": entry["canonical_chars_min"],
            "canonical_chars_max": entry["canonical_chars_max"],
            "passes": passes,
            "canonical_share_of_identity_pct": share("canonical_only"),
            "sha256_share_of_identity_pct": share("sha256_only"),
            "residual_identity_minus_parts_ms": round(
                identity_cpu
                - passes["canonical_only"]["cpu_ms"]["median"]
                - passes["sha256_only"]["cpu_ms"]["median"], 4),
            "fresh_dedup_over_identity_pct": share(
                "identity_fresh_dedup"),
            "seen_hit_over_identity_pct": share("identity_seen_hit"),
        })

    scaling = []
    for before, after in zip(out_lengths, out_lengths[1:]):
        length_ratio = after["events"] / before["events"]
        for name in before["passes"]:
            cpu_before = before["passes"][name]["cpu_ms"]["median"]
            cpu_after = after["passes"][name]["cpu_ms"]["median"]
            ratio = cpu_after / cpu_before if cpu_before > 0 else None
            scaling.append({
                "from_events": before["events"],
                "to_events": after["events"],
                "pass": name,
                "cpu_median_ratio": round(ratio, 4)
                if ratio is not None else None,
                "exponent": round(
                    math.log(ratio) / math.log(length_ratio), 4)
                if ratio and ratio > 0 else None,
                "cpu_us_per_event_before": before["passes"][name][
                    "cpu_us_per_event_median"],
                "cpu_us_per_event_after": after["passes"][name][
                    "cpu_us_per_event_median"],
            })

    return {
        "synthetic": True,
        "repeats": repeats,
        "load_before": load_before,
        "load_after": load_after,
        "elapsed_wall_ms": round(elapsed_ms, 3),
        "lengths": out_lengths,
        "scaling": scaling,
    }


def _load_state(path: str) -> set:
    if not os.path.exists(path):
        return set()
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    seen = data.get("seen_event_hashes") if isinstance(data, dict) \
        else None
    if not isinstance(seen, list) or not all(
            isinstance(h, str) for h in seen):
        raise ValueError("guardian 状態ファイルが壊れている")
    return set(seen)


def _save_state(path: str, seen: set) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"seen_event_hashes": sorted(seen)}, f,
                      ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fchmod(f.fileno(), 0o600)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    # 本体の fsync と os.replace だけでは、差し替え後の
    # ディレクトリ登録が停電・クラッシュで旧ファイルへ戻り、
    # 既読イベントが未読へ戻って再通知されうる。親ディレクトリも
    # 固定してから保存完了とし、固定に失敗したら成功にしない
    # (差し替え自体は済んでいるため新しい状態は残る)。
    # 保存先は例外文に出さない
    try:
        fd = os.open(parent,
                     os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        raise OSError("guardian 状態の保存先を固定できない") from None


def record_shadow(events, *, ledger_path: str = ledger.DEFAULT_LEDGER,
                  state_path: str = DEFAULT_STATE,
                  known_sources=(), known_fingerprints=(),
                  off_hours=(), tier: str = "light") -> dict:
    """新規イベントだけを集計して台帳へ残す。影モードで作用なし。

    接続元ごとに1行。IP・ユーザー名・生ログは残さず、
    ハッシュと件数だけを detail に入れる。台帳へ書けなければ
    例外を上げ、状態ファイルは進めない。
    """
    seen = _load_state(state_path)
    fresh = []
    fresh_hashes = set()
    for event in events:
        identity = event.identity()
        if identity in seen or identity in fresh_hashes:
            continue
        fresh.append(event)
        fresh_hashes.add(identity)
    rows = []
    for agg in aggregate(fresh):
        decision = judge(
            agg, known_sources=known_sources,
            known_fingerprints=known_fingerprints,
            off_hours=off_hours)
        canonical = json.dumps(
            [agg.source_hash, agg.attempts, agg.successes,
             agg.failures, agg.invalid_users,
             sorted(_hash(u) for u in agg.users),
             sorted(agg.fingerprints), agg.first_ts, agg.last_ts],
            ensure_ascii=False, separators=(",", ":"))
        row = ledger.append(
            ledger_path, tier=tier, source=SOURCE, actor=ACTOR,
            action=ACTION, decision=decision, input_text=canonical,
            target=agg.source_hash[:16], result="observed",
            policy_version=policy.POLICY_VERSION,
            detail={
                "attempts": agg.attempts,
                "successes": agg.successes,
                "failures": agg.failures,
                "invalid_users": agg.invalid_users,
                "users": len(agg.users),
                "hosts": len(agg.hosts),
                # 集計CSVの時刻帯特徴量用。時だけを24ビットの
                # マスクで残し、分秒は残さない
                "success_hour_mask": sum(
                    1 << h for h in agg.success_hours),
                "known": agg.source_ip in set(known_sources)
                or bool(agg.fingerprints
                        & set(known_fingerprints)),
            })
        rows.append({
            "task_id": row["task_id"],
            "source_hash": agg.source_hash[:16],
            "verdict": decision.verdict,
            "rule_id": decision.rule_id,
            "attempts": agg.attempts,
            "successes": agg.successes,
            "failures": agg.failures,
            "invalid_users": agg.invalid_users,
        })
    if fresh_hashes:
        _save_state(state_path, seen | fresh_hashes)
    return {
        "events": len(events),
        "new_events": len(fresh),
        "sources": len(rows),
        "boundary": sum(1 for r in rows
                        if r["verdict"] == policy.BOUNDARY),
        "allow": sum(1 for r in rows
                     if r["verdict"] == policy.ALLOW),
        "rows": rows,
    }


def collect_files(paths) -> list:
    """ログファイル群を読む。読めないファイルは例外で止める。"""
    events = []
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as f:
            events.extend(parse_lines(f))
    return events


DEFAULT_BASELINE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "guardian-baseline.json")


def load_baseline(path: str = DEFAULT_BASELINE) -> dict:
    """既知接続元・既知鍵指紋・時間外のベースラインを読む。

    無ければ空。形が崩れていれば止める (黙って全件 boundary に
    したり、全件 allow にしたりしない)。
    """
    if not os.path.exists(path):
        return {"known_sources": [], "known_fingerprints": [],
                "off_hours": []}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("guardian ベースラインが壊れている")
    out = {}
    for key in ("known_sources", "known_fingerprints"):
        value = data.get(key, [])
        if not isinstance(value, list) or not all(
                isinstance(v, str) for v in value):
            raise ValueError("guardian ベースラインが壊れている")
        out[key] = value
    hours = data.get("off_hours", [])
    if not isinstance(hours, list) or not all(
            isinstance(h, int) and 0 <= h <= 23 for h in hours):
        raise ValueError("guardian ベースラインが壊れている")
    out["off_hours"] = hours
    return out


# --- orina init: baseline の自動生成 (導入5分化) ---
# 手書き JSON を消すため、直近の成功ログインと authorized_keys の
# 公開鍵指紋から既知接続元・既知鍵を組み立てる。ただし成功した
# 攻撃者をそのまま既知にしないよう、無効ユーザー試行がある接続元と
# 失敗急増 (FAILURE_BURST 以上) の接続元は成功していても入れない。
# それでも「過去に成功した = 本人」とは限らないため、呼び出し側は
# 件数だけ出して確認を促し、生の IP・指紋は画面へ出さない。
_AUTHORIZED_KEYS_MAX_BYTES = 1024 * 1024
_KEY_TYPES = ("ssh-", "ecdsa-", "sk-")


def authorized_key_fingerprints(paths) -> tuple:
    """authorized_keys 群から公開鍵の SHA256 指紋を計算する。

    読むのは公開鍵だけ。形の崩れた行は数だけ返して飛ばし、
    中身は例外文にも戻り値にも出さない。戻り値は
    (指紋の昇順リスト, 飛ばした行数)。
    """
    fingerprints, skipped = set(), 0
    for path in paths:
        with open(path, "rb") as f:
            raw = f.read(_AUTHORIZED_KEYS_MAX_BYTES + 1)
        if len(raw) > _AUTHORIZED_KEYS_MAX_BYTES:
            raise ValueError("authorized_keys が大きすぎる (上限 1MiB)")
        for line in raw.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            tokens = line.split()
            index = next((i for i, t in enumerate(tokens)
                          if t.startswith(_KEY_TYPES)), None)
            blob = None
            if index is not None and index + 1 < len(tokens):
                try:
                    blob = base64.b64decode(tokens[index + 1],
                                            validate=True)
                except ValueError:
                    blob = None
            key_type = tokens[index].encode() if index is not None else b""
            if (not blob or len(blob) < 4 + len(key_type)
                    or int.from_bytes(blob[:4], "big") != len(key_type)
                    or blob[4:4 + len(key_type)] != key_type):
                skipped += 1
                continue
            digest = base64.b64encode(
                hashlib.sha256(blob).digest()).decode().rstrip("=")
            fingerprints.add(f"SHA256:{digest}")
    return sorted(fingerprints), skipped


def build_baseline(events, authorized_fingerprints=()) -> tuple:
    """成功ログインと公開鍵指紋から baseline と件数サマリを作る。

    入れるのは成功があり、無効ユーザー試行が無く、失敗が
    FAILURE_BURST 未満の接続元と、その成功鍵指紋、および
    authorized_keys の指紋。除外した成功接続元は件数だけ返す。
    """
    for fingerprint in authorized_fingerprints:
        if not isinstance(fingerprint, str) or not _FINGERPRINT.fullmatch(
                fingerprint):
            raise ValueError("鍵指紋の形が違う")
    sources, log_fingerprints = [], set()
    excluded_sources = excluded_successes = successes = 0
    for agg in aggregate(events):
        successes += agg.successes
        if not agg.successes:
            continue
        if agg.invalid_users or agg.failures >= FAILURE_BURST:
            excluded_sources += 1
            excluded_successes += agg.successes
            continue
        sources.append(agg.source_ip)
        log_fingerprints |= agg.success_fingerprints
    fingerprints = sorted(log_fingerprints
                          | set(authorized_fingerprints))
    baseline = {
        "known_sources": sorted(sources, key=_hash),
        "known_fingerprints": fingerprints,
        "off_hours": [],
    }
    summary = {
        "events": len(events),
        "successes": successes,
        "sources": len(sources),
        "fingerprints": len(fingerprints),
        "log_fingerprints": len(log_fingerprints),
        "authorized_fingerprints": len(set(authorized_fingerprints)),
        "excluded_sources": excluded_sources,
        "excluded_successes": excluded_successes,
    }
    return baseline, summary


def write_baseline(path: str, baseline: dict) -> None:
    """baseline を 0600 で書く。既存は上書きしない。"""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(baseline, f, ensure_ascii=False, indent=2)
        f.write("\n")


# Windows OpenSSH のイベントログ取得は固定コマンドだけを使う。
# 対象ホストと鍵の置き場は呼び出し側が渡し、遠隔で実行する
# 内容はここで固定する (任意コマンド実行の入口にしない)。
_WINDOWS_REMOTE = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
    "Get-WinEvent -LogName 'OpenSSH/Operational' -MaxEvents {max_events} "
    "| Where-Object {{ $_.Message -match 'Accepted|Failed|Invalid user' }} "
    "| ForEach-Object {{ $_.TimeCreated.ToString('yyyy-MM-ddTHH:mm:ss') "
    "+ ' ' + $_.Message }}")


def collect_windows_ssh(target: str, *, known_hosts: str = "",
                        proxy_command: str = "",
                        identity: str = "",
                        max_events: int = 1000) -> list:
    """Windows機へSSHしてOpenSSH認証ログを読む。読み取りのみ。"""
    if not target or any(c in target for c in " \t;|&$`"):
        raise ValueError("SSH対象が不正")
    if not 1 <= int(max_events) <= 10000:
        raise ValueError("max_events が範囲外")
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20"]
    if identity:
        cmd += ["-i", identity, "-o", "IdentitiesOnly=yes"]
    if known_hosts:
        cmd += ["-o", f"UserKnownHostsFile={known_hosts}"]
    if proxy_command:
        cmd += ["-o", f"ProxyCommand={proxy_command}"]
    cmd += [target, _WINDOWS_REMOTE.format(max_events=int(max_events))]
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=120, check=False)
    if proc.returncode != 0:
        raise OSError(
            f"Windows SSHログ取得が失敗した (exit {proc.returncode})")
    return parse_lines(proc.stdout.splitlines())


def collect_journal(since: str = "24 hours ago") -> list:
    """journald の sshd ログを読む。固定引数のみ、シェルは使わない。"""
    proc = subprocess.run(
        ["journalctl", "--no-pager", "-o", "short-iso",
         "_COMM=sshd", "--since", since],
        capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode != 0:
        raise OSError(
            f"journalctl が失敗した (exit {proc.returncode})")
    return parse_lines(proc.stdout.splitlines())


def false_positive_report(rows, *, chain_ok: bool = True) -> dict:
    """boundary 行への本人の反応から誤報率を出す。

    ok = 問題なし = 誤報。fix / stop = 本物として数える。
    反応が MIN_RATE_SAMPLE 件未満の間は率を出さず件数だけ返す
    (feedback と同じ物差し)。対応する観測行が無い反応は数えない。
    fix は内訳 (judgment / wording / unspecified) も最新申告だけで
    数え、誤報率と並べて返す。分類なしの旧 fix は unspecified。
    """
    observations = {}
    latest = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        task_id = row.get("task_id") or ""
        if row.get("action") == ACTION and task_id:
            observations[task_id] = row
        elif row.get("action") == feedback.FEEDBACK_ACTION \
                and task_id and row.get("result") in feedback.REACTIONS:
            latest[task_id] = (row["result"], feedback.fix_kind_of(row))
    boundary = {tid: row for tid, row in observations.items()
                if row.get("decision") == policy.BOUNDARY}
    by_rule = {}
    reactions = Counter()
    fix_kinds = Counter()
    reacted = false_positives = 0
    for task_id, row in boundary.items():
        reaction, fix_kind = latest.get(task_id, ("none", ""))
        rule_id = row.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id \
                or len(rule_id) > 64:
            rule_id = "unknown"
        counts = by_rule.setdefault(rule_id, Counter())
        counts[reaction] += 1
        reactions[reaction] += 1
        if reaction in ("ok", "fix", "stop"):
            reacted += 1
            if reaction == "ok":
                false_positives += 1
            elif reaction == "fix":
                fix_kinds[fix_kind] += 1
    return {
        "observations": len(observations),
        "boundary": len(boundary),
        "allow": len(observations) - len(boundary),
        "reacted": reacted,
        "reactions": {name: reactions.get(name, 0)
                      for name in ("ok", "fix", "stop", "none")},
        "false_positives": false_positives,
        "fix_kinds": {name: fix_kinds.get(name, 0)
                      for name in feedback.FIX_KIND_KEYS},
        "false_positive_rate": (
            false_positives / reacted
            if reacted >= MIN_RATE_SAMPLE else None),
        "by_rule": {rule: dict(counts)
                    for rule, counts in sorted(by_rule.items())},
        "chain_ok": chain_ok,
    }


def report(path: str = ledger.DEFAULT_LEDGER) -> dict:
    ok, rows, _reason = ledger.verified_rows(path)
    return false_positive_report(rows, chain_ok=ok)
