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
import codecs
import hashlib
import io
import json
import math
import os
import re
import secrets
import signal
import stat
import statistics
import subprocess
import threading
import time
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from . import feedback, ledger, policy

ACTION = "guardian_ssh_source"
# 巡回所見の action。orina_patrol が guardian を読むため、
# 循環を避けて文字列で持つ (値は orina_patrol.ACTION と同じ)
PATROL_ACTION = "orina_patrol_finding"
OBSERVATION_ACTIONS = (ACTION, PATROL_ACTION)
SOURCE = "guardian:ssh"
ACTOR = "orin-guardian"

DEFAULT_STATE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "guardian-state.json")
# 状態・baseline の読み込み上限 (他の置き場と同じ64MiB)。
# 既読ハッシュは増え続けるため小さい上限にはしない
_MAX_JSON_STORE_BYTES = 64 * 1024 * 1024

# 失敗がこの件数以上たまった接続元は、既知でも boundary
FAILURE_BURST = 10
# 成功で解消されないまま残った失敗がこの件数以上なら、既知の
# 接続元でも認証プロファイルの不一致として boundary
UNRESOLVED_FAILURES = 3
# 誤報率を率として出す下限。Orina製品フローは反応10件超で表示
# するため11件から出す (Orin側 feedback の一致率下限10件とは別)
MIN_RATE_SAMPLE = 11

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
    # 試行ユーザー名は攻撃者が選べるため、失敗・無効ユーザー
    # 行のユーザー名に偽の "Accepted ... from ... port ..."
    # が含まれると、成功優先の探索では失敗が成功に化けて
    # 失敗急増の検知を逃れる。行中で最も早く現れる判定語を
    # 本物として読む (本物の判定語はユーザー名より前にある)
    phrases = []
    for phrase, pattern, name in (
            ("Accepted ", _ACCEPTED, "success"),
            ("Failed ", _FAILED, "failure"),
            ("Invalid user ", _INVALID, "invalid_user")):
        at = line.find(phrase)
        if at >= 0:
            phrases.append((at, phrase, pattern, name))
    if not phrases:
        return None
    at, phrase, pattern, result = min(phrases, key=lambda c: c[0])
    match = pattern.search(line, at)
    if match is not None and match.start() == at:
        groups = match.groupdict()
        match_end = match.end()
    else:
        # 空白を含むユーザー名では通常の形に一致しない。判定は
        # 最も早い判定語で確定し、接続元は行末側の最後の
        # "from <接続元> port <番号>" から読む。後ろに混ぜた
        # 偽の成功行へは落ちない
        rest = line[at + len(phrase):]
        method = ""
        if result in ("success", "failure"):
            method, sep, rest = rest.partition(" for ")
            if not sep or not method or " " in method:
                return None
            if result == "failure" \
                    and rest.startswith("invalid user "):
                rest = rest[len("invalid user "):]
        user, sep, tail = rest.rpartition(" from ")
        tail_match = re.match(r"(\S+) port \d+", tail)
        if not sep or not user or tail_match is None:
            return None
        groups = {"user": user, "ip": tail_match.group(1),
                  "method": method}
        match_end = len(line) - len(tail) + tail_match.end()
    ts, host, hour = "", "", None
    head = _ISO_HEAD.match(line)
    if head:
        ts, host = head.group("ts"), head.group("host")
        # Windowsイベントログ取得は時刻の直後に認証行本文が続く
        # 形で、ホスト名の欄が無い。本文の先頭語 (Accepted 等)
        # をホスト名として記録しない
        if host in ("Accepted", "Failed", "Invalid"):
            host = ""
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
    # 鍵指紋は公開鍵認証の行末 (ssh2: RSA SHA256:...) にだけ
    # 現れる。行全体から拾うと、パスワード成功行のユーザー名
    # 等に混ぜた既知指紋の文字列で既知鍵の成功に化ける
    if (groups.get("method") or "") == "publickey":
        found = _FINGERPRINT.search(line, match_end)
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


def _password_like_success(agg: SourceAggregate) -> bool:
    """パスワード相当の方式で成功したか。

    UsePAM 有効時はパスワード認証が keyboard-interactive
    経由でも通るため、sshd の成功行は
    "Accepted keyboard-interactive/pam" になる。また
    PermitEmptyPasswords 有効で空パスワードのアカウントは
    資格情報なしの "Accepted none" で成功する。また
    hostbased は利用者本人の鍵ではなく接続元ホストの
    信頼 (.shosts 等) だけで成功する。password だけを
    見ると、鍵が登録されている既知接続元からの
    パスワード相当・無認証・ホスト信頼の成功
    (方式の格下げ) を見逃して allow になる。
    """
    return any(method in ("password", "none", "hostbased")
               or method.startswith("keyboard-interactive")
               for method in agg.success_methods)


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
      接続元からパスワード相当 (password /
      keyboard-interactive) や無認証 (none) で成功した
      (方式の格下げ)
    - unregistered-key-on-known-source: 鍵が登録されている
      のに既知接続元から未登録の鍵で成功した (authorized_keys
      へ知らない鍵が足された形。接続元が既知というだけで
      allow にすると通知が消える)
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
            and _password_like_success(agg):
        return "password-on-known-source"
    if fingerprints and source_known \
            and agg.success_fingerprints - fingerprints:
        return "unregistered-key-on-known-source"
    # 失敗行の指紋は公開鍵を提示しただけでも残るため、既知の
    # 根拠は成功した鍵だけにする。失敗の指紋で既知にすると、
    # 未知接続元が既知鍵の指紋を提示してからパスワードで
    # 成功しても allow になり、未知成功の通知が消える
    known = source_known or bool(
        agg.success_fingerprints & fingerprints)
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
    # 既知の根拠は接続元か、成功した既知鍵だけ。失敗行に
    # 残る指紋 (公開情報) では既知にしない
    known = (agg.source_ip in set(known_sources)
             or bool(agg.success_fingerprints
                     & set(known_fingerprints)))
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
        between_rounds=None, load_fn=ledger.system_load_average) -> dict:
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
            and _password_like_success(agg):
        return "password-on-known-source"
    known = source_known or bool(
        agg.success_fingerprints & known_fingerprints)
    if known and agg.trailing_failures >= unresolved_failures:
        return "unresolved-failures"
    return ""


def measure_profile_deviation_frozenset_trial(
        lengths=(100, 1000, 10000, 20000), repeats=10, *,
        events_per_source=10,
        wall_clock=time.perf_counter, cpu_clock=time.process_time,
        between_rounds=None, load_fn=ledger.system_load_average) -> dict:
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
        between_rounds=None, load_fn=ledger.system_load_average) -> dict:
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
            or agg.success_fingerprints & frozen_fingerprints)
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
        between_rounds=None, load_fn=ledger.system_load_average) -> dict:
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
        between_rounds=None, load_fn=ledger.system_load_average) -> dict:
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
        between_rounds=None, load_fn=ledger.system_load_average) -> dict:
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


_MISSING = object()


def _load_json_store(path: str, broken_message: str):
    """状態・baseline の JSON を上限つきで読む。無ければ _MISSING。

    置き場が FIFO・デバイスへ差し替わっていると素の open は
    書き手待ちで止まり (合成で実測: 3秒で戻らない)、巨大な
    ファイルでは上限なくメモリへ入る。止まらない開き方で
    通常ファイルか確かめ、上限つきで読む。壊れたリンクは
    「まだ無い」として空にしない (既読が消えて再通知したり、
    既知接続元が空になって全件 boundary になったりするため)。
    例外の種類は従来どおり分ける (JSON の壊れは
    JSONDecodeError、符号化は UnicodeDecodeError、読めない
    場合は OSError、形の壊れは ValueError)。パス・中身は
    例外文に出さない。
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if os.path.lexists(path):
            raise ValueError(broken_message) from None
        return _MISSING
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) \
                or info.st_size > _MAX_JSON_STORE_BYTES:
            raise ValueError(broken_message)
        chunks = []
        remaining = _MAX_JSON_STORE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if len(raw) > _MAX_JSON_STORE_BYTES:
        raise ValueError(broken_message)
    try:
        return json.loads(raw.decode("utf-8"))
    except RecursionError:
        raise ValueError(broken_message) from None


def _load_state(path: str) -> set:
    data = _load_json_store(path, "guardian 状態ファイルが壊れている")
    if data is _MISSING:
        return set()
    seen = data.get("seen_event_hashes") if isinstance(data, dict) \
        else None
    if not isinstance(seen, list) or not all(
            isinstance(h, str) for h in seen):
        raise ValueError("guardian 状態ファイルが壊れている")
    return set(seen)


def _open_exclusive_tmp(path: str):
    """保存先の隣に推測できない名で一時ファイルを排他作成する。

    一時名が固定 (保存先 + ".tmp" 等) だと、先回りで置かれた
    symlink への書き込みで台帳等の別ファイルが上書きされ、
    os.replace で置き場自体がその symlink に化ける。排他作成
    でも固定名は先置きで保存・差し替え自体を止められる。
    既にあるものは開かず、保存先は例外文に出さない
    (audit_store・memory 等と同じ形)。
    """
    for _ in range(8):
        candidate = f"{path}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except FileExistsError:
            continue
        return candidate, fd
    raise OSError("guardian 一時ファイルを作成できない")


def _save_state(path: str, seen: set) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp, fd = _open_exclusive_tmp(path)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"seen_event_hashes": sorted(seen)}, f,
                      ensure_ascii=False)
            f.write("\n")
            f.flush()
            ledger.restrict_file_mode(f.fileno(), 0o600)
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
        ledger.fsync_directory(parent)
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
                or bool(agg.success_fingerprints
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
    """ログファイル群を読む。読めないファイルは例外で止める。

    logrotate で圧縮された auth.log.1.gz 等をそのまま渡されても
    読めるようにする。圧縮バイト列を通常のテキストとして読むと
    認証行が1件も拾えず、成功も失敗急増も無いように見えて
    沈黙してしまう。壊れた圧縮ファイルは例外で止める。
    compressext で .xz/.bz2 に変えた環境でも同じで、標準
    ライブラリで読める形式は読み、.zst 等読めない圧縮形式は
    0件で沈黙せず例外で止める。Windows の PowerShell 5.1 で
    書き出したログは既定で UTF-16 (BOM付き) になり、UTF-8
    として読むと同じく認証行0件で沈黙するため、BOM があれば
    その文字コードで読む。
    """
    events = []
    for path in paths:
        name = str(path).lower()
        if name.endswith((".tgz", ".tar.gz")):
            raise OSError(
                "未対応の圧縮形式のログは読めないため止める: "
                + os.path.basename(str(path)))
        opener = open
        for ext, module in ((".gz", "gzip"), (".xz", "lzma"),
                            (".bz2", "bz2")):
            if name.endswith(ext):
                try:
                    opener = __import__(module).open
                except ImportError:
                    raise OSError(
                        f"圧縮ログを読むための {module} が無い"
                    ) from None
                break
        else:
            if name.endswith((".zst", ".lz4", ".7z", ".zip",
                              ".tgz", ".tar.gz", ".z")):
                raise OSError(
                    "未対応の圧縮形式のログは読めないため止める: "
                    + os.path.basename(str(path)))
        with opener(path, "rb") as raw:
            head = raw.read(4)
            raw.seek(0)
            # UTF-32 の BOM は UTF-16 の BOM で始まるため先に見る
            if head.startswith((codecs.BOM_UTF32_LE,
                                codecs.BOM_UTF32_BE)):
                encoding = "utf-32"
            elif head.startswith((codecs.BOM_UTF16_LE,
                                  codecs.BOM_UTF16_BE)):
                encoding = "utf-16"
            elif head.startswith(codecs.BOM_UTF8):
                encoding = "utf-8-sig"
            else:
                encoding = "utf-8"
            with io.TextIOWrapper(raw, encoding=encoding,
                                  errors="replace") as f:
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
    data = _load_json_store(
        path, "guardian ベースラインが壊れている")
    if data is _MISSING:
        return {"known_sources": [], "known_fingerprints": [],
                "off_hours": []}
    if not isinstance(data, dict):
        raise ValueError("guardian ベースラインが壊れている")
    out = {}
    for key in ("known_sources", "known_fingerprints"):
        value = data.get(key, [])
        if not isinstance(value, list) or not all(
                isinstance(v, str) for v in value):
            raise ValueError("guardian ベースラインが壊れている")
        out[key] = value
    # 鍵+オプションの組 (init が書く)。無い旧 baseline では
    # 指紋だけの判定へ落とすため、キーが無い場合は入れない
    if "known_authorized_key_entries" in data:
        entries = data["known_authorized_key_entries"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_authorized_key_entries"] = entries
    # systemd user ユニットの組 (init が書く。空でも「登録済みで
    # 0件」として残し、最初の追加を検知できるようにする)。
    # キーが無い旧 baseline では判定材料が無いため入れない
    if "known_user_units" in data:
        units = data["known_user_units"]
        if not isinstance(units, list) or not all(
                isinstance(v, str) for v in units):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_user_units"] = units
    # crontab の有効行の組 (init が書く。空でも「登録済みで
    # 0件」として残し、最初の追加を検知できるようにする)。
    # キーが無い旧 baseline では判定材料が無いため入れない
    if "known_crontab" in data:
        lines = data["known_crontab"]
        if not isinstance(lines, list) or not all(
                isinstance(v, str) for v in lines):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_crontab"] = lines
    # シェル起動ファイルの有効行の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_shell_rc" in data:
        lines = data["known_shell_rc"]
        if not isinstance(lines, list) or not all(
                isinstance(v, str) for v in lines):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_shell_rc"] = lines
    # XDG autostart の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料
    # が無いため入れない
    if "known_autostart" in data:
        entries = data["known_autostart"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_autostart"] = entries
    # git 設定の実行系キーの組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_git_config" in data:
        entries = data["known_git_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_git_config"] = entries
    # environment.d の危険な環境変数の組 (init が書く。
    # 空でも「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_environment_d" in data:
        entries = data["known_environment_d"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_environment_d"] = entries
    # SSH クライアント設定の実行系指令の組 (init が書く。
    # 空でも「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_ssh_config" in data:
        entries = data["known_ssh_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_ssh_config"] = entries
    # D-Bus ユーザーサービスの実行系行の組 (init が書く。
    # 空でも「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_dbus_services" in data:
        entries = data["known_dbus_services"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_dbus_services"] = entries
    # デスクトップ項目の実行系行の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_desktop_entries" in data:
        entries = data["known_desktop_entries"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_desktop_entries"] = entries
    # Python 起動時実行の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_python_startup" in data:
        entries = data["known_python_startup"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_python_startup"] = entries
    # ブラウザ Native Messaging ホストの組 (init が書く。
    # 空でも「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_native_messaging" in data:
        entries = data["known_native_messaging"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_native_messaging"] = entries
    # fish 起動ファイルの有効行の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_fish_startup" in data:
        entries = data["known_fish_startup"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_fish_startup"] = entries
    # Gradle 初期化スクリプトの有効行の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_gradle_init" in data:
        entries = data["known_gradle_init"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_gradle_init"] = entries
    # エディタ起動ファイルの有効行の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_editor_startup" in data:
        entries = data["known_editor_startup"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_editor_startup"] = entries
    # tmux/screen 起動ファイルの有効行の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_terminal_startup" in data:
        entries = data["known_terminal_startup"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_terminal_startup"] = entries
    # クラウドCLI資格情報の実行系設定の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_credential_exec" in data:
        entries = data["known_credential_exec"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_credential_exec"] = entries
    # ログイン時起動スクリプトの有効行の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_session_startup" in data:
        entries = data["known_session_startup"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_session_startup"] = entries
    # systemd user generator の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_systemd_generators" in data:
        entries = data["known_systemd_generators"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_systemd_generators"] = entries
    # パッケージマネージャ取得先設定の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_package_config" in data:
        entries = data["known_package_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_package_config"] = entries
    # PowerShell・Nushell 等の起動ファイルの有効行の組
    # (init が書く。空でも「登録済みで0件」として残す)。
    # キーが無い旧 baseline では判定材料が無いため入れない
    if "known_alt_shell_startup" in data:
        entries = data["known_alt_shell_startup"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_alt_shell_startup"] = entries
    # Windows 自動起動 (Run/RunOnce・スタートアップフォルダ)
    # の組 (init が書く。空でも「登録済みで0件」として残す)。
    # キーが無い旧 baseline では判定材料が無いため入れない
    if "known_windows_autostart" in data:
        entries = data["known_windows_autostart"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_windows_autostart"] = entries
    # Windows タスクスケジューラ定義の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_windows_tasks" in data:
        entries = data["known_windows_tasks"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_windows_tasks"] = entries
    # Windows サービス登録の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_windows_services" in data:
        entries = data["known_windows_services"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_windows_services"] = entries
    # Windows レジストリ永続化項目の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_windows_registry_persistence" in data:
        entries = data["known_windows_registry_persistence"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_windows_registry_persistence"] = entries
    # Windows WMI イベント購読の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_windows_wmi_persistence" in data:
        entries = data["known_windows_wmi_persistence"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_windows_wmi_persistence"] = entries
    # ld.so.preload・ld.so.conf 検索パスの組 (init が書く。
    # 空でも「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_ld_preload" in data:
        entries = data["known_ld_preload"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_ld_preload"] = entries
    # システム cron 項目の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_system_cron" in data:
        entries = data["known_system_cron"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_system_cron"] = entries
    # システム systemd ユニットの組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_system_units" in data:
        entries = data["known_system_units"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_system_units"] = entries
    # PAM 設定の有効行の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_pam_config" in data:
        entries = data["known_pam_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_pam_config"] = entries
    # sudoers の有効行の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_sudoers_config" in data:
        entries = data["known_sudoers_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_sudoers_config"] = entries
    # 特権アカウント項目の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_privileged_accounts" in data:
        entries = data["known_privileged_accounts"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_privileged_accounts"] = entries
    # udev ルールの有効行の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_udev_rules" in data:
        entries = data["known_udev_rules"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_udev_rules"] = entries
    # カーネルモジュール設定の有効行の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline では
    # 判定材料が無いため入れない
    if "known_kernel_module_config" in data:
        entries = data["known_kernel_module_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_kernel_module_config"] = entries
    # apt 設定の有効行の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_apt_config" in data:
        entries = data["known_apt_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_apt_config"] = entries
    # システム共通シェル起動ファイルの有効行の組 (init が書く。
    # 空でも「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_system_shell_startup" in data:
        entries = data["known_system_shell_startup"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_system_shell_startup"] = entries
    # ローカルCA信頼アンカーの組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_ca_trust" in data:
        entries = data["known_ca_trust"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_ca_trust"] = entries
    # 名前解決設定の有効行の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_name_resolution" in data:
        entries = data["known_name_resolution"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_name_resolution"] = entries
    # システムパッケージ取得先の有効行の組 (init が書く。
    # 空でも「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_system_package_repos" in data:
        entries = data["known_system_package_repos"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_system_package_repos"] = entries
    # システム systemd generator の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_system_generators" in data:
        entries = data["known_system_generators"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_system_generators"] = entries
    # polkit ルールの組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_polkit_rules" in data:
        entries = data["known_polkit_rules"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_polkit_rules"] = entries
    # ネットワーク接続時フックの組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_network_hooks" in data:
        entries = data["known_network_hooks"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_network_hooks"] = entries
    # logrotate 設定の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_logrotate_config" in data:
        entries = data["known_logrotate_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_logrotate_config"] = entries
    # sysctl 設定の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_sysctl_config" in data:
        entries = data["known_sysctl_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_sysctl_config"] = entries
    # SysV init スクリプトの組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_sysv_init" in data:
        entries = data["known_sysv_init"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_sysv_init"] = entries
    # tmpfiles/sysusers 設定の有効行の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_tmpfiles_sysusers" in data:
        entries = data["known_tmpfiles_sysusers"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_tmpfiles_sysusers"] = entries
    # 起動イメージ生成フックの組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_boot_hooks" in data:
        entries = data["known_boot_hooks"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_boot_hooks"] = entries
    # ブートローダー設定の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_boot_loader" in data:
        entries = data["known_boot_loader"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_boot_loader"] = entries
    # MOTD スクリプトの組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_motd_scripts" in data:
        entries = data["known_motd_scripts"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_motd_scripts"] = entries
    # binfmt 設定の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_binfmt_config" in data:
        entries = data["known_binfmt_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_binfmt_config"] = entries
    # at/incron 項目の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_scheduled_jobs" in data:
        entries = data["known_scheduled_jobs"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_scheduled_jobs"] = entries
    # launchd 項目の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_launchd_jobs" in data:
        entries = data["known_launchd_jobs"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_launchd_jobs"] = entries
    # 監査設定項目の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_audit_config" in data:
        entries = data["known_audit_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_audit_config"] = entries
    # ログデーモン設定項目の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_syslog_config" in data:
        entries = data["known_syslog_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_syslog_config"] = entries
    # ファイアウォール設定項目の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_firewall_config" in data:
        entries = data["known_firewall_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_firewall_config"] = entries
    # VPN 設定項目の組 (init が書く。空でも「登録済みで0件」
    # として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_vpn_config" in data:
        entries = data["known_vpn_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_vpn_config"] = entries
    # fail2ban 設定項目の組 (init が書く。空でも「登録済みで
    # 0件」として残す)。キーが無い旧 baseline では判定材料が
    # 無いため入れない
    if "known_fail2ban_config" in data:
        entries = data["known_fail2ban_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_fail2ban_config"] = entries
    # cloud-init 設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_cloud_init_config" in data:
        entries = data["known_cloud_init_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_cloud_init_config"] = entries
    # コンテナ実行基盤設定項目の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧 baseline
    # では判定材料が無いため入れない
    if "known_container_runtime_config" in data:
        entries = data["known_container_runtime_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_container_runtime_config"] = entries
    # メール転送設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_mail_config" in data:
        entries = data["known_mail_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_mail_config"] = entries
    # Webサーバー設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_web_server_config" in data:
        entries = data["known_web_server_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_web_server_config"] = entries
    # DBサーバー設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_database_config" in data:
        entries = data["known_database_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_database_config"] = entries
    # ディレクトリ認証設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_directory_service_config" in data:
        entries = data["known_directory_service_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_directory_service_config"] = entries
    # ディスプレイマネージャー設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_display_manager_config" in data:
        entries = data["known_display_manager_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_display_manager_config"] = entries
    # ファイル共有設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_file_sharing_config" in data:
        entries = data["known_file_sharing_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_file_sharing_config"] = entries
    # プロキシ設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_proxy_config" in data:
        entries = data["known_proxy_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_proxy_config"] = entries
    # DNSサーバー設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_dns_server_config" in data:
        entries = data["known_dns_server_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_dns_server_config"] = entries
    # DHCPサーバー設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_dhcp_server_config" in data:
        entries = data["known_dhcp_server_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_dhcp_server_config"] = entries
    # 時刻同期設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_time_sync_config" in data:
        entries = data["known_time_sync_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_time_sync_config"] = entries
    # バックアップ設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_backup_config" in data:
        entries = data["known_backup_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_backup_config"] = entries
    # 監視設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_monitoring_config" in data:
        entries = data["known_monitoring_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_monitoring_config"] = entries
    # メッセージ基盤設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_message_broker_config" in data:
        entries = data["known_message_broker_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_message_broker_config"] = entries
    # CIランナー設定項目の組 (init が書く。空でも「登録済み
    # で0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_ci_runner_config" in data:
        entries = data["known_ci_runner_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_ci_runner_config"] = entries
    # 強制アクセス制御設定項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_mac_policy_config" in data:
        entries = data["known_mac_policy_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_mac_policy_config"] = entries
    # パッケージ署名鍵項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_package_signing_keys" in data:
        entries = data["known_package_signing_keys"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_package_signing_keys"] = entries
    # アカウント既定値項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_account_defaults" in data:
        entries = data["known_account_defaults"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_account_defaults"] = entries
    # マウント設定項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_mount_config" in data:
        entries = data["known_mount_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_mount_config"] = entries
    # OpenSSL設定項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_openssl_config" in data:
        entries = data["known_openssl_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_openssl_config"] = entries
    # GnuPG設定項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_gnupg_config" in data:
        entries = data["known_gnupg_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_gnupg_config"] = entries
    # SSHホスト信頼項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_ssh_host_trust" in data:
        entries = data["known_ssh_host_trust"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_ssh_host_trust"] = entries
    # HTTPクライアント設定項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_http_client_config" in data:
        entries = data["known_http_client_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_http_client_config"] = entries
    # ブラウザ拡張機能項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_browser_extensions" in data:
        entries = data["known_browser_extensions"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_browser_extensions"] = entries
    # IDE拡張機能項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_ide_extensions" in data:
        entries = data["known_ide_extensions"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_ide_extensions"] = entries
    # MCPサーバー項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_mcp_servers" in data:
        entries = data["known_mcp_servers"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_mcp_servers"] = entries
    # AIエージェントhooks項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_agent_hooks" in data:
        entries = data["known_agent_hooks"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_agent_hooks"] = entries
    # AIエージェント権限項目の組 (init が書く。空でも「登録
    # 済みで0件」として残す)。キーが無い旧 baseline では判定
    # 材料が無いため入れない
    if "known_agent_permissions" in data:
        entries = data["known_agent_permissions"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_agent_permissions"] = entries
    # AIエージェント指示項目の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_agent_instructions" in data:
        entries = data["known_agent_instructions"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_agent_instructions"] = entries
    # 開発ツール自動実行項目の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_dev_autoexec" in data:
        entries = data["known_dev_autoexec"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_dev_autoexec"] = entries
    # kubeconfig 接続先項目の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_kubeconfig_trust" in data:
        entries = data["known_kubeconfig_trust"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_kubeconfig_trust"] = entries
    # Helm リポジトリ項目の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_helm_repos" in data:
        entries = data["known_helm_repos"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_helm_repos"] = entries
    # Terraform CLI 設定項目の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_terraform_config" in data:
        entries = data["known_terraform_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_terraform_config"] = entries
    # Ansible 設定項目の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_ansible_config" in data:
        entries = data["known_ansible_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_ansible_config"] = entries
    # Vagrant 設定項目の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_vagrant_config" in data:
        entries = data["known_vagrant_config"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_vagrant_config"] = entries
    # Packer プラグイン項目の組 (init が書く。空でも
    # 「登録済みで0件」として残す)。キーが無い旧
    # baseline では判定材料が無いため入れない
    if "known_packer_plugins" in data:
        entries = data["known_packer_plugins"]
        if not isinstance(entries, list) or not all(
                isinstance(v, str) for v in entries):
            raise ValueError("guardian ベースラインが壊れている")
        out["known_packer_plugins"] = entries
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
_KEY_TYPES = ("ssh-", "ecdsa-", "sk-", "webauthn-")


def _authorized_keys_fields(line: str) -> list:
    """authorized_keys の1行を引用符を尊重して欄へ分ける。

    オプション欄の command="..." 等は引用符の中に空白を含める
    ため、単純な空白分割だと引用符の中の文字列を鍵の欄と
    読み違える。引用符の中では空白で分けず、\\ で逃がした
    文字は引用符の終わりとして扱わない。
    """
    fields, current, in_quote, escaped = [], [], False, False
    for char in line:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\" and in_quote:
            current.append(char)
            escaped = True
        elif char == '"':
            current.append(char)
            in_quote = not in_quote
        elif char in " \t" and not in_quote:
            if current:
                fields.append("".join(current))
                current = []
        else:
            current.append(char)
    if current:
        fields.append("".join(current))
    return fields


def _authorized_key_entries(paths) -> tuple:
    """authorized_keys 群を (指紋, オプション欄) の組で読む。

    鍵の欄は行頭か、オプション欄の直後だけ。オプションの
    引用符の中やコメントに鍵らしい文字列があっても鍵として
    読まない (登録済みの鍵の文字列を command="..." へ埋めて
    実際の未登録の鍵を隠す形を、登録済みと読み違えないため)。
    形の崩れた行は数だけ返して飛ばす。
    """
    entries, skipped = set(), 0
    for path in paths:
        # FIFO・デバイスへ差し替わると素の open が書き手待ちで
        # 止まり巡回ごと固まる。止まらない開き方をして、開いた
        # fd で通常ファイルか確かめてから上限つきで読む
        # (通常ファイルへのシンボリックリンクはそのまま読める)
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
            | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError(
                    "authorized_keys が通常ファイルでない")
            chunks, remaining = [], _AUTHORIZED_KEYS_MAX_BYTES + 1
            while remaining > 0:
                chunk = os.read(fd, min(remaining, 65536))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        if len(raw) > _AUTHORIZED_KEYS_MAX_BYTES:
            raise ValueError("authorized_keys が大きすぎる (上限 1MiB)")
        for line in raw.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            tokens = _authorized_keys_fields(line)
            if tokens and tokens[0].startswith(_KEY_TYPES):
                index = 0
            elif len(tokens) > 1 and tokens[1].startswith(_KEY_TYPES):
                index = 1
            else:
                index = None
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
            options = tokens[0] if index == 1 else ""
            entries.add((f"SHA256:{digest}", options))
    return sorted(entries), skipped


def authorized_key_fingerprints(paths) -> tuple:
    """authorized_keys 群から公開鍵の SHA256 指紋を計算する。

    読むのは公開鍵だけ。形の崩れた行は数だけ返して飛ばし、
    中身は例外文にも戻り値にも出さない。戻り値は
    (指紋の昇順リスト, 飛ばした行数)。
    """
    entries, skipped = _authorized_key_entries(paths)
    return sorted({fp for fp, _options in entries}), skipped


def authorized_key_entry_hashes(paths) -> tuple:
    """authorized_keys 群の「鍵+オプション」組のハッシュを返す。

    指紋だけでは、制限付き (restrict,command=...) で登録した
    既知鍵を制限なしで足し直したり cert-authority 化したり
    しても同じ鍵として沈黙する。組をハッシュ化して baseline
    へ登録すれば、オプション本文 (接続元制限等) を残さずに
    組の追加だけを巡回で検知できる。戻り値は
    (ハッシュの昇順リスト, 飛ばした行数)。
    """
    entries, skipped = _authorized_key_entries(paths)
    hashes = {
        hashlib.sha256(
            f"{options}\0{fingerprint}".encode()).hexdigest()
        for fingerprint, options in entries}
    return sorted(hashes), skipped


_USER_UNIT_SUFFIXES = (".service", ".timer", ".socket", ".path")
_USER_UNIT_MAX_BYTES = 1024 * 1024
_USER_UNIT_MAX_ENTRIES = 1000


def default_user_unit_dirs(home: str = "") -> list:
    base = home or os.path.expanduser("~")
    return [os.path.join(base, ".config", "systemd", "user"),
            os.path.join(base, ".local", "share", "systemd", "user")]


def _read_regular_file_capped(path: str, cap: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("通常ファイルでない")
        chunks, remaining = [], cap + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > cap:
        raise ValueError("大きすぎる")
    return raw


def user_unit_hashes(dirs=None, home: str = "") -> list:
    """systemd user ユニット群の「置き場+名前+中身」ハッシュ。

    authorized_keys と同じ永続化の入口で、init 後に
    ~/.config/systemd/user へ .service / .timer 等を足されたり
    既存ユニットの ExecStart を書き換えられたり、.wants へ
    有効化リンクを足されたりしても、ログインや待ち受けに
    現れるまで誰も気づけない。名前と中身は残さずハッシュだけ
    を baseline へ登録し、巡回で未登録の組を数える。
    drop-in (.service.d/*.conf) も同じ扱い。リンクはリンク先と
    実体の中身 (通常ファイルの場合。/dev/null への mask は
    リンク先だけ) を組にする。FIFO・デバイス・巨大ファイル・
    読めない置き場は例外で止める (沈黙で見逃さない)。
    置き場が無い場合は空 (まだ何も置かれていない)。
    """
    if dirs is None:
        dirs = default_user_unit_dirs(home)
    hashes = set()

    def add(rel: str, path: str):
        if len(hashes) >= _USER_UNIT_MAX_ENTRIES:
            raise ValueError("user ユニットが多すぎる")
        if os.path.islink(path):
            target = os.readlink(path)
            try:
                raw = _read_regular_file_capped(
                    path, _USER_UNIT_MAX_BYTES)
            except ValueError:
                # mask (/dev/null) 等、実体が通常ファイルでない
                # リンクはリンク先の文字列だけを組にする
                raw = b""
            material = b"link\0" + target.encode(
                "utf-8", "surrogateescape") + b"\0" + raw
        else:
            material = b"file\0" + _read_regular_file_capped(
                path, _USER_UNIT_MAX_BYTES)
        hashes.add(hashlib.sha256(
            rel.encode("utf-8", "surrogateescape")
            + b"\0" + material).hexdigest())

    for base in dirs:
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError("user ユニットの置き場が通常の"
                             "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name)
            if name.endswith(_USER_UNIT_SUFFIXES):
                add(name, path)
            elif name.endswith((".wants", ".requires", ".d")) \
                    and os.path.isdir(path) \
                    and not os.path.islink(path):
                for sub in sorted(os.listdir(path)):
                    sub_path = os.path.join(path, sub)
                    if sub.endswith(_USER_UNIT_SUFFIXES) or (
                            name.endswith(".d")
                            and sub.endswith(".conf")):
                        add(f"{name}/{sub}", sub_path)
    return sorted(hashes)



_CRONTAB_MAX_BYTES = 1024 * 1024
_CRONTAB_MAX_LINES = 1000


def crontab_hashes(runner=None) -> list:
    """自分の crontab の有効行ごとのハッシュ。

    authorized_keys・systemd user ユニットと同じ永続化の入口
    で、init 後に crontab へ行を足されたり既存行のコマンドを
    書き換えられたりしても、実行時刻が来るまで誰も気づけ
    ない。行の中身は残さずハッシュだけを baseline へ登録し、
    巡回で未登録の行を数える。コメントと空行は実行に影響
    しないため除く (crontab 自体が付ける見出しも同様)。
    環境変数の行 (PATH 等) は実行内容を変えるため含める。
    crontab コマンドが無い環境は cron 経由の永続化自体が
    成立しないため空とし、crontab が未設置 (no crontab) も
    空。読めない・時間切れ・巨大な出力は例外で止める
    (沈黙で見逃さない)。
    """
    # capture_output は上限確認の前に出力全体をメモリへ溜める
    # ため、既定経路は journalctl と同じ上限つき読み取りを通す
    # (合成で8MiB出力のピーク約25MBを実測)。差し替え runner の
    # 戻り値も形を確かめる。bytes・数値等が素通りすると
    # AttributeError で巡回側の UNKNOWN 処理を抜けて落ちる。
    try:
        if runner is None:
            proc = _run_journal_capped(
                ["crontab", "-l"], timeout=10,
                stdout_cap=_CRONTAB_MAX_BYTES,
                stderr_cap=64 * 1024,
                overflow_error=ValueError("crontab が大きすぎる"))
        else:
            proc = runner(["crontab", "-l"], capture_output=True,
                          text=True, encoding="utf-8",
                          errors="replace", timeout=10,
                          check=False)
    except FileNotFoundError:
        return []
    except subprocess.TimeoutExpired as exc:
        raise OSError("crontab の読み取りが時間切れ") from exc
    if (not isinstance(getattr(proc, "returncode", None), int)
            or isinstance(proc.returncode, bool)
            or not isinstance(getattr(proc, "stdout", None),
                              (str, type(None)))
            or not isinstance(getattr(proc, "stderr", None),
                              (str, type(None)))):
        raise OSError("crontab の読み取り結果の形が違う")
    if proc.returncode != 0:
        if "no crontab" in (proc.stderr or "")[:64 * 1024].lower():
            return []
        raise OSError(
            f"crontab の読み取りが失敗した (exit {proc.returncode})")
    raw = proc.stdout or ""
    if len(raw) > _CRONTAB_MAX_BYTES or len(
            raw.encode("utf-8", "replace")) > _CRONTAB_MAX_BYTES:
        raise ValueError("crontab が大きすぎる")
    hashes = set()
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if len(hashes) >= _CRONTAB_MAX_LINES:
            raise ValueError("crontab の行が多すぎる")
        hashes.add(hashlib.sha256(
            b"crontab\0" + stripped.encode(
                "utf-8", "surrogateescape")).hexdigest())
    return sorted(hashes)


_SHELL_RC_FILES = (".bashrc", ".bash_profile", ".profile",
                   ".zshrc", ".zprofile", ".zshenv")
_SHELL_RC_MAX_BYTES = 1024 * 1024
_SHELL_RC_MAX_LINES = 5000


def shell_rc_hashes(home: str = "") -> list:
    """シェル起動ファイルの有効行ごとのハッシュ。

    authorized_keys・systemd user ユニット・crontab と同じ
    永続化の入口で、init 後に ~/.bashrc 等へ行を足されたり
    既存行を書き換えられたりしても、次にシェルを開くまで
    誰も気づけない。ファイル名+行の中身は残さずハッシュだけ
    を baseline へ登録し、巡回で未登録の行を数える。コメント
    と空行は実行に影響しないため除く。ファイルが無い場合は
    空 (まだ置かれていない)。リンクはシェルが読む実体を
    読む。FIFO・デバイス・巨大ファイル・読めないファイルは
    例外で止める (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    hashes = set()
    for name in _SHELL_RC_FILES:
        path = os.path.join(base, name)
        if not os.path.lexists(path):
            continue
        raw = _read_regular_file_capped(path, _SHELL_RC_MAX_BYTES)
        for line in raw.decode("utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if len(hashes) >= _SHELL_RC_MAX_LINES:
                raise ValueError("シェル起動ファイルの行が多すぎる")
            hashes.add(hashlib.sha256(
                b"shell-rc\0" + name.encode()
                + b"\0" + stripped.encode(
                    "utf-8", "surrogateescape")).hexdigest())
    return sorted(hashes)


_AUTOSTART_MAX_BYTES = 1024 * 1024
_AUTOSTART_MAX_ENTRIES = 1000


def default_autostart_dir(home: str = "") -> str:
    """XDG autostart の置き場 ($XDG_CONFIG_HOME/autostart)。

    home を明示した場合はその配下の .config/autostart を使う
    (合成確認で実環境の XDG_CONFIG_HOME に引かれないため)。
    """
    if home:
        return os.path.join(home, ".config", "autostart")
    config = os.environ.get("XDG_CONFIG_HOME") or os.path.join(
        os.path.expanduser("~"), ".config")
    return os.path.join(config, "autostart")


def autostart_hashes(dir_path: str = "", home: str = "") -> list:
    """XDG autostart の「名前+中身」ハッシュ。

    authorized_keys・systemd user ユニット・crontab・シェル
    起動ファイルと同じ永続化の入口で、init 後に
    ~/.config/autostart へ .desktop を足されたり既存の
    Exec を書き換えられたりしても、次にデスクトップへ
    ログインするまで誰も気づけない。名前と中身は残さず
    ハッシュだけを baseline へ登録し、巡回で未登録の組を
    数える。リンクはリンク先と実体の中身 (通常ファイルの
    場合) を組にする。FIFO・デバイス・巨大ファイル・
    読めない置き場は例外で止める (沈黙で見逃さない)。
    置き場が無い場合は空 (まだ何も置かれていない)。
    """
    base = dir_path or default_autostart_dir(home)
    if not os.path.lexists(base):
        return []
    if os.path.islink(base) or not os.path.isdir(base):
        raise ValueError("autostart の置き場が通常の"
                         "ディレクトリでない")
    hashes = set()
    for name in sorted(os.listdir(base)):
        if not name.endswith(".desktop"):
            continue
        if len(hashes) >= _AUTOSTART_MAX_ENTRIES:
            raise ValueError("autostart の項目が多すぎる")
        path = os.path.join(base, name)
        if os.path.islink(path):
            target = os.readlink(path)
            try:
                raw = _read_regular_file_capped(
                    path, _AUTOSTART_MAX_BYTES)
            except ValueError:
                raw = b""
            material = b"link\0" + target.encode(
                "utf-8", "surrogateescape") + b"\0" + raw
        else:
            material = b"file\0" + _read_regular_file_capped(
                path, _AUTOSTART_MAX_BYTES)
        hashes.add(hashlib.sha256(
            b"autostart\0" + name.encode("utf-8", "surrogateescape")
            + b"\0" + material).hexdigest())
    return sorted(hashes)


_GIT_CONFIG_MAX_BYTES = 1024 * 1024
_GIT_CONFIG_MAX_ENTRIES = 1000
# git 操作のたびにコマンド実行・外部ファイル読み込みへ
# つながるキーだけを見る。通常の設定 (user.name 等) の
# 変更で鳴らすと日常の git config 操作が誤報になるため。
_GIT_EXEC_KEYS = {
    "core": {"pager", "fsmonitor", "hookspath", "sshcommand",
             "gitproxy", "editor", "askpass"},
    "credential": {"helper"},
    "include": {"path"},
    "includeif": {"path"},
    "protocol": {"allow"},
    "diff": {"external"},
    "sequence": {"editor"},
    "gpg": {"program"},
    "pager": None,          # pager.<cmd> は全キー
    "filter": {"clean", "smudge", "process"},
    "merge": {"driver"},
    "mergetool": {"cmd"},
    "difftool": {"cmd"},
    "url": {"insteadof", "pushinsteadof"},
}
_GIT_SECTION = re.compile(
    r'\[([A-Za-z0-9.-]+)(?:[ \t]+"((?:[^"\\]|\\.)*)")?\]')


def _git_exec_entry(section: str, key: str, value: str) -> bool:
    base = section.split(".", 1)[0]
    if base == "alias":
        return value.startswith("!")
    if base == "diff" and "." in section:
        return key in {"command", "textconv"}
    if base == "gpg" and "." in section:
        return key == "program"
    if base == "credential" and "." in section:
        return key == "helper"
    if base == "protocol" and "." in section:
        return key == "allow"
    keys = _GIT_EXEC_KEYS.get(base)
    if keys is None:
        return base in _GIT_EXEC_KEYS
    return key in keys


def git_config_hashes(home: str = "") -> list:
    """git 設定の実行系キーごとのハッシュ。

    ~/.gitconfig と ~/.config/git/config の
    credential.helper・core.pager・core.hooksPath・
    include.path・filter の clean/smudge 等は、次に git を
    使ったときにコマンドが実行される永続化の入口になる。
    init 後に足されたり書き換えられたりしても巡回が
    沈黙していた。セクション・キー・値と置き場は残さず
    ハッシュだけを baseline へ登録する。通常の設定変更
    では鳴らさない。ファイルが無い場合は空。FIFO・
    デバイス・巨大ファイルは例外で止める。
    """
    base = home or os.path.expanduser("~")
    if home:
        config_home = os.path.join(home, ".config")
    else:
        config_home = os.environ.get("XDG_CONFIG_HOME") or \
            os.path.join(base, ".config")
    places = [(".gitconfig", os.path.join(base, ".gitconfig")),
              ("git/config",
               os.path.join(config_home, "git", "config"))]
    hashes = set()
    for place, path in places:
        if not os.path.lexists(path):
            continue
        raw = _read_regular_file_capped(
            path, _GIT_CONFIG_MAX_BYTES)
        section = ""
        continuing = False
        for line in raw.decode(
                "utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if continuing:
                if len(hashes) >= _GIT_CONFIG_MAX_ENTRIES:
                    raise ValueError("git 設定の実行系キーが多すぎる")
                hashes.add(hashlib.sha256(
                    b"git-config\0" + place.encode() + b"\0"
                    + section.encode("utf-8", "surrogateescape")
                    + b"\0cont\0" + stripped.encode(
                        "utf-8", "surrogateescape")).hexdigest())
                continuing = stripped.endswith("\\")
                continue
            if not stripped or stripped[0] in "#;":
                continue
            match = _GIT_SECTION.match(stripped)
            if match:
                section = match.group(1).lower()
                if match.group(2):
                    section += "." + match.group(2)
                continue
            if not section:
                continue
            key, sep, value = stripped.partition("=")
            key = key.strip().lower()
            value = value.strip() if sep else "true"
            if not _git_exec_entry(section, key, value):
                continue
            if len(hashes) >= _GIT_CONFIG_MAX_ENTRIES:
                raise ValueError("git 設定の実行系キーが多すぎる")
            hashes.add(hashlib.sha256(
                b"git-config\0" + place.encode() + b"\0"
                + section.encode("utf-8", "surrogateescape")
                + b"\0" + key.encode() + b"\0" + value.encode(
                    "utf-8", "surrogateescape")).hexdigest())
            continuing = value.endswith("\\")
    return sorted(hashes)


_ENVIRONMENT_D_MAX_BYTES = 1024 * 1024
_ENVIRONMENT_D_MAX_ENTRIES = 1000
# 次のログイン・user サービス起動で任意コード実行や
# コマンド差し替えへつながる環境変数だけを見る。通常の
# 変数 (LANG 等) の変更で鳴らすと日常の設定が誤報になる
_ENVIRONMENT_D_DANGEROUS = {
    "PATH", "BASH_ENV", "ENV", "ZDOTDIR",
    "PYTHONPATH", "PYTHONSTARTUP", "NODE_OPTIONS",
    "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB",
    "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
    "EDITOR", "VISUAL", "PAGER", "BROWSER",
    "SSH_ASKPASS", "SUDO_ASKPASS", "GIT_ASKPASS",
    "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF",
    "GIT_PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR",
}


def environment_d_hashes(home: str = "") -> list:
    """environment.d の危険な環境変数ごとのハッシュ。

    ~/.config/environment.d/*.conf と ~/.pam_environment の
    LD_PRELOAD・PATH・PYTHONPATH 等は、次のログインから
    user サービスやアプリ全体へ効く永続化・注入の入口に
    なる。init 後に足されたり書き換えられたりしても巡回が
    沈黙していた。ファイル名・キー・値は残さずハッシュ
    だけを baseline へ登録する。通常の変数変更では
    鳴らさない。置き場が無い場合は空。FIFO・デバイス・
    巨大ファイルは例外で止める。
    """
    base = home or os.path.expanduser("~")
    if home:
        config_home = os.path.join(home, ".config")
    else:
        config_home = os.environ.get("XDG_CONFIG_HOME") or \
            os.path.join(base, ".config")
    places = []
    env_dir = os.path.join(config_home, "environment.d")
    if os.path.lexists(env_dir):
        if not os.path.isdir(env_dir):
            raise ValueError("environment.d の置き場が壊れている")
        for name in sorted(os.listdir(env_dir)):
            if name.endswith(".conf"):
                places.append((name, os.path.join(env_dir, name)))
    pam_env = os.path.join(base, ".pam_environment")
    if os.path.lexists(pam_env):
        places.append((".pam_environment", pam_env))
    hashes = set()
    for place, path in places:
        raw = _read_regular_file_capped(
            path, _ENVIRONMENT_D_MAX_BYTES)
        for line in raw.decode(
                "utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if place == ".pam_environment":
                # KEY DEFAULT=value / KEY OVERRIDE=value 形
                parts = stripped.split(None, 1)
                key = parts[0]
                value = parts[1].strip() if len(parts) > 1 else ""
            else:
                key, sep, value = stripped.partition("=")
                if not sep:
                    continue
                key = key.strip()
                value = value.strip()
            if key not in _ENVIRONMENT_D_DANGEROUS and not \
                    key.startswith(("LD_", "DYLD_")):
                continue
            if len(hashes) >= _ENVIRONMENT_D_MAX_ENTRIES:
                raise ValueError("environment.d の危険な変数が多すぎる")
            hashes.add(hashlib.sha256(
                b"environment-d\0" + place.encode(
                    "utf-8", "surrogateescape")
                + b"\0" + key.encode(
                    "utf-8", "surrogateescape")
                + b"\0" + value.encode(
                    "utf-8", "surrogateescape")).hexdigest())
    return sorted(hashes)

_SSH_CONFIG_MAX_BYTES = 1024 * 1024
_SSH_CONFIG_MAX_ENTRIES = 1000
_SSH_CONFIG_EXEC = {
    "proxycommand", "localcommand", "permitlocalcommand",
    "knownhostscommand", "pkcs11provider",
    "securitykeyprovider", "include",
}


def ssh_config_hashes(home: str = "") -> list:
    """SSH クライアント設定の実行系指令ごとのハッシュ。

    ~/.ssh/config の ProxyCommand・LocalCommand・
    KnownHostsCommand・Match exec・Include 等と ~/.ssh/rc は、
    次に ssh を使ったりログインしたりしたときに利用者の
    権限でコマンドが実行される永続化の入口になる。init 後に
    足されたり書き換えられたりしても巡回が沈黙していた。
    指令・値は残さずハッシュだけを baseline へ登録する。
    通常の設定変更 (Host・User・Port 等) では鳴らさない。
    置き場が無い場合は空。FIFO・デバイス・巨大ファイルは
    例外で止める。
    """
    base = home or os.path.expanduser("~")
    hashes = set()

    def add(place, key, value):
        if len(hashes) >= _SSH_CONFIG_MAX_ENTRIES:
            raise ValueError("SSH 設定の実行系指令が多すぎる")
        hashes.add(hashlib.sha256(
            b"ssh-config\0" + place.encode(
                "utf-8", "surrogateescape")
            + b"\0" + key.encode("utf-8", "surrogateescape")
            + b"\0" + value.encode(
                "utf-8", "surrogateescape")).hexdigest())

    config = os.path.join(base, ".ssh", "config")
    if os.path.lexists(config):
        raw = _read_regular_file_capped(
            config, _SSH_CONFIG_MAX_BYTES)
        for line in raw.decode(
                "utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = re.match(
                r"([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.*)$",
                stripped)
            if not match:
                continue
            key, value = match.group(1).lower(), \
                match.group(2).strip()
            if key in _SSH_CONFIG_EXEC or (
                    key == "match" and re.search(
                        r"(?i)(?:^|\s)exec(?:\s|=)", value)):
                add("config", key, value)
    rc = os.path.join(base, ".ssh", "rc")
    if os.path.lexists(rc):
        raw = _read_regular_file_capped(rc, _SSH_CONFIG_MAX_BYTES)
        for line in raw.decode(
                "utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                add("rc", "line", stripped)
    return sorted(hashes)


_DBUS_SERVICE_MAX_BYTES = 1024 * 1024
_DBUS_SERVICE_MAX_ENTRIES = 1000
# サービス起動 (activation) でコマンド実行へつながる行だけ
# を見る。Name は乗っ取る名前そのものなので組に入れる。
# コメント等の通常の変更で鳴らすと誤報になるため外す
_DBUS_SERVICE_EXEC_KEYS = {"name", "exec", "systemdservice"}


def dbus_service_hashes(home: str = "") -> list:
    """D-Bus ユーザーサービスの実行系行ごとのハッシュ。

    ~/.local/share/dbus-1/services/*.service (と旧来の
    ~/.dbus/services) は、セッションバスへその名前の
    呼び出しが来たときに Exec のコマンドが利用者の権限で
    起動される永続化の入口になる。既存サービスの名前を
    奪う形でも、ログインや待ち受けに現れる前に成立する。
    init 後に足されたり Exec を書き換えられたりしても
    巡回が沈黙していた。ファイル名・キー・値は残さず
    ハッシュだけを baseline へ登録する。Exec も
    SystemdService も無い項目は起動されないため数えない。
    置き場が無い場合は空。FIFO・デバイス・巨大ファイル・
    リンクの置き場は例外で止める。
    """
    base = home or os.path.expanduser("~")
    if home:
        data_home = os.path.join(home, ".local", "share")
    else:
        data_home = os.environ.get("XDG_DATA_HOME") or \
            os.path.join(base, ".local", "share")
    dirs = [("dbus-1/services",
             os.path.join(data_home, "dbus-1", "services")),
            (".dbus/services",
             os.path.join(base, ".dbus", "services"))]
    hashes = set()
    for place, dir_path in dirs:
        if not os.path.lexists(dir_path):
            continue
        if os.path.islink(dir_path) or \
                not os.path.isdir(dir_path):
            raise ValueError("D-Bus サービスの置き場が通常の"
                             "ディレクトリでない")
        for name in sorted(os.listdir(dir_path)):
            if not name.endswith(".service"):
                continue
            raw = _read_regular_file_capped(
                os.path.join(dir_path, name),
                _DBUS_SERVICE_MAX_BYTES)
            entries = []
            for line in raw.decode(
                    "utf-8", "surrogateescape").splitlines():
                stripped = line.strip()
                if not stripped or stripped[0] in "#;[":
                    continue
                key, sep, value = stripped.partition("=")
                key = key.strip().lower()
                if sep and key in _DBUS_SERVICE_EXEC_KEYS:
                    entries.append((key, value.strip()))
            if not any(key in ("exec", "systemdservice")
                       for key, _ in entries):
                continue
            for key, value in entries:
                if len(hashes) >= _DBUS_SERVICE_MAX_ENTRIES:
                    raise ValueError(
                        "D-Bus サービスの実行系行が多すぎる")
                hashes.add(hashlib.sha256(
                    b"dbus-service\0" + place.encode()
                    + b"\0" + name.encode(
                        "utf-8", "surrogateescape")
                    + b"\0" + key.encode()
                    + b"\0" + value.encode(
                        "utf-8", "surrogateescape")
                ).hexdigest())
    return sorted(hashes)



_DESKTOP_ENTRY_MAX_BYTES = 1024 * 1024
_DESKTOP_ENTRY_MAX_ENTRIES = 2000
# 起動・ファイル種別の乗っ取りにつながる行だけを見る。
# Exec は [Desktop Action ...] 配下のものも含む。MimeType は
# 既存の Exec へ新しい種別を足して開く操作で起動させる形を
# 拾うため組に入れる。Name・Comment・Icon 等の通常変更では
# 鳴らさない
_DESKTOP_ENTRY_EXEC_KEYS = {"exec", "tryexec", "mimetype"}


def desktop_entry_hashes(home: str = "") -> list:
    """デスクトップ項目と既定ハンドラの実行系行のハッシュ。

    ~/.local/share/applications/*.desktop はシステム側の
    同名項目より優先され、ランチャーやファイルを開く操作で
    Exec が利用者の権限で起動される。autostart と違い
    ログイン時には現れないため、init 後に足されたり既存
    アプリの Exec を書き換えられたり、MimeType を足して
    ファイル種別を奪われたりしても巡回が沈黙していた。
    ~/.config/mimeapps.list の既定・追加ハンドラ指定も、
    項目自体を変えずに開く操作の行き先を変えられるため
    合わせて見る。ファイル名・キー・値は残さずハッシュ
    だけを baseline へ登録する。Exec の無い項目は起動
    されないため数えない。置き場が無い場合は空。
    FIFO・デバイス・巨大ファイル・リンクの置き場は
    例外で止める。
    """
    base = home or os.path.expanduser("~")
    if home:
        data_home = os.path.join(home, ".local", "share")
        config_home = os.path.join(home, ".config")
    else:
        data_home = os.environ.get("XDG_DATA_HOME") or \
            os.path.join(base, ".local", "share")
        config_home = os.environ.get("XDG_CONFIG_HOME") or \
            os.path.join(base, ".config")
    hashes = set()

    def add(place, key, value):
        if len(hashes) >= _DESKTOP_ENTRY_MAX_ENTRIES:
            raise ValueError("デスクトップ項目の実行系行が多すぎる")
        hashes.add(hashlib.sha256(
            b"desktop-entry\0" + place.encode(
                "utf-8", "surrogateescape")
            + b"\0" + key.encode()
            + b"\0" + value.encode(
                "utf-8", "surrogateescape")).hexdigest())

    app_dir = os.path.join(data_home, "applications")
    if os.path.lexists(app_dir):
        if os.path.islink(app_dir) or not os.path.isdir(app_dir):
            raise ValueError("デスクトップ項目の置き場が通常の"
                             "ディレクトリでない")
        for dir_path, dir_names, file_names in os.walk(app_dir):
            dir_names.sort()
            for dir_name in dir_names:
                if os.path.islink(os.path.join(dir_path, dir_name)):
                    raise ValueError(
                        "デスクトップ項目の置き場が通常の"
                        "ディレクトリでない")
            for name in sorted(file_names):
                if not name.endswith(".desktop"):
                    continue
                rel = os.path.relpath(
                    os.path.join(dir_path, name), app_dir)
                raw = _read_regular_file_capped(
                    os.path.join(dir_path, name),
                    _DESKTOP_ENTRY_MAX_BYTES)
                entries = []
                for line in raw.decode(
                        "utf-8", "surrogateescape").splitlines():
                    stripped = line.strip()
                    if not stripped or stripped[0] in "#;[":
                        continue
                    key, sep, value = stripped.partition("=")
                    key = key.strip().lower()
                    if sep and key in _DESKTOP_ENTRY_EXEC_KEYS:
                        entries.append((key, value.strip()))
                if not any(key == "exec" for key, _ in entries):
                    continue
                for key, value in entries:
                    add(rel, key, value)
    mimeapps = os.path.join(config_home, "mimeapps.list")
    if os.path.lexists(mimeapps):
        raw = _read_regular_file_capped(
            mimeapps, _DESKTOP_ENTRY_MAX_BYTES)
        section = ""
        for line in raw.decode(
                "utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                section = stripped[1:-1].strip().lower()
                continue
            if not stripped or stripped[0] in "#;":
                continue
            if section not in ("default applications",
                               "added associations"):
                continue
            key, sep, value = stripped.partition("=")
            if sep and value.strip():
                add("mimeapps.list", section + ":" + key.strip(),
                    value.strip())
    return sorted(hashes)


_PYTHON_STARTUP_MAX_BYTES = 1024 * 1024
_PYTHON_STARTUP_MAX_ENTRIES = 2000


def python_startup_hashes(home: str = "") -> list:
    """Python 起動時に実行される置き場のハッシュ。

    user site (~/.local/lib/python*/site-packages) の
    .pth ファイルの import 行は site.py が Python 起動の
    たびに実行し、usercustomize.py / sitecustomize.py も
    起動時に読み込まれる。init 後にこれらを足されたり
    書き換えられたりしても、次に Python を使うまで巡回が
    沈黙していた。.pth のパス行・コメント行は実行され
    ないため数えず、import 行だけを見る。ファイル名・
    中身は残さずハッシュだけを baseline へ登録する。
    置き場が無い場合は空。FIFO・デバイス・巨大ファイル・
    リンクの置き場は例外で止める。
    """
    base = home or os.path.expanduser("~")
    lib = os.path.join(base, ".local", "lib")
    hashes = set()

    def add(place, kind, value):
        if len(hashes) >= _PYTHON_STARTUP_MAX_ENTRIES:
            raise ValueError("Python 起動時実行の組が多すぎる")
        if isinstance(value, str):
            value = value.encode("utf-8", "surrogateescape")
        hashes.add(hashlib.sha256(
            b"python-startup\0" + place.encode(
                "utf-8", "surrogateescape")
            + b"\0" + kind.encode() + b"\0" + value
        ).hexdigest())

    if not os.path.lexists(lib):
        return []
    if os.path.islink(lib) or not os.path.isdir(lib):
        raise ValueError("Python 起動時実行の置き場が通常の"
                         "ディレクトリでない")
    for version in sorted(os.listdir(lib)):
        if not version.startswith("python"):
            continue
        version_dir = os.path.join(lib, version)
        if os.path.islink(version_dir) or not os.path.isdir(
                version_dir):
            raise ValueError("Python 起動時実行の置き場が通常の"
                             "ディレクトリでない")
        for site_name in ("site-packages", "dist-packages"):
            site_dir = os.path.join(version_dir, site_name)
            if not os.path.lexists(site_dir):
                continue
            if os.path.islink(site_dir) or not os.path.isdir(
                    site_dir):
                raise ValueError(
                    "Python 起動時実行の置き場が通常の"
                    "ディレクトリでない")
            for name in sorted(os.listdir(site_dir)):
                path = os.path.join(site_dir, name)
                place = os.path.relpath(path, base)
                if name in ("usercustomize.py",
                            "sitecustomize.py"):
                    add(place, "customize",
                        _read_regular_file_capped(
                            path, _PYTHON_STARTUP_MAX_BYTES))
                elif name.endswith(".pth"):
                    raw = _read_regular_file_capped(
                        path, _PYTHON_STARTUP_MAX_BYTES)
                    for line in raw.decode(
                            "utf-8",
                            "surrogateescape").splitlines():
                        if line.startswith(("import ",
                                            "import\t")):
                            add(place, "pth-import",
                                line.rstrip())
    return sorted(hashes)


_NATIVE_MESSAGING_MAX_BYTES = 1024 * 1024
_NATIVE_MESSAGING_MAX_ENTRIES = 2000
# ブラウザが拡張機能からの接続でローカル実行ファイルを
# 起動する Native Messaging ホスト定義の置き場 (Linux)。
# Chromium 系は NativeMessagingHosts、Firefox 系は
# native-messaging-hosts 配下の JSON で、path が実行対象、
# allowed_origins / allowed_extensions が呼べる拡張機能
_NATIVE_MESSAGING_DIRS = (
    (".config", "google-chrome", "NativeMessagingHosts"),
    (".config", "google-chrome-beta", "NativeMessagingHosts"),
    (".config", "google-chrome-unstable",
     "NativeMessagingHosts"),
    (".config", "chromium", "NativeMessagingHosts"),
    (".config", "BraveSoftware", "Brave-Browser",
     "NativeMessagingHosts"),
    (".config", "microsoft-edge", "NativeMessagingHosts"),
    (".config", "vivaldi", "NativeMessagingHosts"),
    (".config", "opera", "NativeMessagingHosts"),
    (".mozilla", "native-messaging-hosts"),
    (".config", "mozilla", "native-messaging-hosts"),
    (".librewolf", "native-messaging-hosts"),
    (".waterfox", "native-messaging-hosts"),
)


def native_messaging_hashes(home: str = "") -> list:
    """Native Messaging ホスト定義の実行系組のハッシュ。

    ブラウザは拡張機能が connectNative したとき、ホスト
    定義 JSON の path を利用者の権限で起動する。init 後に
    定義を足されたり既存定義の path を書き換えられたり、
    allowed_origins / allowed_extensions を足して呼べる
    拡張機能を増やされたりしても、拡張機能が接続する
    まで巡回が沈黙していた。name・path・許可一覧だけを
    ハッシュ登録し、description 等の通常変更では鳴ら
    さない。path の無い定義は起動されないため数えない。
    名前・パス・中身は残さずハッシュだけを baseline へ
    登録する。置き場が無い場合は空。壊れた JSON・
    FIFO・デバイス・巨大ファイル・リンクの置き場は
    例外で止める (読めない定義は無いとは言えない)。
    """
    base = home or os.path.expanduser("~")
    hashes = set()
    for parts in _NATIVE_MESSAGING_DIRS:
        dir_path = os.path.join(base, *parts)
        if not os.path.lexists(dir_path):
            continue
        if os.path.islink(dir_path) or \
                not os.path.isdir(dir_path):
            raise ValueError(
                "Native Messaging ホストの置き場が通常の"
                "ディレクトリでない")
        place = "/".join(parts)
        for name in sorted(os.listdir(dir_path)):
            if not name.endswith(".json"):
                continue
            raw = _read_regular_file_capped(
                os.path.join(dir_path, name),
                _NATIVE_MESSAGING_MAX_BYTES)
            try:
                doc = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                raise ValueError(
                    "Native Messaging ホスト定義が読めない")
            if not isinstance(doc, dict):
                raise ValueError(
                    "Native Messaging ホスト定義が読めない")
            path = doc.get("path")
            if path is None:
                continue
            if not isinstance(path, str) or not path:
                raise ValueError(
                    "Native Messaging ホスト定義が読めない")
            allowed = []
            for key in ("allowed_origins",
                        "allowed_extensions"):
                values = doc.get(key, [])
                if not isinstance(values, list) or not all(
                        isinstance(v, str) for v in values):
                    raise ValueError(
                        "Native Messaging ホスト定義が"
                        "読めない")
                allowed.extend(key + "=" + v for v in values)
            host_name = doc.get("name", "")
            if not isinstance(host_name, str):
                raise ValueError(
                    "Native Messaging ホスト定義が読めない")
            if len(hashes) >= _NATIVE_MESSAGING_MAX_ENTRIES:
                raise ValueError(
                    "Native Messaging ホスト定義が多すぎる")
            material = "\0".join(
                [place, name, host_name, path]
                + sorted(allowed))
            hashes.add(hashlib.sha256(
                b"native-messaging\0" + material.encode(
                    "utf-8", "surrogateescape")).hexdigest())
    return sorted(hashes)


_FISH_STARTUP_MAX_BYTES = 1024 * 1024
_FISH_STARTUP_MAX_LINES = 5000


def fish_startup_hashes(home: str = "") -> list:
    """fish 起動ファイルの有効行ごとのハッシュ。

    shell-rc は bash / zsh 系 (~/.bashrc 等) だけを見るため、
    fish 利用者では ~/.config/fish/config.fish と
    conf.d/*.fish (fish 起動のたびに実行)・functions/*.fish
    (同名コマンドの呼び出しで自動読込され、sudo / git 等を
    乗っ取れる) が対象外だった。init 後にこれらを足されたり
    書き換えられたりしても、次に fish を開くまで巡回が
    沈黙していた。置き場+行の中身は残さずハッシュだけを
    baseline へ登録し、巡回で未登録の行を数える。コメントと
    空行は実行に影響しないため除く。置き場が無い場合は空。
    リンクの置き場・FIFO・デバイス・巨大ファイルは例外で
    止める (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    fish_dir = os.path.join(base, ".config", "fish")
    hashes = set()

    def add(place, path):
        raw = _read_regular_file_capped(
            path, _FISH_STARTUP_MAX_BYTES)
        for line in raw.decode(
                "utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if len(hashes) >= _FISH_STARTUP_MAX_LINES:
                raise ValueError("fish 起動ファイルの行が多すぎる")
            hashes.add(hashlib.sha256(
                b"fish-startup\0" + place.encode(
                    "utf-8", "surrogateescape")
                + b"\0" + stripped.encode(
                    "utf-8", "surrogateescape")).hexdigest())

    if not os.path.lexists(fish_dir):
        return []
    if os.path.islink(fish_dir) or not os.path.isdir(fish_dir):
        raise ValueError("fish 起動ファイルの置き場が通常の"
                         "ディレクトリでない")
    config = os.path.join(fish_dir, "config.fish")
    if os.path.lexists(config):
        add("config.fish", config)
    for sub in ("conf.d", "functions"):
        sub_dir = os.path.join(fish_dir, sub)
        if not os.path.lexists(sub_dir):
            continue
        if os.path.islink(sub_dir) or not os.path.isdir(sub_dir):
            raise ValueError("fish 起動ファイルの置き場が通常の"
                             "ディレクトリでない")
        for name in sorted(os.listdir(sub_dir)):
            if name.endswith(".fish"):
                add(f"{sub}/{name}",
                    os.path.join(sub_dir, name))
    return sorted(hashes)


_GRADLE_INIT_MAX_BYTES = 1024 * 1024
_GRADLE_INIT_MAX_LINES = 5000


def gradle_init_hashes(home: str = "") -> list:
    """Gradle 初期化スクリプトの有効行ごとのハッシュ。

    ~/.gradle/init.gradle・init.gradle.kts と
    init.d/*.gradle・*.gradle.kts は、どのプロジェクトでも
    Gradle を実行するたびに読み込まれて実行される。init 後に
    これらを足されたり書き換えられたりしても、次にビルドを
    回すまで巡回が沈黙していた (gradle.properties は秘密
    ファイル権限の対象だが中身の変化は見ていなかった)。
    置き場+行の中身は残さずハッシュだけを baseline へ登録し、
    巡回で未登録の行を数える。行コメント・ブロックコメントと
    空行は実行に影響しないため除く。置き場が無い場合は空。
    リンクの置き場・FIFO・デバイス・巨大ファイルは例外で
    止める (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    gradle_dir = os.path.join(base, ".gradle")
    hashes = set()

    def add(place, path):
        raw = _read_regular_file_capped(
            path, _GRADLE_INIT_MAX_BYTES)
        in_block = False
        for line in raw.decode(
                "utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if in_block:
                if "*/" in stripped:
                    in_block = False
                    stripped = stripped.split("*/", 1)[1].strip()
                    if not stripped:
                        continue
                else:
                    continue
            if stripped.startswith("/*"):
                rest = stripped[2:]
                if "*/" in rest:
                    stripped = rest.split("*/", 1)[1].strip()
                    if not stripped:
                        continue
                else:
                    in_block = True
                    continue
            if not stripped or stripped.startswith("//"):
                continue
            if len(hashes) >= _GRADLE_INIT_MAX_LINES:
                raise ValueError(
                    "Gradle 初期化スクリプトの行が多すぎる")
            hashes.add(hashlib.sha256(
                b"gradle-init\0" + place.encode(
                    "utf-8", "surrogateescape")
                + b"\0" + stripped.encode(
                    "utf-8", "surrogateescape")).hexdigest())

    if not os.path.lexists(gradle_dir):
        return []
    if os.path.islink(gradle_dir) or not os.path.isdir(gradle_dir):
        raise ValueError("Gradle 初期化スクリプトの置き場が通常の"
                         "ディレクトリでない")
    for name in ("init.gradle", "init.gradle.kts"):
        path = os.path.join(gradle_dir, name)
        if os.path.lexists(path):
            add(name, path)
    init_d = os.path.join(gradle_dir, "init.d")
    if os.path.lexists(init_d):
        if os.path.islink(init_d) or not os.path.isdir(init_d):
            raise ValueError(
                "Gradle 初期化スクリプトの置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(init_d)):
            if name.endswith((".gradle", ".gradle.kts")):
                add(f"init.d/{name}", os.path.join(init_d, name))
    return sorted(hashes)


_EDITOR_STARTUP_MAX_BYTES = 1024 * 1024
_EDITOR_STARTUP_MAX_LINES = 5000


def editor_startup_hashes(home: str = "") -> list:
    """エディタ起動ファイルの有効行ごとのハッシュ。

    ~/.vimrc・~/.config/nvim/init.vim・init.lua と
    plugin/*.vim・*.lua、~/.emacs・~/.emacs.d/init.el・
    ~/.config/emacs/init.el は、エディタを開くたびに
    読み込まれて実行される (Vim script / Lua / Emacs Lisp
    はいずれも任意コマンド実行ができる)。init 後にこれらを
    足されたり書き換えられたりしても、次にエディタを開く
    まで巡回が沈黙していた。置き場+行の中身は残さず
    ハッシュだけを baseline へ登録し、巡回で未登録の行を
    数える。行頭コメント (Vim の "・Lua の --・Emacs Lisp
    の ;) と空行は実行に影響しないため除く。置き場が無い
    場合は空。リンクの置き場・FIFO・デバイス・巨大ファイル
    は例外で止める (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    hashes = set()

    def add(place, path, comment):
        raw = _read_regular_file_capped(
            path, _EDITOR_STARTUP_MAX_BYTES)
        for line in raw.decode(
                "utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(comment):
                continue
            if len(hashes) >= _EDITOR_STARTUP_MAX_LINES:
                raise ValueError(
                    "エディタ起動ファイルの行が多すぎる")
            hashes.add(hashlib.sha256(
                b"editor-startup\0" + place.encode(
                    "utf-8", "surrogateescape")
                + b"\0" + stripped.encode(
                    "utf-8", "surrogateescape")).hexdigest())

    def check_dir(path):
        if not os.path.lexists(path):
            return False
        if os.path.islink(path) or not os.path.isdir(path):
            raise ValueError(
                "エディタ起動ファイルの置き場が通常の"
                "ディレクトリでない")
        return True

    def add_file(place, path, comment):
        if os.path.lexists(path):
            add(place, path, comment)

    def add_plugin_dir(place, path, suffix_comments):
        if not check_dir(path):
            return
        for name in sorted(os.listdir(path)):
            for suffix, comment in suffix_comments:
                if name.endswith(suffix):
                    add(f"{place}/{name}",
                        os.path.join(path, name), comment)
                    break

    add_file(".vimrc", os.path.join(base, ".vimrc"), '"')
    add_file(".emacs", os.path.join(base, ".emacs"), ";")
    vim_dir = os.path.join(base, ".vim")
    if check_dir(vim_dir):
        add_plugin_dir(".vim/plugin",
                       os.path.join(vim_dir, "plugin"),
                       ((".vim", '"'),))
    nvim_dir = os.path.join(base, ".config", "nvim")
    if check_dir(nvim_dir):
        add_file(".config/nvim/init.vim",
                 os.path.join(nvim_dir, "init.vim"), '"')
        add_file(".config/nvim/init.lua",
                 os.path.join(nvim_dir, "init.lua"), "--")
        add_plugin_dir(".config/nvim/plugin",
                       os.path.join(nvim_dir, "plugin"),
                       ((".vim", '"'), (".lua", "--")))
    for place, rel in ((".emacs.d", (".emacs.d",)),
                       (".config/emacs", (".config", "emacs"))):
        emacs_dir = os.path.join(base, *rel)
        if check_dir(emacs_dir):
            add_file(place + "/init.el",
                     os.path.join(emacs_dir, "init.el"), ";")
    return sorted(hashes)


_TERMINAL_STARTUP_MAX_BYTES = 1024 * 1024
_TERMINAL_STARTUP_MAX_LINES = 5000


def terminal_startup_hashes(home: str = "") -> list:
    """tmux/screen 起動ファイルの有効行ごとのハッシュ。

    ~/.tmux.conf・~/.config/tmux/tmux.conf・~/.screenrc は
    tmux/screen を開くたびに読み込まれ、run-shell・
    default-command・source-file・exec 等で任意コマンドを
    実行できる。init 後にこれらを足されたり書き換えられたり
    しても、次に開くまで巡回が沈黙していた。置き場+行の
    中身は残さずハッシュだけを baseline へ登録し、巡回で
    未登録の行を数える。行頭コメント (#) と空行は実行に
    影響しないため除く。置き場が無い場合は空。リンクの
    置き場・FIFO・デバイス・巨大ファイルは例外で止める
    (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    hashes = set()

    def add(place, path):
        raw = _read_regular_file_capped(
            path, _TERMINAL_STARTUP_MAX_BYTES)
        for line in raw.decode(
                "utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if len(hashes) >= _TERMINAL_STARTUP_MAX_LINES:
                raise ValueError(
                    "tmux/screen 起動ファイルの行が多すぎる")
            hashes.add(hashlib.sha256(
                b"terminal-startup\0" + place.encode(
                    "utf-8", "surrogateescape")
                + b"\0" + stripped.encode(
                    "utf-8", "surrogateescape")).hexdigest())

    def add_file(place, path):
        if os.path.lexists(path):
            add(place, path)

    add_file(".tmux.conf", os.path.join(base, ".tmux.conf"))
    add_file(".screenrc", os.path.join(base, ".screenrc"))
    tmux_dir = os.path.join(base, ".config", "tmux")
    if os.path.lexists(tmux_dir):
        if os.path.islink(tmux_dir) or not os.path.isdir(tmux_dir):
            raise ValueError(
                "tmux/screen 起動ファイルの置き場が通常の"
                "ディレクトリでない")
        add_file(".config/tmux/tmux.conf",
                 os.path.join(tmux_dir, "tmux.conf"))
    return sorted(hashes)

_CREDENTIAL_EXEC_MAX_BYTES = 1024 * 1024
_CREDENTIAL_EXEC_MAX_ENTRIES = 1000


def credential_exec_hashes(home: str = "") -> list:
    """クラウドCLI資格情報の実行系設定ごとのハッシュ。

    ~/.aws/config の credential_process、~/.kube/config の
    exec プラグイン (command・args・env)、~/.docker/config.json
    と ~/.config/containers/auth.json の credsStore・
    credHelpers は、次に aws/kubectl/docker 等を使うときに
    ローカルコマンドやヘルパー実行ファイルを起動する。
    init 後にこれらを足されたり書き換えられたりしても、
    次にCLIを使うまで巡回が沈黙していた。置き場+実行系の
    中身は残さずハッシュだけを baseline へ登録し、巡回で
    未登録の組を数える。資格情報そのもの (auths 等) や
    通常設定の変更では鳴らさない。置き場が無い場合は空。
    FIFO・デバイス・巨大ファイル・壊れたJSON・型の違う
    実行系値は例外で止める (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    hashes = set()

    def add(place, material):
        if len(hashes) >= _CREDENTIAL_EXEC_MAX_ENTRIES:
            raise ValueError("資格情報の実行系設定が多すぎる")
        hashes.add(hashlib.sha256(
            b"credential-exec\0" + place.encode(
                "utf-8", "surrogateescape")
            + b"\0" + material.encode(
                "utf-8", "surrogateescape")).hexdigest())

    def read(place, rel):
        path = os.path.join(base, *rel)
        if not os.path.lexists(path):
            return None
        return _read_regular_file_capped(
            path, _CREDENTIAL_EXEC_MAX_BYTES).decode(
                "utf-8", "surrogateescape")

    text = read(".aws/config", (".aws", "config"))
    if text is not None:
        section = ""
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                section = stripped
                continue
            match = re.match(
                r"credential_process\s*=\s*(.+)$", stripped)
            if match:
                add(".aws/config",
                    section + "\0credential_process\0"
                    + " ".join(match.group(1).split()))
    text = read(".kube/config", (".kube", "config"))
    if text is not None:
        exec_indent = None
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if re.match(r"exec\s*:\s*$", stripped):
                exec_indent = indent
                continue
            if re.match(r"exec\s*:\s*\{", stripped):
                add(".kube/config", "exec\0" + stripped)
                exec_indent = None
                continue
            if exec_indent is None:
                continue
            if indent <= exec_indent:
                exec_indent = None
                continue
            if re.match(r"(command|args|env|name|value)\s*:",
                        stripped) or stripped.startswith("- "):
                add(".kube/config", "exec\0" + stripped)
    for place, rel in (
            (".docker/config.json", (".docker", "config.json")),
            (".config/containers/auth.json",
             (".config", "containers", "auth.json"))):
        text = read(place, rel)
        if text is None:
            continue
        try:
            data = json.loads(text)
        except ValueError:
            raise ValueError(
                "資格情報設定のJSONが壊れている") from None
        if not isinstance(data, dict):
            raise ValueError("資格情報設定の形が違う")
        store = data.get("credsStore")
        if store is not None:
            if not isinstance(store, str):
                raise ValueError("資格情報設定の形が違う")
            if store:
                add(place, "credsStore\0" + store)
        helpers = data.get("credHelpers")
        if helpers is not None:
            if not isinstance(helpers, dict) or not all(
                    isinstance(k, str) and isinstance(v, str)
                    for k, v in helpers.items()):
                raise ValueError("資格情報設定の形が違う")
            for registry, helper in sorted(helpers.items()):
                if helper:
                    add(place, "credHelpers\0" + registry
                        + "\0" + helper)
    return sorted(hashes)



_SESSION_STARTUP_MAX_BYTES = 1024 * 1024
_SESSION_STARTUP_MAX_LINES = 5000


def session_startup_hashes(home: str = "") -> list:
    """ログイン時起動スクリプトの有効行ごとのハッシュ。

    ~/.xprofile・~/.xsessionrc・~/.xinitrc・~/.Xsession は
    X セッション開始時に、~/.config/plasma-workspace/env/*.sh
    と shutdown/*.sh、~/.config/autostart-scripts/ の
    スクリプトは KDE ログイン・ログアウト時に実行される。
    autostart の .desktop 項目とは別の入口で、init 後に
    これらを足されたり書き換えられたりしても、次の
    ログインまで巡回が沈黙していた。置き場+行の中身は
    残さずハッシュだけを baseline へ登録し、巡回で未登録の
    行を数える。行頭コメント (#) と空行は実行に影響しない
    ため除く。置き場が無い場合は空。リンクの置き場・FIFO・
    デバイス・巨大ファイルは例外で止める (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    hashes = set()

    def add(place, path):
        raw = _read_regular_file_capped(
            path, _SESSION_STARTUP_MAX_BYTES)
        for line in raw.decode(
                "utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if len(hashes) >= _SESSION_STARTUP_MAX_LINES:
                raise ValueError(
                    "ログイン時起動スクリプトの行が多すぎる")
            hashes.add(hashlib.sha256(
                b"session-startup\0" + place.encode(
                    "utf-8", "surrogateescape")
                + b"\0" + stripped.encode(
                    "utf-8", "surrogateescape")).hexdigest())

    def check_dir(path):
        if not os.path.lexists(path):
            return False
        if os.path.islink(path) or not os.path.isdir(path):
            raise ValueError(
                "ログイン時起動スクリプトの置き場が通常の"
                "ディレクトリでない")
        return True

    for name in (".xprofile", ".xsessionrc", ".xinitrc",
                 ".Xsession"):
        path = os.path.join(base, name)
        if os.path.lexists(path):
            add(name, path)
    for place, rel, suffix in (
            (".config/plasma-workspace/env",
             (".config", "plasma-workspace", "env"), ".sh"),
            (".config/plasma-workspace/shutdown",
             (".config", "plasma-workspace", "shutdown"), ".sh"),
            (".config/autostart-scripts",
             (".config", "autostart-scripts"), "")):
        directory = os.path.join(base, *rel)
        if not check_dir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if suffix and not name.endswith(suffix):
                continue
            add(f"{place}/{name}",
                os.path.join(directory, name))
    return sorted(hashes)


_SYSTEMD_GENERATORS_MAX_BYTES = 1024 * 1024
_SYSTEMD_GENERATORS_MAX_ENTRIES = 500


def systemd_generators_hashes(home: str = "") -> list:
    """systemd user generator の「置き場+名前+中身」ハッシュ。

    ~/.config/systemd/user-generators の実行ファイルは
    ユーザーマネージャ起動・daemon-reload 時に、
    ~/.config/systemd/user-environment-generators の
    実行ファイルはログイン時に実行され環境変数を決める。
    user ユニットとは別の入口で、init 後にこれらを
    足されたり書き換えられたりしても、次のログインまで
    巡回が沈黙していた。名前と中身は残さずハッシュだけを
    baseline へ登録し、巡回で未登録の組を数える。
    実行ビットの無い通常ファイルは systemd が実行しない
    ため除く (後から実行可能にされれば未登録として現れる)。
    リンクはリンク先と実体の中身を組にする。FIFO・
    デバイス・巨大ファイル・読めない置き場は例外で止める
    (沈黙で見逃さない)。置き場が無い場合は空。
    """
    base = home or os.path.expanduser("~")
    hashes = set()
    for place in ("user-generators",
                  "user-environment-generators"):
        directory = os.path.join(
            base, ".config", "systemd", place)
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "systemd generator の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            path = os.path.join(directory, name)
            mode = os.lstat(path).st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
                raise ValueError(
                    "systemd generator が通常ファイルでない")
            try:
                executable = bool(
                    os.stat(path).st_mode & 0o111)
            except OSError:
                executable = False
            if not executable:
                continue
            if len(hashes) >= _SYSTEMD_GENERATORS_MAX_ENTRIES:
                raise ValueError("systemd generator が多すぎる")
            if os.path.islink(path):
                target = os.readlink(path)
                try:
                    raw = _read_regular_file_capped(
                        path, _SYSTEMD_GENERATORS_MAX_BYTES)
                except ValueError:
                    raw = b""
                material = (b"link\0" + target.encode(
                    "utf-8", "surrogateescape") + b"\0" + raw)
            else:
                material = _read_regular_file_capped(
                    path, _SYSTEMD_GENERATORS_MAX_BYTES)
            hashes.add(hashlib.sha256(
                b"systemd-generators\0" + place.encode()
                + b"/" + name.encode(
                    "utf-8", "surrogateescape")
                + b"\0" + material).hexdigest())
    return sorted(hashes)


_PACKAGE_CONFIG_MAX_BYTES = 1024 * 1024
_PACKAGE_CONFIG_MAX_ENTRIES = 500


def package_config_hashes(home: str = "") -> list:
    """パッケージマネージャ取得先設定ごとのハッシュ。

    pip (pip.conf/pip.ini の index-url・extra-index-url・
    find-links・trusted-host)、uv (uv.toml の index 系)、
    npm (.npmrc の registry)、Cargo (config の registry・
    index・replace-with)、RubyGems (.gemrc の sources)、
    conda (.condarc の channels)、Go (go/env の GOPROXY・
    GOSUMDB・GOFLAGS 等)、Maven (settings.xml の mirror・
    repository)、NuGet (NuGet.Config の packageSources)
    の取得先を init 後に
    足されたり書き換えられたりすると、次に install する
    ときに攻撃者の配布元からパッケージを取り込む。
    秘密ファイル権限の点検は .npmrc・pip.conf の置き場を
    見るだけで中身の取得先は見ていなかった。置き場+取得先
    の中身は残さずハッシュだけを baseline へ登録し、巡回で
    未登録の組を数える。認証トークン・通常設定・コメントの
    変更では鳴らさない。置き場が無い場合は空。FIFO・
    デバイス・巨大ファイルは例外で止める。
    """
    base = home or os.path.expanduser("~")
    hashes = set()

    def add(place, material):
        if len(hashes) >= _PACKAGE_CONFIG_MAX_ENTRIES:
            raise ValueError("パッケージ取得先設定が多すぎる")
        hashes.add(hashlib.sha256(
            b"package-config\0" + place.encode(
                "utf-8", "surrogateescape")
            + b"\0" + material.encode(
                "utf-8", "surrogateescape")).hexdigest())

    def read(rel):
        path = os.path.join(base, *rel)
        if not os.path.lexists(path):
            return None
        return _read_regular_file_capped(
            path, _PACKAGE_CONFIG_MAX_BYTES).decode(
                "utf-8", "surrogateescape")

    # pip / uv: index 系キーだけ。uv の [[index]] 配下の url も
    for place, rel in (
            (".config/pip/pip.conf",
             (".config", "pip", "pip.conf")),
            (".pip/pip.conf", (".pip", "pip.conf")),
            ("AppData/Roaming/pip/pip.ini",
             ("AppData", "Roaming", "pip", "pip.ini")),
            (".config/uv/uv.toml",
             (".config", "uv", "uv.toml"))):
        text = read(rel)
        if text is None:
            continue
        section = ""
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped[0] in "#;":
                continue
            if stripped.startswith("["):
                section = stripped
                continue
            match = re.match(
                r"(index-url|extra-index-url|find-links|"
                r"trusted-host|default-index|index)\s*=\s*(.+)$",
                stripped)
            if match:
                add(place, match.group(1) + "\0"
                    + " ".join(match.group(2).split()))
                continue
            if "index" in section:
                match = re.match(r"url\s*=\s*(.+)$", stripped)
                if match:
                    add(place, "index-url\0"
                        + " ".join(match.group(1).split()))
    # npm: registry 系だけ (認証トークンは読まない)
    text = read((".npmrc",))
    if text is not None:
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped[0] in "#;":
                continue
            match = re.match(
                r"(@[^:=\s]+:registry|registry)\s*=\s*(.+)$",
                stripped)
            if match:
                add(".npmrc", match.group(1) + "\0"
                    + " ".join(match.group(2).split()))
    # Cargo: source/registries 配下の取得先キー
    for place, rel in (
            (".cargo/config.toml", (".cargo", "config.toml")),
            (".cargo/config", (".cargo", "config"))):
        text = read(rel)
        if text is None:
            continue
        section = ""
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("["):
                section = stripped
                continue
            match = re.match(
                r"(registry|index|replace-with)\s*=\s*(.+)$",
                stripped)
            if match and ("source" in section
                          or "registries" in section
                          or "registry" in section):
                add(place, section + "\0" + match.group(1)
                    + "\0" + " ".join(match.group(2).split()))
    # RubyGems: :sources: の一覧と --source
    text = read((".gemrc",))
    if text is not None:
        in_sources = False
        for line in text.splitlines():
            stripped = line.strip()
            if re.match(r":sources:\s*$", stripped):
                in_sources = True
                continue
            if in_sources:
                match = re.match(r"-\s*(.+)$", stripped)
                if match:
                    add(".gemrc", "source\0"
                        + " ".join(match.group(1).split()))
                    continue
                if stripped:
                    in_sources = False
            for url in re.findall(r"--source[= ]([^\s]+)",
                                  stripped):
                add(".gemrc", "source\0" + url)
    # conda: channels 系の一覧と channel_alias
    text = read((".condarc",))
    if text is not None:
        in_channels = False
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if re.match(
                    r"(channels|default_channels)\s*:\s*$",
                    stripped):
                in_channels = True
                continue
            match = re.match(
                r"channel_alias\s*:\s*(.+)$", stripped)
            if match:
                add(".condarc", "channel_alias\0"
                    + " ".join(match.group(1).split()))
                in_channels = False
                continue
            if in_channels:
                match = re.match(r"-\s*(.+)$", stripped)
                if match:
                    add(".condarc", "channel\0"
                        + " ".join(match.group(1).split()))
                    continue
                in_channels = False
    # Go: go/env の取得先・検証・実行系キーだけ。GOFLAGS の
    # -exec/-toolexec は次のビルドで任意コマンド実行になる
    for place, rel in (
            (".config/go/env", (".config", "go", "env")),
            ("AppData/Roaming/go/env",
             ("AppData", "Roaming", "go", "env"))):
        text = read(rel)
        if text is None:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = re.match(
                r"(GOPROXY|GOSUMDB|GONOPROXY|GONOSUMDB|"
                r"GOPRIVATE|GOVCS|GOFLAGS)\s*=\s*(.*)$",
                stripped)
            if match:
                add(place, match.group(1) + "\0"
                    + " ".join(match.group(2).split()))
    # Maven: settings.xml の mirror/repository の url だけ。
    # server の資格情報は読まない。XMLコメント内は数えない
    text = read((".m2", "settings.xml"))
    if text is not None:
        text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
        for block in re.finditer(
                r"<(mirror|repository|pluginRepository)>"
                r"(.*?)</\1>", text, flags=re.S):
            url = re.search(r"<url>\s*([^<]+?)\s*</url>",
                            block.group(2))
            if url:
                add(".m2/settings.xml",
                    block.group(1) + "\0"
                    + " ".join(url.group(1).split()))
    # NuGet: NuGet.Config の packageSources だけ。無効化された
    # 取得先と packageSourceCredentials の値は読まない
    for place, rel in (
            (".nuget/NuGet/NuGet.Config",
             (".nuget", "NuGet", "NuGet.Config")),
            ("AppData/Roaming/NuGet/NuGet.Config",
             ("AppData", "Roaming", "NuGet",
              "NuGet.Config"))):
        text = read(rel)
        if text is None:
            continue
        text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
        disabled = set()
        block = re.search(
            r"<disabledPackageSources>(.*?)"
            r"</disabledPackageSources>", text, flags=re.S)
        if block:
            disabled = set(re.findall(
                r"<add\s+key=\"([^\"]+)\"", block.group(1)))
        block = re.search(
            r"<packageSources>(.*?)</packageSources>",
            text, flags=re.S)
        if block:
            for key, value in re.findall(
                    r"<add\s+key=\"([^\"]+)\"\s+"
                    r"value=\"([^\"]*)\"", block.group(1)):
                if key not in disabled:
                    add(place, "source\0" + key + "\0"
                        + " ".join(value.split()))
    return sorted(hashes)


_ALT_SHELL_STARTUP_MAX_BYTES = 1024 * 1024
_ALT_SHELL_STARTUP_MAX_LINES = 5000
_ALT_SHELL_STARTUP_FILES = (
    # PowerShell (Linux/macOS と Windows の両方の置き場)
    (".config", "powershell", "profile.ps1"),
    (".config", "powershell",
     "Microsoft.PowerShell_profile.ps1"),
    (".config", "powershell",
     "Microsoft.VSCode_profile.ps1"),
    ("Documents", "PowerShell", "profile.ps1"),
    ("Documents", "PowerShell",
     "Microsoft.PowerShell_profile.ps1"),
    ("Documents", "PowerShell",
     "Microsoft.VSCode_profile.ps1"),
    ("Documents", "WindowsPowerShell", "profile.ps1"),
    ("Documents", "WindowsPowerShell",
     "Microsoft.PowerShell_profile.ps1"),
    ("Documents", "WindowsPowerShell",
     "Microsoft.VSCode_profile.ps1"),
    # Nushell
    (".config", "nushell", "config.nu"),
    (".config", "nushell", "env.nu"),
    (".config", "nushell", "login.nu"),
    ("AppData", "Roaming", "nushell", "config.nu"),
    ("AppData", "Roaming", "nushell", "env.nu"),
    ("AppData", "Roaming", "nushell", "login.nu"),
    # xonsh / Elvish
    (".xonshrc",),
    (".config", "xonsh", "rc.xsh"),
    (".config", "elvish", "rc.elv"),
    ("AppData", "Roaming", "elvish", "rc.elv"),
)


def alt_shell_startup_hashes(home: str = "") -> list:
    """bash/zsh/fish 以外のシェル起動ファイルの有効行ハッシュ。

    shell-rc は bash / zsh 系、fish-startup は fish だけを
    見るため、PowerShell のプロファイル
    (Microsoft.PowerShell_profile.ps1 等、Windows 単体では
    主な永続化入口)、Nushell の config.nu / env.nu、
    xonsh の .xonshrc、Elvish の rc.elv は対象外だった。
    init 後にこれらを足されたり書き換えられたりしても、
    次にそのシェルを開くまで巡回が沈黙していた。置き場+
    行の中身は残さずハッシュだけを baseline へ登録し、
    巡回で未登録の行を数える。行コメント (#)・PowerShell
    のブロックコメント (<# #>) と空行は実行に影響しない
    ため除く。置き場が無い場合は空。FIFO・デバイス・
    巨大ファイルは例外で止める (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    hashes = set()
    for parts in _ALT_SHELL_STARTUP_FILES:
        path = os.path.join(base, *parts)
        if not os.path.lexists(path):
            continue
        place = "/".join(parts)
        raw = _read_regular_file_capped(
            path, _ALT_SHELL_STARTUP_MAX_BYTES)
        in_block = False
        for line in raw.decode(
                "utf-8", "surrogateescape").splitlines():
            stripped = line.strip()
            if in_block:
                if "#>" in stripped:
                    in_block = False
                    stripped = stripped.split("#>", 1)[1].strip()
                    if not stripped:
                        continue
                else:
                    continue
            if stripped.startswith("<#"):
                rest = stripped[2:]
                if "#>" in rest:
                    stripped = rest.split("#>", 1)[1].strip()
                else:
                    in_block = True
                    continue
            if not stripped or stripped.startswith("#"):
                continue
            if len(hashes) >= _ALT_SHELL_STARTUP_MAX_LINES:
                raise ValueError(
                    "代替シェル起動ファイルの行が多すぎる")
            hashes.add(hashlib.sha256(
                b"alt-shell-startup\0" + place.encode(
                    "utf-8", "surrogateescape")
                + b"\0" + stripped.encode(
                    "utf-8", "surrogateescape")).hexdigest())
    return sorted(hashes)


_WINDOWS_AUTOSTART_MAX_BYTES = 1024 * 1024
_WINDOWS_AUTOSTART_MAX_ENTRIES = 5000
_WINDOWS_RUN_KEYS = (
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU",
     r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM",
     r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM",
     r"Software\Wow6432Node\Microsoft\Windows"
     r"\CurrentVersion\Run"),
    ("HKLM",
     r"Software\Wow6432Node\Microsoft\Windows"
     r"\CurrentVersion\RunOnce"),
)


def _windows_run_entries() -> list:
    """Run/RunOnce の (置き場, 名前, 値) を読み取りだけで集める。

    Windows 以外では空。キーが無い置き場は空として扱い、
    それ以外の読み取り失敗は例外で止める (沈黙で見逃さない)。
    値が文字列でない項目は実行コマンドとして扱えないため
    例外で止める。
    """
    if os.name != "nt":
        return []
    import winreg
    hives = {"HKCU": winreg.HKEY_CURRENT_USER,
             "HKLM": winreg.HKEY_LOCAL_MACHINE}
    entries = []
    for hive_name, subkey in _WINDOWS_RUN_KEYS:
        try:
            key = winreg.OpenKey(hives[hive_name], subkey)
        except FileNotFoundError:
            continue
        with key:
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(
                        key, index)
                except OSError:
                    break
                index += 1
                if not isinstance(value, str):
                    raise ValueError(
                        "Run キーの値が文字列でない")
                entries.append(
                    (hive_name + "\\" + subkey, name, value))
    return entries


def windows_autostart_hashes(home: str = "",
                             registry_entries=None) -> list:
    """Windows 自動起動項目のハッシュ。

    PowerShell プロファイルは点検するようになったが、
    Windows で最も素直な永続化入口であるレジストリの
    Run/RunOnce (HKCU・HKLM・Wow6432Node) とスタート
    アップフォルダ (利用者・共通) は対象外だった。init 後に
    項目を足されたり書き換えられたりしても、次のログイン
    まで巡回が沈黙していた。置き場+名前+中身は残さず
    ハッシュだけを baseline へ登録し、巡回で未登録の項目を
    数える。desktop.ini は標準の表示設定で実行されないため
    除く。置き場が無い場合は空。FIFO・デバイス・巨大
    ファイル・読めないレジストリは例外で止める
    (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    hashes = set()

    def add(place, name, material):
        if len(hashes) >= _WINDOWS_AUTOSTART_MAX_ENTRIES:
            raise ValueError("Windows 自動起動項目が多すぎる")
        if isinstance(material, str):
            material = material.encode(
                "utf-8", "surrogateescape")
        hashes.add(hashlib.sha256(
            b"windows-autostart\0" + place.encode(
                "utf-8", "surrogateescape")
            + b"\0" + name.encode(
                "utf-8", "surrogateescape")
            + b"\0" + material).hexdigest())

    if registry_entries is None:
        registry_entries = _windows_run_entries()
    for place, name, value in registry_entries:
        add(place, name, " ".join(str(value).split()))
    startup_dirs = [(
        "AppData/Roaming/Microsoft/Windows/Start Menu/"
        "Programs/Startup",
        os.path.join(base, "AppData", "Roaming", "Microsoft",
                     "Windows", "Start Menu", "Programs",
                     "Startup"))]
    common = (os.path.join(base, "ProgramData") if home else
              os.environ.get("PROGRAMDATA", ""))
    if common:
        startup_dirs.append((
            "ProgramData/Microsoft/Windows/Start Menu/"
            "Programs/Startup",
            os.path.join(common, "Microsoft", "Windows",
                         "Start Menu", "Programs", "Startup")))
    for place, directory in startup_dirs:
        if not os.path.lexists(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if name.lower() == "desktop.ini":
                continue
            path = os.path.join(directory, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add(place, name, _read_regular_file_capped(
                path, _WINDOWS_AUTOSTART_MAX_BYTES))
    return sorted(hashes)


_WINDOWS_TASKS_MAX_BYTES = 1024 * 1024
_WINDOWS_TASKS_MAX_ENTRIES = 5000


def _windows_task_material(raw: bytes) -> bytes:
    """タスク定義XMLから実行に効く部分だけを正規化する。

    登録日時・作者・説明や通常設定の変更では鳴らさない。
    トリガー・実行内容・実行主体と、有効/無効だけを材料に
    する。XMLとして読めないファイル (旧 .job 等) は中身
    そのものを材料にし、変更を見逃さない。
    """
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return b"raw\0" + raw

    def local(tag):
        return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""

    if local(root.tag) != "Task":
        return b"raw\0" + raw
    parts = []

    def emit(elem):
        attrs = "".join(
            f" {local(k)}={' '.join(str(v).split())}"
            for k, v in sorted(elem.attrib.items()))
        text = " ".join((elem.text or "").split())
        parts.append(f"<{local(elem.tag)}{attrs}>{text}")
        for child in elem:
            emit(child)
        parts.append(f"</{local(elem.tag)}>")

    enabled = "true"
    for child in root:
        name = local(child.tag)
        if name in ("Triggers", "Actions", "Principals"):
            emit(child)
        elif name == "Settings":
            for setting in child:
                if local(setting.tag) == "Enabled":
                    enabled = " ".join(
                        (setting.text or "").split()).lower() \
                        or "true"
    parts.append(f"enabled={enabled}")
    return "\n".join(parts).encode("utf-8", "surrogateescape")


def windows_tasks_hashes(home: str = "") -> list:
    """Windows タスクスケジューラ定義のハッシュ。

    Linux 側は crontab・systemd timer を点検するのに、
    Windows で同じ役割のタスクスケジューラ (ログオン・
    起動・定期トリガーで任意コマンドを実行できる代表的な
    永続化入口) は対象外だった。init 後にタスクを足されたり
    既存タスクの実行内容・トリガーを書き換えられたりしても、
    次のトリガーまで巡回が沈黙していた。定義は
    %SystemRoot%\\System32\\Tasks 配下のファイル群で、
    相対パス+実行に効く部分 (トリガー・実行内容・実行主体・
    有効/無効) は残さずハッシュだけを baseline へ登録する。
    登録日時等の通常変更では鳴らさない。置き場が無い場合は
    空。FIFO・デバイス・巨大ファイル・読めない置き場は
    例外で止める (沈黙で見逃さない)。
    """
    if home:
        root_dir = os.path.join(home, "System32", "Tasks")
    else:
        system_root = (os.environ.get("SystemRoot")
                       or os.environ.get("WINDIR") or "")
        if not system_root:
            if os.name != "nt":
                return []
            raise ValueError("SystemRoot が分からない")
        root_dir = os.path.join(system_root, "System32", "Tasks")
    if not os.path.lexists(root_dir):
        return []
    hashes = set()

    def add(name, material):
        if len(hashes) >= _WINDOWS_TASKS_MAX_ENTRIES:
            raise ValueError("Windows タスク定義が多すぎる")
        hashes.add(hashlib.sha256(
            b"windows-tasks\0" + name.encode(
                "utf-8", "surrogateescape")
            + b"\0" + material).hexdigest())

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames.sort()
        for dirname in list(dirnames):
            path = os.path.join(dirpath, dirname)
            if os.path.islink(path):
                rel = os.path.relpath(path, root_dir)
                add(rel.replace(os.sep, "/"),
                    b"link\0" + os.readlink(path).encode(
                        "utf-8", "surrogateescape"))
                dirnames.remove(dirname)
        for filename in sorted(filenames):
            path = os.path.join(dirpath, filename)
            rel = os.path.relpath(path, root_dir)
            add(rel.replace(os.sep, "/"),
                _windows_task_material(
                    _read_regular_file_capped(
                        path, _WINDOWS_TASKS_MAX_BYTES)))
    return sorted(hashes)


_WINDOWS_SERVICES_MAX_ENTRIES = 10000
_WINDOWS_SERVICE_FIELDS = (
    "ImagePath", "Start", "Type", "ObjectName",
    "FailureCommand")
_WINDOWS_SERVICE_PARAM_FIELDS = ("ServiceDll", "ServiceMain")


def _windows_service_entries() -> list:
    """サービス登録の (名前, {項目: 値}) を読み取りだけで集める。

    HKLM\\SYSTEM\\CurrentControlSet\\Services 配下の各サービス
    から、実行に効く項目 (ImagePath・Start・Type・ObjectName・
    FailureCommand と Parameters の ServiceDll・ServiceMain)
    だけを読む。表示名・説明の通常変更では鳴らさないため
    読まない。Windows 以外では空。Services キーが無い・
    読めない・値の型が想定と違う場合は例外で止める
    (沈黙で見逃さない)。
    """
    if os.name != "nt":
        return []
    import winreg
    entries = []
    with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services") as root:
        index = 0
        while True:
            try:
                name = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            fields = {}
            with winreg.OpenKey(root, name) as key:
                for field in _WINDOWS_SERVICE_FIELDS:
                    try:
                        value, _kind = winreg.QueryValueEx(
                            key, field)
                    except FileNotFoundError:
                        continue
                    fields[field] = value
                try:
                    params = winreg.OpenKey(key, "Parameters")
                except FileNotFoundError:
                    params = None
                if params is not None:
                    with params:
                        for field in \
                                _WINDOWS_SERVICE_PARAM_FIELDS:
                            try:
                                value, _kind = \
                                    winreg.QueryValueEx(
                                        params, field)
                            except FileNotFoundError:
                                continue
                            fields["Parameters\\" + field] = \
                                value
            entries.append((name, fields))
    return entries


def windows_services_hashes(registry_entries=None) -> list:
    """Windows サービス登録のハッシュ。

    Linux 側は systemd user ユニットを点検するのに、Windows
    で同じ役割のサービス登録 (起動時に SYSTEM 等の強い権限で
    任意コマンドを実行できる代表的な永続化入口) は対象外
    だった。init 後にサービスを足されたり既存サービスの
    ImagePath・Start・実行主体を書き換えられたりしても、
    次の起動まで巡回が沈黙していた。名前+実行に効く項目は
    残さずハッシュだけを baseline へ登録する。表示名・説明
    の通常変更では鳴らさない。名前と文字列値は大文字小文字
    を区別しない形へ寄せる (レジストリの名前・パス・実行
    主体は大文字小文字を区別しないため)。読めないレジストリ
    は例外で止める (沈黙で見逃さない)。
    """
    if registry_entries is None:
        registry_entries = _windows_service_entries()
    hashes = set()
    for name, fields in registry_entries:
        if len(hashes) >= _WINDOWS_SERVICES_MAX_ENTRIES:
            raise ValueError("Windows サービス登録が多すぎる")
        parts = []
        for field in sorted(fields, key=str.lower):
            value = fields[field]
            if isinstance(value, bool) or not isinstance(
                    value, (str, int)):
                raise ValueError(
                    "Windows サービス登録の値の型が違う")
            if isinstance(value, str):
                value = " ".join(value.split()).lower()
            parts.append(f"{field.lower()}={value}")
        material = "\n".join(parts).encode(
            "utf-8", "surrogateescape")
        hashes.add(hashlib.sha256(
            b"windows-services\0" + str(name).lower().encode(
                "utf-8", "surrogateescape")
            + b"\0" + material).hexdigest())
    return sorted(hashes)

_WINDOWS_REGISTRY_PERSISTENCE_MAX_ENTRIES = 5000
# (hive名, キー, 値名) の固定値。Winlogon の Shell/Userinit
# 差し替え、AppInit_DLLs、BootExecute、LSA パッケージは
# ログイン・起動時に強い権限でコードが実行される入口
_WINDOWS_REGISTRY_FIXED = (
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
     ("Shell", "Userinit", "Taskman", "GinaDLL")),
    ("HKCU", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
     ("Shell", "Userinit", "Taskman", "GinaDLL")),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
     ("AppInit_DLLs", "LoadAppInit_DLLs",
      "RequireSignedAppInit_DLLs")),
    ("HKLM", r"SOFTWARE\Wow6432Node\Microsoft\Windows NT"
     r"\CurrentVersion\Windows",
     ("AppInit_DLLs", "LoadAppInit_DLLs",
      "RequireSignedAppInit_DLLs")),
    ("HKLM", r"SYSTEM\CurrentControlSet\Control\Session Manager",
     ("BootExecute",)),
    ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa",
     ("Authentication Packages", "Notification Packages",
      "Security Packages")),
)
# (hive名, 親キー, 値名) の列挙値。IFEO の Debugger は対象
# プログラム起動時に代わりに実行され、Active Setup の
# StubPath はログイン時に実行される
_WINDOWS_REGISTRY_ENUM = (
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
     r"\Image File Execution Options", "Debugger"),
    ("HKLM", r"SOFTWARE\Wow6432Node\Microsoft\Windows NT"
     r"\CurrentVersion\Image File Execution Options", "Debugger"),
    ("HKLM", r"SOFTWARE\Microsoft\Active Setup\Installed Components",
     "StubPath"),
    ("HKCU", r"SOFTWARE\Microsoft\Active Setup\Installed Components",
     "StubPath"),
    ("HKLM", r"SOFTWARE\Wow6432Node\Microsoft\Active Setup"
     r"\Installed Components", "StubPath"),
)


def _windows_registry_persistence_entries() -> list:
    """レジストリ永続化入口の (置き場, 名前, 値) を集める。

    Winlogon・AppInit_DLLs・BootExecute・LSA パッケージの
    固定値と、IFEO Debugger・Active Setup StubPath の列挙
    値だけを読む。キー・値が無い場合はその項目が無いもの
    として扱う (削除は他の入口と同じく沈黙)。権限不足等の
    読み取り失敗は例外で止める (沈黙で見逃さない)。
    Windows 以外では空。
    """
    if os.name != "nt":
        return []
    import winreg
    hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE,
             "HKCU": winreg.HKEY_CURRENT_USER}
    entries = []

    def read(hive_name, key_path, value_name, place):
        try:
            key = winreg.OpenKey(hives[hive_name], key_path)
        except FileNotFoundError:
            return
        with key:
            try:
                value, _kind = winreg.QueryValueEx(
                    key, value_name)
            except FileNotFoundError:
                return
        entries.append((place, value_name, value))

    for hive_name, key_path, value_names in \
            _WINDOWS_REGISTRY_FIXED:
        for value_name in value_names:
            read(hive_name, key_path, value_name,
                 hive_name + "\\" + key_path)
    for hive_name, parent_path, value_name in \
            _WINDOWS_REGISTRY_ENUM:
        try:
            parent = winreg.OpenKey(hives[hive_name], parent_path)
        except FileNotFoundError:
            continue
        with parent:
            index = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(parent, index)
                except OSError:
                    break
                index += 1
                read(hive_name,
                     parent_path + "\\" + sub_name, value_name,
                     hive_name + "\\" + parent_path
                     + "\\" + sub_name)
    return entries


def windows_registry_persistence_hashes(
        registry_entries=None) -> list:
    """Windows レジストリ永続化入口のハッシュ。

    Run/RunOnce・タスク・サービスは点検するようになったが、
    Winlogon の Shell/Userinit 差し替え、IFEO Debugger、
    AppInit_DLLs、Active Setup StubPath、BootExecute、
    LSA パッケージは対象外だった。init 後に足されたり
    書き換えられたりしても、次のログイン・起動・対象
    プログラム起動まで巡回が沈黙していた。置き場+名前+値は
    残さずハッシュだけを baseline へ登録する。名前と文字列
    値は大文字小文字を区別しない形へ寄せる。複数文字列
    (BootExecute・LSA) は順序を保って材料にする。値の型が
    想定と違う場合は例外で止める (沈黙で見逃さない)。
    """
    if registry_entries is None:
        registry_entries = \
            _windows_registry_persistence_entries()
    hashes = set()
    for place, name, value in registry_entries:
        if len(hashes) >= \
                _WINDOWS_REGISTRY_PERSISTENCE_MAX_ENTRIES:
            raise ValueError(
                "Windows レジストリ永続化項目が多すぎる")
        if isinstance(value, (list, tuple)):
            if not all(isinstance(v, str) for v in value):
                raise ValueError(
                    "Windows レジストリ永続化項目の型が違う")
            material = "\n".join(
                " ".join(v.split()).lower() for v in value)
        elif isinstance(value, str):
            material = " ".join(value.split()).lower()
        elif isinstance(value, int) and not \
                isinstance(value, bool):
            material = str(value)
        else:
            raise ValueError(
                "Windows レジストリ永続化項目の型が違う")
        hashes.add(hashlib.sha256(
            b"windows-registry-persistence\0"
            + str(place).lower().encode(
                "utf-8", "surrogateescape")
            + b"\0" + str(name).lower().encode(
                "utf-8", "surrogateescape")
            + b"\0" + material.encode(
                "utf-8", "surrogateescape")).hexdigest())
    return sorted(hashes)


_WINDOWS_WMI_MAX_ENTRIES = 5000
# root\\subscription の WMI イベント購読は、条件 (フィルター)
# が成立するたびにコマンド・スクリプトを実行する代表的な
# 永続化入口。タスク・サービス・レジストリと違いファイルにも
# レジストリの通常の置き場にも現れない
_WINDOWS_WMI_CLASSES = (
    ("__EventFilter",
     ("Name", "Query", "QueryLanguage", "EventNamespace")),
    ("CommandLineEventConsumer",
     ("Name", "CommandLineTemplate", "ExecutablePath",
      "WorkingDirectory", "RunInteractively")),
    ("ActiveScriptEventConsumer",
     ("Name", "ScriptText", "ScriptFileName",
      "ScriptingEngine")),
    ("LogFileEventConsumer",
     ("Name", "Filename", "Text")),
    ("NTEventLogEventConsumer",
     ("Name", "SourceName", "EventID", "EventType",
      "InsertionStringTemplates")),
    ("SMTPEventConsumer",
     ("Name", "ToLine", "Subject", "SMTPServer")),
)


def _windows_wmi_persistence_entries() -> list:
    """WMI イベント購読の (種類, 名前, 実行に効く項目) を集める。

    フィルター・コンシューマー・バインディングだけを
    PowerShell の Get-CimInstance で読み取る (読み取り専用)。
    取得に失敗した場合は例外で止める (沈黙で見逃さない)。
    Windows 以外では空。
    """
    if os.name != "nt":
        return []
    rows = []
    for cls, props in _WINDOWS_WMI_CLASSES:
        rows.append(
            "Get-CimInstance -Namespace root/subscription "
            f"-ClassName {cls} -ErrorAction Stop | "
            "ForEach-Object { $o = [ordered]@{kind='" + cls
            + "'}; foreach ($p in @("
            + ",".join("'" + p + "'" for p in props)
            + ")) { $v = $_.$p; if ($null -ne $v) "
              "{ $o[$p] = $v } }; [pscustomobject]$o }")
    rows.append(
        "Get-CimInstance -Namespace root/subscription "
        "-ClassName __FilterToConsumerBinding "
        "-ErrorAction Stop | ForEach-Object { "
        "[pscustomobject][ordered]@{"
        "kind='__FilterToConsumerBinding'; "
        "Filter=[string]$_.Filter; "
        "Consumer=[string]$_.Consumer} }")
    script = (
        "[Console]::OutputEncoding = "
        "[Text.Encoding]::UTF8; $ErrorActionPreference='Stop'; "
        "$rows = @(" + "; ".join(rows) + "); "
        "if ($rows.Count -eq 0) { '[]' } else { "
        "ConvertTo-Json -Compress -Depth 4 "
        "-InputObject @($rows) }")
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive",
         "-Command", script],
        capture_output=True, timeout=60)
    if proc.returncode != 0:
        raise OSError("WMI イベント購読を取得できない")
    try:
        data = json.loads(
            proc.stdout.decode("utf-8", "replace"))
    except ValueError:
        raise ValueError(
            "WMI イベント購読の出力が読めない") from None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ValueError("WMI イベント購読の出力が読めない")
    entries = []
    for row in data:
        if not isinstance(row, dict) or "kind" not in row:
            raise ValueError("WMI イベント購読の形が違う")
        fields = {k: v for k, v in row.items() if k != "kind"}
        entries.append((str(row["kind"]),
                        str(fields.pop("Name", "")), fields))
    return entries


def windows_wmi_persistence_hashes(wmi_entries=None) -> list:
    """Windows WMI イベント購読のハッシュ。

    Run/RunOnce・タスク・サービス・レジストリ永続化は点検
    するようになったが、WMI イベント購読
    (__EventFilter/__EventConsumer/__FilterToConsumerBinding)
    は対象外だった。init 後に購読を足されたり実行内容を
    書き換えられたりしても、条件が成立して実行されるまで
    巡回が沈黙していた。種類+名前+実行に効く項目は残さず
    ハッシュだけを baseline へ登録する。名前・クエリ・
    パスは大文字小文字を区別しない形へ寄せるが、スクリプト
    本文は大文字小文字だけの変更も実行内容の変更として
    材料に残す。値の型が想定と違う場合は例外で止める
    (沈黙で見逃さない)。
    """
    if wmi_entries is None:
        wmi_entries = _windows_wmi_persistence_entries()
    hashes = set()
    for kind, name, fields in wmi_entries:
        if len(hashes) >= _WINDOWS_WMI_MAX_ENTRIES:
            raise ValueError("Windows WMI イベント購読が多すぎる")
        parts = []
        for field in sorted(fields, key=str.lower):
            value = fields[field]
            if isinstance(value, (list, tuple)):
                if not all(isinstance(v, str) for v in value):
                    raise ValueError(
                        "Windows WMI イベント購読の型が違う")
                material = "\n".join(
                    " ".join(v.split()).lower() for v in value)
            elif isinstance(value, bool):
                material = "true" if value else "false"
            elif isinstance(value, int):
                material = str(value)
            elif isinstance(value, str):
                if field.lower() == "scripttext":
                    material = value.replace(
                        "\r\n", "\n").strip()
                else:
                    material = " ".join(value.split()).lower()
            else:
                raise ValueError(
                    "Windows WMI イベント購読の型が違う")
            parts.append(f"{field.lower()}={material}")
        hashes.add(hashlib.sha256(
            b"windows-wmi-persistence\0"
            + str(kind).lower().encode(
                "utf-8", "surrogateescape")
            + b"\0" + str(name).lower().encode(
                "utf-8", "surrogateescape")
            + b"\0" + "\n".join(parts).encode(
                "utf-8", "surrogateescape")).hexdigest())
    return sorted(hashes)



_LD_PRELOAD_MAX_BYTES = 1024 * 1024
_LD_PRELOAD_MAX_ENTRIES = 500


def _ld_library_digest(path: str) -> str:
    """preload 先ライブラリの中身のハッシュ。無ければ missing。

    同じパスの中身だけ差し替えられても入口の文字列は変わら
    ないため、実体が読めるときは中身も材料にする。通常
    ファイルでない・読めない場合は例外で止める。
    """
    if not os.path.lexists(path):
        return "missing"
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("preload 先が通常ファイルでない")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


def ld_preload_hashes(preload_path=None, conf_paths=None) -> list:
    """ld.so.preload と ld.so.conf 検索パスのハッシュ。

    /etc/ld.so.preload に書かれたライブラリは動的リンク
    する全プログラムへ最初に読み込まれ、/etc/ld.so.conf
    と ld.so.conf.d/*.conf の検索パスは同名ライブラリの
    解決先を変える。どちらもシェル起動・autostart 等の
    既存入口とは別で、init 後に足されたり書き換えられた
    りしても、次にプログラムが起動するまで巡回が沈黙して
    いた。順序も解決結果に効くため位置込みで、preload は
    実体の中身のハッシュ込みで登録する。中身・パスは
    残さずハッシュだけを baseline へ登録する。コメント・
    空行の変更では鳴らさない。置き場が無い場合は空。
    FIFO・巨大ファイル・読めない置き場は例外で止める
    (沈黙で見逃さない)。Windows では空。
    """
    if preload_path is None and conf_paths is None \
            and os.name == "nt":
        return []
    if preload_path is None:
        preload_path = "/etc/ld.so.preload"
    if conf_paths is None:
        conf_paths = ["/etc/ld.so.conf"]
        conf_dir = "/etc/ld.so.conf.d"
        if os.path.lexists(conf_dir):
            if os.path.islink(conf_dir) or not os.path.isdir(
                    conf_dir):
                raise ValueError(
                    "ld.so.conf.d が通常のディレクトリでない")
            conf_paths += [
                os.path.join(conf_dir, name)
                for name in sorted(os.listdir(conf_dir))
                if name.endswith(".conf")]
    hashes = set()

    def add(material):
        if len(hashes) >= _LD_PRELOAD_MAX_ENTRIES:
            raise ValueError("ld.so 設定の項目が多すぎる")
        hashes.add(hashlib.sha256(
            b"ld-preload\0" + material.encode(
                "utf-8", "surrogateescape")).hexdigest())

    if os.path.lexists(preload_path):
        text = _read_regular_file_capped(
            preload_path, _LD_PRELOAD_MAX_BYTES).decode(
                "utf-8", "surrogateescape")
        tokens = [t for t in re.split(r"[\s:]+", text) if t]
        for index, token in enumerate(tokens):
            add(f"preload\0{index}\0{token}\0"
                + _ld_library_digest(token))
    for conf_path in conf_paths:
        if not os.path.lexists(conf_path):
            continue
        text = _read_regular_file_capped(
            conf_path, _LD_PRELOAD_MAX_BYTES).decode(
                "utf-8", "surrogateescape")
        place = os.path.basename(conf_path)
        index = 0
        for line in text.splitlines():
            stripped = line.split("#", 1)[0].strip()
            if not stripped:
                continue
            add(f"conf\0{place}\0{index}\0"
                + " ".join(stripped.split()))
            index += 1
    return sorted(hashes)



_SYSTEM_CRON_MAX_BYTES = 1024 * 1024
_SYSTEM_CRON_MAX_ENTRIES = 2000
_SYSTEM_CRON_NAME = re.compile(r"^[A-Za-z0-9_-]+$")


def system_cron_hashes(etc_dir=None) -> list:
    """/etc 配下のシステム cron 項目のハッシュ。

    自分の crontab は点検済みだが、/etc/crontab・
    /etc/cron.d/*・/etc/anacrontab の行と、cron.hourly /
    daily / weekly / monthly 配下の実行スクリプトは root 等
    で定期実行される入口で、init 後に足されたり書き換えら
    れたりしても実行時刻まで巡回が沈黙していた。行の置き場
    と有効行 (環境変数行を含む。コメント・空行の変更では
    鳴らさない)、スクリプトは置き場・名前・中身・実行権限
    の有無をハッシュだけ登録し、中身・名前は残さない。
    cron.d と定期ディレクトリは実行側 (cron / run-parts) が
    拾う名前だけを対象にし、拾われない控えファイルの変更で
    は鳴らさない。リンクはリンク先と実体の中身を材料にす
    る。FIFO・巨大ファイル・読めない置き場は例外で止める
    (沈黙で見逃さない)。置き場が無い場合は空。Windows
    では空。
    """
    if etc_dir is None and os.name == "nt":
        return []
    if etc_dir is None:
        etc_dir = "/etc"
    hashes = set()

    def add(material):
        if len(hashes) >= _SYSTEM_CRON_MAX_ENTRIES:
            raise ValueError("システム cron の項目が多すぎる")
        if isinstance(material, str):
            material = material.encode(
                "utf-8", "surrogateescape")
        hashes.add(hashlib.sha256(
            b"system-cron\0" + material).hexdigest())

    def read_entry(path):
        if os.path.islink(path):
            target = os.readlink(path)
            try:
                raw = _read_regular_file_capped(
                    path, _SYSTEM_CRON_MAX_BYTES)
            except ValueError:
                raw = b""
            return target, raw
        return "", _read_regular_file_capped(
            path, _SYSTEM_CRON_MAX_BYTES)

    def add_lines(place, path):
        if not os.path.lexists(path):
            return
        target, raw = read_entry(path)
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            add(f"line\0{place}\0{target}\0{index}\0"
                + " ".join(stripped.split()))
            index += 1
        if index == 0 and target:
            # 有効行が無いリンク先の差し替えも入口の変化
            add(f"line\0{place}\0{target}\0empty")

    def list_place(name):
        place_dir = os.path.join(etc_dir, name)
        if not os.path.lexists(place_dir):
            return []
        if os.path.islink(place_dir) or not os.path.isdir(
                place_dir):
            raise ValueError(
                "システム cron の置き場が通常の"
                "ディレクトリでない")
        return [(entry, os.path.join(place_dir, entry))
                for entry in sorted(os.listdir(place_dir))
                if _SYSTEM_CRON_NAME.match(entry)]

    add_lines("crontab", os.path.join(etc_dir, "crontab"))
    add_lines("anacrontab", os.path.join(etc_dir, "anacrontab"))
    for name, path in list_place("cron.d"):
        add_lines(f"cron.d/{name}", path)
    for period in ("cron.hourly", "cron.daily",
                   "cron.weekly", "cron.monthly"):
        for name, path in list_place(period):
            target, raw = read_entry(path)
            executable = bool(
                os.stat(path).st_mode & 0o111) \
                if os.path.exists(path) else False
            add(f"script\0{period}/{name}\0{target}\0"
                f"{int(executable)}\0".encode(
                    "utf-8", "surrogateescape") + raw)
    return sorted(hashes)


_SYSTEM_UNIT_MAX_BYTES = 1024 * 1024
_SYSTEM_UNIT_MAX_ENTRIES = 2000
_SYSTEM_UNIT_SUFFIXES = (".service", ".timer", ".socket",
                         ".path", ".target", ".mount",
                         ".automount", ".swap", ".slice",
                         ".scope", ".device", ".nss")


def default_system_unit_dirs() -> list:
    return ["/etc/systemd/system",
            "/usr/local/lib/systemd/system"]


def system_unit_hashes(dirs=None) -> list:
    """管理者が置くシステム systemd ユニットのハッシュ。

    user ユニットは点検済みだが、/etc/systemd/system と
    /usr/local/lib/systemd/system のユニット・有効化リンク
    (.wants / .requires)・drop-in (.d/*.conf) は root 等で
    起動・定期実行される入口で、init 後に足されたり既存
    ユニットの ExecStart を書き換えられたり、mask を外され
    たりしても、次の起動・トリガーまで巡回が沈黙していた。
    置き場・相対名・中身 (リンクはリンク先と実体。/dev/null
    への mask はリンク先だけ) をハッシュだけ登録し、名前・
    中身は残さない。実行に効かない控え (.bak 等) では鳴ら
    さない。FIFO・巨大ファイル・読めない置き場は例外で
    止める (沈黙で見逃さない)。置き場が無い場合は空。
    Windows では空。
    """
    if dirs is None and os.name == "nt":
        return []
    if dirs is None:
        dirs = default_system_unit_dirs()
    hashes = set()

    def add(rel, path):
        if len(hashes) >= _SYSTEM_UNIT_MAX_ENTRIES:
            raise ValueError("システムユニットが多すぎる")
        if os.path.islink(path):
            target = os.readlink(path)
            try:
                raw = _read_regular_file_capped(
                    path, _SYSTEM_UNIT_MAX_BYTES)
            except ValueError:
                raw = b""
            material = b"link\0" + target.encode(
                "utf-8", "surrogateescape") + b"\0" + raw
        else:
            material = b"file\0" + _read_regular_file_capped(
                path, _SYSTEM_UNIT_MAX_BYTES)
        hashes.add(hashlib.sha256(
            b"system-unit\0"
            + rel.encode("utf-8", "surrogateescape")
            + b"\0" + material).hexdigest())

    for place, base in enumerate(dirs):
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "システムユニットの置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name)
            if name.endswith(_SYSTEM_UNIT_SUFFIXES):
                add(f"{place}/{name}", path)
            elif name.endswith((".wants", ".requires", ".d")) \
                    and os.path.isdir(path) \
                    and not os.path.islink(path):
                for sub in sorted(os.listdir(path)):
                    sub_path = os.path.join(path, sub)
                    if sub.endswith(_SYSTEM_UNIT_SUFFIXES) or (
                            name.endswith(".d")
                            and sub.endswith(".conf")):
                        add(f"{place}/{name}/{sub}", sub_path)
    return sorted(hashes)

_PAM_CONFIG_MAX_BYTES = 1024 * 1024
_PAM_CONFIG_MAX_ENTRIES = 4000
_PAM_BACKUP_SUFFIXES = (".bak", ".dpkg-old", ".dpkg-new",
                        ".rpmsave", ".rpmnew", ".orig", "~")


def pam_config_hashes(etc_dir=None) -> list:
    """/etc/pam.d 等の PAM 設定の有効行のハッシュ。

    sshd・sudo・login 等の認証は PAM の積み重ねで決まり、
    /etc/pam.d/* (と旧形式の /etc/pam.conf) へ pam_exec や
    絶対パスのモジュールを足したり、既存行の制御フラグを
    書き換えたりすると、次の認証で任意コマンドが実行され
    たり認証自体を迂回されたりする。/etc/security/*.conf
    と *.d/*.conf (pam_env・limits・access 等)、
    namespace.init も同じ認証経路で効く。init 後に足された
    り書き換えられたりしても巡回が沈黙していたため、置き
    場・位置 (積み重ねの順序が効く)・有効行をハッシュだけ
    登録し、中身・名前は残さない。モジュールと pam_exec の
    command= が絶対パスなら実体の中身のハッシュも材料に
    する (同じパスの中身差し替えを見逃さない)。コメント・
    空行・控えファイル (.bak 等) の変更では鳴らさない。
    opasswd のような秘密そのものは読まない。リンクは
    リンク先も材料にする。FIFO・巨大ファイル・読めない
    置き場は例外で止める (沈黙で見逃さない)。置き場が
    無い場合は空。Windows では空。
    """
    if etc_dir is None and os.name == "nt":
        return []
    if etc_dir is None:
        etc_dir = "/etc"
    hashes = set()

    def add(material):
        if len(hashes) >= _PAM_CONFIG_MAX_ENTRIES:
            raise ValueError("PAM 設定の項目が多すぎる")
        if isinstance(material, str):
            material = material.encode(
                "utf-8", "surrogateescape")
        hashes.add(hashlib.sha256(
            b"pam-config\0" + material).hexdigest())

    def read_entry(path):
        if os.path.islink(path):
            target = os.readlink(path)
            try:
                raw = _read_regular_file_capped(
                    path, _PAM_CONFIG_MAX_BYTES)
            except ValueError:
                raw = b""
            return target, raw
        return "", _read_regular_file_capped(
            path, _PAM_CONFIG_MAX_BYTES)

    def referenced_digest(line):
        digests = []
        for token in line.split():
            value = token.split("=", 1)[1] \
                if token.lower().startswith("command=") \
                else token
            if value.startswith("/") and (
                    ".so" in value
                    or token.lower().startswith("command=")):
                digests.append(
                    value + "\0" + _ld_library_digest(value))
        return "\0".join(digests)

    def add_lines(place, path):
        if not os.path.lexists(path):
            return
        target, raw = read_entry(path)
        text = raw.decode("utf-8", "surrogateescape")
        # 行末の \ は継続行として1行に繋ぐ
        logical, pending = [], ""
        for line in text.splitlines():
            stripped = line.rstrip()
            if stripped.endswith("\\"):
                pending += stripped[:-1] + " "
                continue
            logical.append(pending + line)
            pending = ""
        if pending:
            logical.append(pending)
        index = 0
        for line in logical:
            stripped = line.split("#", 1)[0].strip()
            if not stripped:
                continue
            normalized = " ".join(stripped.split())
            add(f"line\0{place}\0{target}\0{index}\0"
                + normalized + "\0"
                + referenced_digest(normalized))
            index += 1
        if index == 0 and target:
            add(f"line\0{place}\0{target}\0empty")

    def list_place(name):
        place_dir = os.path.join(etc_dir, name)
        if not os.path.lexists(place_dir):
            return []
        if os.path.islink(place_dir) or not os.path.isdir(
                place_dir):
            raise ValueError(
                "PAM 設定の置き場が通常のディレクトリでない")
        return [(entry, os.path.join(place_dir, entry))
                for entry in sorted(os.listdir(place_dir))]

    for name, path in list_place("pam.d"):
        if name.endswith(_PAM_BACKUP_SUFFIXES) \
                or os.path.isdir(path) \
                and not os.path.islink(path):
            continue
        add_lines(f"pam.d/{name}", path)
    add_lines("pam.conf", os.path.join(etc_dir, "pam.conf"))
    for name, path in list_place("security"):
        if name.endswith(".conf"):
            add_lines(f"security/{name}", path)
        elif name.endswith(".d") and os.path.isdir(path) \
                and not os.path.islink(path):
            for sub in sorted(os.listdir(path)):
                if sub.endswith(".conf"):
                    add_lines(f"security/{name}/{sub}",
                              os.path.join(path, sub))
    init_script = os.path.join(etc_dir, "security",
                               "namespace.init")
    if os.path.lexists(init_script):
        target, raw = read_entry(init_script)
        executable = bool(
            os.stat(init_script).st_mode & 0o111) \
            if os.path.exists(init_script) else False
        add(f"script\0security/namespace.init\0{target}\0"
            f"{int(executable)}\0".encode(
                "utf-8", "surrogateescape") + raw)
    return sorted(hashes)



_SUDOERS_MAX_BYTES = 1024 * 1024
_SUDOERS_MAX_ENTRIES = 4000


def sudoers_config_hashes(etc_dir=None) -> list:
    """/etc/sudoers と /etc/sudoers.d/* の有効行のハッシュ。

    sudoers へ NOPASSWD: ALL のような行を足されたり既存行を
    書き換えられたりすると、次に sudo が走った時点で無言で
    root 権限が開く。PAM は点検済みでも sudoers 自体は
    未点検で、init 後に足されても巡回が沈黙していたため、
    置き場・位置 (後勝ちのため順序が効く)・有効行をハッシュ
    だけ登録し、中身・名前は残さない。sudo が includedir で
    拾わない名前 (. を含む・~ で終わる) とコメント・空行の
    変更では鳴らさない。#include / @include と #<uid> の
    ユーザー指定はコメントではないため有効行として数える
    (include 先そのものは追わない)。sudoers は通常 0440 で
    一般ユーザーから読めないため、読めないファイルは置き場・
    名前・サイズ・権限・所有者の組を材料にする (追加と
    サイズ・所有者の変化は捕まえるが、同じサイズの書き換え
    は捕まえられない)。リンクはリンク先も材料にする。
    FIFO・巨大ファイル・読めない置き場は例外で止める
    (沈黙で見逃さない)。置き場が無い場合は空。Windows
    では空。
    """
    if etc_dir is None and os.name == "nt":
        return []
    if etc_dir is None:
        etc_dir = "/etc"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _SUDOERS_MAX_ENTRIES:
            raise ValueError("sudoers の項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("sudoers-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(place, path):
        if not os.path.lexists(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _SUDOERS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", place, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", place, target)))
                return
            raise
        text = raw.decode("utf-8", "surrogateescape")
        logical, pending = [], ""
        for line in text.splitlines():
            stripped = line.rstrip()
            if stripped.endswith("\\"):
                pending += stripped[:-1] + " "
                continue
            logical.append(pending + line)
            pending = ""
        if pending:
            logical.append(pending)
        index = 0
        for line in logical:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#") and not (
                    stripped.startswith(("#include",
                                         "#includedir"))
                    or (len(stripped) > 1
                        and stripped[1].isdigit())):
                continue
            normalized = " ".join(stripped.split())
            add(sep.join(("line", place, target,
                          str(index), normalized)))
            index += 1
        if index == 0:
            add(sep.join(("line", place, target, "empty")))

    add_file("sudoers", os.path.join(etc_dir, "sudoers"))
    drop_dir = os.path.join(etc_dir, "sudoers.d")
    if os.path.lexists(drop_dir):
        if os.path.islink(drop_dir) or not os.path.isdir(
                drop_dir):
            raise ValueError(
                "sudoers.d の置き場が通常のディレクトリでない")
        for name in sorted(os.listdir(drop_dir)):
            if "." in name or name.endswith("~"):
                continue
            path = os.path.join(drop_dir, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(f"sudoers.d/{name}", path)
    return sorted(hashes)


_PRIVILEGED_MAX_BYTES = 1024 * 1024
_PRIVILEGED_MAX_ENTRIES = 4000
# メンバーになるだけで特権が開くグループ。sudo・wheel・
# admin は管理者権限、docker・lxd はホスト root 相当、
# disk・shadow・kvm・adm・systemd-journal は生デバイス・
# パスワードハッシュ・仮想化・ログへの到達になる
_PRIVILEGED_GROUPS = frozenset((
    "root", "sudo", "wheel", "admin", "adm", "docker",
    "lxd", "disk", "shadow", "kvm", "systemd-journal"))
# ログインできないシェル (basename)。これらだけのシステム
# アカウント追加では鳴らさない
_NOLOGIN_SHELLS = frozenset((
    "nologin", "false", "sync", "shutdown", "halt"))


def privileged_account_hashes(etc_dir=None) -> list:
    """/etc/passwd・/etc/group の特権アカウント項目のハッシュ。

    uid 0 のアカウントを足されたり、既存アカウントの uid・
    gid・ログインシェルを書き換えられたり、sudo・docker 等の
    特権グループへメンバーを足されたりすると、次のログイン
    から無言で特権が開く。sudoers・PAM は点検済みでも
    アカウントとグループ自体は未点検で、init 後に足されても
    巡回が沈黙していたため、特権に効く部分だけをハッシュで
    登録し、名前・メンバーは残さない。対象は passwd の
    uid 0 とログイン可能なアカウント (名前・uid・gid・
    シェル・パスワード欄が空かどうかだけ。パスワード欄の
    値そのものは材料にしない) と、group の特権グループ
    (名前・gid・メンバー集合。順序変更では鳴らさない)。
    ログインできないシステムアカウントの追加、特権でない
    グループの変更、GECOS・ホームの変更では鳴らさない。
    /etc/shadow は読まない。欄の形が崩れた行、FIFO・巨大
    ファイル・読めないファイルは例外で止める (沈黙で
    見逃さない)。置き場が無い場合は空。Windows では空。
    """
    if etc_dir is None and os.name == "nt":
        return []
    if etc_dir is None:
        etc_dir = "/etc"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _PRIVILEGED_MAX_ENTRIES:
            raise ValueError("特権アカウント項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("privileged-accounts" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def read_lines(name):
        path = os.path.join(etc_dir, name)
        if not os.path.lexists(path):
            return None, ""
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        raw = _read_regular_file_capped(
            path, _PRIVILEGED_MAX_BYTES)
        return raw.decode(
            "utf-8", "surrogateescape").splitlines(), target

    lines, target = read_lines("passwd")
    if lines is not None:
        for line in lines:
            if not line.strip():
                continue
            fields = line.split(":")
            if len(fields) != 7 or not fields[0]:
                raise ValueError("passwd の行の形が崩れている")
            name, password, uid, gid = fields[:4]
            shell = fields[6].strip()
            if not (uid.isdigit() and gid.isdigit()):
                raise ValueError("passwd の uid/gid が数でない")
            login_shell = os.path.basename(shell) \
                not in _NOLOGIN_SHELLS
            if int(uid) != 0 and not login_shell:
                continue
            add(sep.join((
                "passwd", target, name, uid, gid, shell,
                "empty-password" if password == ""
                else "password-set")))

    lines, target = read_lines("group")
    if lines is not None:
        for line in lines:
            if not line.strip():
                continue
            fields = line.split(":")
            if len(fields) != 4 or not fields[0]:
                raise ValueError("group の行の形が崩れている")
            name, gid, members = fields[0], fields[2], fields[3]
            if name not in _PRIVILEGED_GROUPS:
                continue
            if not gid.isdigit():
                raise ValueError("group の gid が数でない")
            member_set = ",".join(sorted({
                m.strip() for m in members.split(",")
                if m.strip()}))
            add(sep.join((
                "group", target, name, gid, member_set)))
    return sorted(hashes)


_UDEV_MAX_BYTES = 1024 * 1024
_UDEV_MAX_ENTRIES = 4000
_UDEV_DEFAULT_ROOTS = ("/etc/udev/rules.d", "/run/udev/rules.d",
                       "/usr/local/lib/udev/rules.d")


def udev_rule_hashes(etc_dir=None) -> list:
    """/etc・/run・/usr/local/lib の udev/rules.d の有効行のハッシュ。

    udev ルールへ RUN+= や IMPORT{program} を足されたり既存行を
    書き換えられたりすると、次のデバイスイベントで root として
    無言でコマンドが走る。OWNER・GROUP・MODE の書き換えは
    デバイスへの到達そのものを開く。特権アカウント・sudoers・
    PAM は点検済みでも udev は未点検で、init 後に足されても
    巡回が沈黙していたため、置き場・位置 (ファイル名順と
    行順の後勝ちが効く)・有効行をハッシュだけ登録し、中身・
    名前は残さない。udev が拾わない .rules 以外のファイルと
    コメント・空行の変更では鳴らさない。空の .rules は同名の
    ベンダー側ルールを覆い隠すため、空であること自体を1件
    として数える (リンク先も材料にする)。ベンダー側
    /usr/lib/udev/rules.d は対象外。読めないファイルは置き場・
    名前・サイズ・権限・所有者の組を材料にする (追加と
    サイズ・所有者の変化は捕まえるが、同じサイズの書き換え
    は捕まえられない)。FIFO・巨大ファイル・読めない置き場は
    例外で止める (沈黙で見逃さない)。置き場が無い場合は空。
    etc_dir を渡した場合はその配下の udev/rules.d だけを見る
    (合成テスト用)。Windows では空。
    """
    if etc_dir is None and os.name == "nt":
        return []
    roots = (os.path.join(etc_dir, "udev", "rules.d"),) \
        if etc_dir is not None else _UDEV_DEFAULT_ROOTS
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _UDEV_MAX_ENTRIES:
            raise ValueError("udev ルールの項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("udev-rules" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(place, path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _UDEV_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", place, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", place, target)))
                return
            raise
        text = raw.decode("utf-8", "surrogateescape")
        logical, pending = [], ""
        for line in text.splitlines():
            stripped = line.rstrip()
            if stripped.endswith("\\"):
                pending += stripped[:-1] + " "
                continue
            logical.append(pending + line)
            pending = ""
        if pending:
            logical.append(pending)
        index = 0
        for line in logical:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            normalized = " ".join(stripped.split())
            add(sep.join(("line", place, target,
                          str(index), normalized)))
            index += 1
        if index == 0:
            add(sep.join(("line", place, target, "empty")))

    for root in roots:
        if not os.path.lexists(root):
            continue
        if os.path.islink(root) or not os.path.isdir(root):
            raise ValueError(
                "udev ルールの置き場が通常のディレクトリでない")
        for name in sorted(os.listdir(root)):
            if not name.endswith(".rules"):
                continue
            path = os.path.join(root, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(f"{root}/{name}", path)
    return sorted(hashes)


_KERNEL_MODULE_MAX_BYTES = 1024 * 1024
_KERNEL_MODULE_MAX_ENTRIES = 4000
_KERNEL_MODULE_DEFAULT_DIRS = (
    "/etc/modprobe.d", "/run/modprobe.d",
    "/usr/local/lib/modprobe.d",
    "/etc/modules-load.d", "/run/modules-load.d",
    "/usr/local/lib/modules-load.d")


def kernel_module_config_hashes(etc_dir=None) -> list:
    """modprobe.d・modules-load.d・/etc/modules の有効行のハッシュ。

    modprobe.d の install・remove 行はモジュール読み込み時に
    root として任意コマンドを実行し、modules-load.d と
    /etc/modules は起動時にカーネルモジュールを読み込む。
    udev・PAM・sudoers は点検済みでもここは未点検で、init 後に
    足されても巡回が沈黙していたため、置き場・位置・有効行を
    ハッシュだけ登録し、中身・名前は残さない。.conf 以外の
    ファイルとコメント・空行の変更では鳴らさない。空の .conf
    は同名のベンダー側ファイルを覆い隠すため、空であること
    自体を1件として数える (リンク先も材料にする)。ベンダー側
    /usr/lib 配下は対象外。読めないファイルは置き場・名前・
    サイズ・権限・所有者の組を材料にする。FIFO・巨大
    ファイル・読めない置き場は例外で止める。置き場が無い
    場合は空。etc_dir を渡した場合はその配下の modprobe.d・
    modules-load.d・modules だけを見る (合成テスト用)。
    Windows では空。
    """
    if etc_dir is None and os.name == "nt":
        return []
    if etc_dir is not None:
        dirs = (os.path.join(etc_dir, "modprobe.d"),
                os.path.join(etc_dir, "modules-load.d"))
        singles = (os.path.join(etc_dir, "modules"),)
    else:
        dirs = _KERNEL_MODULE_DEFAULT_DIRS
        singles = ("/etc/modules",)
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _KERNEL_MODULE_MAX_ENTRIES:
            raise ValueError(
                "カーネルモジュール設定の項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("kernel-module-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(place, path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _KERNEL_MODULE_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", place, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", place, target)))
                return
            raise
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";"):
                continue
            normalized = " ".join(stripped.split())
            add(sep.join(("line", place, target,
                          str(index), normalized)))
            index += 1
        if index == 0:
            add(sep.join(("line", place, target, "empty")))

    for root_dir in dirs:
        if not os.path.lexists(root_dir):
            continue
        if os.path.islink(root_dir) \
                or not os.path.isdir(root_dir):
            raise ValueError(
                "カーネルモジュール設定の置き場が"
                "通常のディレクトリでない")
        for name in sorted(os.listdir(root_dir)):
            if not name.endswith(".conf"):
                continue
            path = os.path.join(root_dir, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(f"{root_dir}/{name}", path)
    for path in singles:
        if os.path.lexists(path):
            add_file(path, path)
    return sorted(hashes)

_APT_CONFIG_MAX_BYTES = 1024 * 1024
_APT_CONFIG_MAX_ENTRIES = 4000
# apt が apt.conf.d で拾う名前は英数字・ハイフン・アンダースコア・
# ピリオドだけ。控え (.dpkg-old 等) や ~ 終わりは拾われない
_APT_CONFIG_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def apt_config_hashes(etc_dir=None) -> list:
    """/etc/apt/apt.conf・apt.conf.d/* の有効行のハッシュ。

    apt 設定の DPkg::Pre-Invoke・Post-Invoke や
    Update::Post-Invoke-Success 等は apt 実行時に root として
    任意コマンドを実行し、Acquire の Proxy・取得先書き換えは
    更新の入手経路そのものを変える。カーネルモジュール・udev・
    PAM は点検済みでもここは未点検で、init 後にフック行を
    足されても巡回が沈黙していたため、置き場・位置・有効行を
    ハッシュだけ登録し、中身・名前は残さない (Proxy の
    資格情報が混ざってもハッシュ以外は残らない)。apt が
    拾わない名前のファイルとコメント (#・//)・空行の変更では
    鳴らさない。行内の // は URL の一部でありうるため
    コメントとして落とさない。空のファイルも置き場自体の
    追加として1件数える (リンク先も材料にする)。読めない
    ファイルは置き場・名前・サイズ・権限・所有者の組を
    材料にする。FIFO・巨大ファイル・読めない置き場は例外で
    止める。置き場が無い場合は空。etc_dir を渡した場合は
    その配下の apt/apt.conf・apt/apt.conf.d だけを見る
    (合成テスト用)。Windows では空。
    """
    if etc_dir is None and os.name == "nt":
        return []
    if etc_dir is not None:
        apt_dir = os.path.join(etc_dir, "apt")
    else:
        apt_dir = "/etc/apt"
    parts = os.path.join(apt_dir, "apt.conf.d")
    singles = (os.path.join(apt_dir, "apt.conf"),)
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _APT_CONFIG_MAX_ENTRIES:
            raise ValueError("apt 設定の項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("apt-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(place, path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _APT_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", place, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", place, target)))
                return
            raise
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith("//"):
                continue
            normalized = " ".join(stripped.split())
            add(sep.join(("line", place, target,
                          str(index), normalized)))
            index += 1
        if index == 0:
            add(sep.join(("line", place, target, "empty")))

    if os.path.lexists(parts):
        if os.path.islink(parts) or not os.path.isdir(parts):
            raise ValueError(
                "apt 設定の置き場が通常のディレクトリでない")
        for name in sorted(os.listdir(parts)):
            if not _APT_CONFIG_NAME.fullmatch(name) \
                    or name.endswith(("~", ".dpkg-old",
                                      ".dpkg-new",
                                      ".dpkg-dist", ".bak")):
                continue
            path = os.path.join(parts, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(f"{parts}/{name}", path)
    for path in singles:
        if os.path.lexists(path):
            add_file(path, path)
    return sorted(hashes)

_SYSTEM_SHELL_STARTUP_MAX_BYTES = 1024 * 1024
_SYSTEM_SHELL_STARTUP_MAX_ENTRIES = 4000
_SYSTEM_SHELL_STARTUP_SINGLES = (
    "profile", "bash.bashrc", "bashrc",
    "zsh/zshenv", "zsh/zprofile", "zsh/zshrc", "zsh/zlogin",
    "fish/config.fish",
)
_SYSTEM_SHELL_STARTUP_DIRS = (
    ("profile.d", (".sh", ".csh")),
    ("fish/conf.d", (".fish",)),
)


def system_shell_startup_hashes(etc_dir=None) -> list:
    """/etc の全ユーザー共通シェル起動ファイルの有効行のハッシュ。

    ~/.bashrc 等のユーザー側は shell_rc で点検済みでも、
    /etc/profile・profile.d/*.sh・bash.bashrc・zsh/*・
    fish/config.fish と conf.d は未点検で、init 後に行を
    足されると root を含む全ユーザーの次回ログイン・
    シェル起動で無言でコマンドが走る。置き場・位置・
    有効行をハッシュだけ登録し、中身・名前は残さない。
    コメント (#)・空行、シェルが拾わない拡張子
    (.dpkg-old 等) の変更では鳴らさない。空のファイルも
    置き場自体の追加として1件数える (リンク先も材料に
    する)。読めないファイルは置き場・名前・サイズ・
    権限・所有者の組を材料にする。FIFO・巨大ファイル・
    読めない置き場は例外で止める。置き場が無い場合は空。
    etc_dir を渡した場合はその配下だけを見る (合成
    テスト用)。Windows では空。
    """
    if etc_dir is None and os.name == "nt":
        return []
    base = etc_dir if etc_dir is not None else "/etc"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _SYSTEM_SHELL_STARTUP_MAX_ENTRIES:
            raise ValueError(
                "システム共通シェル起動ファイルの項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("system-shell-startup" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(place, path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _SYSTEM_SHELL_STARTUP_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", place, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", place, target)))
                return
            raise
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            normalized = " ".join(stripped.split())
            add(sep.join(("line", place, target,
                          str(index), normalized)))
            index += 1
        if index == 0:
            add(sep.join(("line", place, target, "empty")))

    for rel, suffixes in _SYSTEM_SHELL_STARTUP_DIRS:
        parts = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(parts):
            continue
        if os.path.islink(parts) or not os.path.isdir(parts):
            raise ValueError(
                "システム共通シェル起動ファイルの置き場が"
                "通常のディレクトリでない")
        for name in sorted(os.listdir(parts)):
            if not name.endswith(suffixes):
                continue
            path = os.path.join(parts, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(f"{parts}/{name}", path)
    for rel in _SYSTEM_SHELL_STARTUP_SINGLES:
        path = os.path.join(base, *rel.split("/"))
        if os.path.lexists(path):
            add_file(path, path)
    return sorted(hashes)


_CA_TRUST_MAX_BYTES = 1024 * 1024
_CA_TRUST_MAX_ENTRIES = 2000
_CA_TRUST_DIRS = (
    ("usr/local/share/ca-certificates", (".crt",)),
    ("etc/pki/ca-trust/source/anchors",
     (".pem", ".crt", ".cer")),
    ("etc/ca-certificates/trust-source/anchors",
     (".pem", ".crt", ".cer")),
)


def ca_trust_hashes(root_dir=None) -> list:
    """ローカル追加のCA信頼アンカーと選択設定のハッシュ。

    ベンダー配布のCA束 (/etc/ssl/certs 等) は更新で正当に
    変わるため対象外とし、管理者が足す置き場
    (/usr/local/share/ca-certificates/*.crt、RHEL系
    anchors、Arch系 anchors) と Debian の選択設定
    /etc/ca-certificates.conf の有効行だけを見る。init 後に
    証明書を足され update-ca-certificates 等が走ると、
    偽サイトの証明書まで全アプリが信頼する中間者攻撃の
    足場になるため、置き場・リンク先・中身のハッシュだけ
    登録し、名前・中身は残さない。拾われない拡張子
    (.dpkg-old 等)・コメント変更では鳴らさず、空ファイル
    の追加も1件数える。読めないファイルは置き場・名前・
    サイズ・権限・所有者の組を材料にする。FIFO・巨大
    ファイル・読めない置き場は例外で止める。置き場が無い
    場合は空。root_dir を渡した場合はその配下だけを見る
    (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _CA_TRUST_MAX_ENTRIES:
            raise ValueError("CA信頼アンカーの項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("ca-trust" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(place, path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _CA_TRUST_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", place, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", place, target)))
                return
            raise
        add(sep.join((
            "cert", place, target,
            hashlib.sha256(raw).hexdigest())))

    for rel, suffixes in _CA_TRUST_DIRS:
        parts = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(parts):
            continue
        if os.path.islink(parts) or not os.path.isdir(parts):
            raise ValueError(
                "CA信頼アンカーの置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(parts)):
            if not name.endswith(suffixes):
                continue
            path = os.path.join(parts, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(f"{parts}/{name}", path)
    conf = os.path.join(base, "etc", "ca-certificates.conf")
    if os.path.lexists(conf):
        target = os.readlink(conf) if os.path.islink(conf) \
            else ""
        try:
            raw = _read_regular_file_capped(
                conf, _CA_TRUST_MAX_BYTES)
        except PermissionError:
            info = os.lstat(conf)
            add(sep.join((
                "unreadable", conf, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
        except ValueError:
            if not target:
                raise
            add(sep.join(("link", conf, target)))
        else:
            text = raw.decode("utf-8", "surrogateescape")
            index = 0
            for line in text.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                add(sep.join((
                    "conf", conf, target, str(index),
                    " ".join(stripped.split()))))
                index += 1
            if index == 0:
                add(sep.join(("conf", conf, target, "empty")))
    return sorted(hashes)


_NAME_RESOLUTION_MAX_BYTES = 1024 * 1024
_NAME_RESOLUTION_MAX_ENTRIES = 2000
_NAME_RESOLUTION_FILES = (
    "etc/hosts",
    "etc/resolv.conf",
    "etc/nsswitch.conf",
    "etc/systemd/resolved.conf",
)


def name_resolution_hashes(root_dir=None) -> list:
    """名前解決設定 (/etc/hosts 等) の有効行のハッシュ。

    hosts へ行を足されたり resolv.conf の nameserver や
    nsswitch.conf の参照順、systemd-resolved の DNS= を
    書き換えられたりすると、次に名前を引く全アプリが
    偽の接続先へ誘導される (CA信頼と組むと中間者攻撃が
    成立する)。置き場・リンク先・位置・有効行のハッシュ
    だけ登録し、名前・アドレスは残さない。コメント
    (行頭・行末の #、resolv.conf の ;) 変更では鳴らさず、
    空ファイルの追加も1件数える。resolved.conf.d の
    *.conf も見る。読めないファイルは置き場・サイズ・
    権限・所有者の組を材料にする。FIFO・巨大ファイル・
    読めない置き場は例外で止める。置き場が無い場合は空。
    root_dir を渡した場合はその配下だけを見る (合成
    テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _NAME_RESOLUTION_MAX_ENTRIES:
            raise ValueError("名前解決設定の項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("name-resolution" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _NAME_RESOLUTION_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", path, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", path, target)))
                return
            raise
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith(("#", ";")):
                continue
            for mark in ("#", ";"):
                pos = stripped.find(mark)
                if pos >= 0:
                    stripped = stripped[:pos].strip()
            if not stripped:
                continue
            add(sep.join((
                "line", path, target, str(index),
                " ".join(stripped.split()))))
            index += 1
        if index == 0:
            add(sep.join(("line", path, target, "empty")))

    for rel in _NAME_RESOLUTION_FILES:
        path = os.path.join(base, *rel.split("/"))
        if os.path.lexists(path):
            add_file(path)
    drop = os.path.join(
        base, "etc", "systemd", "resolved.conf.d")
    if os.path.lexists(drop):
        if os.path.islink(drop) or not os.path.isdir(drop):
            raise ValueError(
                "名前解決設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(drop)):
            if not name.endswith(".conf"):
                continue
            path = os.path.join(drop, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(path)
    return sorted(hashes)

_SYSTEM_PACKAGE_REPOS_MAX_BYTES = 1024 * 1024
_SYSTEM_PACKAGE_REPOS_MAX_ENTRIES = 2000
_SYSTEM_PACKAGE_REPOS_FILES = (
    "etc/apt/sources.list",
    "etc/dnf/dnf.conf",
    "etc/yum.conf",
    "etc/pacman.conf",
    "etc/apk/repositories",
    "etc/portage/make.conf",
)
_SYSTEM_PACKAGE_REPOS_DIRS = (
    ("etc/apt/sources.list.d", (".list", ".sources")),
    ("etc/yum.repos.d", (".repo",)),
    ("etc/zypp/repos.d", (".repo",)),
    ("etc/xbps.d", (".conf",)),
    ("etc/portage/repos.conf", (".conf",)),
    ("etc/pacman.d", ("",)),
)


def system_package_repos_hashes(root_dir=None) -> list:
    """システムパッケージ取得先設定の有効行のハッシュ。

    apt の sources.list(.d)・dnf/yum・zypp の .repo・
    pacman.conf と mirrorlist・apk repositories 等へ
    取得先を足されたり URI・trusted=yes・gpgcheck=0 を
    書き換えられたりすると、次回更新で偽パッケージが
    root 権限の導入経路へ入る。apt 設定 (apt.conf) は
    別入口で点検済みだが取得先そのものは未点検だった。
    置き場・リンク先・位置・有効行のハッシュだけ登録し、
    URI・資格情報は残さない。コメント (行頭・空白後の
    # と ;) 変更・拾われない拡張子 (.dpkg-old・.pacnew
    等) では鳴らさず、空ファイルの追加も1件数える。
    pacman.d は拡張子なしの mirrorlist が正のため、
    控えの接尾辞だけを除いて全ファイルを見る。読めない
    ファイルは置き場・サイズ・権限・所有者の組を材料に
    する。FIFO・巨大ファイル・読めない置き場は例外で
    止める。置き場が無い場合は空。root_dir を渡した
    場合はその配下だけを見る (合成テスト用)。
    Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _SYSTEM_PACKAGE_REPOS_MAX_ENTRIES:
            raise ValueError(
                "システムパッケージ取得先の項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("system-package-repos" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _SYSTEM_PACKAGE_REPOS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", path, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", path, target)))
                return
            raise
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith(("#", ";")):
                continue
            for mark in (" #", " ;", "\t#", "\t;"):
                pos = stripped.find(mark)
                if pos >= 0:
                    stripped = stripped[:pos].strip()
            if not stripped:
                continue
            add(sep.join((
                "line", path, target, str(index),
                " ".join(stripped.split()))))
            index += 1
        if index == 0:
            add(sep.join(("line", path, target, "empty")))

    for rel in _SYSTEM_PACKAGE_REPOS_FILES:
        path = os.path.join(base, *rel.split("/"))
        if os.path.lexists(path):
            add_file(path)
    for rel, suffixes in _SYSTEM_PACKAGE_REPOS_DIRS:
        parts = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(parts):
            continue
        if os.path.islink(parts) or not os.path.isdir(parts):
            raise ValueError(
                "システムパッケージ取得先の置き場が"
                "通常のディレクトリでない")
        for name in sorted(os.listdir(parts)):
            if suffixes == ("",):
                if name.endswith((
                        ".pacnew", ".pacsave", ".pacorig",
                        ".dpkg-old", ".dpkg-dist", "~",
                        ".bak", ".orig")):
                    continue
            elif not name.endswith(suffixes):
                continue
            path = os.path.join(parts, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(path)
    return sorted(hashes)


_SYSTEM_GENERATORS_MAX_BYTES = 1024 * 1024
_SYSTEM_GENERATORS_MAX_ENTRIES = 500
_SYSTEM_GENERATORS_DIRS = (
    "etc/systemd/system-generators",
    "etc/systemd/system-environment-generators",
    "usr/local/lib/systemd/system-generators",
    "usr/local/lib/systemd/system-environment-generators",
    "run/systemd/system-generators",
    "run/systemd/system-environment-generators",
)


def system_generators_hashes(root_dir=None) -> list:
    """管理者が置くシステム systemd generator のハッシュ。

    user generator は点検済みだが、/etc/systemd の
    system-generators と system-environment-generators
    (usr/local/lib・run 配下も同じ) の実行ファイルは
    起動・daemon-reload 時に root で実行され、生成
    ユニットやシステム全体の環境変数を決める。init 後に
    足されたり書き換えられたりしても、次の起動まで
    巡回が沈黙していた。ベンダー配布の置き場
    (/usr/lib 配下) は更新で正当に変わるため対象外とし、
    管理者・実行時の置き場だけを見る。置き場・名前・
    中身 (リンクはリンク先と実体) のハッシュだけ登録し、
    名前・中身は残さない。実行ビットの無い通常ファイルは
    systemd が実行しないため除く (後から実行可能に
    されれば未登録として現れる)。読めない実行ファイルは
    置き場・サイズ・権限・所有者の組を材料にする。
    FIFO・巨大ファイル・読めない置き場は例外で止める
    (沈黙で見逃さない)。置き場が無い場合は空。
    root_dir を渡した場合はその配下だけを見る
    (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    hashes = set()
    for rel in _SYSTEM_GENERATORS_DIRS:
        directory = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "システム generator の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            path = os.path.join(directory, name)
            mode = os.lstat(path).st_mode
            if not (stat.S_ISREG(mode)
                    or stat.S_ISLNK(mode)):
                raise ValueError(
                    "システム generator が通常ファイルでない")
            try:
                executable = bool(
                    os.stat(path).st_mode & 0o111)
            except OSError:
                executable = False
            if not executable:
                continue
            if len(hashes) >= _SYSTEM_GENERATORS_MAX_ENTRIES:
                raise ValueError(
                    "システム generator が多すぎる")
            target = os.readlink(path) \
                if os.path.islink(path) else ""
            try:
                raw = _read_regular_file_capped(
                    path, _SYSTEM_GENERATORS_MAX_BYTES)
                material = (b"link\0" + target.encode(
                    "utf-8", "surrogateescape") + b"\0" + raw
                    if target else b"file\0" + raw)
            except PermissionError:
                info = os.lstat(path)
                material = ("unreadable\0" + target + "\0"
                            + str(info.st_size) + "\0"
                            + oct(stat.S_IMODE(info.st_mode))
                            + "\0" + str(info.st_uid) + "\0"
                            + str(info.st_gid)).encode(
                                "utf-8", "surrogateescape")
            except ValueError:
                if not target:
                    raise
                material = b"link\0" + target.encode(
                    "utf-8", "surrogateescape")
            hashes.add(hashlib.sha256(
                b"system-generators\0"
                + rel.encode() + b"/" + name.encode(
                    "utf-8", "surrogateescape")
                + b"\0" + material).hexdigest())
    return sorted(hashes)


_POLKIT_RULES_MAX_BYTES = 1024 * 1024
_POLKIT_RULES_MAX_ENTRIES = 500
_POLKIT_RULES_DIRS = (
    ("etc/polkit-1/rules.d", ".rules"),
    ("run/polkit-1/rules.d", ".rules"),
)
_POLKIT_LOCALAUTHORITY_DIRS = (
    "etc/polkit-1/localauthority",
    "var/lib/polkit-1/localauthority",
)


def polkit_rules_hashes(root_dir=None) -> list:
    """管理者が置く polkit ルールのハッシュ。

    sudoers・PAM は点検済みだが、/etc/polkit-1/rules.d
    (run 配下も同じ) の .rules と旧形式 localauthority
    配下の .pkla は、特権操作の認証要否を決める。init 後
    に「全操作を認証なしで許可」するルールを足されたり
    既存を書き換えられたりしても、次に特権操作が素通し
    になるまで巡回が沈黙していた。ベンダー配布の置き場
    (/usr/share 配下) は更新で正当に変わるため対象外と
    し、管理者・実行時の置き場だけを見る。同じ名前でも
    /etc 側が優先されるため置き場も材料に入れる。
    置き場・名前・中身 (リンクはリンク先と実体) の
    ハッシュだけ登録し、名前・中身は残さない。polkit が
    拾わない拡張子は除く (後から拾われる名前にされれば
    未登録として現れる)。空ファイルの追加も1件として
    数える。読めないファイルは置き場・サイズ・権限・
    所有者の組を材料にする。FIFO・巨大ファイル・読め
    ない置き場は例外で止める (沈黙で見逃さない)。
    置き場が無い場合は空。root_dir を渡した場合はその
    配下だけを見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    hashes = set()

    def add_file(rel, name, path):
        if len(hashes) >= _POLKIT_RULES_MAX_ENTRIES:
            raise ValueError("polkit ルールが多すぎる")
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        try:
            raw = _read_regular_file_capped(
                path, _POLKIT_RULES_MAX_BYTES)
            material = (b"link\0" + target.encode(
                "utf-8", "surrogateescape") + b"\0" + raw
                if target else b"file\0" + raw)
        except PermissionError:
            info = os.lstat(path)
            material = ("unreadable\0" + target + "\0"
                        + str(info.st_size) + "\0"
                        + oct(stat.S_IMODE(info.st_mode))
                        + "\0" + str(info.st_uid) + "\0"
                        + str(info.st_gid)).encode(
                            "utf-8", "surrogateescape")
        except ValueError:
            if not target:
                raise
            material = b"link\0" + target.encode(
                "utf-8", "surrogateescape")
        hashes.add(hashlib.sha256(
            b"polkit-rules\0" + rel.encode() + b"/"
            + name.encode("utf-8", "surrogateescape")
            + b"\0" + material).hexdigest())

    def scan(directory, rel, suffix):
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "polkit ルールの置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            path = os.path.join(directory, name)
            mode = os.lstat(path).st_mode
            if not (stat.S_ISREG(mode)
                    or stat.S_ISLNK(mode)):
                raise ValueError(
                    "polkit ルールが通常ファイルでない")
            add_file(rel, name, path)

    for rel, suffix in _POLKIT_RULES_DIRS:
        scan(os.path.join(base, *rel.split("/")), rel, suffix)
    for rel in _POLKIT_LOCALAUTHORITY_DIRS:
        directory = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "polkit ルールの置き場が通常の"
                "ディレクトリでない")
        for sub in sorted(os.listdir(directory)):
            sub_path = os.path.join(directory, sub)
            if os.path.islink(sub_path):
                raise ValueError(
                    "polkit ルールの置き場が通常の"
                    "ディレクトリでない")
            if not os.path.isdir(sub_path):
                continue
            scan(sub_path, rel + "/" + sub, ".pkla")
    return sorted(hashes)


_NETWORK_HOOKS_MAX_BYTES = 1024 * 1024
_NETWORK_HOOKS_MAX_ENTRIES = 500
# (置き場, 拾われ方)。exec は実行権限のあるものだけが
# root で走る置き場、run-parts は名前に英数字・_・- だけ
# を許し実行権限も要る置き場、sourced は読み込まれて
# 実行権限が無くても効く置き場
_NETWORK_HOOKS_DIRS = (
    ("etc/NetworkManager/dispatcher.d", "exec"),
    ("etc/NetworkManager/dispatcher.d/pre-up.d", "exec"),
    ("etc/NetworkManager/dispatcher.d/pre-down.d", "exec"),
    ("etc/NetworkManager/dispatcher.d/no-wait.d", "exec"),
    ("etc/network/if-pre-up.d", "run-parts"),
    ("etc/network/if-up.d", "run-parts"),
    ("etc/network/if-down.d", "run-parts"),
    ("etc/network/if-post-down.d", "run-parts"),
    ("etc/dhcp/dhclient-enter-hooks.d", "sourced"),
    ("etc/dhcp/dhclient-exit-hooks.d", "sourced"),
    ("etc/dhcp3/dhclient-enter-hooks.d", "sourced"),
    ("etc/dhcp3/dhclient-exit-hooks.d", "sourced"),
    ("etc/ppp/ip-up.d", "run-parts"),
    ("etc/ppp/ip-down.d", "run-parts"),
    ("etc/ppp/ipv6-up.d", "run-parts"),
    ("etc/ppp/ipv6-down.d", "run-parts"),
)
_NETWORK_HOOKS_FILES = (
    "etc/dhcp/dhclient-enter-hooks",
    "etc/dhcp/dhclient-exit-hooks",
    "etc/ppp/ip-up",
    "etc/ppp/ip-down",
    "etc/ppp/ipv6-up",
    "etc/ppp/ipv6-down",
)


def network_hooks_hashes(root_dir=None) -> list:
    """ネットワーク接続時に root で走るフックのハッシュ。

    polkit・sudoers・PAM は点検済みだが、NetworkManager
    dispatcher・ifupdown・dhclient・ppp の接続時フックは、
    接続・切断のたびに root で実行される。init 後に
    フックを足されたり既存を書き換えられたりしても、
    次にネットワークが切り替わるまで巡回が沈黙していた。
    ベンダー配布の置き場 (/usr/lib 配下) は更新で正当に
    変わるため対象外とし、管理者の置き場だけを見る。
    置き場・名前・権限・中身 (リンクはリンク先と実体) の
    ハッシュだけ登録し、名前・中身は残さない。各置き場が
    拾わない形 (実行権限なし、run-parts の名前規則外、
    控えの拡張子) は除く。後から拾われる形にされれば
    未登録として現れる。空ファイルの追加も1件として
    数える。読めないファイルは置き場・サイズ・権限・
    所有者の組を材料にする。FIFO・巨大ファイル・読め
    ない置き場は例外で止める (沈黙で見逃さない)。
    置き場が無い場合は空。root_dir を渡した場合はその
    配下だけを見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    hashes = set()

    def add_file(rel, name, path):
        if len(hashes) >= _NETWORK_HOOKS_MAX_ENTRIES:
            raise ValueError("ネットワークフックが多すぎる")
        info = os.lstat(path)
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        try:
            raw = _read_regular_file_capped(
                path, _NETWORK_HOOKS_MAX_BYTES)
            material = (b"link\0" + target.encode(
                "utf-8", "surrogateescape") + b"\0" + raw
                if target else b"file\0" + raw)
        except PermissionError:
            material = ("unreadable\0" + target + "\0"
                        + str(info.st_size) + "\0"
                        + oct(stat.S_IMODE(info.st_mode))
                        + "\0" + str(info.st_uid) + "\0"
                        + str(info.st_gid)).encode(
                            "utf-8", "surrogateescape")
        except ValueError:
            if not target:
                raise
            material = b"link\0" + target.encode(
                "utf-8", "surrogateescape")
        material = (oct(stat.S_IMODE(info.st_mode)).encode()
                    + b"\0" + material)
        hashes.add(hashlib.sha256(
            b"network-hooks\0" + rel.encode() + b"/"
            + name.encode("utf-8", "surrogateescape")
            + b"\0" + material).hexdigest())

    def picked(name, path, kind):
        if name.endswith(("~", ".bak", ".dpkg-old",
                          ".dpkg-new", ".rpmnew", ".rpmsave")):
            return False
        if kind == "run-parts" and not re.fullmatch(
                r"[A-Za-z0-9_-]+", name):
            return False
        if kind in ("exec", "run-parts"):
            # リンク先の実行権限で拾われるかが決まる
            try:
                mode = os.stat(path).st_mode
            except OSError:
                mode = os.lstat(path).st_mode
            if not mode & 0o111:
                return False
        return True

    def scan(rel, kind):
        directory = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "ネットワークフックの置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            path = os.path.join(directory, name)
            mode = os.lstat(path).st_mode
            if stat.S_ISDIR(mode):
                continue
            if not (stat.S_ISREG(mode)
                    or stat.S_ISLNK(mode)):
                if picked(name, path, kind):
                    raise ValueError(
                        "ネットワークフックが通常ファイルでない")
                continue
            if picked(name, path, kind):
                add_file(rel, name, path)

    for rel, kind in _NETWORK_HOOKS_DIRS:
        scan(rel, kind)
    for rel in _NETWORK_HOOKS_FILES:
        path = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(path):
            continue
        mode = os.lstat(path).st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            raise ValueError(
                "ネットワークフックが通常ファイルでない")
        add_file(rel.rsplit("/", 1)[0],
                 rel.rsplit("/", 1)[1], path)
    return sorted(hashes)


_LOGROTATE_CONFIG_MAX_BYTES = 1024 * 1024
_LOGROTATE_CONFIG_MAX_ENTRIES = 2000
_LOGROTATE_CONFIG_FILES = (
    "etc/logrotate.conf",
    "usr/local/etc/logrotate.conf",
)
_LOGROTATE_CONFIG_DIRS = (
    "etc/logrotate.d",
    "usr/local/etc/logrotate.d",
)
# logrotate が読み飛ばす控え・無効化の接尾辞 (man logrotate)。
# .bak は読み飛ばされないため対象に残す
_LOGROTATE_CONFIG_SKIPPED = (
    ".rpmsave", ".rpmorig", "~", ".disabled", ".dpkg-old",
    ".dpkg-dist", ".dpkg-new", ".rpmnew", ".swp", ".cfsaved",
)


def logrotate_config_hashes(root_dir=None) -> list:
    """logrotate 設定 (/etc/logrotate.conf・logrotate.d/*) の
    有効行のハッシュ。

    postrotate / prerotate / firstaction / lastaction の
    スクリプトはローテーションのたびに root (su 指定時は
    その利用者) で実行される。ネットワークフック・
    システム cron は点検済みだが、logrotate 設定へ
    スクリプトを足されたり既存を書き換えられたりしても、
    次回ローテーションまで巡回が沈黙していた。置き場・
    リンク先・位置・有効行のハッシュだけ登録し、名前・
    中身は残さない。コメント行・空行の変更、logrotate が
    読み飛ばす控えの接尾辞では鳴らさず、空ファイルの
    追加も1件数える。include の有無によらず既定の置き場
    を見る (include を外されても沈黙側へ倒さない)。
    読めないファイルは置き場・サイズ・権限・所有者の組を
    材料にする。FIFO・巨大ファイル・読めない置き場は
    例外で止める。置き場が無い場合は空。root_dir を
    渡した場合はその配下だけを見る (合成テスト用)。
    Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _LOGROTATE_CONFIG_MAX_ENTRIES:
            raise ValueError("logrotate 設定の項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("logrotate-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _LOGROTATE_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            add(sep.join((
                "line", rel, target, str(index),
                " ".join(stripped.split()))))
            index += 1
        if index == 0:
            add(sep.join(("line", rel, target, "empty")))

    for rel in _LOGROTATE_CONFIG_FILES:
        path = os.path.join(base, *rel.split("/"))
        if os.path.lexists(path):
            add_file(rel, path)
    for rel in _LOGROTATE_CONFIG_DIRS:
        directory = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "logrotate 設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if name.endswith(_LOGROTATE_CONFIG_SKIPPED) \
                    or ".rhn-cfg-tmp-" in name:
                continue
            path = os.path.join(directory, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(rel + "/" + name, path)
    return sorted(hashes)


_SYSCTL_CONFIG_MAX_BYTES = 1024 * 1024
_SYSCTL_CONFIG_MAX_ENTRIES = 2000
_SYSCTL_CONFIG_FILE = "etc/sysctl.conf"
# 優先順 (高い順)。同名ファイルは高い側が低い側を覆う
# (systemd-sysctl / procps sysctl --system)。ベンダー配布の
# /usr/lib/sysctl.d は更新で正当に変わるため対象外
_SYSCTL_CONFIG_DIRS = (
    "etc/sysctl.d",
    "run/sysctl.d",
    "usr/local/lib/sysctl.d",
)


def sysctl_config_hashes(root_dir=None) -> list:
    """sysctl 設定 (/etc/sysctl.conf・sysctl.d/*.conf) の
    有効行のハッシュ。

    kernel.core_pattern にパイプ先プログラムを書くと
    クラッシュ時に root で実行され、kernel.modprobe や
    fs.binfmt_misc の登録先も実行経路になる。カーネル
    モジュール設定・名前解決は点検済みだが、sysctl 設定へ
    行を足されたり既存を書き換えられたりしても、次回
    起動・sysctl --system まで巡回が沈黙していた。
    置き場・リンク先・位置・有効行のハッシュだけ登録し、
    名前・中身は残さない。コメント行 (#・;)・空行の変更、
    .conf でないファイル、同名で覆われて効かない低い側の
    ファイルでは鳴らさず、空ファイルの追加も1件数える
    (覆いとして効くため)。読めないファイルは置き場・
    サイズ・権限・所有者の組を材料にする。FIFO・巨大
    ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _SYSCTL_CONFIG_MAX_ENTRIES:
            raise ValueError("sysctl 設定の項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("sysctl-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _SYSCTL_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped[0] in "#;":
                continue
            add(sep.join((
                "line", rel, target, str(index),
                " ".join(stripped.split()))))
            index += 1
        if index == 0:
            add(sep.join(("line", rel, target, "empty")))

    seen_names = set()
    for rel in _SYSCTL_CONFIG_DIRS:
        directory = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "sysctl 設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".conf"):
                continue
            if name in seen_names:
                continue
            seen_names.add(name)
            path = os.path.join(directory, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(rel + "/" + name, path)
    path = os.path.join(base, *_SYSCTL_CONFIG_FILE.split("/"))
    if os.path.lexists(path):
        add_file(_SYSCTL_CONFIG_FILE, path)
    return sorted(hashes)


_SYSV_INIT_MAX_BYTES = 1024 * 1024
_SYSV_INIT_MAX_ENTRIES = 500
_SYSV_INIT_DIRS = (
    "etc/init.d",
    "etc/rcS.d",
    "etc/rc0.d",
    "etc/rc1.d",
    "etc/rc2.d",
    "etc/rc3.d",
    "etc/rc4.d",
    "etc/rc5.d",
    "etc/rc6.d",
)
_SYSV_INIT_SKIPPED = (
    "~", ".bak", ".dpkg-old", ".dpkg-new", ".dpkg-dist",
    ".rpmnew", ".rpmsave", ".disabled",
)


def sysv_init_hashes(root_dir=None) -> list:
    """SysV init スクリプト (/etc/init.d・rc*.d・rc.local) の
    ハッシュ。

    systemd ユニット・generator は点検済みだが、SysV 互換の
    init スクリプトと rc*.d の S/K リンク、rc.local は
    起動・ランレベル遷移時に root で実行される。init 後に
    スクリプトやリンクを足されたり既存を書き換えられたり
    しても、次回起動まで巡回が沈黙していた。置き場・名前・
    権限・中身 (リンクはリンク先、rc*.d のリンクは中身を
    重ねて数えずリンク先だけ) のハッシュだけ登録し、名前・
    中身は残さない。実行権限の無い init.d・rc.local と控えの
    接尾辞、rc*.d で S/K で始まらない名前では鳴らさない
    (後から拾われる形にされれば未登録として現れる)。空の
    実行ファイルの追加も1件として数える。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    hashes = set()

    def add(rel, name, material):
        if len(hashes) >= _SYSV_INIT_MAX_ENTRIES:
            raise ValueError("SysV init スクリプトが多すぎる")
        hashes.add(hashlib.sha256(
            b"sysv-init\0" + rel.encode() + b"/"
            + name.encode("utf-8", "surrogateescape")
            + b"\0" + material).hexdigest())

    def add_file(rel, name, path, link_only=False):
        info = os.lstat(path)
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        if link_only and target:
            material = b"link\0" + target.encode(
                "utf-8", "surrogateescape")
        else:
            try:
                raw = _read_regular_file_capped(
                    path, _SYSV_INIT_MAX_BYTES)
                material = (b"link\0" + target.encode(
                    "utf-8", "surrogateescape") + b"\0" + raw
                    if target else b"file\0" + raw)
            except PermissionError:
                material = ("unreadable\0" + target + "\0"
                            + str(info.st_size) + "\0"
                            + oct(stat.S_IMODE(info.st_mode))
                            + "\0" + str(info.st_uid) + "\0"
                            + str(info.st_gid)).encode(
                                "utf-8", "surrogateescape")
            except ValueError:
                if not target:
                    raise
                material = b"link\0" + target.encode(
                    "utf-8", "surrogateescape")
        material = (oct(stat.S_IMODE(info.st_mode)).encode()
                    + b"\0" + material)
        add(rel, name, material)

    def executable(path):
        try:
            mode = os.stat(path).st_mode
        except OSError:
            mode = os.lstat(path).st_mode
        return bool(mode & 0o111)

    for rel in _SYSV_INIT_DIRS:
        directory = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "SysV init の置き場が通常のディレクトリでない")
        is_rc = rel != "etc/init.d"
        for name in sorted(os.listdir(directory)):
            if name.endswith(_SYSV_INIT_SKIPPED):
                continue
            if is_rc and not re.fullmatch(
                    r"[SK][0-9]{2}.+", name):
                continue
            path = os.path.join(directory, name)
            mode = os.lstat(path).st_mode
            if stat.S_ISDIR(mode):
                continue
            if not (stat.S_ISREG(mode)
                    or stat.S_ISLNK(mode)):
                raise ValueError(
                    "SysV init スクリプトが通常ファイルでない")
            if not is_rc and not executable(path):
                continue
            add_file(rel, name, path, link_only=is_rc)
    path = os.path.join(base, "etc", "rc.local")
    if os.path.lexists(path):
        mode = os.lstat(path).st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            raise ValueError(
                "SysV init スクリプトが通常ファイルでない")
        if executable(path):
            add_file("etc", "rc.local", path)
    return sorted(hashes)

_TMPFILES_SYSUSERS_MAX_BYTES = 1024 * 1024
_TMPFILES_SYSUSERS_MAX_ENTRIES = 2000
# 優先順 (高い順)。同名ファイルは高い側が低い側を覆う
# (systemd-tmpfiles / systemd-sysusers)。ベンダー配布の
# /usr/lib 配下は更新で正当に変わるため対象外
_TMPFILES_SYSUSERS_DIRS = (
    ("etc/tmpfiles.d", "run/tmpfiles.d",
     "usr/local/lib/tmpfiles.d"),
    ("etc/sysusers.d", "run/sysusers.d",
     "usr/local/lib/sysusers.d"),
)


def tmpfiles_sysusers_hashes(root_dir=None) -> list:
    """tmpfiles.d / sysusers.d 設定の有効行のハッシュ。

    systemd-tmpfiles は起動時・定期実行時に root で
    ファイル・ディレクトリ・リンクの作成、コピー、書き込み、
    所有者・権限・ACL の調整を行い、systemd-sysusers は
    ユーザー・グループの作成とグループ所属の追加を行う。
    システム systemd ユニット・特権アカウントは点検済みだが、
    tmpfiles.d / sysusers.d へ行を足されたり既存を書き換え
    られたりしても、次回起動・実行まで巡回が沈黙していた。
    置き場・リンク先・位置・有効行のハッシュだけ登録し、
    名前・中身は残さない。コメント行 (#)・空行の変更、
    .conf でないファイル、同名で覆われて効かない低い側の
    ファイルでは鳴らさず、空ファイルの追加も1件数える
    (覆いとして効くため)。読めないファイルは置き場・
    サイズ・権限・所有者の組を材料にする。FIFO・巨大
    ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _TMPFILES_SYSUSERS_MAX_ENTRIES:
            raise ValueError(
                "tmpfiles/sysusers 設定の項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("tmpfiles-sysusers" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _TMPFILES_SYSUSERS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped[0] == "#":
                continue
            add(sep.join((
                "line", rel, target, str(index),
                " ".join(stripped.split()))))
            index += 1
        if index == 0:
            add(sep.join(("line", rel, target, "empty")))

    for dirs in _TMPFILES_SYSUSERS_DIRS:
        seen_names = set()
        for rel in dirs:
            directory = os.path.join(base, *rel.split("/"))
            if not os.path.lexists(directory):
                continue
            if os.path.islink(directory) or not os.path.isdir(
                    directory):
                raise ValueError(
                    "tmpfiles/sysusers 設定の置き場が通常の"
                    "ディレクトリでない")
            for name in sorted(os.listdir(directory)):
                if not name.endswith(".conf"):
                    continue
                if name in seen_names:
                    continue
                seen_names.add(name)
                path = os.path.join(directory, name)
                if os.path.isdir(path) \
                        and not os.path.islink(path):
                    continue
                add_file(rel + "/" + name, path)
    return sorted(hashes)


_BOOT_HOOKS_MAX_BYTES = 4 * 1024 * 1024
_BOOT_HOOKS_MAX_ENTRIES = 2000
_BOOT_HOOKS_SKIPPED = (".dpkg-old", ".dpkg-new", ".dpkg-dist",
                       ".disabled", ".bak", ".orig", "~")
# 実行権限があるものだけが効くスクリプト置き場
_BOOT_HOOK_SCRIPT_DIRS = (
    "etc/initramfs-tools/hooks",
    "etc/initramfs-tools/scripts/init-top",
    "etc/initramfs-tools/scripts/init-premount",
    "etc/initramfs-tools/scripts/init-bottom",
    "etc/initramfs-tools/scripts/local-top",
    "etc/initramfs-tools/scripts/local-premount",
    "etc/initramfs-tools/scripts/local-bottom",
    "etc/initramfs-tools/scripts/nfs-top",
    "etc/initramfs-tools/scripts/nfs-premount",
    "etc/initramfs-tools/scripts/nfs-bottom",
    "etc/initramfs-tools/scripts/panic",
)
# kernel-install プラグイン (.install で実行権限があるもの)
_BOOT_HOOK_PLUGIN_DIRS = (
    "etc/kernel/install.d",
    "usr/local/lib/kernel/install.d",
)
# shell として読まれる設定 (有効行だけ)。dracut.conf 系は
# 読み込み時に任意のコマンドを実行でき、initramfs.conf 系は
# 生成内容とモジュール選択を決める
_BOOT_HOOK_CONFIG_FILES = (
    "etc/dracut.conf",
    "etc/initramfs-tools/initramfs.conf",
    "etc/initramfs-tools/update-initramfs.conf",
    "etc/initramfs-tools/modules",
)
_BOOT_HOOK_CONFIG_DIRS = (
    ("etc/dracut.conf.d", ".conf"),
    ("etc/initramfs-tools/conf.d", ".conf"),
)
# 管理者が置く dracut モジュール (配下の全ファイルが生成時に
# root で読まれる・実行される)。ベンダー配布の
# /usr/lib/dracut は更新で正当に変わるため対象外
_BOOT_HOOK_MODULE_DIR = "usr/local/lib/dracut/modules.d"


def boot_hooks_hashes(root_dir=None) -> list:
    """起動イメージ生成フックのハッシュ。

    initramfs-tools の hooks / scripts、dracut の設定と
    管理者モジュール、kernel-install プラグインは、カーネル
    更新・起動イメージ再生成のときに root で実行され、
    生成された初期 RAM ディスクへ入り込む。systemd ユニット・
    SysV init・tmpfiles は点検済みだが、これらの置き場へ
    スクリプトや設定行を足されたり書き換えられたりしても、
    次回再生成・再起動まで巡回が沈黙していた。置き場・
    リンク先・権限・中身 (設定は位置と有効行) のハッシュ
    だけ登録し、名前・中身は残さない。実行権限の無い
    スクリプト・プラグイン、控えの接尾辞、コメント・空行
    では鳴らさない。読めないファイルは置き場・サイズ・
    権限・所有者の組を材料にする。FIFO・巨大ファイル・
    読めない置き場は例外で止める。置き場が無い場合は空。
    root_dir を渡した場合はその配下だけを見る (合成テスト
    用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _BOOT_HOOKS_MAX_ENTRIES:
            raise ValueError("起動フックの項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("boot-hooks" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def read(path):
        """(中身, リンク先) を返す。読めない場合は材料化する。"""
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _BOOT_HOOKS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            return None, sep.join((
                "unreadable", target, str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid)))
        except ValueError:
            if target:
                return None, sep.join(("link", target))
            raise
        return raw, target

    def add_script(rel, path):
        raw, target = read(path)
        if raw is None:
            add(sep.join(("script", rel, target)))
            return
        mode = oct(stat.S_IMODE(os.stat(path).st_mode))
        add(sep.join(("script", rel, target, mode,
                      hashlib.sha256(raw).hexdigest())))

    def add_config(rel, path):
        raw, target = read(path)
        if raw is None:
            add(sep.join(("config", rel, target)))
            return
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped[0] == "#":
                continue
            add(sep.join((
                "config", rel, target, str(index),
                " ".join(stripped.split()))))
            index += 1
        if index == 0:
            add(sep.join(("config", rel, target, "empty")))

    def directory(rel):
        path = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(path):
            return None
        if os.path.islink(path) or not os.path.isdir(path):
            raise ValueError(
                "起動フックの置き場が通常のディレクトリでない")
        return path

    def executable(path):
        try:
            mode = os.stat(path).st_mode
        except OSError:
            mode = os.lstat(path).st_mode
        return bool(mode & 0o111)

    def scan_scripts(rel, suffix=None):
        path_dir = directory(rel)
        if path_dir is None:
            return
        for name in sorted(os.listdir(path_dir)):
            if name.endswith(_BOOT_HOOKS_SKIPPED):
                continue
            if suffix and not name.endswith(suffix):
                continue
            path = os.path.join(path_dir, name)
            mode = os.lstat(path).st_mode
            if stat.S_ISDIR(mode):
                continue
            if not (stat.S_ISREG(mode)
                    or stat.S_ISLNK(mode)):
                raise ValueError(
                    "起動フックが通常ファイルでない")
            if not executable(path):
                continue
            add_script(rel + "/" + name, path)

    for rel in _BOOT_HOOK_SCRIPT_DIRS:
        scan_scripts(rel)
    for rel in _BOOT_HOOK_PLUGIN_DIRS:
        scan_scripts(rel, suffix=".install")
    for rel in _BOOT_HOOK_CONFIG_FILES:
        path = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(path):
            continue
        mode = os.lstat(path).st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            raise ValueError("起動フック設定が通常ファイルでない")
        add_config(rel, path)
    for rel, suffix in _BOOT_HOOK_CONFIG_DIRS:
        path_dir = directory(rel)
        if path_dir is None:
            continue
        for name in sorted(os.listdir(path_dir)):
            if not name.endswith(suffix):
                continue
            path = os.path.join(path_dir, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_config(rel + "/" + name, path)
    module_dir = directory(_BOOT_HOOK_MODULE_DIR)
    if module_dir is not None:
        for dirpath, dirnames, filenames in os.walk(module_dir):
            dirnames.sort()
            for name in sorted(filenames):
                if name.endswith(_BOOT_HOOKS_SKIPPED):
                    continue
                path = os.path.join(dirpath, name)
                mode = os.lstat(path).st_mode
                if not (stat.S_ISREG(mode)
                        or stat.S_ISLNK(mode)):
                    raise ValueError(
                        "起動フックが通常ファイルでない")
                rel = os.path.relpath(path, base).replace(
                    os.sep, "/")
                add_script(rel, path)
    return sorted(hashes)



_BOOT_LOADER_MAX_BYTES = 4 * 1024 * 1024
_BOOT_LOADER_MAX_ENTRIES = 2000
_BOOT_LOADER_SKIPPED = (".dpkg-old", ".dpkg-new", ".dpkg-dist",
                        ".disabled", ".bak", ".orig", "~")
# grub-mkconfig / update-grub が root で実行するスクリプト置き場
# (実行権限があるものだけが効く)
_BOOT_LOADER_SCRIPT_DIRS = ("etc/grub.d",)
# ブートローダーの設定。/etc/default/grub 系は grub-mkconfig が
# shell として読み込むため任意のコマンド実行になり、custom.cfg・
# systemd-boot / rEFInd の設定とカーネルコマンドラインは
# init= 等で起動先そのものを差し替えられる。生成物の
# grub.cfg はカーネル更新で正当に変わるため対象外
_BOOT_LOADER_CONFIG_FILES = (
    "etc/default/grub",
    "etc/default/grub-efi",
    "boot/grub/custom.cfg",
    "boot/grub2/custom.cfg",
    "boot/loader/loader.conf",
    "efi/loader/loader.conf",
    "boot/efi/loader/loader.conf",
    "boot/efi/EFI/refind/refind.conf",
    "efi/EFI/refind/refind.conf",
    "etc/kernel/cmdline",
    "etc/kernel/ukify.conf",
)
_BOOT_LOADER_CONFIG_DIRS = (
    ("etc/default/grub.d", ".cfg"),
    ("boot/loader/entries", ".conf"),
    ("efi/loader/entries", ".conf"),
    ("boot/efi/loader/entries", ".conf"),
    ("etc/kernel/cmdline.d", ".conf"),
    ("usr/local/lib/kernel/cmdline.d", ".conf"),
)


def boot_loader_hashes(root_dir=None) -> list:
    """ブートローダー設定のハッシュ。

    /etc/grub.d の実行可能スクリプトと /etc/default/grub は
    grub-mkconfig / update-grub のときに root で実行・読み込ま
    れ、custom.cfg・systemd-boot の loader 設定とエントリ・
    rEFInd 設定・カーネルコマンドラインは次回起動のカーネルと
    起動引数 (init= 等) を決める。起動イメージ生成フックは
    点検済みだが、これらの置き場へスクリプトや設定行を足さ
    れたり書き換えられたりしても、次回再生成・再起動まで
    巡回が沈黙していた。置き場・リンク先・権限・中身 (設定は
    位置と有効行) のハッシュだけ登録し、名前・中身は残さ
    ない。実行権限の無いスクリプト、控えの接尾辞、コメント・
    空行では鳴らさない。読めないファイルは置き場・サイズ・
    権限・所有者の組を材料にする。FIFO・巨大ファイル・
    読めない置き場は例外で止める。置き場が無い場合は空。
    root_dir を渡した場合はその配下だけを見る (合成テスト
    用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _BOOT_LOADER_MAX_ENTRIES:
            raise ValueError("ブートローダー設定の項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("boot-loader" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def read(path):
        """(中身, リンク先) を返す。読めない場合は材料化する。"""
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _BOOT_LOADER_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            return None, sep.join((
                "unreadable", target, str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid)))
        except ValueError:
            if target:
                return None, sep.join(("link", target))
            raise
        return raw, target

    def add_script(rel, path):
        raw, target = read(path)
        if raw is None:
            add(sep.join(("script", rel, target)))
            return
        mode = oct(stat.S_IMODE(os.stat(path).st_mode))
        add(sep.join(("script", rel, target, mode,
                      hashlib.sha256(raw).hexdigest())))

    def add_config(rel, path):
        raw, target = read(path)
        if raw is None:
            add(sep.join(("config", rel, target)))
            return
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped[0] == "#":
                continue
            add(sep.join((
                "config", rel, target, str(index),
                " ".join(stripped.split()))))
            index += 1
        if index == 0:
            add(sep.join(("config", rel, target, "empty")))

    def directory(rel):
        path = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(path):
            return None
        if os.path.islink(path) or not os.path.isdir(path):
            raise ValueError(
                "ブートローダー設定の置き場が"
                "通常のディレクトリでない")
        return path

    def executable(path):
        try:
            mode = os.stat(path).st_mode
        except OSError:
            mode = os.lstat(path).st_mode
        return bool(mode & 0o111)

    for rel in _BOOT_LOADER_SCRIPT_DIRS:
        path_dir = directory(rel)
        if path_dir is None:
            continue
        for name in sorted(os.listdir(path_dir)):
            if name.endswith(_BOOT_LOADER_SKIPPED):
                continue
            path = os.path.join(path_dir, name)
            mode = os.lstat(path).st_mode
            if stat.S_ISDIR(mode):
                continue
            if not (stat.S_ISREG(mode)
                    or stat.S_ISLNK(mode)):
                raise ValueError(
                    "ブートローダー設定が通常ファイルでない")
            if not executable(path):
                continue
            add_script(rel + "/" + name, path)
    for rel in _BOOT_LOADER_CONFIG_FILES:
        path = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(path):
            continue
        mode = os.lstat(path).st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            raise ValueError(
                "ブートローダー設定が通常ファイルでない")
        add_config(rel, path)
    for rel, suffix in _BOOT_LOADER_CONFIG_DIRS:
        path_dir = directory(rel)
        if path_dir is None:
            continue
        for name in sorted(os.listdir(path_dir)):
            if name.endswith(_BOOT_LOADER_SKIPPED):
                continue
            if not name.endswith(suffix):
                continue
            path = os.path.join(path_dir, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_config(rel + "/" + name, path)
    return sorted(hashes)


_MOTD_SCRIPTS_MAX_BYTES = 4 * 1024 * 1024
_MOTD_SCRIPTS_MAX_ENTRIES = 2000
# pam_motd は run-parts で /etc/update-motd.d を実行する。
# run-parts の命名規則 (英数字・ハイフン・アンダースコア
# のみ) に合わない名前や実行権限の無いものは実行されない
_MOTD_SCRIPTS_NAME = re.compile(r"^[A-Za-z0-9_-]+$")


def motd_scripts_hashes(root_dir=None) -> list:
    """MOTD スクリプトのハッシュ。

    /etc/update-motd.d の実行可能スクリプトは pam_motd が
    ログイン時に root で実行する。システム共通シェル起動や
    PAM 設定は点検済みだが、この置き場へスクリプトを足さ
    れたり書き換えられたりしても、次回ログインまで巡回が
    沈黙していた。置き場・リンク先・権限・中身のハッシュ
    だけ登録し、名前・中身は残さない。run-parts の命名
    規則に合わない名前と実行権限の無いものは実行されない
    ため鳴らさない。読めないファイルは置き場・サイズ・
    権限・所有者の組を材料にする。FIFO・巨大ファイル・
    読めない置き場は例外で止める。置き場が無い場合は空。
    root_dir を渡した場合はその配下だけを見る (合成テスト
    用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    sep = chr(0)
    hashes = set()
    rel_dir = "etc/update-motd.d"
    path_dir = os.path.join(base, "etc", "update-motd.d")
    if not os.path.lexists(path_dir):
        return []
    if os.path.islink(path_dir) or not os.path.isdir(path_dir):
        raise ValueError(
            "MOTD スクリプトの置き場が通常の"
            "ディレクトリでない")
    for name in sorted(os.listdir(path_dir)):
        if not _MOTD_SCRIPTS_NAME.match(name):
            continue
        path = os.path.join(path_dir, name)
        mode = os.lstat(path).st_mode
        if stat.S_ISDIR(mode):
            continue
        if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            raise ValueError(
                "MOTD スクリプトが通常ファイルでない")
        try:
            exec_mode = os.stat(path).st_mode
        except OSError:
            exec_mode = mode
        if not exec_mode & 0o111:
            continue
        if len(hashes) >= _MOTD_SCRIPTS_MAX_ENTRIES:
            raise ValueError("MOTD スクリプトの項目が多すぎる")
        rel = rel_dir + "/" + name
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _MOTD_SCRIPTS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            material = sep.join((
                "script", rel, "unreadable", target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid)))
        except ValueError:
            if not target:
                raise
            material = sep.join(("script", rel, "link", target))
        else:
            material = sep.join((
                "script", rel, target,
                oct(stat.S_IMODE(os.stat(path).st_mode)),
                hashlib.sha256(raw).hexdigest()))
        hashes.add(hashlib.sha256(
            ("motd-scripts" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())
    return sorted(hashes)


_BINFMT_CONFIG_MAX_BYTES = 1024 * 1024
_BINFMT_CONFIG_MAX_ENTRIES = 2000
# 優先順 (高い順)。同名ファイルは高い側が低い側を覆う
# (systemd-binfmt)。ベンダー配布の /usr/lib/binfmt.d は
# 更新で正当に変わるため対象外
_BINFMT_CONFIG_DIRS = (
    "etc/binfmt.d",
    "run/binfmt.d",
    "usr/local/lib/binfmt.d",
)


def binfmt_config_hashes(root_dir=None) -> list:
    """binfmt 設定 (binfmt.d/*.conf) の有効行のハッシュ。

    binfmt.d の行は systemd-binfmt がカーネルの binfmt_misc
    へ登録し、一致するバイナリ形式のファイルを実行する
    たびに指定インタプリタが起動する。sysctl 設定や
    カーネルモジュール設定は点検済みだが、binfmt.d へ
    インタプリタ登録行を足されたり既存を書き換えられた
    りしても、次回起動・systemd-binfmt 再実行まで巡回が
    沈黙していた。置き場・リンク先・位置・有効行の
    ハッシュだけ登録し、名前・中身は残さない。コメント行
    (#・;)・空行の変更、.conf でないファイル、同名で
    覆われて効かない低い側のファイルでは鳴らさず、空
    ファイルの追加も1件数える (覆いとして効くため)。
    読めないファイルは置き場・サイズ・権限・所有者の組を
    材料にする。FIFO・巨大ファイル・読めない置き場は
    例外で止める。置き場が無い場合は空。root_dir を
    渡した場合はその配下だけを見る (合成テスト用)。
    Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _BINFMT_CONFIG_MAX_ENTRIES:
            raise ValueError("binfmt 設定の項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("binfmt-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _BINFMT_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped[0] in "#;":
                continue
            add(sep.join((
                "line", rel, target, str(index),
                " ".join(stripped.split()))))
            index += 1
        if index == 0:
            add(sep.join(("line", rel, target, "empty")))

    seen_names = set()
    for rel in _BINFMT_CONFIG_DIRS:
        directory = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "binfmt 設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".conf"):
                continue
            if name in seen_names:
                continue
            seen_names.add(name)
            path = os.path.join(directory, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(rel + "/" + name, path)
    return sorted(hashes)


_SCHEDULED_JOBS_MAX_BYTES = 1024 * 1024
_SCHEDULED_JOBS_MAX_ENTRIES = 2000
# at ジョブの置き場と incron テーブルの置き場。crontab と
# システム cron は点検済みだが、at で予約された1回きりの
# 実行や、ファイルイベントで起動する incron は別の入口
_SCHEDULED_JOBS_DIRS = (
    ("var/spool/cron/atjobs", "at"),
    ("var/spool/at", "at"),
    ("etc/incron.d", "incron"),
    ("var/spool/incron", "incron"),
)


def scheduled_jobs_hashes(root_dir=None) -> list:
    """at ジョブと incron テーブルのハッシュ。

    at ジョブは予約時刻に atd が所有者として実行し、
    incron テーブルは監視対象ファイルのイベントで
    incrond がコマンドを実行する。crontab は点検済み
    だが、at ジョブや incron 行を足されたり書き換え
    られたりしても、実行されるまで巡回が沈黙していた。
    置き場・リンク先・中身 (incron は位置+有効行) の
    ハッシュだけ登録し、名前・中身は残さない。at の
    採番ファイル (.SEQ)・ドットファイル、incron の
    コメント・空行だけの変更では鳴らさない。読めない
    ファイルは置き場・サイズ・権限・所有者の組を材料に
    する。FIFO・巨大ファイル・読めない置き場は例外で
    止める。置き場が無い場合は空。root_dir を渡した
    場合はその配下だけを見る (合成テスト用)。
    Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    base = root_dir if root_dir is not None else "/"
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _SCHEDULED_JOBS_MAX_ENTRIES:
            raise ValueError("at/incron 項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("scheduled-jobs" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path, kind):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _SCHEDULED_JOBS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        if kind == "at":
            add(sep.join((
                "at", rel, target,
                hashlib.sha256(raw).hexdigest())))
            return
        text = raw.decode("utf-8", "surrogateescape")
        index = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped[0] == "#":
                continue
            add(sep.join((
                "incron", rel, target, str(index),
                " ".join(stripped.split()))))
            index += 1

    for rel, kind in _SCHEDULED_JOBS_DIRS:
        directory = os.path.join(base, *rel.split("/"))
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "at/incron の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if name.startswith("."):
                continue
            path = os.path.join(directory, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            add_file(rel + "/" + name, path, kind)
    return sorted(hashes)


_LAUNCHD_JOBS_MAX_BYTES = 1024 * 1024
_LAUNCHD_JOBS_MAX_ENTRIES = 2000
# macOS launchd の置き場。~/Library と /Library の
# LaunchAgents はログイン時、LaunchDaemons は起動時に
# launchd が plist の Program/ProgramArguments を実行する。
# Apple 配布の /System/Library 配下は SIP で保護され
# 通常は書き換えられないため対象外
_LAUNCHD_JOBS_DIRS = (
    ("home/Library/LaunchAgents", "user-agent"),
    ("Library/LaunchAgents", "agent"),
    ("Library/LaunchDaemons", "daemon"),
)


def launchd_jobs_hashes(root_dir=None, home="") -> list:
    """macOS launchd ジョブ (LaunchAgents/Daemons) のハッシュ。

    schedule-draft は launchd 下書きを出すのに、巡回は
    LaunchAgents/Daemons へ plist を足されたり既存の
    ProgramArguments を書き換えられたりしても、ログイン・
    起動で実行されるまで沈黙していた。置き場・リンク先・
    plist 中身のハッシュだけ登録し、名前・中身は残さない。
    .plist 以外 (README 等) では鳴らさない。読めない
    ファイルは置き場・サイズ・権限・所有者の組を材料に
    する。FIFO・巨大ファイル・読めない置き場は例外で
    止める。置き場が無い場合は空。root_dir を渡した
    場合はその配下 (home/Library・Library) だけを見る
    (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _LAUNCHD_JOBS_MAX_ENTRIES:
            raise ValueError("launchd 項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("launchd-jobs" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    for rel, kind in _LAUNCHD_JOBS_DIRS:
        if root_dir is not None:
            directory = os.path.join(
                root_dir, *rel.split("/"))
        elif kind == "user-agent":
            directory = os.path.join(
                home or os.path.expanduser("~"),
                "Library", "LaunchAgents")
        else:
            directory = os.path.join("/", *rel.split("/"))
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "launchd の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".plist"):
                continue
            path = os.path.join(directory, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            target = os.readlink(path) if os.path.islink(path) \
                else ""
            try:
                raw = _read_regular_file_capped(
                    path, _LAUNCHD_JOBS_MAX_BYTES)
            except PermissionError:
                info = os.lstat(path)
                add(sep.join((
                    "unreadable", rel, name, target,
                    str(info.st_size),
                    oct(stat.S_IMODE(info.st_mode)),
                    str(info.st_uid), str(info.st_gid))))
                continue
            except ValueError:
                if target:
                    add(sep.join(("link", rel, name, target)))
                    continue
                raise
            add(sep.join((
                kind, rel, name, target,
                hashlib.sha256(raw).hexdigest())))
    return sorted(hashes)


_AUDIT_CONFIG_MAX_BYTES = 1024 * 1024
_AUDIT_CONFIG_MAX_ENTRIES = 4000
# Linux 監査 (auditd) の設定置き場。rules.d/audit.rules へ
# -e 0 や除外ルールを足すと監査自体が止まる・穴が開き、
# audisp/audit plugins.d の active なプラグインは auditd が
# root で起動する。auditd.conf の log_file や
# failure_action の書き換えも記録の行き先を変える
_AUDIT_CONFIG_FILES = (
    ("etc/audit/auditd.conf", "daemon"),
    ("etc/audit/audit.rules", "rules"),
    ("etc/audisp/audispd.conf", "dispatcher"),
)
_AUDIT_CONFIG_DIRS = (
    ("etc/audit/rules.d", ".rules", "rules"),
    ("etc/audisp/plugins.d", ".conf", "plugin"),
    ("etc/audit/plugins.d", ".conf", "plugin"),
)


def audit_config_hashes(root_dir=None) -> list:
    """Linux 監査設定 (auditd・ルール・プラグイン) のハッシュ。

    巡回は audit ルールへ監査無効化・除外行を足されたり、
    audisp プラグインを足されて root 実行されたり、
    auditd.conf の記録先を書き換えられたりしても沈黙して
    いた。置き場・リンク先・位置・有効行 (コメントと空行を
    除く) のハッシュだけ登録し、名前・中身は残さない。
    コメント追加・拾われない拡張子・削除では鳴らさない。
    読めないファイルは置き場・サイズ・権限・所有者の組を
    材料にする。FIFO・巨大ファイル・読めない置き場は例外で
    止める。置き場が無い場合は空。root_dir を渡した場合は
    その配下 (etc/audit・etc/audisp) だけを見る (合成
    テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _AUDIT_CONFIG_MAX_ENTRIES:
            raise ValueError("監査設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("audit-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path, kind):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _AUDIT_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            position += 1
            add(sep.join((
                kind, rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    for rel, kind in _AUDIT_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path, kind)
    for rel, suffix, kind in _AUDIT_CONFIG_DIRS:
        directory = resolve(rel)
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "監査設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name), kind)
    return sorted(hashes)


_SYSLOG_CONFIG_MAX_BYTES = 1024 * 1024
_SYSLOG_CONFIG_MAX_ENTRIES = 4000
# ログデーモン (rsyslog・syslog-ng・sysklogd) の設定置き場。
# rsyslog の omprog / ^プログラム 形式の出力先や syslog-ng の
# program() 宛先はデーモンがコマンドを実行し、抑止・転送先の
# 書き換えは認証ログ自体を消す・外へ送る。ベンダー配布の
# 置き場は対象外とし、管理者の置き場だけを見る
_SYSLOG_CONFIG_FILES = (
    ("etc/rsyslog.conf", "rsyslog"),
    ("etc/syslog.conf", "syslog"),
    ("etc/syslog-ng/syslog-ng.conf", "syslog-ng"),
)
_SYSLOG_CONFIG_DIRS = (
    ("etc/rsyslog.d", ".conf", "rsyslog"),
    ("etc/syslog-ng/conf.d", ".conf", "syslog-ng"),
)


def syslog_config_hashes(root_dir=None) -> list:
    """ログデーモン設定 (rsyslog・syslog-ng 等) のハッシュ。

    巡回は rsyslog.d へ omprog 等のプログラム実行やログ抑止・
    転送の行を足されたり、syslog-ng の program() 宛先を
    足されたりしても沈黙していた。置き場・リンク先・位置・
    有効行 (コメントと空行を除く) のハッシュだけ登録し、
    名前・中身は残さない。コメント追加・拾われない拡張子・
    削除では鳴らさない。読めないファイルは置き場・サイズ・
    権限・所有者の組を材料にする。FIFO・巨大ファイル・
    読めない置き場は例外で止める。置き場が無い場合は空。
    root_dir を渡した場合はその配下だけを見る (合成テスト用)。
    Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _SYSLOG_CONFIG_MAX_ENTRIES:
            raise ValueError("ログデーモン設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("syslog-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path, kind):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _SYSLOG_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            position += 1
            add(sep.join((
                kind, rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    for rel, kind in _SYSLOG_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path, kind)
    for rel, suffix, kind in _SYSLOG_CONFIG_DIRS:
        directory = resolve(rel)
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "ログデーモン設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name), kind)
    return sorted(hashes)


_FIREWALL_CONFIG_MAX_BYTES = 1024 * 1024
_FIREWALL_CONFIG_MAX_ENTRIES = 8000
# ファイアウォールの永続設定置き場。nftables・iptables の
# 保存ルール、ufw、firewalld のどれでも、許可ルールの追加や
# 既定ポリシーの緩和は待ち受けポート自体を増やさずに外から
# 届く範囲を広げるため、ポート点検だけでは見えない。
# ベンダー配布の置き場 (usr/lib/firewalld 等) は対象外とし、
# 管理者の置き場だけを見る
_FIREWALL_CONFIG_FILES = (
    ("etc/nftables.conf", "nftables"),
    ("etc/sysconfig/nftables.conf", "nftables"),
    ("etc/iptables/rules.v4", "iptables"),
    ("etc/iptables/rules.v6", "iptables"),
    ("etc/iptables/iptables.rules", "iptables"),
    ("etc/iptables/ip6tables.rules", "iptables"),
    ("etc/sysconfig/iptables", "iptables"),
    ("etc/sysconfig/ip6tables", "iptables"),
    ("etc/ufw/ufw.conf", "ufw"),
    ("etc/ufw/user.rules", "ufw"),
    ("etc/ufw/user6.rules", "ufw"),
    ("etc/ufw/before.rules", "ufw"),
    ("etc/ufw/before6.rules", "ufw"),
    ("etc/ufw/after.rules", "ufw"),
    ("etc/ufw/after6.rules", "ufw"),
    ("etc/default/ufw", "ufw"),
    ("etc/firewalld/firewalld.conf", "firewalld"),
    ("etc/firewalld/direct.xml", "firewalld-xml"),
    ("etc/firewalld/lockdown-whitelist.xml", "firewalld-xml"),
)
_FIREWALL_CONFIG_DIRS = (
    ("etc/nftables.d", ".nft", "nftables"),
    ("etc/nftables.d", ".conf", "nftables"),
    ("etc/firewalld/zones", ".xml", "firewalld-xml"),
    ("etc/firewalld/services", ".xml", "firewalld-xml"),
    ("etc/firewalld/policies", ".xml", "firewalld-xml"),
    ("etc/firewalld/icmptypes", ".xml", "firewalld-xml"),
    ("etc/firewalld/helpers", ".xml", "firewalld-xml"),
)


def firewall_config_hashes(root_dir=None) -> list:
    """ファイアウォール永続設定 (nftables・ufw 等) のハッシュ。

    巡回は nftables.conf へ許可ルールを足されたり、ufw の
    user.rules や firewalld のゾーン定義を書き換えて既定
    ポリシーを緩められたりしても沈黙していた。待ち受け
    ポートが増えなくても外から届く範囲は広がる。置き場・
    リンク先・位置・有効行 (コメントと空行を除く。XML は
    コメントと宣言を除く) のハッシュだけ登録し、名前・
    中身は残さない。コメント追加・拾われない拡張子・
    削除では鳴らさない。読めないファイルは置き場・サイズ・
    権限・所有者の組を材料にする。FIFO・巨大ファイル・
    読めない置き場は例外で止める。置き場が無い場合は空。
    root_dir を渡した場合はその配下だけを見る (合成テスト用)。
    Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _FIREWALL_CONFIG_MAX_ENTRIES:
            raise ValueError("ファイアウォール設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("firewall-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path, kind):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _FIREWALL_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        in_xml_comment = False
        for line in text.splitlines():
            stripped = line.strip()
            if kind.endswith("-xml"):
                if in_xml_comment:
                    if "-->" in stripped:
                        in_xml_comment = False
                        stripped = stripped.split(
                            "-->", 1)[1].strip()
                    else:
                        continue
                if stripped.startswith("<!--"):
                    if "-->" not in stripped[4:]:
                        in_xml_comment = True
                        continue
                    stripped = stripped.split(
                        "-->", 1)[1].strip()
                if not stripped or stripped.startswith("<?"):
                    continue
            elif not stripped or stripped.startswith("#"):
                continue
            position += 1
            add(sep.join((
                kind, rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    for rel, kind in _FIREWALL_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path, kind)
    seen_dirs = set()
    for rel, suffix, kind in _FIREWALL_CONFIG_DIRS:
        directory = resolve(rel)
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "ファイアウォール設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            if (rel, name) in seen_dirs:
                continue
            seen_dirs.add((rel, name))
            add_file(rel + "/" + name,
                     os.path.join(directory, name), kind)
    return sorted(hashes)


_VPN_CONFIG_MAX_BYTES = 1024 * 1024
_VPN_CONFIG_MAX_ENTRIES = 8000
# VPN の永続設定置き場。WireGuard の PostUp 等や OpenVPN の
# up・plugin・client-connect、strongSwan の updown は接続時に
# root で実行され、Endpoint・remote・AllowedIPs・経路の
# 書き換えは通信の行き先を変える。待ち受けもファイアウォール
# も変わらないため既存点検では見えない。鍵・秘密・資格情報の
# 行と OpenVPN の埋め込みブロック (<key> 等) は材料にせず、
# 秘密をハッシュ化もしない。管理者の置き場だけを見る
_VPN_CONFIG_FILES = (
    ("etc/ipsec.conf", "strongswan"),
    ("etc/swanctl/swanctl.conf", "strongswan"),
)
_VPN_CONFIG_DIRS = (
    ("etc/wireguard", ".conf", "wireguard"),
    ("etc/openvpn", ".conf", "openvpn"),
    ("etc/openvpn", ".ovpn", "openvpn"),
    ("etc/openvpn/client", ".conf", "openvpn"),
    ("etc/openvpn/client", ".ovpn", "openvpn"),
    ("etc/openvpn/server", ".conf", "openvpn"),
    ("etc/openvpn/server", ".ovpn", "openvpn"),
    ("etc/swanctl/conf.d", ".conf", "strongswan"),
    ("etc/ipsec.d", ".conf", "strongswan"),
)
_VPN_SECRET_KEYS = frozenset((
    "privatekey", "presharedkey", "publickey", "password",
    "secret", "key", "cert", "ca", "tls-auth", "tls-crypt",
    "tls-crypt-v2", "pkcs12", "auth-user-pass", "identity",
    "eap-identity", "xauth-identity", "psk",
))


def vpn_config_hashes(root_dir=None) -> list:
    """VPN 設定 (WireGuard・OpenVPN・strongSwan) のハッシュ。

    接続時フックの追加や接続先・経路の書き換えを、置き場・
    リンク先・位置・有効行のハッシュだけで登録し、名前・
    中身は残さない。コメント・空行・鍵や秘密の行・埋め込み
    ブロック・拾われない拡張子・削除では鳴らさない。位置は
    登録対象行だけを数えるため、秘密行の増減でずれない。
    読めないファイルは置き場・サイズ・権限・所有者の組を
    材料にする。FIFO・巨大ファイル・読めない置き場は例外で
    止める。置き場が無い場合は空。root_dir を渡した場合は
    その配下だけを見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _VPN_CONFIG_MAX_ENTRIES:
            raise ValueError("VPN 設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("vpn-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path, kind):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _VPN_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        in_block = False
        for line in text.splitlines():
            stripped = line.strip()
            if in_block:
                if stripped.startswith("</"):
                    in_block = False
                continue
            if stripped.startswith("<") and \
                    stripped.endswith(">") and \
                    not stripped.startswith("</"):
                in_block = True
                continue
            if not stripped or stripped.startswith(("#", ";")):
                continue
            key = re.split(r"[\s=]", stripped, maxsplit=1)[0]
            if key.lower() in _VPN_SECRET_KEYS:
                continue
            position += 1
            add(sep.join((
                kind, rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    for rel, kind in _VPN_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path, kind)
    seen = set()
    for rel, suffix, kind in _VPN_CONFIG_DIRS:
        directory = resolve(rel)
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "VPN 設定の置き場が通常のディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            if (rel, name) in seen:
                continue
            seen.add((rel, name))
            add_file(rel + "/" + name,
                     os.path.join(directory, name), kind)
    return sorted(hashes)


_FAIL2BAN_CONFIG_MAX_BYTES = 1024 * 1024
_FAIL2BAN_CONFIG_MAX_ENTRIES = 8000
# fail2ban の永続設定置き場。action.d の actionban 等は
# 遮断のたびに root で実行され、jail の ignoreip 拡大や
# enabled 無効化、filter の failregex 書き換えは認証失敗の
# 自動遮断そのものを外す。待ち受けもファイアウォール設定も
# 変わらないため既存点検では見えない。パスワード等の秘密を
# 含む行は材料にせず、秘密をハッシュ化もしない
_FAIL2BAN_CONFIG_DIRS = (
    ("etc/fail2ban", ".conf"),
    ("etc/fail2ban", ".local"),
    ("etc/fail2ban/jail.d", ".conf"),
    ("etc/fail2ban/jail.d", ".local"),
    ("etc/fail2ban/action.d", ".conf"),
    ("etc/fail2ban/action.d", ".local"),
    ("etc/fail2ban/filter.d", ".conf"),
    ("etc/fail2ban/filter.d", ".local"),
)
_FAIL2BAN_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "apikey", "credential",
)


def fail2ban_config_hashes(root_dir=None) -> list:
    """fail2ban 設定 (jail・action・filter) のハッシュ。

    遮断時実行コマンドの追加や ignoreip 拡大・無効化・
    failregex 書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント・
    空行・秘密を含む行・拾われない拡張子・削除では鳴ら
    さない。位置は登録対象行だけを数えるため、秘密行の
    増減でずれない。読めないファイルは置き場・サイズ・
    権限・所有者の組を材料にする。FIFO・巨大ファイル・
    読めない置き場は例外で止める。置き場が無い場合は空。
    root_dir を渡した場合はその配下だけを見る (合成
    テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _FAIL2BAN_CONFIG_MAX_ENTRIES:
            raise ValueError("fail2ban 設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("fail2ban-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _FAIL2BAN_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";")):
                continue
            key = re.split(r"[\s=]", stripped, maxsplit=1)[0]
            if any(marker in key.lower()
                   for marker in _FAIL2BAN_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    seen = set()
    for rel, suffix in _FAIL2BAN_CONFIG_DIRS:
        directory = resolve(rel)
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "fail2ban 設定の置き場が通常のディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            if (rel, name) in seen:
                continue
            seen.add((rel, name))
            add_file(rel + "/" + name,
                     os.path.join(directory, name))
    return sorted(hashes)


_CLOUD_INIT_CONFIG_MAX_BYTES = 1024 * 1024
_CLOUD_INIT_CONFIG_MAX_ENTRIES = 8000
# cloud-init の永続設定置き場。cloud.cfg と cloud.cfg.d の
# runcmd・bootcmd は起動時に root で実行され、write_files・
# users・ssh_authorized_keys・ssh_pwauth の書き換えは
# アカウントと鍵を足したりパスワード認証を開けたりする。
# 待ち受けも SSH 設定も変わらないため既存点検では見えない。
# パスワード等の秘密を含む行と write_files の content
# 配下は材料にせず、秘密をハッシュ化もしない
_CLOUD_INIT_CONFIG_DIRS = (
    ("etc/cloud", ".cfg"),
    ("etc/cloud/cloud.cfg.d", ".cfg"),
)
_CLOUD_INIT_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "apikey", "credential", "private_key",
)


def cloud_init_config_hashes(root_dir=None) -> list:
    """cloud-init 設定 (cloud.cfg・cloud.cfg.d) のハッシュ。

    起動時実行コマンドの追加や write_files・users・
    ssh_authorized_keys・ssh_pwauth の書き換えを、置き場・
    リンク先・位置・有効行のハッシュだけで登録し、名前・
    中身は残さない。コメント・空行・秘密を含む行・
    write_files の content 配下・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。
    FIFO・巨大ファイル・読めない置き場は例外で止める。
    置き場が無い場合は空。root_dir を渡した場合はその
    配下だけを見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _CLOUD_INIT_CONFIG_MAX_ENTRIES:
            raise ValueError("cloud-init 設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("cloud-init-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _CLOUD_INIT_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        content_indent = None
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped in ("---", "..."):
                continue
            indent = len(line) - len(line.lstrip(" "))
            if content_indent is not None:
                if indent > content_indent:
                    continue
                content_indent = None
            key = re.split(
                r"[\s=:]", stripped.lstrip("- ").strip(),
                maxsplit=1)[0]
            if key == "content":
                content_indent = indent
                position += 1
                add(sep.join((
                    rel, target, str(position), "content:")))
                continue
            if any(marker in key.lower()
                   for marker in _CLOUD_INIT_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    seen = set()
    for rel, suffix in _CLOUD_INIT_CONFIG_DIRS:
        directory = resolve(rel)
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "cloud-init 設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            if (rel, name) in seen:
                continue
            seen.add((rel, name))
            add_file(rel + "/" + name,
                     os.path.join(directory, name))
    return sorted(hashes)

_CONTAINER_RUNTIME_CONFIG_MAX_BYTES = 1024 * 1024
_CONTAINER_RUNTIME_CONFIG_MAX_ENTRIES = 8000
# コンテナ実行基盤の永続設定置き場。Docker daemon.json の
# hosts (認証なし TCP 公開)・runtimes・insecure-registries、
# containerd の shim/runtime・registry mirror、Podman 系の
# containers.conf の hooks・registries.conf の mirror/blocked・
# policy.json の署名ポリシー書き換えは、待ち受けも SSH 設定も
# 変えずに実行系と取得先を乗っ取るため既存点検では見えない。
# 資格情報を含む行は材料にせず、秘密をハッシュ化もしない
_CONTAINER_RUNTIME_CONFIG_FILES = (
    "etc/docker/daemon.json",
    "etc/containerd/config.toml",
    "etc/containers/containers.conf",
    "etc/containers/registries.conf",
    "etc/containers/storage.conf",
    "etc/containers/policy.json",
)
_CONTAINER_RUNTIME_CONFIG_DIRS = (
    ("etc/containerd/conf.d", ".toml"),
    ("etc/containers/containers.conf.d", ".conf"),
    ("etc/containers/registries.conf.d", ".conf"),
)
_CONTAINER_RUNTIME_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "apikey", "credential", "private_key", "auth",
)


def container_runtime_config_hashes(root_dir=None) -> list:
    """コンテナ実行基盤設定 (Docker・containerd・Podman) のハッシュ。

    認証なし TCP 公開・runtime/hooks の実行先・registry
    mirror・署名ポリシーの追加や書き換えを、置き場・
    リンク先・位置・有効行のハッシュだけで登録し、名前・
    中身は残さない。コメント・空行・資格情報を含む行・
    拾われない拡張子・削除では鳴らさない。位置は登録対象
    行だけを数えるため、秘密行の増減でずれない。読めない
    ファイルは置き場・サイズ・権限・所有者の組を材料に
    する。FIFO・巨大ファイル・読めない置き場は例外で
    止める。置き場が無い場合は空。root_dir を渡した場合は
    その配下だけを見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _CONTAINER_RUNTIME_CONFIG_MAX_ENTRIES:
            raise ValueError("コンテナ実行基盤設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("container-runtime-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _CONTAINER_RUNTIME_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(
                    ("#", ";", "//")):
                continue
            key = re.split(r"[\s=:\[\]{}\",']", stripped,
                           maxsplit=1)[0]
            if "auth" in key.lower() or any(
                    marker in stripped.lower()
                    for marker in
                    _CONTAINER_RUNTIME_SECRET_MARKERS
                    if marker != "auth"):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    for rel in _CONTAINER_RUNTIME_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _CONTAINER_RUNTIME_CONFIG_DIRS:
        directory = resolve(rel)
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "コンテナ実行基盤設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))
    return sorted(hashes)

_MAIL_CONFIG_MAX_BYTES = 1024 * 1024
_MAIL_CONFIG_MAX_ENTRIES = 8000
# メール転送・配送設定の置き場。aliases の "|コマンド" や
# :include:、postfix の virtual/transport 書き換え、
# main.cf の mailbox_command・content_filter、master.cf の
# pipe サービス、dovecot の認証・プラグイン設定は、待ち受け
# も SSH 設定も変えずに受信メールでコマンド実行・転送先
# 乗っ取りができるため既存点検では見えない。資格情報を
# 含む行 (sasl パスワード等) は材料にせず、秘密を
# ハッシュ化もしない。sasl_passwd 等の資格情報ファイル
# 自体は置き場に入れない
_MAIL_CONFIG_FILES = (
    "etc/aliases",
    "etc/mail/aliases",
    "etc/postfix/main.cf",
    "etc/postfix/master.cf",
    "etc/postfix/aliases",
    "etc/postfix/virtual",
    "etc/postfix/transport",
    "etc/dovecot/dovecot.conf",
)
_MAIL_CONFIG_DIRS = (
    ("etc/dovecot/conf.d", ".conf"),
)
_MAIL_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "apikey", "credential", "private_key", "sasl_passwd",
)


def mail_config_hashes(root_dir=None) -> list:
    """メール転送・配送設定 (aliases・postfix・dovecot) のハッシュ。

    aliases のコマンド実行・転送先、postfix の配送先・
    mailbox_command・pipe サービス、dovecot の認証・
    プラグイン設定の追加や書き換えを、置き場・リンク先・
    位置・有効行のハッシュだけで登録し、名前・中身は
    残さない。コメント・空行・資格情報を含む行・拾われ
    ない拡張子・削除では鳴らさない。位置は登録対象行だけ
    を数えるため、秘密行の増減でずれない。読めない
    ファイルは置き場・サイズ・権限・所有者の組を材料に
    する。FIFO・巨大ファイル・読めない置き場は例外で
    止める。置き場が無い場合は空。root_dir を渡した場合は
    その配下だけを見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _MAIL_CONFIG_MAX_ENTRIES:
            raise ValueError("メール転送設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("mail-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _MAIL_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if any(marker in stripped.lower()
                   for marker in _MAIL_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    for rel in _MAIL_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _MAIL_CONFIG_DIRS:
        directory = resolve(rel)
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "メール転送設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))
    return sorted(hashes)

_WEB_SERVER_CONFIG_MAX_BYTES = 1024 * 1024
_WEB_SERVER_CONFIG_MAX_ENTRIES = 8000
# Webサーバー設定の置き場。nginx・Apache・Caddy・lighttpd
# の設定へ reverse proxy 先・公開ディレクトリ・認証・
# CGI/モジュール読み込み・TLS証明書の行を足されたり
# 書き換えられたりしても、待ち受けポート自体は変わらず
# SSH設定も変わらないため既存点検では見えない。資格情報
# を含む行は材料にせず、秘密をハッシュ化もしない。
# nginx の sites-enabled は拡張子なしも読み込まれるため
# 全ファイルを対象にする
_WEB_SERVER_CONFIG_FILES = (
    "etc/nginx/nginx.conf",
    "etc/apache2/apache2.conf",
    "etc/apache2/ports.conf",
    "etc/httpd/conf/httpd.conf",
    "etc/caddy/Caddyfile",
    "etc/lighttpd/lighttpd.conf",
)
_WEB_SERVER_CONFIG_DIRS = (
    ("etc/nginx/conf.d", ".conf"),
    ("etc/nginx/sites-enabled", ""),
    ("etc/apache2/conf-enabled", ".conf"),
    ("etc/apache2/sites-enabled", ".conf"),
    ("etc/apache2/mods-enabled", ".load"),
    ("etc/httpd/conf.d", ".conf"),
    ("etc/lighttpd/conf-enabled", ".conf"),
)
_WEB_SERVER_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "apikey", "credential", "private_key",
)


def web_server_config_hashes(root_dir=None) -> list:
    """Webサーバー設定 (nginx・Apache・Caddy・lighttpd) のハッシュ。

    配信先・proxy先・公開範囲・認証・実行モジュール・
    TLS証明書設定の追加や書き換えを、置き場・リンク先・
    位置・有効行のハッシュだけで登録し、名前・中身は
    残さない。コメント・空行・資格情報を含む行・拾われ
    ない拡張子・削除では鳴らさない。位置は登録対象行だけ
    を数えるため、秘密行の増減でずれない。読めない
    ファイルは置き場・サイズ・権限・所有者の組を材料に
    する。FIFO・巨大ファイル・読めない置き場は例外で
    止める。置き場が無い場合は空。root_dir を渡した場合は
    その配下だけを見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _WEB_SERVER_CONFIG_MAX_ENTRIES:
            raise ValueError("Webサーバー設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("web-server-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _WEB_SERVER_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _WEB_SERVER_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    for rel in _WEB_SERVER_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _WEB_SERVER_CONFIG_DIRS:
        directory = resolve(rel)
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "Webサーバー設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))
    return sorted(hashes)


_DATABASE_CONFIG_MAX_BYTES = 1024 * 1024
_DATABASE_CONFIG_MAX_ENTRIES = 8000
# DBサーバー設定の置き場。Redis/Valkey の loadmodule・
# protected-mode・bind、PostgreSQL の pg_hba.conf 認証方式・
# shared_preload_libraries、MySQL/MariaDB の plugin-load・
# bind-address・secure_file_priv、MongoDB の bindIp・
# authorization、Elasticsearch/OpenSearch の
# network.host・security 有効化を足されたり書き換えられ
# たりしても、待ち受けポート自体は変わらずSSH設定も
# 変わらないため既存点検では見えない。資格情報を含む行
# (requirepass・masterauth 等) は材料にせず、秘密を
# ハッシュ化もしない。PostgreSQL は版ごとの
# etc/postgresql/<版>/main/*.conf を拾う
_DATABASE_CONFIG_FILES = (
    "etc/redis/redis.conf",
    "etc/redis.conf",
    "etc/valkey/valkey.conf",
    "etc/mysql/my.cnf",
    "etc/my.cnf",
    "etc/mongod.conf",
    "etc/elasticsearch/elasticsearch.yml",
    "etc/opensearch/opensearch.yml",
    "etc/cassandra/cassandra.yaml",
)
_DATABASE_CONFIG_DIRS = (
    ("etc/mysql/conf.d", ".cnf"),
    ("etc/mysql/mysql.conf.d", ".cnf"),
    ("etc/my.cnf.d", ".cnf"),
)
_DATABASE_CONFIG_NESTED_DIRS = (
    ("etc/postgresql", "main", ".conf"),
)
_DATABASE_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "apikey", "credential", "private_key", "requirepass",
    "masterauth", "auth_pass", "ssl_key", "keystore",
    "truststore",
)


def database_config_hashes(root_dir=None) -> list:
    """DBサーバー設定 (Redis・PostgreSQL・MySQL等) のハッシュ。

    認証方式・公開範囲・実行モジュール・プラグイン設定の
    追加や書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _DATABASE_CONFIG_MAX_ENTRIES:
            raise ValueError("DBサーバー設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("database-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _DATABASE_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _DATABASE_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "DBサーバー設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _DATABASE_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _DATABASE_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _DATABASE_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "DBサーバー設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)


_DIRECTORY_SERVICE_CONFIG_MAX_BYTES = 1024 * 1024
_DIRECTORY_SERVICE_CONFIG_MAX_ENTRIES = 8000
# ディレクトリ認証設定の置き場。SSSD の id/auth_provider・
# ldap_uri・cache_credentials、Kerberos の kdc・
# default_realm、LDAP クライアントの URI・TLS_REQCERT、
# nslcd の uri・base を足されたり書き換えられたりしても、
# 待ち受けもSSH設定も変わらないため既存点検では見えない。
# 資格情報を含む行 (ldap_default_authtok・bindpw 等) は
# 材料にせず、秘密をハッシュ化もしない
_DIRECTORY_SERVICE_CONFIG_FILES = (
    "etc/krb5.conf",
    "etc/sssd/sssd.conf",
    "etc/ldap.conf",
    "etc/ldap/ldap.conf",
    "etc/openldap/ldap.conf",
    "etc/nslcd.conf",
    "etc/realmd.conf",
)
_DIRECTORY_SERVICE_CONFIG_DIRS = (
    ("etc/krb5.conf.d", ".conf"),
    ("etc/sssd/conf.d", ".conf"),
)
_DIRECTORY_SERVICE_CONFIG_NESTED_DIRS = ()
_DIRECTORY_SERVICE_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "apikey", "credential", "private_key", "requirepass",
    "masterauth", "auth_pass", "ssl_key", "keystore",
    "truststore", "authtok", "bindpw", "bind_pw",
    "ldap_default_authtok",
)


def directory_service_config_hashes(root_dir=None) -> list:
    """ディレクトリ認証設定 (SSSD・Kerberos・LDAP等) のハッシュ。

    認証先・認証方式・TLS検証・キャッシュ設定の
    追加や書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _DIRECTORY_SERVICE_CONFIG_MAX_ENTRIES:
            raise ValueError("ディレクトリ認証設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("directory-service-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _DIRECTORY_SERVICE_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _DIRECTORY_SERVICE_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "ディレクトリ認証設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _DIRECTORY_SERVICE_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _DIRECTORY_SERVICE_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _DIRECTORY_SERVICE_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "ディレクトリ認証設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)


_DISPLAY_MANAGER_CONFIG_MAX_BYTES = 1024 * 1024
_DISPLAY_MANAGER_CONFIG_MAX_ENTRIES = 8000
# ディスプレイマネージャー設定の置き場。GDM の
# AutomaticLoginEnable・AutomaticLogin・TimedLogin、
# SDDM の [Autologin] User・Session、LightDM の
# autologin-user・session-setup-script (root 実行)、
# greetd の command、GDM の PostLogin・PreSession・
# Init スクリプトを足されたり書き換えられたりしても、
# 待ち受けもSSH設定も変わらないため既存点検では
# 見えない。資格情報を含む行は材料にせず、秘密を
# ハッシュ化もしない
_DISPLAY_MANAGER_CONFIG_FILES = (
    "etc/gdm3/custom.conf",
    "etc/gdm/custom.conf",
    "etc/sddm.conf",
    "etc/lightdm/lightdm.conf",
    "etc/greetd/config.toml",
    "etc/ly/config.ini",
    "etc/X11/xdm/xdm-config",
)
_DISPLAY_MANAGER_CONFIG_DIRS = (
    ("etc/sddm.conf.d", ".conf"),
    ("etc/lightdm/lightdm.conf.d", ".conf"),
    ("etc/gdm3/PostLogin", ""),
    ("etc/gdm3/PreSession", ""),
    ("etc/gdm3/PostSession", ""),
    ("etc/gdm3/Init", ""),
    ("etc/gdm/PostLogin", ""),
    ("etc/gdm/PreSession", ""),
    ("etc/gdm/PostSession", ""),
    ("etc/gdm/Init", ""),
)
_DISPLAY_MANAGER_CONFIG_NESTED_DIRS = ()
_DISPLAY_MANAGER_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "apikey", "credential", "private_key", "requirepass",
    "masterauth", "auth_pass", "ssl_key", "keystore",
    "truststore", "authtok", "bindpw", "bind_pw",
    "ldap_default_authtok",
)


def display_manager_config_hashes(root_dir=None) -> list:
    """ディスプレイマネージャー設定 (GDM・SDDM・LightDM等) のハッシュ。

    自動ログイン・セッション・ログイン時実行コマンドの
    追加や書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _DISPLAY_MANAGER_CONFIG_MAX_ENTRIES:
            raise ValueError("ディスプレイマネージャー設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("display-manager-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _DISPLAY_MANAGER_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _DISPLAY_MANAGER_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "ディスプレイマネージャー設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _DISPLAY_MANAGER_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _DISPLAY_MANAGER_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _DISPLAY_MANAGER_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "ディスプレイマネージャー設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)

_FILE_SHARING_CONFIG_MAX_BYTES = 1024 * 1024
_FILE_SHARING_CONFIG_MAX_ENTRIES = 8000
# ファイル共有設定の置き場。NFS の etc/exports・
# exports.d の公開範囲と no_root_squash、Samba の
# smb.conf の共有定義・guest ok・root preexec、
# vsftpd・ProFTPD・pure-ftpd・netatalk の匿名許可・
# 公開ディレクトリ・実行フックを足されたり書き換え
# られたりしても、待ち受け自体は既存でも公開範囲が
# 広がるため既存点検では見えない。資格情報を含む行は
# 材料にせず、秘密をハッシュ化もしない
_FILE_SHARING_CONFIG_FILES = (
    "etc/exports",
    "etc/nfs.conf",
    "etc/samba/smb.conf",
    "etc/vsftpd.conf",
    "etc/vsftpd/vsftpd.conf",
    "etc/proftpd/proftpd.conf",
    "etc/netatalk/afp.conf",
)
_FILE_SHARING_CONFIG_DIRS = (
    ("etc/exports.d", ".exports"),
    ("etc/samba/smb.conf.d", ".conf"),
    ("etc/proftpd/conf.d", ".conf"),
    ("etc/pure-ftpd/conf", ""),
)
_FILE_SHARING_CONFIG_NESTED_DIRS = ()
_FILE_SHARING_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "apikey", "credential", "private_key", "requirepass",
    "masterauth", "auth_pass", "ssl_key", "keystore",
    "truststore", "authtok", "bindpw", "bind_pw",
    "ldap_default_authtok",
)


def file_sharing_config_hashes(root_dir=None) -> list:
    """ファイル共有設定 (NFS・Samba・FTP等) のハッシュ。

    公開範囲・匿名許可・共有時実行コマンドの追加や
    書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _FILE_SHARING_CONFIG_MAX_ENTRIES:
            raise ValueError("ファイル共有設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("file-sharing-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _FILE_SHARING_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _FILE_SHARING_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "ファイル共有設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _FILE_SHARING_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _FILE_SHARING_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _FILE_SHARING_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "ファイル共有設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)

_PROXY_CONFIG_MAX_BYTES = 1024 * 1024
_PROXY_CONFIG_MAX_ENTRIES = 8000
# プロキシ設定の置き場。Squid の http_access・
# external_acl_type (外部プログラム実行)・cache_peer、
# HAProxy の backend・server・stats socket、Privoxy・
# tinyproxy・Dante・3proxy・Varnish・Traefik・Envoy の
# 許可範囲・転送先・外部実行を足されたり書き換え
# られたりしても、待ち受け自体は既存でも中継範囲や
# 転送先が変わるため既存点検では見えない。資格情報を
# 含む行は材料にせず、秘密をハッシュ化もしない
_PROXY_CONFIG_FILES = (
    "etc/squid/squid.conf",
    "etc/squid3/squid.conf",
    "etc/haproxy/haproxy.cfg",
    "etc/privoxy/config",
    "etc/tinyproxy/tinyproxy.conf",
    "etc/dante/sockd.conf",
    "etc/sockd.conf",
    "etc/3proxy/3proxy.cfg",
    "etc/varnish/default.vcl",
    "etc/traefik/traefik.yml",
    "etc/traefik/traefik.yaml",
    "etc/envoy/envoy.yaml",
)
_PROXY_CONFIG_DIRS = (
    ("etc/squid/conf.d", ".conf"),
    ("etc/haproxy/conf.d", ".cfg"),
    ("etc/traefik/dynamic", ".yml"),
    ("etc/traefik/dynamic", ".yaml"),
)
_PROXY_CONFIG_NESTED_DIRS = ()
_PROXY_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "apikey", "credential", "private_key", "requirepass",
    "masterauth", "auth_pass", "ssl_key", "keystore",
    "truststore", "authtok", "bindpw", "bind_pw",
    "ldap_default_authtok",
)


def proxy_config_hashes(root_dir=None) -> list:
    """プロキシ設定 (Squid・HAProxy等) のハッシュ。

    許可範囲・転送先・外部プログラム実行の追加や
    書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _PROXY_CONFIG_MAX_ENTRIES:
            raise ValueError("プロキシ設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("proxy-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _PROXY_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _PROXY_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "プロキシ設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _PROXY_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _PROXY_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _PROXY_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "プロキシ設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)


_DNS_SERVER_CONFIG_MAX_BYTES = 1024 * 1024
_DNS_SERVER_CONFIG_MAX_ENTRIES = 8000
# DNSサーバー設定の置き場。BIND の allow-query・
# allow-recursion・forwarders・zone 追加、Unbound の
# access-control・forward-addr・local-data、dnsmasq の
# server・address・dhcp-range、PowerDNS・Knot・
# CoreDNS の転送先・応答書き換えを足されたり書き換え
# られたりしても、待ち受け自体は既存でも名前解決の
# 行き先や再帰許可範囲が変わるため既存点検 (名前解決
# 設定はクライアント側のみ) では見えない。TSIG鍵等の
# 資格情報を含む行は材料にせず、秘密をハッシュ化もしない
_DNS_SERVER_CONFIG_FILES = (
    "etc/bind/named.conf",
    "etc/bind/named.conf.options",
    "etc/bind/named.conf.local",
    "etc/named.conf",
    "etc/unbound/unbound.conf",
    "etc/dnsmasq.conf",
    "etc/powerdns/pdns.conf",
    "etc/pdns/pdns.conf",
    "etc/knot/knot.conf",
    "etc/knot-resolver/kresd.conf",
    "etc/coredns/Corefile",
)
_DNS_SERVER_CONFIG_DIRS = (
    ("etc/unbound/unbound.conf.d", ".conf"),
    ("etc/dnsmasq.d", ".conf"),
    ("etc/powerdns/pdns.d", ".conf"),
    ("etc/knot/knot.conf.d", ".conf"),
)
_DNS_SERVER_CONFIG_NESTED_DIRS = ()
_DNS_SERVER_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "api-key", "apikey", "credential", "private_key",
    "tsig", "keyfile", "ssl_key", "authtok",
)


def dns_server_config_hashes(root_dir=None) -> list:
    """DNSサーバー設定 (BIND・Unbound等) のハッシュ。

    再帰・問い合わせ許可範囲・転送先・応答書き換えの追加や
    書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _DNS_SERVER_CONFIG_MAX_ENTRIES:
            raise ValueError("DNSサーバー設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("dns-server-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _DNS_SERVER_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";") \
                    or stripped.startswith("//"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _DNS_SERVER_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "DNSサーバー設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _DNS_SERVER_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _DNS_SERVER_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _DNS_SERVER_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "DNSサーバー設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)


_DHCP_SERVER_CONFIG_MAX_BYTES = 1024 * 1024
_DHCP_SERVER_CONFIG_MAX_ENTRIES = 8000
# DHCPサーバー設定の置き場。ISC DHCP の
# option routers・domain-name-servers・
# filename/next-server (PXE)・on commit の
# execute、Kea の subnet/pool・option-data・
# hooks-libraries (共有ライブラリ読み込み)・
# control-socket を足されたり書き換えられたり
# しても、待ち受け自体は既存でも配布先や
# 起動イメージの行き先が変わるため既存点検
# (DNSサーバー設定・名前解決設定) では
# 見えない。OMAPI/DDNS鍵等の資格情報を含む行は
# 材料にせず、秘密をハッシュ化もしない
_DHCP_SERVER_CONFIG_FILES = (
    "etc/dhcp/dhcpd.conf",
    "etc/dhcp/dhcpd6.conf",
    "etc/dhcpd.conf",
    "etc/dhcpd6.conf",
    "etc/kea/kea-dhcp4.conf",
    "etc/kea/kea-dhcp6.conf",
    "etc/kea/kea-ctrl-agent.conf",
    "etc/kea/kea-dhcp-ddns.conf",
)
_DHCP_SERVER_CONFIG_DIRS = (
    ("etc/dhcp/dhcpd.conf.d", ".conf"),
    ("etc/dhcp/conf.d", ".conf"),
    ("etc/kea/conf.d", ".conf"),
)
_DHCP_SERVER_CONFIG_NESTED_DIRS = ()
_DHCP_SERVER_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "api-key", "apikey", "credential", "private_key",
    "shared-secret", "omapi", "auth-key",
    "key ", "keyfile", "ssl_key", "authtok",
)


def dhcp_server_config_hashes(root_dir=None) -> list:
    """DHCPサーバー設定 (ISC DHCP・Kea) のハッシュ。

    配布範囲・ゲートウェイ/DNS配布先・PXE起動先・
    フック読み込みの追加や
    書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _DHCP_SERVER_CONFIG_MAX_ENTRIES:
            raise ValueError("DHCPサーバー設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("dhcp-server-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _DHCP_SERVER_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";") \
                    or stripped.startswith("//"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _DHCP_SERVER_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "DHCPサーバー設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _DHCP_SERVER_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _DHCP_SERVER_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _DHCP_SERVER_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "DHCPサーバー設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)


_TIME_SYNC_CONFIG_MAX_BYTES = 1024 * 1024
_TIME_SYNC_CONFIG_MAX_ENTRIES = 8000
# 時刻同期設定の置き場。chrony の server/pool・
# allow/cmdallow・makestep・local、NTP の
# server/peer・restrict・tinker、systemd-timesyncd の
# NTP/FallbackNTP を足されたり書き換えられたりしても、
# 待ち受けや名前解決は変わらないまま時刻の供給元や
# 許容範囲が変わり、証明書検証・ログ・認証の前提が
# 崩れるため既存点検では見えない。鍵ファイル指定等の
# 資格情報を含む行は材料にせず、秘密をハッシュ化もしない
_TIME_SYNC_CONFIG_FILES = (
    "etc/chrony/chrony.conf",
    "etc/chrony.conf",
    "etc/chronyd.conf",
    "etc/ntp.conf",
    "etc/ntp/ntp.conf",
    "etc/ntpsec/ntp.conf",
    "etc/openntpd/ntpd.conf",
    "etc/systemd/timesyncd.conf",
)
_TIME_SYNC_CONFIG_DIRS = (
    ("etc/chrony/conf.d", ".conf"),
    ("etc/chrony/sources.d", ".sources"),
    ("etc/ntpsec/ntp.d", ".conf"),
    ("etc/systemd/timesyncd.conf.d", ".conf"),
)
_TIME_SYNC_CONFIG_NESTED_DIRS = ()
_TIME_SYNC_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key",
    "api-key", "apikey", "credential", "private_key",
    "shared-secret", "commandkey", "auth-key",
    "trustedkey", "controlkey", "requestkey",
    "key ", "keyfile", "ssl_key", "authtok",
)


def time_sync_config_hashes(root_dir=None) -> list:
    """時刻同期設定 (chrony・NTP・systemd-timesyncd) のハッシュ。

    時刻供給元・許可範囲・大きな時刻跳躍の許容の追加や
    書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _TIME_SYNC_CONFIG_MAX_ENTRIES:
            raise ValueError("時刻同期設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("time-sync-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _TIME_SYNC_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";") \
                    or stripped.startswith("//"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _TIME_SYNC_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "時刻同期設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _TIME_SYNC_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _TIME_SYNC_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _TIME_SYNC_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "時刻同期設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)




_BACKUP_CONFIG_MAX_BYTES = 1024 * 1024
_BACKUP_CONFIG_MAX_ENTRIES = 8000
# バックアップ設定の置き場。borgmatic の repositories・
# before/after_backup フック、rclone のリモート定義、
# rsnapshot の backup 行、Bacula/Bareos の Storage・
# Job・RunScript、snapper の対象を足されたり書き換え
# られたりしても、待ち受けは変わらないまま保存先や
# 対象範囲が変わり、控えの持ち出しや復旧不能に
# つながるため既存点検では見えない。パスフレーズ等の
# 資格情報を含む行は材料にせず、秘密をハッシュ化もしない
_BACKUP_CONFIG_FILES = (
    "etc/borgmatic/config.yaml",
    "etc/borgmatic/config.yml",
    "etc/rclone.conf",
    "etc/rclone/rclone.conf",
    "etc/rsnapshot.conf",
    "etc/backupninja.conf",
    "etc/bacula/bacula-dir.conf",
    "etc/bacula/bacula-fd.conf",
    "etc/bacula/bconsole.conf",
    "etc/bareos/bareos-dir.conf",
    "etc/bareos/bareos-fd.conf",
    "etc/bareos/bconsole.conf",
    "etc/backuppc/config.pl",
    "etc/timeshift/timeshift.json",
    "etc/kopia/repository.config",
    "etc/urbackup/urbackupsrv.conf",
    "etc/burp/burp.conf",
    "etc/burp/burp-server.conf",
    "etc/resticprofile/profiles.yaml",
    "etc/resticprofile/profiles.yml",
)
_BACKUP_CONFIG_DIRS = (
    ("etc/borgmatic.d", ".yaml"),
    ("etc/borgmatic.d", ".yml"),
    ("etc/snapper/configs", ""),
    ("etc/backup.d", ""),
)
_BACKUP_CONFIG_NESTED_DIRS = ()
_BACKUP_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "passphrase", "secret", "token",
    "api_key", "api-key", "apikey", "credential",
    "private_key", "access_key", "secret_key",
    "encryption_key", "client_secret", "refresh_token",
    "auth_key", "authkey", "ssl_key", "keyfile",
)



def backup_config_hashes(root_dir=None) -> list:
    """バックアップ設定 (borgmatic・rclone・rsnapshot・Bacula等) のハッシュ。

    保存先・対象範囲・実行フックの追加や
    書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _BACKUP_CONFIG_MAX_ENTRIES:
            raise ValueError("バックアップ設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("backup-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _BACKUP_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";") \
                    or stripped.startswith("//"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _BACKUP_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "バックアップ設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _BACKUP_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _BACKUP_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _BACKUP_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "バックアップ設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)




_MONITORING_CONFIG_MAX_BYTES = 1024 * 1024
_MONITORING_CONFIG_MAX_ENTRIES = 8000
# 監視設定の置き場。snmpd の extend/exec・agentaddress、
# Zabbix の Server/ServerActive・UserParameter、Telegraf・
# Prometheus・collectd・Nagios/Icinga・Grafana の送信先や
# 実行系項目を足されたり書き換えられたりしても、待ち受け
# 自体は既存でも遠隔実行の入口や計測データの行き先が
# 変わるため既存点検では見えない。community 文字列等の
# 資格情報を含む行は材料にせず、秘密をハッシュ化もしない
_MONITORING_CONFIG_FILES = (
    "etc/snmp/snmpd.conf",
    "etc/snmpd.conf",
    "etc/snmp/snmp.conf",
    "etc/zabbix/zabbix_agentd.conf",
    "etc/zabbix/zabbix_agent2.conf",
    "etc/zabbix/zabbix_server.conf",
    "etc/zabbix/zabbix_proxy.conf",
    "etc/telegraf/telegraf.conf",
    "etc/prometheus/prometheus.yml",
    "etc/prometheus/prometheus.yaml",
    "etc/collectd/collectd.conf",
    "etc/nagios/nagios.cfg",
    "etc/nagios3/nagios.cfg",
    "etc/nagios/nrpe.cfg",
    "etc/icinga2/icinga2.conf",
    "etc/datadog-agent/datadog.yaml",
    "etc/grafana/grafana.ini",
    "etc/munin/munin.conf",
    "etc/munin/munin-node.conf",
    "etc/sensu/config.json",
)
_MONITORING_CONFIG_DIRS = (
    ("etc/snmp/snmpd.conf.d", ".conf"),
    ("etc/zabbix/zabbix_agentd.d", ".conf"),
    ("etc/zabbix/zabbix_agent2.d", ".conf"),
    ("etc/telegraf/telegraf.d", ".conf"),
    ("etc/collectd/collectd.conf.d", ".conf"),
    ("etc/icinga2/conf.d", ".conf"),
    ("etc/nrpe.d", ".cfg"),
    ("etc/nagios/conf.d", ".cfg"),
)
_MONITORING_CONFIG_NESTED_DIRS = ()
_MONITORING_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "passphrase", "secret", "token",
    "api_key", "api-key", "apikey", "credential",
    "private_key", "access_key", "secret_key",
    "encryption_key", "client_secret", "refresh_token",
    "auth_key", "authkey", "ssl_key", "keyfile",
    "community", "psk", "authpass", "privpass",
)



def monitoring_config_hashes(root_dir=None) -> list:
    """監視設定 (snmpd・Zabbix・Telegraf・Prometheus等) のハッシュ。

    送信先・遠隔実行項目・取得範囲の追加や
    書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _MONITORING_CONFIG_MAX_ENTRIES:
            raise ValueError("監視設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("monitoring-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _MONITORING_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";") \
                    or stripped.startswith("//"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _MONITORING_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "監視設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _MONITORING_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _MONITORING_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _MONITORING_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "監視設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)

_MESSAGE_BROKER_CONFIG_MAX_BYTES = 1024 * 1024
_MESSAGE_BROKER_CONFIG_MAX_ENTRIES = 8000
# メッセージ基盤設定の置き場。Mosquitto の allow_anonymous・
# listener・auth_plugin、RabbitMQ の listeners・
# loopback_users・enabled_plugins、Kafka の listeners・
# authorizer、NATS/EMQX/Pulsar の認証・待受を足されたり
# 書き換えられたりしても、待ち受け自体は既存でも匿名接続や
# なりすましの入口が変わるため既存点検では見えない。
# パスワード・cookie 等の資格情報を含む行は材料にせず、
# 秘密をハッシュ化もしない
_MESSAGE_BROKER_CONFIG_FILES = (
    "etc/mosquitto/mosquitto.conf",
    "etc/rabbitmq/rabbitmq.conf",
    "etc/rabbitmq/advanced.config",
    "etc/rabbitmq/enabled_plugins",
    "etc/kafka/server.properties",
    "etc/kafka/kraft/server.properties",
    "etc/nats/nats-server.conf",
    "etc/nats-server.conf",
    "etc/activemq/activemq.xml",
    "etc/emqx/emqx.conf",
    "etc/redpanda/redpanda.yaml",
    "etc/pulsar/broker.conf",
    "etc/zookeeper/zoo.cfg",
    "etc/zookeeper/conf/zoo.cfg",
)
_MESSAGE_BROKER_CONFIG_DIRS = (
    ("etc/mosquitto/conf.d", ".conf"),
    ("etc/rabbitmq/conf.d", ".conf"),
    ("etc/nats/conf.d", ".conf"),
)
_MESSAGE_BROKER_CONFIG_NESTED_DIRS = ()
_MESSAGE_BROKER_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "passphrase", "secret", "token",
    "api_key", "api-key", "apikey", "credential",
    "private_key", "access_key", "secret_key",
    "encryption_key", "client_secret", "refresh_token",
    "auth_key", "authkey", "ssl_key", "keyfile",
    "community", "psk", "authpass", "privpass",
    "cookie", "sasl", "jaas", "keystore", "truststore",
    "default_pass",
)



def message_broker_config_hashes(root_dir=None) -> list:
    """メッセージ基盤設定 (Mosquitto・RabbitMQ・Kafka・NATS等) のハッシュ。

    匿名許可・待受・認証方式・プラグインの追加や
    書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _MESSAGE_BROKER_CONFIG_MAX_ENTRIES:
            raise ValueError("メッセージ基盤設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("message-broker-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _MESSAGE_BROKER_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";") \
                    or stripped.startswith("//"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _MESSAGE_BROKER_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "メッセージ基盤設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _MESSAGE_BROKER_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _MESSAGE_BROKER_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _MESSAGE_BROKER_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "メッセージ基盤設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)


_CI_RUNNER_CONFIG_MAX_BYTES = 1024 * 1024
_CI_RUNNER_CONFIG_MAX_ENTRIES = 8000
# CIランナー設定の置き場。GitLab Runner の executor・
# privileged・url、Buildkite の hooks・tags、CircleCI
# Runner の command_prefix 等を足されたり書き換えられたり
# しても、待ち受けは変わらないままジョブ実行の権限や
# 接続先が変わるため既存点検では見えない。トークン等の
# 資格情報を含む行は材料にせず、秘密をハッシュ化もしない
_CI_RUNNER_CONFIG_FILES = (
    "etc/gitlab-runner/config.toml",
    "etc/buildkite-agent/buildkite-agent.cfg",
    "etc/circleci-runner/circleci-runner-config.yaml",
    "etc/circleci-runner/config.yaml",
    "etc/act_runner/config.yaml",
    "etc/gitea/act_runner/config.yaml",
    "etc/drone-runner/config.yaml",
    "etc/woodpecker/agent.yaml",
    "etc/woodpecker/woodpecker-agent.yaml",
    "etc/concourse/worker.yaml",
    "etc/teamcity-agent/buildAgent.properties",
    "etc/default/jenkins",
    "etc/sysconfig/jenkins",
    "etc/bamboo-agent/bamboo-agent.cfg.xml",
)
_CI_RUNNER_CONFIG_DIRS = (
    ("etc/buildkite-agent/hooks", ".sh"),
    ("etc/gitlab-runner/conf.d", ".toml"),
)
_CI_RUNNER_CONFIG_NESTED_DIRS = ()
_CI_RUNNER_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "passphrase", "secret", "token",
    "api_key", "api-key", "apikey", "credential",
    "private_key", "access_key", "secret_key",
    "encryption_key", "client_secret", "refresh_token",
    "auth_key", "authkey", "ssl_key", "keyfile",
    "community", "psk", "authpass", "privpass",
    "cookie", "sasl", "jaas", "keystore", "truststore",
    "default_pass",
)



def ci_runner_config_hashes(root_dir=None) -> list:
    """CIランナー設定 (GitLab Runner・Buildkite・CircleCI Runner等) のハッシュ。

    executor・特権実行・接続先・フックの追加や
    書き換えを、置き場・リンク先・位置・有効行の
    ハッシュだけで登録し、名前・中身は残さない。コメント
    (#・;)・空行・資格情報を含む行・拾われない拡張子・
    削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _CI_RUNNER_CONFIG_MAX_ENTRIES:
            raise ValueError("CIランナー設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("ci-runner-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _CI_RUNNER_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";") \
                    or stripped.startswith("//"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _CI_RUNNER_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "CIランナー設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _CI_RUNNER_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _CI_RUNNER_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _CI_RUNNER_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "CIランナー設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)


_MAC_POLICY_CONFIG_MAX_BYTES = 1024 * 1024
_MAC_POLICY_CONFIG_MAX_ENTRIES = 8000
# 強制アクセス制御 (AppArmor・SELinux) 設定の置き場。
# SELINUX=permissive/disabled への書き換え、AppArmor
# プロファイルの追加・緩和、disable/・force-complain/ への
# リンク追加による無効化・苦情モード化をされても、待ち受け
# や認証は変わらないままカーネルの強制だけが外れるため
# 既存点検では見えない。資格情報を含む行は材料にせず、
# 秘密をハッシュ化もしない
_MAC_POLICY_CONFIG_FILES = (
    "etc/selinux/config",
    "etc/selinux/semanage.conf",
    "etc/apparmor/parser.conf",
    "etc/default/apparmor",
)
_MAC_POLICY_CONFIG_DIRS = (
    ("etc/apparmor.d", ""),
    ("etc/apparmor.d/disable", ""),
    ("etc/apparmor.d/force-complain", ""),
    ("etc/apparmor.d/local", ""),
    ("etc/apparmor.d/abstractions", ""),
    ("etc/apparmor.d/tunables", ""),
    ("etc/selinux/targeted/contexts", ""),
    ("etc/selinux/mls/contexts", ""),
    ("etc/selinux/minimum/contexts", ""),
)
_MAC_POLICY_CONFIG_NESTED_DIRS = ()
_MAC_POLICY_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "passphrase", "secret", "token",
    "api_key", "api-key", "apikey", "credential",
    "private_key", "access_key", "secret_key",
    "encryption_key", "client_secret", "refresh_token",
    "auth_key", "authkey", "ssl_key", "keyfile",
    "community", "psk", "authpass", "privpass",
    "cookie", "sasl", "jaas", "keystore", "truststore",
    "default_pass",
)



def mac_policy_config_hashes(root_dir=None) -> list:
    """強制アクセス制御 (AppArmor・SELinux) 設定のハッシュ。

    SELinux の有効・無効・種別、AppArmor プロファイルと
    無効化・苦情モード化リンクの追加や書き換えを、置き場・
    リンク先・位置・有効行のハッシュだけで登録し、名前・
    中身は残さない。コメント (#・;)・空行・資格情報を含む
    行・削除では鳴らさない。位置は登録対象行だけを数える
    ため、秘密行の増減でずれない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・
    巨大ファイル・読めない置き場は例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _MAC_POLICY_CONFIG_MAX_ENTRIES:
            raise ValueError("強制アクセス制御設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("mac-policy-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _MAC_POLICY_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";") \
                    or stripped.startswith("//"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _MAC_POLICY_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    def add_dir(rel, suffix):
        directory = resolve(rel)
        if not os.path.lexists(directory):
            return
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "強制アクセス制御設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffix):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))

    for rel in _MAC_POLICY_CONFIG_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffix in _MAC_POLICY_CONFIG_DIRS:
        add_dir(rel, suffix)
    for rel, middle, suffix in _MAC_POLICY_CONFIG_NESTED_DIRS:
        base = resolve(rel)
        if not os.path.lexists(base):
            continue
        if os.path.islink(base) or not os.path.isdir(base):
            raise ValueError(
                "強制アクセス制御設定の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(base)):
            add_dir(rel + "/" + name + "/" + middle, suffix)
    return sorted(hashes)


_PACKAGE_SIGNING_KEY_MAX_BYTES = 1024 * 1024
_PACKAGE_SIGNING_KEY_MAX_ENTRIES = 2000
# パッケージ署名鍵の置き場。取得先 (sources) は点検済みだが、
# 署名を信頼する鍵自体を足されると、攻撃者の鍵で署名した
# パッケージが正規扱いで入る。ベンダー配布の鍵束
# (/usr/share/keyrings 等) は更新で正当に変わるため対象外とし、
# 管理者が足す置き場だけを見る。中身は鍵素材なので有効行では
# なくファイル全体のハッシュだけを登録し、名前・中身は残さない
_PACKAGE_SIGNING_KEY_FILES = (
    "etc/apt/trusted.gpg",
    "etc/pacman.d/gnupg/pubring.gpg",
)
_PACKAGE_SIGNING_KEY_DIRS = (
    ("etc/apt/trusted.gpg.d", (".gpg", ".asc")),
    ("etc/apt/keyrings", (".gpg", ".asc")),
    ("usr/local/share/keyrings", (".gpg", ".asc")),
    ("etc/pki/rpm-gpg", ("",)),
    ("etc/apk/keys", (".pub",)),
)


def package_signing_key_hashes(root_dir=None) -> list:
    """パッケージ署名鍵 (apt・rpm・apk・pacman) のハッシュ。

    init 後に鍵を足されたり差し替えられたりすると、その鍵で
    署名したパッケージが次回更新で正規扱いになるため、置き場・
    リンク先・中身全体のハッシュだけ登録し、名前・中身は
    残さない。拾われない拡張子 (.dpkg-old 等)・削除では
    鳴らさず、空ファイルの追加も1件数える。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にする。FIFO・巨大
    ファイル・読めない置き場は例外で止める。置き場が無い
    場合は空。root_dir を渡した場合はその配下だけを見る
    (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _PACKAGE_SIGNING_KEY_MAX_ENTRIES:
            raise ValueError("パッケージ署名鍵項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("package-signing-keys" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _PACKAGE_SIGNING_KEY_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        add(sep.join((
            "key", rel, target,
            hashlib.sha256(raw).hexdigest())))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    for rel in _PACKAGE_SIGNING_KEY_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_file(rel, path)
    for rel, suffixes in _PACKAGE_SIGNING_KEY_DIRS:
        directory = resolve(rel)
        if not os.path.lexists(directory):
            continue
        if os.path.islink(directory) or not os.path.isdir(
                directory):
            raise ValueError(
                "パッケージ署名鍵の置き場が通常の"
                "ディレクトリでない")
        for name in sorted(os.listdir(directory)):
            if not name.endswith(suffixes):
                continue
            add_file(rel + "/" + name,
                     os.path.join(directory, name))
    return sorted(hashes)



_ACCOUNT_DEFAULTS_MAX_BYTES = 1024 * 1024
_ACCOUNT_DEFAULTS_MAX_ENTRIES = 4000
# アカウント作成時の既定値の置き場。login.defs・useradd・
# adduser の既定 (UID範囲・パスワード期限・暗号方式・
# ホーム権限・既定シェル・追加グループ) を緩められても、
# 既存アカウントは変わらないため既存点検では見えない。
# etc/skel は新規ホームへそのまま複写されるため、起動
# ファイルや authorized_keys を置かれると次に作る
# アカウントへ永続化が移る。設定は有効行、skel は
# ファイル全体のハッシュだけを登録し、名前・中身は残さない
_ACCOUNT_DEFAULTS_FILES = (
    "etc/login.defs",
    "etc/default/useradd",
    "etc/adduser.conf",
    "etc/default/adduser",
)
_ACCOUNT_DEFAULTS_SECRET_MARKERS = (
    "password", "passwd", "passphrase", "secret", "token",
    "api_key", "api-key", "apikey", "credential",
    "private_key", "access_key", "secret_key",
    "encryption_key", "client_secret", "refresh_token",
    "auth_key", "authkey", "ssl_key", "keyfile",
    "community", "psk", "authpass", "privpass",
    "cookie", "sasl", "jaas", "keystore", "truststore",
    "default_pass",
)


def account_defaults_hashes(root_dir=None) -> list:
    """アカウント作成時の既定値と etc/skel のハッシュ。

    login.defs・useradd・adduser の有効行 (資格情報を含む
    行を除く) と、etc/skel 配下の各ファイル全体を、置き場・
    リンク先・位置・中身のハッシュだけで登録し、名前・
    中身は残さない。コメント (#・;)・空行・資格情報を含む
    行・削除では鳴らさない。skel の空ファイル追加も1件
    数える。読めないファイルは置き場・サイズ・権限・
    所有者の組を材料にする。FIFO・巨大ファイル・読めない
    置き場は例外で止める。置き場が無い場合は空。root_dir
    を渡した場合はその配下だけを見る (合成テスト用)。
    Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _ACCOUNT_DEFAULTS_MAX_ENTRIES:
            raise ValueError("アカウント既定値項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("account-defaults" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def read(rel, path):
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _ACCOUNT_DEFAULTS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return None, target
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return None, target
            raise
        return raw, target

    def add_config(rel, path):
        if os.path.isdir(path) and not os.path.islink(path):
            return
        raw, target = read(rel, path)
        if raw is None:
            return
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";") \
                    or stripped.startswith("//"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _ACCOUNT_DEFAULTS_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))

    def add_skel_file(rel, path):
        raw, target = read(rel, path)
        if raw is None:
            return
        add(sep.join((
            "skel", rel, target,
            hashlib.sha256(raw).hexdigest())))

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    for rel in _ACCOUNT_DEFAULTS_FILES:
        path = resolve(rel)
        if os.path.lexists(path):
            add_config(rel, path)
    skel = resolve("etc/skel")
    if os.path.lexists(skel):
        if os.path.islink(skel) or not os.path.isdir(skel):
            raise ValueError(
                "アカウント既定値の置き場が通常の"
                "ディレクトリでない")
        for dirpath, dirnames, filenames in os.walk(skel):
            dirnames.sort()
            for name in list(dirnames):
                full = os.path.join(dirpath, name)
                if os.path.islink(full):
                    rel = "etc/skel/" + os.path.relpath(
                        full, skel).replace(os.sep, "/")
                    add(sep.join((
                        "link", rel, os.readlink(full))))
                    dirnames.remove(name)
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                rel = "etc/skel/" + os.path.relpath(
                    full, skel).replace(os.sep, "/")
                add_skel_file(rel, full)
    return sorted(hashes)


_MOUNT_CONFIG_MAX_BYTES = 1024 * 1024
_MOUNT_CONFIG_MAX_ENTRIES = 4000
# 起動時マウント設定の置き場。etc/fstab へ bind マウントや
# nosuid/noexec/nodev を外す行を足されると、次回起動から
# システム側の実体や実行可否が差し替わる。etc/crypttab の
# keyscript= は起動時に root で実行される。systemd の
# .mount ユニットは system_units 側で見るため、ここは
# fstab・crypttab の有効行だけをハッシュ登録し、中身・
# 名前は残さない
_MOUNT_CONFIG_FILES = (
    "etc/fstab",
    "etc/crypttab",
)
_MOUNT_CONFIG_SECRET_MARKERS = (
    "password", "passwd", "passphrase", "secret", "token",
    "api_key", "api-key", "apikey", "credential",
    "private_key", "access_key", "secret_key",
    "encryption_key", "client_secret", "refresh_token",
    "auth_key", "authkey", "ssl_key", "keyfile",
    "community", "psk", "authpass", "privpass",
    "cookie", "sasl", "jaas", "keystore", "truststore",
)


def mount_config_hashes(root_dir=None) -> list:
    """起動時マウント設定 (fstab・crypttab) のハッシュ。

    etc/fstab・etc/crypttab の有効行 (資格情報を含む行を
    除く) を、置き場・リンク先・位置・中身のハッシュだけ
    で登録し、中身は残さない。コメント (#・;)・空行・
    資格情報を含む行・削除では鳴らさない。読めない
    ファイルは置き場・サイズ・権限・所有者の組を材料に
    する。FIFO・巨大ファイルは例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _MOUNT_CONFIG_MAX_ENTRIES:
            raise ValueError("マウント設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("mount-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    for rel in _MOUNT_CONFIG_FILES:
        path = resolve(rel)
        if not os.path.lexists(path):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            continue
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _MOUNT_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            continue
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                continue
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith(";") \
                    or stripped.startswith("//"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _MOUNT_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))
    return sorted(hashes)


_OPENSSL_CONFIG_MAX_BYTES = 1024 * 1024
_OPENSSL_CONFIG_MAX_ENTRIES = 4000
# OpenSSL 設定の置き場。provider / engine の module= 行や
# .include を足されると、OpenSSL を読み込む全プロセスへ
# 任意の共有ライブラリが読み込まれる。証明書・鍵そのもの
# (etc/ssl/certs・private) は ca_trust 側と秘密ファイル
# 点検で見るため、ここは設定ファイルの有効行だけを
# ハッシュ登録し、中身・名前は残さない
_OPENSSL_CONFIG_FILES = (
    "etc/ssl/openssl.cnf",
    "etc/openssl/openssl.cnf",
    "etc/pki/tls/openssl.cnf",
    "usr/lib/ssl/openssl.cnf",
    "usr/local/ssl/openssl.cnf",
)
_OPENSSL_CONFIG_DIRS = (
    "etc/ssl/openssl.cnf.d",
    "etc/pki/tls/openssl.cnf.d",
)


def openssl_config_hashes(root_dir=None) -> list:
    """OpenSSL 設定 (openssl.cnf) のハッシュ。

    既定の置き場と openssl.cnf.d/*.cnf の有効行 (資格情報
    を含む行を除く) を、置き場・リンク先・位置・中身の
    ハッシュだけで登録し、中身は残さない。コメント (#)・
    空行・資格情報を含む行・削除では鳴らさない。読めない
    ファイルは置き場・サイズ・権限・所有者の組を材料に
    する。FIFO・巨大ファイルは例外で止める。置き場が
    無い場合は空。root_dir を渡した場合はその配下だけを
    見る (合成テスト用)。Windows では空。
    """
    if root_dir is None and os.name == "nt":
        return []
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _OPENSSL_CONFIG_MAX_ENTRIES:
            raise ValueError("OpenSSL設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("openssl-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def resolve(rel):
        if root_dir is not None:
            return os.path.join(root_dir, *rel.split("/"))
        return os.path.join("/", *rel.split("/"))

    rels = list(_OPENSSL_CONFIG_FILES)
    for rel_dir in _OPENSSL_CONFIG_DIRS:
        dir_path = resolve(rel_dir)
        if os.path.isdir(dir_path) \
                and not os.path.islink(dir_path):
            for name in sorted(os.listdir(dir_path)):
                if name.endswith(".cnf"):
                    rels.append(rel_dir + "/" + name)
    for rel in rels:
        path = resolve(rel)
        if not os.path.lexists(path):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            continue
        target = os.readlink(path) if os.path.islink(path) \
            else ""
        try:
            raw = _read_regular_file_capped(
                path, _OPENSSL_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            continue
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                continue
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _MOUNT_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))
    return sorted(hashes)


_GNUPG_CONFIG_MAX_BYTES = 1024 * 1024
_GNUPG_CONFIG_MAX_ENTRIES = 2000
# GnuPG 設定の置き場。gpg-agent.conf の pinentry-program・
# scdaemon.conf の reader-program は次に署名・復号したときに
# そのまま実行され、gpg.conf の options・load-extension・
# trust-model・keyserver、trustlist.txt の信頼アンカー追加は
# 検証結果そのものを変える。秘密鍵 (private-keys-v1.d 等) は
# 読まず、設定ファイル (*.conf) と trustlist.txt の有効行だけを
# ハッシュ登録し、中身・名前は残さない
_GNUPG_CONFIG_EXTRA_NAMES = ("trustlist.txt",)


def gnupg_config_hashes(home: str = "", root_dir=None) -> list:
    """GnuPG 設定 (~/.gnupg/*.conf 等) のハッシュ。

    利用者側 (~/.gnupg、Windows の AppData/Roaming/gnupg) と
    システム側 (etc/gnupg) の *.conf・trustlist.txt の有効行
    (資格情報を含む行を除く) を、置き場・リンク先・位置・
    中身のハッシュだけで登録し、中身は残さない。コメント
    (#)・空行・資格情報を含む行・削除では鳴らさない。
    読めないファイルは置き場・サイズ・権限・所有者の組を
    材料にする。FIFO・巨大ファイルは例外で止める。置き場が
    無い場合は空。home を明示した場合はシステム側を見ず、
    root_dir を渡した場合はその配下の etc/gnupg を見る
    (合成テスト用)。
    """
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _GNUPG_CONFIG_MAX_ENTRIES:
            raise ValueError("GnuPG設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("gnupg-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    base = home or os.path.expanduser("~")
    dirs = [
        (os.path.join(base, ".gnupg"), "home/.gnupg"),
        (os.path.join(base, "AppData", "Roaming", "gnupg"),
         "home/AppData/Roaming/gnupg"),
    ]
    if root_dir is not None:
        dirs.append((os.path.join(
            root_dir, "etc", "gnupg"), "etc/gnupg"))
    elif not home and os.name != "nt":
        dirs.append((os.path.join("/", "etc", "gnupg"),
                     "etc/gnupg"))
    for dir_path, label in dirs:
        if not os.path.isdir(dir_path):
            continue
        dir_target = os.readlink(dir_path) \
            if os.path.islink(dir_path) else ""
        for name in sorted(os.listdir(dir_path)):
            if not (name.endswith(".conf")
                    or name in _GNUPG_CONFIG_EXTRA_NAMES):
                continue
            path = os.path.join(dir_path, name)
            if os.path.isdir(path) \
                    and not os.path.islink(path):
                continue
            rel = label + "/" + name
            target = os.readlink(path) \
                if os.path.islink(path) else ""
            try:
                raw = _read_regular_file_capped(
                    path, _GNUPG_CONFIG_MAX_BYTES)
            except PermissionError:
                info = os.lstat(path)
                add(sep.join((
                    "unreadable", rel, dir_target, target,
                    str(info.st_size),
                    oct(stat.S_IMODE(info.st_mode)),
                    str(info.st_uid), str(info.st_gid))))
                continue
            except ValueError:
                if target:
                    add(sep.join(("link", rel, dir_target,
                                  target)))
                    continue
                raise
            text = raw.decode("utf-8", "replace")
            position = 0
            for line in text.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if any(marker in stripped.lower()
                       for marker in
                       _MOUNT_CONFIG_SECRET_MARKERS):
                    continue
                position += 1
                add(sep.join((
                    rel, dir_target, target,
                    str(position), stripped)))
    return sorted(hashes)


_SSH_HOST_TRUST_MAX_BYTES = 4 * 1024 * 1024
_SSH_HOST_TRUST_MAX_ENTRIES = 20000
# SSH ホスト信頼の置き場。known_hosts へ @cert-authority 行を
# 足されると攻撃者の CA が署名したホスト証明書を警告なしに
# 信頼し、通常のホスト鍵行の追加・差し替えは中間者攻撃の
# 警告そのものを消す。秘密鍵は読まず、有効行だけを置き場・
# リンク先・位置・中身のハッシュで登録し、ホスト名・鍵は
# 残さない
_SSH_HOST_TRUST_HOME_NAMES = ("known_hosts", "known_hosts2")
_SSH_HOST_TRUST_SYSTEM_NAMES = ("ssh_known_hosts",
                                "ssh_known_hosts2")


def ssh_host_trust_hashes(home: str = "", root_dir=None) -> list:
    """SSH ホスト信頼 (known_hosts 等) のハッシュ。

    利用者側 (~/.ssh/known_hosts・known_hosts2) とシステム側
    (etc/ssh/ssh_known_hosts・ssh_known_hosts2) の有効行を、
    置き場・リンク先・位置・中身のハッシュだけで登録し、
    ホスト名・鍵は残さない。コメント (#)・空行・削除では
    鳴らさない。読めないファイルは置き場・サイズ・権限・
    所有者の組を材料にする。FIFO・巨大ファイルは例外で
    止める。置き場が無い場合は空。home を明示した場合は
    システム側を見ず、root_dir を渡した場合はその配下の
    etc/ssh を見る (合成テスト用)。
    """
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _SSH_HOST_TRUST_MAX_ENTRIES:
            raise ValueError("SSHホスト信頼項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("ssh-host-trust" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    base = home or os.path.expanduser("~")
    files = [
        (os.path.join(base, ".ssh", name), "home/.ssh/" + name)
        for name in _SSH_HOST_TRUST_HOME_NAMES]
    if root_dir is not None:
        files += [
            (os.path.join(root_dir, "etc", "ssh", name),
             "etc/ssh/" + name)
            for name in _SSH_HOST_TRUST_SYSTEM_NAMES]
    elif not home and os.name != "nt":
        files += [
            (os.path.join("/", "etc", "ssh", name),
             "etc/ssh/" + name)
            for name in _SSH_HOST_TRUST_SYSTEM_NAMES]
    for path, rel in files:
        if not os.path.lexists(path):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            continue
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        try:
            raw = _read_regular_file_capped(
                path, _SSH_HOST_TRUST_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            continue
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                continue
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))
    return sorted(hashes)

_HTTP_CLIENT_CONFIG_MAX_BYTES = 1024 * 1024
_HTTP_CLIENT_CONFIG_MAX_ENTRIES = 20000
# HTTP クライアント設定の置き場。~/.curlrc へ insecure や
# proxy・cacert を、~/.wgetrc・etc/wgetrc へ
# check_certificate = off や https_proxy を足されると、
# 以後の全ての curl/wget で TLS 検証が外れたり通信が
# 攻撃者経由になったりする。資格情報を含む行は読まず、
# 有効行だけを置き場・リンク先・位置・中身のハッシュで
# 登録し、中身は残さない
_HTTP_CLIENT_CONFIG_HOME_NAMES = (".curlrc", "_curlrc",
                                  ".wgetrc")
_HTTP_CLIENT_CONFIG_SYSTEM_NAMES = ("wgetrc",)


def http_client_config_hashes(home: str = "",
                              root_dir=None) -> list:
    """HTTP クライアント設定 (~/.curlrc 等) のハッシュ。

    利用者側 (~/.curlrc・~/.wgetrc、Windows の ~/_curlrc) と
    システム側 (etc/wgetrc) の有効行 (資格情報を含む行を
    除く) を、置き場・リンク先・位置・中身のハッシュだけで
    登録し、中身は残さない。コメント (#)・空行・資格情報を
    含む行・削除では鳴らさない。読めないファイルは置き場・
    サイズ・権限・所有者の組を材料にする。FIFO・巨大
    ファイルは例外で止める。置き場が無い場合は空。home を
    明示した場合はシステム側を見ず、root_dir を渡した
    場合はその配下の etc を見る (合成テスト用)。
    """
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _HTTP_CLIENT_CONFIG_MAX_ENTRIES:
            raise ValueError("HTTPクライアント設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("http-client-config" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    base = home or os.path.expanduser("~")
    files = [
        (os.path.join(base, name), "home/" + name)
        for name in _HTTP_CLIENT_CONFIG_HOME_NAMES]
    if root_dir is not None:
        files += [
            (os.path.join(root_dir, "etc", name),
             "etc/" + name)
            for name in _HTTP_CLIENT_CONFIG_SYSTEM_NAMES]
    elif not home and os.name != "nt":
        files += [
            (os.path.join("/", "etc", name), "etc/" + name)
            for name in _HTTP_CLIENT_CONFIG_SYSTEM_NAMES]
    for path, rel in files:
        if not os.path.lexists(path):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            continue
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        try:
            raw = _read_regular_file_capped(
                path, _HTTP_CLIENT_CONFIG_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            continue
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                continue
            raise
        text = raw.decode("utf-8", "replace")
        position = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if any(marker in stripped.lower()
                   for marker in
                   _MOUNT_CONFIG_SECRET_MARKERS):
                continue
            position += 1
            add(sep.join((
                rel, target, str(position), stripped)))
    return sorted(hashes)

_BROWSER_EXTENSIONS_MAX_BYTES = 1024 * 1024
_BROWSER_EXTENSIONS_MAX_ENTRIES = 20000
_BROWSER_EXTENSIONS_MAX_SCAN = 5000
# ブラウザ拡張機能の置き場。拡張機能はブラウザ内で常駐して
# 全ページの本文・入力・セッションへ触れるため、勝手に
# 足されたり権限 (permissions・host_permissions 等) を
# 広げられたりすると、認証情報をそのまま抜かれる足場に
# なる。native messaging のホスト定義は別入口で見ているが、
# 拡張機能自体の追加・権限拡大は沈黙していた。版番号や
# 名前・説明は通常更新で変わるため材料にせず、置き場・
# 拡張機能ID・権限まわりの宣言だけをハッシュで登録する
# (同じ権限のままの通常更新では鳴らさない代わりに、
# 同じ権限でのコード差し替えは捕まえられない。有効/無効の
# 切替も見ない)
_BROWSER_EXTENSIONS_CHROMIUM_ROOTS = (
    (".config", "google-chrome"),
    (".config", "google-chrome-beta"),
    (".config", "google-chrome-unstable"),
    (".config", "chromium"),
    (".config", "BraveSoftware", "Brave-Browser"),
    (".config", "microsoft-edge"),
    (".config", "microsoft-edge-beta"),
    (".config", "vivaldi"),
    ("Library", "Application Support", "Google", "Chrome"),
    ("Library", "Application Support", "Chromium"),
    ("Library", "Application Support", "BraveSoftware",
     "Brave-Browser"),
    ("Library", "Application Support", "Microsoft Edge"),
    ("Library", "Application Support", "Vivaldi"),
    ("AppData", "Local", "Google", "Chrome", "User Data"),
    ("AppData", "Local", "Chromium", "User Data"),
    ("AppData", "Local", "BraveSoftware", "Brave-Browser",
     "User Data"),
    ("AppData", "Local", "Microsoft", "Edge", "User Data"),
    ("AppData", "Local", "Vivaldi", "User Data"),
)
_BROWSER_EXTENSIONS_FIREFOX_ROOTS = (
    (".mozilla", "firefox"),
    ("snap", "firefox", "common", ".mozilla", "firefox"),
    (".var", "app", "org.mozilla.firefox", ".mozilla",
     "firefox"),
    ("Library", "Application Support", "Firefox", "Profiles"),
    ("AppData", "Roaming", "Mozilla", "Firefox", "Profiles"),
)
_BROWSER_EXTENSIONS_MANIFEST_KEYS = (
    "manifest_version", "permissions", "host_permissions",
    "optional_permissions", "optional_host_permissions",
    "update_url", "externally_connectable",
    "chrome_settings_overrides", "chrome_url_overrides",
    "devtools_page", "browser_specific_settings",
    "applications",
)


def _browser_extension_material(manifest) -> str:
    """manifest から権限まわりだけを取り出して正規化する。"""
    if not isinstance(manifest, dict):
        raise ValueError("拡張機能 manifest の形が違う")
    picked = {}
    for key in _BROWSER_EXTENSIONS_MANIFEST_KEYS:
        if key in manifest:
            picked[key] = manifest[key]
    scripts = manifest.get("content_scripts")
    if isinstance(scripts, list):
        picked["content_scripts"] = [
            {"matches": entry.get("matches"),
             "run_at": entry.get("run_at")}
            for entry in scripts
            if isinstance(entry, dict)]
    resources = manifest.get("web_accessible_resources")
    if isinstance(resources, list):
        picked["web_accessible_resources"] = [
            entry.get("matches") if isinstance(entry, dict)
            else entry for entry in resources]
    background = manifest.get("background")
    if isinstance(background, dict):
        picked["background"] = {
            key: background.get(key)
            for key in ("service_worker", "scripts", "page")
            if key in background}

    def canon(value):
        if isinstance(value, dict):
            return {key: canon(value[key])
                    for key in sorted(value)}
        if isinstance(value, list):
            items = [canon(item) for item in value]
            return sorted(
                items,
                key=lambda item: json.dumps(
                    item, ensure_ascii=False, sort_keys=True))
        return value

    return json.dumps(canon(picked), ensure_ascii=False,
                      sort_keys=True)


def browser_extensions_hashes(home: str = "") -> list:
    """ブラウザ拡張機能 (Chromium系・Firefox) のハッシュ。

    Chromium系は各プロファイルの Extensions/<ID>/<版>/
    manifest.json と External Extensions/*.json、Firefox は
    各プロファイルの extensions/*.xpi (中の manifest.json)
    と展開済み拡張機能の manifest.json を見る。登録するのは
    置き場・拡張機能ID・権限まわりの宣言のハッシュだけで、
    名前・版番号・中身は残さない。削除・同じ権限のままの
    更新では鳴らさない。読めない manifest は置き場・サイズ・
    権限・所有者の組を材料にし、FIFO・巨大ファイル・壊れた
    JSON/ZIP は例外で止める。置き場が無い場合は空。
    """
    sep = chr(0)
    hashes = set()
    scanned = [0]

    def add(material):
        if len(hashes) >= _BROWSER_EXTENSIONS_MAX_ENTRIES:
            raise ValueError("ブラウザ拡張機能項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("browser-extensions" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def scan_dir(path):
        scanned[0] += 1
        if scanned[0] > _BROWSER_EXTENSIONS_MAX_SCAN:
            raise ValueError("ブラウザ拡張機能の置き場が多すぎる")
        with os.scandir(path) as entries:
            return sorted(entries, key=lambda e: e.name)

    def read_manifest(path, rel):
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        try:
            raw = _read_regular_file_capped(
                path, _BROWSER_EXTENSIONS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        try:
            manifest = json.loads(
                raw.decode("utf-8-sig", "replace"))
        except ValueError:
            raise ValueError(
                "拡張機能 manifest が読めない") from None
        add(sep.join((rel, target,
                      _browser_extension_material(manifest))))

    base = home or os.path.expanduser("~")
    for parts in _BROWSER_EXTENSIONS_CHROMIUM_ROOTS:
        root = os.path.join(base, *parts)
        if not os.path.isdir(root):
            continue
        rel_root = "/".join(parts)
        external = os.path.join(root, "External Extensions")
        if os.path.isdir(external):
            for entry in scan_dir(external):
                if not entry.name.endswith(".json"):
                    continue
                path = entry.path
                if os.path.isdir(path) \
                        and not os.path.islink(path):
                    continue
                target = os.readlink(path) \
                    if os.path.islink(path) else ""
                try:
                    raw = _read_regular_file_capped(
                        path, _BROWSER_EXTENSIONS_MAX_BYTES)
                except PermissionError:
                    info = os.lstat(path)
                    add(sep.join((
                        "unreadable", rel_root,
                        "external", entry.name, target,
                        str(info.st_size),
                        oct(stat.S_IMODE(info.st_mode)),
                        str(info.st_uid), str(info.st_gid))))
                    continue
                except ValueError:
                    if target:
                        add(sep.join((
                            "link", rel_root, "external",
                            entry.name, target)))
                        continue
                    raise
                try:
                    data = json.loads(
                        raw.decode("utf-8-sig", "replace"))
                except ValueError:
                    raise ValueError(
                        "外部拡張機能定義が読めない") from None
                if not isinstance(data, dict):
                    raise ValueError("外部拡張機能定義の形が違う")
                add(sep.join((
                    rel_root, "external", entry.name, target,
                    str(data.get("external_update_url", "")),
                    str(data.get("external_crx", "")),
                    str(data.get("external_version", "")))))
        for profile in scan_dir(root):
            if profile.name not in ("Default", "Guest Profile",
                                    "System Profile") \
                    and not profile.name.startswith("Profile "):
                continue
            extensions = os.path.join(
                profile.path, "Extensions")
            if not os.path.isdir(extensions):
                continue
            for ext in scan_dir(extensions):
                if not ext.is_dir(follow_symlinks=True):
                    continue
                for version in scan_dir(ext.path):
                    manifest_path = os.path.join(
                        version.path, "manifest.json")
                    if not os.path.lexists(manifest_path):
                        continue
                    if os.path.isdir(manifest_path) \
                            and not os.path.islink(
                                manifest_path):
                        continue
                    read_manifest(
                        manifest_path,
                        sep.join((rel_root, profile.name,
                                  ext.name)))
    for parts in _BROWSER_EXTENSIONS_FIREFOX_ROOTS:
        root = os.path.join(base, *parts)
        if not os.path.isdir(root):
            continue
        rel_root = "/".join(parts)
        for profile in scan_dir(root):
            extensions = os.path.join(
                profile.path, "extensions")
            if not os.path.isdir(extensions):
                continue
            for entry in scan_dir(extensions):
                rel = sep.join((rel_root, profile.name,
                                entry.name))
                if entry.name.endswith(".xpi") \
                        and not entry.is_dir(
                            follow_symlinks=True):
                    target = os.readlink(entry.path) \
                        if os.path.islink(entry.path) else ""
                    try:
                        raw = _read_regular_file_capped(
                            entry.path,
                            64 * _BROWSER_EXTENSIONS_MAX_BYTES)
                    except PermissionError:
                        info = os.lstat(entry.path)
                        add(sep.join((
                            "unreadable", rel, target,
                            str(info.st_size),
                            oct(stat.S_IMODE(info.st_mode)),
                            str(info.st_uid),
                            str(info.st_gid))))
                        continue
                    except ValueError:
                        if target:
                            add(sep.join(
                                ("link", rel, target)))
                            continue
                        raise
                    try:
                        with zipfile.ZipFile(
                                io.BytesIO(raw)) as archive:
                            try:
                                info = archive.getinfo(
                                    "manifest.json")
                            except KeyError:
                                add(sep.join(
                                    (rel, target,
                                     "no-manifest")))
                                continue
                            if info.file_size > \
                                    _BROWSER_EXTENSIONS_MAX_BYTES:
                                raise ValueError(
                                    "拡張機能 manifest が"
                                    "大きすぎる")
                            manifest_raw = archive.read(info)
                    except zipfile.BadZipFile:
                        raise ValueError(
                            "拡張機能パッケージが"
                            "読めない") from None
                    try:
                        manifest = json.loads(
                            manifest_raw.decode(
                                "utf-8-sig", "replace"))
                    except ValueError:
                        raise ValueError(
                            "拡張機能 manifest が"
                            "読めない") from None
                    add(sep.join((
                        rel, target,
                        _browser_extension_material(
                            manifest))))
                elif entry.is_dir(follow_symlinks=True):
                    manifest_path = os.path.join(
                        entry.path, "manifest.json")
                    if os.path.lexists(manifest_path) \
                            and not (
                                os.path.isdir(manifest_path)
                                and not os.path.islink(
                                    manifest_path)):
                        read_manifest(manifest_path, rel)
    return sorted(hashes)




# IDE拡張機能の置き場。VS Code系拡張機能はエディタを開く
# たびに任意コードが動き、ソース・ターミナル・保存済み
# トークンへ触れる。JetBrains系プラグインも同じ。ブラウザ
# 拡張機能は別入口で見ているが、IDE側は沈黙していた。
# 版番号・表示名・説明は通常更新で変わるため材料にせず、
# 置き場・発行元と名前・起動条件 (activationEvents)・
# 入口・依存とパックの宣言だけをハッシュで登録する
# (同じ宣言のままの通常更新では鳴らさない代わりに、同じ
# 宣言でのコード差し替えは捕まえられない。有効/無効の
# 切替も見ない。JetBrains系はプラグインの置き場名だけ)
_IDE_EXTENSIONS_MAX_BYTES = 1024 * 1024
_IDE_EXTENSIONS_MAX_ENTRIES = 20000
_IDE_EXTENSIONS_MAX_SCAN = 5000
_IDE_EXTENSIONS_VSCODE_ROOTS = (
    (".vscode", "extensions"),
    (".vscode-insiders", "extensions"),
    (".vscode-oss", "extensions"),
    (".vscodium", "extensions"),
    (".cursor", "extensions"),
    (".windsurf", "extensions"),
    (".positron", "extensions"),
    (".trae", "extensions"),
    (".vscode-server", "extensions"),
    (".vscode-server-insiders", "extensions"),
    (".cursor-server", "extensions"),
    (".windsurf-server", "extensions"),
)
_IDE_EXTENSIONS_JETBRAINS_ROOTS = (
    (".local", "share", "JetBrains"),
    ("Library", "Application Support", "JetBrains"),
    ("AppData", "Roaming", "JetBrains"),
)
_IDE_EXTENSIONS_MANIFEST_KEYS = (
    "publisher", "name", "activationEvents", "main",
    "browser", "extensionDependencies", "extensionPack",
    "capabilities",
)


def _ide_extension_material(manifest) -> str:
    """package.json から起動・依存まわりだけを取り出す。"""
    if not isinstance(manifest, dict):
        raise ValueError("IDE拡張機能 package.json の形が違う")
    picked = {}
    for key in _IDE_EXTENSIONS_MANIFEST_KEYS:
        if key in manifest:
            picked[key] = manifest[key]

    def canon(value):
        if isinstance(value, dict):
            return {key: canon(value[key])
                    for key in sorted(value)}
        if isinstance(value, list):
            items = [canon(item) for item in value]
            return sorted(
                items,
                key=lambda item: json.dumps(
                    item, ensure_ascii=False, sort_keys=True))
        return value

    return json.dumps(canon(picked), ensure_ascii=False,
                      sort_keys=True)


def ide_extensions_hashes(home: str = "") -> list:
    """IDE拡張機能 (VS Code系・JetBrains系) のハッシュ。

    VS Code系は各拡張機能置き場の <発行元.名前-版>/
    package.json と置かれた .vsix、JetBrains系は各製品の
    plugins 配下の置き場名と disabled_plugins.txt の行を
    見る。登録するのは置き場と起動・依存まわりの宣言の
    ハッシュだけで、表示名・版番号・中身は残さない。
    削除・同じ宣言のままの更新では鳴らさない。読めない
    package.json は置き場・サイズ・権限・所有者の組を
    材料にし、FIFO・巨大ファイル・壊れたJSONは例外で
    止める。置き場が無い場合は空。
    """
    sep = chr(0)
    hashes = set()
    scanned = [0]

    def add(material):
        if len(hashes) >= _IDE_EXTENSIONS_MAX_ENTRIES:
            raise ValueError("IDE拡張機能項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("ide-extensions" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def scan_dir(path):
        scanned[0] += 1
        if scanned[0] > _IDE_EXTENSIONS_MAX_SCAN:
            raise ValueError("IDE拡張機能の置き場が多すぎる")
        with os.scandir(path) as entries:
            return sorted(entries, key=lambda e: e.name)

    def read_package(path, rel):
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        try:
            raw = _read_regular_file_capped(
                path, _IDE_EXTENSIONS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        try:
            manifest = json.loads(
                raw.decode("utf-8-sig", "replace"))
        except ValueError:
            raise ValueError(
                "IDE拡張機能 package.json が読めない") from None
        add(sep.join((rel, target,
                      _ide_extension_material(manifest))))

    base = home or os.path.expanduser("~")
    for parts in _IDE_EXTENSIONS_VSCODE_ROOTS:
        root = os.path.join(base, *parts)
        if not os.path.isdir(root):
            continue
        rel_root = "/".join(parts)
        for entry in scan_dir(root):
            if entry.name.startswith("."):
                continue
            if entry.name.endswith(".vsix") \
                    and not entry.is_dir(
                        follow_symlinks=True):
                target = os.readlink(entry.path) \
                    if os.path.islink(entry.path) else ""
                info = os.lstat(entry.path)
                add(sep.join((
                    rel_root, "vsix", entry.name, target,
                    str(info.st_size))))
                continue
            if not entry.is_dir(follow_symlinks=True):
                continue
            package_path = os.path.join(
                entry.path, "package.json")
            if not os.path.lexists(package_path):
                continue
            if os.path.isdir(package_path) \
                    and not os.path.islink(package_path):
                continue
            # 版番号つきの置き場名は材料にしない
            # (publisher/name は package.json 側で拾う)
            read_package(package_path, rel_root)
    for parts in _IDE_EXTENSIONS_JETBRAINS_ROOTS:
        root = os.path.join(base, *parts)
        if not os.path.isdir(root):
            continue
        rel_root = "/".join(parts)
        for product in scan_dir(root):
            if not product.is_dir(follow_symlinks=True):
                continue
            plugins = os.path.join(product.path, "plugins")
            if os.path.isdir(plugins):
                for entry in scan_dir(plugins):
                    if entry.name.startswith("."):
                        continue
                    add(sep.join((
                        rel_root, product.name, "plugins",
                        entry.name)))
            disabled = os.path.join(
                product.path, "disabled_plugins.txt")
            if os.path.lexists(disabled) and not (
                    os.path.isdir(disabled)
                    and not os.path.islink(disabled)):
                target = os.readlink(disabled) \
                    if os.path.islink(disabled) else ""
                try:
                    raw = _read_regular_file_capped(
                        disabled, _IDE_EXTENSIONS_MAX_BYTES)
                except PermissionError:
                    info = os.lstat(disabled)
                    add(sep.join((
                        "unreadable", rel_root, product.name,
                        "disabled", target,
                        str(info.st_size),
                        oct(stat.S_IMODE(info.st_mode)),
                        str(info.st_uid), str(info.st_gid))))
                    continue
                except ValueError:
                    if target:
                        add(sep.join((
                            "link", rel_root, product.name,
                            "disabled", target)))
                        continue
                    raise
                for line in raw.decode(
                        "utf-8-sig", "replace").splitlines():
                    line = line.strip()
                    if line:
                        add(sep.join((
                            rel_root, product.name,
                            "disabled", target, line)))
    return sorted(hashes)



# MCPサーバー設定の置き場。MCPサーバーはAIツール
# (Claude Code・Cursor・Windsurf・VS Code・Codex等) が
# 起動時にそのまま実行する任意コマンドで、URL型でも
# ツール呼び出しの送り先になる。IDE拡張機能は別入口で
# 見ているが、MCP設定への追加・コマンド書き換えは
# 沈黙していた。環境変数とヘッダーは値に秘密が入るため
# キー名だけを材料にし (値の差し替えは捕まえられない)、
# 置き場・サーバー名・command/args/url・有効/無効・
# 自動承認の宣言だけをハッシュで登録する
_MCP_SERVERS_MAX_BYTES = 4 * 1024 * 1024
_MCP_SERVERS_MAX_ENTRIES = 20000
# (置き場, サーバー表を持つキー)。~/.claude.json の
# projects 配下の mcpServers も別途拾う
_MCP_SERVERS_JSON_FILES = (
    ((".claude.json",), ("mcpServers",)),
    ((".cursor", "mcp.json"), ("mcpServers",)),
    ((".codeium", "windsurf", "mcp_config.json"),
     ("mcpServers",)),
    ((".config", "Claude", "claude_desktop_config.json"),
     ("mcpServers",)),
    (("Library", "Application Support", "Claude",
      "claude_desktop_config.json"), ("mcpServers",)),
    (("AppData", "Roaming", "Claude",
      "claude_desktop_config.json"), ("mcpServers",)),
    ((".config", "Code", "User", "mcp.json"), ("servers",)),
    (("Library", "Application Support", "Code", "User",
      "mcp.json"), ("servers",)),
    (("AppData", "Roaming", "Code", "User", "mcp.json"),
     ("servers",)),
    ((".gemini", "settings.json"), ("mcpServers",)),
    ((".config", "zed", "settings.json"),
     ("context_servers",)),
    ((".config", "opencode", "opencode.json"), ("mcp",)),
    ((".config", "opencode", "opencode.jsonc"), ("mcp",)),
    ((".continue", "config.json"), ("mcpServers",)),
)
_MCP_SERVERS_TOML_FILES = (
    ((".codex", "config.toml"), "mcp_servers"),
)
_MCP_SERVERS_DECL_KEYS = (
    "command", "args", "url", "type", "transport", "cwd",
    "disabled", "enabled", "autoApprove", "alwaysAllow",
    "envFile",
)


def _mcp_server_material(decl) -> str:
    """サーバー宣言から実行・接続まわりだけを取り出す。"""
    if not isinstance(decl, dict):
        return json.dumps(decl, ensure_ascii=False,
                          sort_keys=True, default=str)
    picked = {}
    for key in _MCP_SERVERS_DECL_KEYS:
        if key in decl:
            picked[key] = decl[key]
    for key in ("env", "environment", "headers"):
        value = decl.get(key)
        if isinstance(value, dict):
            picked[key + "_keys"] = sorted(value)
        elif value is not None:
            picked[key + "_keys"] = ["<non-table>"]
    return json.dumps(picked, ensure_ascii=False,
                      sort_keys=True, default=str)


def _strip_jsonc(text: str) -> str:
    """JSONC のコメントと末尾カンマを外す (文字列内は除く)。"""
    out = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and text[i:i + 2] != "*/":
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    text = "".join(out)
    out = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
            else:
                out.append(ch)
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def mcp_servers_hashes(home: str = "") -> list:
    """MCPサーバー設定 (AIツールの設定ファイル) のハッシュ。

    各ツールの設定ファイルからサーバー表を取り出し、
    置き場・サーバー名・実行/接続の宣言 (環境変数と
    ヘッダーはキー名だけ) のハッシュを登録する。名前や
    コマンドの中身は残さない。削除・サーバー表の無い
    設定では鳴らさない。読めないファイルは置き場・
    サイズ・権限・所有者の組を材料にし、FIFO・巨大
    ファイル・壊れたJSON/TOMLは例外で止める。置き場が
    無い場合は空。
    """
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _MCP_SERVERS_MAX_ENTRIES:
            raise ValueError("MCPサーバー項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("mcp-servers" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_table(rel, target, scope, table):
        if isinstance(table, dict):
            items = sorted(table.items())
        elif isinstance(table, list):
            items = [(str(entry.get("name", ""))
                      if isinstance(entry, dict) else "",
                      entry) for entry in table]
        else:
            raise ValueError("MCPサーバー表の形が違う")
        for name, decl in items:
            add(sep.join((rel, target, scope, str(name),
                          _mcp_server_material(decl))))

    def read_file(path, rel):
        """読めたら bytes、材料化済みなら None を返す。"""
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        try:
            raw = _read_regular_file_capped(
                path, _MCP_SERVERS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return None, target
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return None, target
            raise
        return raw, target

    base = home or os.path.expanduser("~")
    for parts, keys in _MCP_SERVERS_JSON_FILES:
        path = os.path.join(base, *parts)
        if not os.path.lexists(path):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            continue
        rel = "/".join(parts)
        raw, target = read_file(path, rel)
        if raw is None:
            continue
        try:
            data = json.loads(_strip_jsonc(
                raw.decode("utf-8-sig", "replace")))
        except ValueError:
            raise ValueError(
                "MCPサーバー設定が読めない") from None
        if not isinstance(data, dict):
            raise ValueError("MCPサーバー設定の形が違う")
        for key in keys:
            if key in data:
                add_table(rel, target, key, data[key])
        projects = data.get("projects")
        if isinstance(projects, dict):
            for project in sorted(projects):
                entry = projects[project]
                if isinstance(entry, dict) \
                        and "mcpServers" in entry:
                    add_table(
                        rel, target,
                        "projects" + sep + project,
                        entry["mcpServers"])
    for parts, key in _MCP_SERVERS_TOML_FILES:
        path = os.path.join(base, *parts)
        if not os.path.lexists(path):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            continue
        rel = "/".join(parts)
        raw, target = read_file(path, rel)
        if raw is None:
            continue
        try:
            import tomllib
        except ImportError:
            raise ValueError(
                "TOMLを読めるPythonでない") from None
        try:
            data = tomllib.loads(
                raw.decode("utf-8-sig", "replace"))
        except ValueError:
            raise ValueError(
                "MCPサーバー設定が読めない") from None
        if key in data:
            add_table(rel, target, key, data[key])
    return sorted(hashes)


# AIエージェントのhooks設定 (Claude Code・Gemini CLI・
# Cursor) は、ツール実行やセッション開始などの出来事で
# 任意コマンドを自動実行する。MCPサーバー設定は別入口で
# 見ているが、hooksへの追加・コマンド書き換えは沈黙して
# いた。置き場・出来事・matcher・種別・コマンドの宣言
# だけをハッシュで登録し、コマンドの中身は残さない
_AGENT_HOOKS_MAX_BYTES = 4 * 1024 * 1024
_AGENT_HOOKS_MAX_ENTRIES = 20000
_AGENT_HOOKS_JSON_FILES = (
    (".claude", "settings.json"),
    (".claude", "settings.local.json"),
    (".gemini", "settings.json"),
    (".cursor", "hooks.json"),
)
# Claude Code の設定でコマンドを実行する単独キー
_AGENT_HOOKS_COMMAND_KEYS = ("apiKeyHelper",)


def agent_hooks_hashes(home: str = "") -> list:
    """AIエージェントhooks設定のハッシュ。

    各ツールの設定ファイルから hooks 表を取り出し、
    置き場・出来事・matcher・種別・コマンドの組を
    ハッシュで登録する。名前やコマンドの中身は残さない。
    削除・hooks表の無い設定では鳴らさない。読めない
    ファイルは置き場・サイズ・権限・所有者の組を材料に
    し、FIFO・巨大ファイル・壊れたJSONは例外で止める。
    置き場が無い場合は空。
    """
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _AGENT_HOOKS_MAX_ENTRIES:
            raise ValueError("AIエージェントhooks項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("agent-hooks" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_hook(rel, target, event, matcher, decl):
        if not isinstance(decl, dict):
            raise ValueError("AIエージェントhooksの形が違う")
        picked = {}
        for key in ("type", "command", "timeout", "async"):
            if key in decl:
                picked[key] = decl[key]
        add(sep.join((rel, target, event, matcher,
                      json.dumps(picked, ensure_ascii=False,
                                 sort_keys=True,
                                 default=str))))

    def add_table(rel, target, table):
        if not isinstance(table, dict):
            raise ValueError("AIエージェントhooks表の形が違う")
        for event in sorted(table):
            entries = table[event]
            if not isinstance(entries, list):
                raise ValueError(
                    "AIエージェントhooks表の形が違う")
            for entry in entries:
                if not isinstance(entry, dict):
                    raise ValueError(
                        "AIエージェントhooksの形が違う")
                matcher = str(entry.get("matcher", ""))
                inner = entry.get("hooks")
                if isinstance(inner, list):
                    for decl in inner:
                        add_hook(rel, target, str(event),
                                 matcher, decl)
                elif "command" in entry:
                    add_hook(rel, target, str(event),
                             matcher, entry)
                else:
                    raise ValueError(
                        "AIエージェントhooksの形が違う")

    base = home or os.path.expanduser("~")
    for parts in _AGENT_HOOKS_JSON_FILES:
        path = os.path.join(base, *parts)
        if not os.path.lexists(path):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            continue
        rel = "/".join(parts)
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        try:
            raw = _read_regular_file_capped(
                path, _AGENT_HOOKS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            continue
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                continue
            raise
        try:
            data = json.loads(_strip_jsonc(
                raw.decode("utf-8-sig", "replace")))
        except ValueError:
            raise ValueError(
                "AIエージェントhooks設定が読めない") from None
        if not isinstance(data, dict):
            raise ValueError(
                "AIエージェントhooks設定の形が違う")
        if "hooks" in data:
            add_table(rel, target, data["hooks"])
        for key in _AGENT_HOOKS_COMMAND_KEYS:
            if key in data:
                add(sep.join((rel, target, key,
                              json.dumps(
                                  data[key],
                                  ensure_ascii=False,
                                  sort_keys=True,
                                  default=str))))
        status_line = data.get("statusLine")
        if isinstance(status_line, dict) \
                and "command" in status_line:
            add_hook(rel, target, "statusLine", "",
                     status_line)
    return sorted(hashes)


# AIエージェントの権限設定 (Claude Code・Codex・Gemini CLI・
# Cursor・OpenCode) は、承認なしに実行できる操作の範囲を
# 決める。hooks・MCPサーバーは別入口で見ているが、許可
# リストへの追加・拒否リストの削除・承認モードの緩和・
# サンドボックス無効化は沈黙していた。キーごとの宣言全体を
# ハッシュで登録するので、追加だけでなく削除・緩和でも
# 新しい組になり、値の中身は残さない
_AGENT_PERMISSIONS_MAX_BYTES = 4 * 1024 * 1024
_AGENT_PERMISSIONS_MAX_ENTRIES = 20000
# JSON設定で見るキー経路 (途中が表でない場合は形違い)
_AGENT_PERMISSIONS_JSON_FILES = (
    ((".claude", "settings.json"),
     (("permissions",), ("sandbox",),
      ("enableAllProjectMcpServers",),
      ("enabledMcpjsonServers",),
      ("disabledMcpjsonServers",))),
    ((".claude", "settings.local.json"),
     (("permissions",), ("sandbox",),
      ("enableAllProjectMcpServers",),
      ("enabledMcpjsonServers",),
      ("disabledMcpjsonServers",))),
    ((".gemini", "settings.json"),
     (("tools", "allowed"), ("tools", "exclude"),
      ("general", "defaultApprovalMode"),
      ("security", "folderTrust"))),
    ((".cursor", "cli-config.json"),
     (("permissions",),)),
    ((".config", "opencode", "opencode.json"),
     (("permission",),)),
)
_AGENT_PERMISSIONS_TOML_FILES = (
    ((".codex", "config.toml"),
     (("approval_policy",), ("sandbox_mode",),
      ("sandbox_workspace_write",), ("profiles",))),
)


def agent_permissions_hashes(home: str = "") -> list:
    """AIエージェント権限設定のハッシュ。

    各ツールの設定ファイルから権限に関わるキーだけを
    取り出し、表なら子キーごとに、置き場・キー経路・
    宣言全体の組をハッシュで登録する。許可の追加だけで
    なく拒否の削除・モードの緩和でも新しい組になる。
    値の中身は残さない。権限キーの無い設定・ファイル
    自体の削除では鳴らさない。読めないファイルは置き場・
    サイズ・権限・所有者の組を材料にし、FIFO・巨大
    ファイル・壊れたJSON/TOMLは例外で止める。
    """
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _AGENT_PERMISSIONS_MAX_ENTRIES:
            raise ValueError("AIエージェント権限項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("agent-permissions" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def canonical(value):
        # 文字列リストは並び替えだけでは鳴らさない
        if isinstance(value, list) and all(
                isinstance(v, str) for v in value):
            value = sorted(value)
        return json.dumps(value, ensure_ascii=False,
                          sort_keys=True, default=str)

    def add_value(rel, target, path_keys, value):
        if isinstance(value, dict):
            for key in sorted(value):
                add_value(rel, target,
                          path_keys + (str(key),), value[key])
            if not value:
                add(sep.join((rel, target,
                              "/".join(path_keys), "{}")))
            return
        add(sep.join((rel, target, "/".join(path_keys),
                      canonical(value))))

    def read_file(path, rel):
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        try:
            raw = _read_regular_file_capped(
                path, _AGENT_PERMISSIONS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return None, target
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return None, target
            raise
        return raw, target

    def collect(rel, target, data, key_paths):
        for path_keys in key_paths:
            node = data
            for key in path_keys:
                if not isinstance(node, dict):
                    raise ValueError(
                        "AIエージェント権限設定の形が違う")
                if key not in node:
                    node = None
                    break
                node = node[key]
            if node is not None:
                add_value(rel, target, path_keys, node)

    base = home or os.path.expanduser("~")
    for parts, key_paths in _AGENT_PERMISSIONS_JSON_FILES:
        path = os.path.join(base, *parts)
        if not os.path.lexists(path):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            continue
        rel = "/".join(parts)
        raw, target = read_file(path, rel)
        if raw is None:
            continue
        try:
            data = json.loads(_strip_jsonc(
                raw.decode("utf-8-sig", "replace")))
        except ValueError:
            raise ValueError(
                "AIエージェント権限設定が読めない") from None
        if not isinstance(data, dict):
            raise ValueError(
                "AIエージェント権限設定の形が違う")
        collect(rel, target, data, key_paths)
    for parts, key_paths in _AGENT_PERMISSIONS_TOML_FILES:
        path = os.path.join(base, *parts)
        if not os.path.lexists(path):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            continue
        rel = "/".join(parts)
        raw, target = read_file(path, rel)
        if raw is None:
            continue
        try:
            import tomllib
        except ImportError:
            raise ValueError(
                "TOMLを読めるPythonでない") from None
        try:
            data = tomllib.loads(
                raw.decode("utf-8-sig", "replace"))
        except ValueError:
            raise ValueError(
                "AIエージェント権限設定が読めない") from None
        # profiles は権限キーだけに絞る (モデル名等の
        # 変更では鳴らさない)
        profiles = data.get("profiles")
        if isinstance(profiles, dict):
            data = dict(data)
            data["profiles"] = {
                name: {k: v for k, v in decl.items()
                       if k in ("approval_policy",
                                "sandbox_mode",
                                "sandbox_workspace_write")}
                if isinstance(decl, dict) else decl
                for name, decl in profiles.items()}
        collect(rel, target, data, key_paths)
    return sorted(hashes)


# AIエージェントの常時読み込み指示・スキル・コマンド・
# サブエージェント定義 (Claude Code・Codex・Gemini CLI・
# Cursor・OpenCode) は、ツールを開くたびに指示として
# 読み込まれ、スキル同梱スクリプトは実行もされる。
# hooks・MCP・権限は別入口で見ているが、指示ファイルの
# 書き換え・スキル追加は沈黙していた。置き場と中身の
# ハッシュだけを登録し、本文・名前の中身は残さない
_AGENT_INSTRUCTIONS_MAX_BYTES = 4 * 1024 * 1024
_AGENT_INSTRUCTIONS_MAX_ENTRIES = 20000
_AGENT_INSTRUCTIONS_FILES = (
    (".claude", "CLAUDE.md"),
    (".codex", "AGENTS.md"),
    (".gemini", "GEMINI.md"),
    (".config", "opencode", "AGENTS.md"),
)
_AGENT_INSTRUCTIONS_DIRS = (
    (".claude", "rules"),
    (".claude", "skills"),
    (".claude", "commands"),
    (".claude", "agents"),
    (".claude", "output-styles"),
    (".codex", "skills"),
    (".codex", "prompts"),
    (".gemini", "commands"),
    (".gemini", "skills"),
    (".cursor", "rules"),
    (".config", "opencode", "command"),
    (".config", "opencode", "agent"),
    (".config", "opencode", "skills"),
)


def agent_instructions_hashes(home: str = "") -> list:
    """AIエージェント指示・スキルファイルのハッシュ。

    常時読み込みの指示ファイルと、スキル・コマンド・
    サブエージェント定義の置き場にある全ファイルに
    ついて、置き場・リンク先・中身の組をハッシュで
    登録する。本文は残さない。ファイル自体の削除では
    鳴らさない。読めないファイルは置き場・サイズ・
    権限・所有者の組を材料にし、FIFO・巨大ファイルは
    例外で止める。リンクされたディレクトリは辿らず、
    リンク自体を組にする。
    """
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _AGENT_INSTRUCTIONS_MAX_ENTRIES:
            raise ValueError(
                "AIエージェント指示項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("agent-instructions" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(path, rel):
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        try:
            raw = _read_regular_file_capped(
                path, _AGENT_INSTRUCTIONS_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        add(sep.join((rel, target,
                      hashlib.sha256(raw).hexdigest())))

    base = home or os.path.expanduser("~")
    for parts in _AGENT_INSTRUCTIONS_FILES:
        path = os.path.join(base, *parts)
        if not os.path.lexists(path):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            continue
        add_file(path, "/".join(parts))
    for parts in _AGENT_INSTRUCTIONS_DIRS:
        root = os.path.join(base, *parts)
        if not os.path.lexists(root):
            continue
        if os.path.islink(root) or not os.path.isdir(root):
            add_file(root, "/".join(parts))
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            kept = []
            for name in dirnames:
                full = os.path.join(dirpath, name)
                if os.path.islink(full):
                    rel = os.path.relpath(
                        full, base).replace(os.sep, "/")
                    add_file(full, rel)
                else:
                    kept.append(name)
            dirnames[:] = kept
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(
                    full, base).replace(os.sep, "/")
                add_file(full, rel)
    return sorted(hashes)

# 開発ツールの全体自動実行設定 (direnv・mise・VS Code/
# Cursor のユーザータスク・git テンプレート hooks) は、
# プロジェクトを開く・ディレクトリへ入る・リポジトリを
# 作るだけで任意コマンドが動く。プロジェクト側の
# .envrc や tasks.json は置き場が散らばるため見ないが、
# 全体設定は置き場が決まっており、direnv の whitelist や
# mise の hooks・ユーザータスクの runOn は全プロジェクトへ
# 効く。IDE拡張機能・git設定の宣言は別入口で見ているが、
# これらの中身の追加・書き換えは沈黙していた。置き場と
# 中身のハッシュだけを登録し、本文は残さない
_DEV_AUTOEXEC_MAX_BYTES = 4 * 1024 * 1024
_DEV_AUTOEXEC_MAX_ENTRIES = 20000
_DEV_AUTOEXEC_FILES = (
    (".envrc",),
    (".mise.toml",),
    (".config", "direnv", "direnv.toml"),
    (".config", "mise", "config.toml"),
    (".config", "mise", "config.local.toml"),
    (".config", "Code", "User", "tasks.json"),
    (".config", "Cursor", "User", "tasks.json"),
    ("Library", "Application Support", "Code", "User",
     "tasks.json"),
    ("Library", "Application Support", "Cursor", "User",
     "tasks.json"),
)
_DEV_AUTOEXEC_DIRS = (
    (".config", "direnv", "lib"),
    (".config", "mise", "tasks"),
    (".config", "git", "template", "hooks"),
    (".git_template", "hooks"),
)


def dev_autoexec_hashes(home: str = "") -> list:
    """開発ツール全体自動実行設定のハッシュ。

    direnv・mise・ユーザータスク・git テンプレート hooks
    の置き場にある全ファイルについて、置き場・リンク先・
    中身の組をハッシュで登録する。本文は残さない。
    ファイル自体の削除では鳴らさない。読めないファイルは
    置き場・サイズ・権限・所有者の組を材料にし、FIFO・
    巨大ファイルは例外で止める。リンクされた
    ディレクトリは辿らず、リンク自体を組にする。
    """
    sep = chr(0)
    hashes = set()

    def add(material):
        if len(hashes) >= _DEV_AUTOEXEC_MAX_ENTRIES:
            raise ValueError(
                "開発ツール自動実行項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("dev-autoexec" + sep + material).encode(
                "utf-8", "surrogateescape")).hexdigest())

    def add_file(path, rel):
        target = os.readlink(path) \
            if os.path.islink(path) else ""
        try:
            raw = _read_regular_file_capped(
                path, _DEV_AUTOEXEC_MAX_BYTES)
        except PermissionError:
            info = os.lstat(path)
            add(sep.join((
                "unreadable", rel, target,
                str(info.st_size),
                oct(stat.S_IMODE(info.st_mode)),
                str(info.st_uid), str(info.st_gid))))
            return
        except ValueError:
            if target:
                add(sep.join(("link", rel, target)))
                return
            raise
        add(sep.join((rel, target,
                      hashlib.sha256(raw).hexdigest())))

    base = home or os.path.expanduser("~")
    for parts in _DEV_AUTOEXEC_FILES:
        path = os.path.join(base, *parts)
        if not os.path.lexists(path):
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            continue
        add_file(path, "/".join(parts))
    for parts in _DEV_AUTOEXEC_DIRS:
        root_dir = os.path.join(base, *parts)
        if not os.path.lexists(root_dir):
            continue
        if os.path.islink(root_dir) \
                or not os.path.isdir(root_dir):
            add_file(root_dir, "/".join(parts))
            continue
        for dirpath, dirnames, filenames in os.walk(root_dir):
            dirnames.sort()
            kept = []
            for name in dirnames:
                full = os.path.join(dirpath, name)
                if os.path.islink(full):
                    rel = os.path.relpath(
                        full, base).replace(os.sep, "/")
                    add_file(full, rel)
                else:
                    kept.append(name)
            dirnames[:] = kept
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(
                    full, base).replace(os.sep, "/")
                add_file(full, rel)
    return sorted(hashes)

_KUBECONFIG_TRUST_MAX_BYTES = 4 * 1024 * 1024
_KUBECONFIG_TRUST_MAX_ENTRIES = 1000
_KUBECONFIG_TRUST_KEYS = (
    "server", "proxy-url", "certificate-authority",
    "certificate-authority-data", "tls-server-name",
    "insecure-skip-tls-verify")


def kubeconfig_trust_hashes(home: str = "") -> list:
    """kubeconfig の接続先・信頼設定ごとのハッシュ。

    ~/.kube/config の clusters 配下の server・proxy-url・
    certificate-authority(-data)・tls-server-name と
    insecure-skip-tls-verify: true は、kubectl が資格情報を
    送る相手と TLS 検証の有無を決める。exec プラグインは
    credential-exec 入口で見るが、接続先だけを書き換えたり
    TLS 検証を切ったりされても巡回が沈黙していた。キーと
    値の組は中身を残さずハッシュだけを baseline へ登録し、
    巡回で未登録の組を数える。current-context の切り替えは
    日常操作のため見ない。コメント行と
    insecure-skip-tls-verify: false では鳴らさない。置き場が
    無い場合は空。FIFO・デバイス・巨大ファイルは例外で
    止める (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    path = os.path.join(base, ".kube", "config")
    if not os.path.lexists(path):
        return []
    text = _read_regular_file_capped(
        path, _KUBECONFIG_TRUST_MAX_BYTES).decode(
            "utf-8", "surrogateescape")
    hashes = set()
    pattern = re.compile(
        r"(?<![\w-])(" + "|".join(
            re.escape(k) for k in _KUBECONFIG_TRUST_KEYS)
        + r")\s*:\s*([^\s,}\]]+)")
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for key, value in pattern.findall(line):
            value = value.strip("\"'")
            if not value:
                continue
            if key == "insecure-skip-tls-verify" \
                    and value.lower() != "true":
                continue
            if len(hashes) >= _KUBECONFIG_TRUST_MAX_ENTRIES:
                raise ValueError(
                    "kubeconfig 接続先項目が多すぎる")
            hashes.add(hashlib.sha256(
                ("kubeconfig-trust" + chr(0) + key + chr(0)
                 + value).encode(
                     "utf-8", "surrogateescape")).hexdigest())
    return sorted(hashes)


_HELM_REPOS_MAX_BYTES = 4 * 1024 * 1024
_HELM_REPOS_MAX_ENTRIES = 1000
_HELM_REPOS_KEYS = (
    "url", "caFile", "certFile", "keyFile",
    "insecure_skip_tls_verify", "pass_credentials_all")
_HELM_REPOS_BOOL_KEYS = (
    "insecure_skip_tls_verify", "pass_credentials_all")


def helm_repos_hashes(home: str = "") -> list:
    """Helm チャートリポジトリの接続先・信頼設定のハッシュ。

    repositories.yaml (~/.config/helm、macOS は
    ~/Library/Preferences/helm、Windows は
    AppData/Roaming/helm) の url・caFile・certFile・
    keyFile と insecure_skip_tls_verify: true・
    pass_credentials_all: true は、helm がチャートを
    取得する相手・TLS 検証の有無・資格情報を全リダイレクト
    先へ渡すかを決める。url だけを書き換えたり TLS 検証を
    切ったりされても巡回が沈黙していた。キーと値の組は
    中身を残さずハッシュだけを baseline へ登録し、巡回で
    未登録の組を数える。username・password は秘密のため
    ハッシュも含め一切読まない。コメント行と false の
    真偽値では鳴らさない。置き場が無い場合は空。FIFO・
    デバイス・巨大ファイルは例外で止める (沈黙で
    見逃さない)。
    """
    base = home or os.path.expanduser("~")
    candidates = (
        os.path.join(base, ".config", "helm",
                     "repositories.yaml"),
        os.path.join(base, "Library", "Preferences", "helm",
                     "repositories.yaml"),
        os.path.join(base, "AppData", "Roaming", "helm",
                     "repositories.yaml"))
    hashes = set()
    pattern = re.compile(
        r"(?<![\w-])(" + "|".join(
            re.escape(k) for k in _HELM_REPOS_KEYS)
        + r")\s*:\s*([^\s,}\]]+)")
    for path in candidates:
        if not os.path.lexists(path):
            continue
        text = _read_regular_file_capped(
            path, _HELM_REPOS_MAX_BYTES).decode(
                "utf-8", "surrogateescape")
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for key, value in pattern.findall(line):
                value = value.strip("\"'")
                if not value:
                    continue
                if key in _HELM_REPOS_BOOL_KEYS \
                        and value.lower() != "true":
                    continue
                if len(hashes) >= _HELM_REPOS_MAX_ENTRIES:
                    raise ValueError(
                        "Helm リポジトリ項目が多すぎる")
                hashes.add(hashlib.sha256(
                    ("helm-repos" + chr(0) + key + chr(0)
                     + value).encode(
                         "utf-8", "surrogateescape")
                    ).hexdigest())
    return sorted(hashes)


_TERRAFORM_CONFIG_MAX_BYTES = 4 * 1024 * 1024
_TERRAFORM_CONFIG_MAX_ENTRIES = 1000
_TERRAFORM_CONFIG_VALUE_KEYS = (
    "url", "path", "plugin_cache_dir")
_TERRAFORM_CONFIG_LABEL_KEYS = (
    "credentials_helper", "credentials")


def terraform_config_hashes(home: str = "") -> list:
    """Terraform CLI 設定の取得先・信頼設定のハッシュ。

    ~/.terraformrc (Windows は AppData/Roaming/terraform.rc)
    の provider_installation 配下の network_mirror の url・
    filesystem_mirror の path・include/exclude の対象、
    dev_overrides の差し替え先、plugin_cache_dir と、
    credentials の宛先ホスト・credentials_helper の名前は、
    terraform が provider を取得する相手・ローカル差し替え・
    資格情報を渡す相手と実行するヘルパーを決める。ミラー
    だけを書き換えたり dev_overrides やヘルパーを足したり
    されても巡回が沈黙していた。キーと値の組は中身を残さず
    ハッシュだけを baseline へ登録し、巡回で未登録の組を
    数える。credentials の token は秘密のためハッシュも
    含め一切読まない。コメント行では鳴らさない。置き場が
    無い場合は空。FIFO・デバイス・巨大ファイルは例外で
    止める (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    candidates = (
        os.path.join(base, ".terraformrc"),
        os.path.join(base, "AppData", "Roaming",
                     "terraform.rc"))
    hashes = set()

    def add(key, value):
        if not value:
            return
        if len(hashes) >= _TERRAFORM_CONFIG_MAX_ENTRIES:
            raise ValueError(
                "Terraform CLI 設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("terraform-config" + chr(0) + key + chr(0)
             + value).encode(
                 "utf-8", "surrogateescape")).hexdigest())

    value_pattern = re.compile(
        r"(?<![\w-])(" + "|".join(
            re.escape(k)
            for k in _TERRAFORM_CONFIG_VALUE_KEYS)
        + r")\s*=\s*\"([^\"]*)\"")
    label_pattern = re.compile(
        r"(?<![\w-])(" + "|".join(
            re.escape(k)
            for k in _TERRAFORM_CONFIG_LABEL_KEYS)
        + r")\s+\"([^\"]*)\"")
    pair_pattern = re.compile(
        r'^\s*"([^"]+)"\s*=\s*"([^"]*)"')
    scope_pattern = re.compile(
        r"(?<![\w-])(include|exclude)\s*=\s*\[(.*)\]")
    for path in candidates:
        if not os.path.lexists(path):
            continue
        text = _read_regular_file_capped(
            path, _TERRAFORM_CONFIG_MAX_BYTES).decode(
                "utf-8", "surrogateescape")
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") \
                    or stripped.startswith("//"):
                continue
            for key, value in value_pattern.findall(line):
                add(key, value)
            for key, value in label_pattern.findall(line):
                add(key, value)
            pair = pair_pattern.match(line)
            if pair:
                add("dev_override",
                    pair.group(1) + chr(0) + pair.group(2))
            scope = scope_pattern.search(line)
            if scope:
                for item in re.findall(
                        r'"([^"]*)"', scope.group(2)):
                    add(scope.group(1), item)
    return sorted(hashes)


_ANSIBLE_CONFIG_MAX_BYTES = 4 * 1024 * 1024
_ANSIBLE_CONFIG_MAX_ENTRIES = 1000
_ANSIBLE_CONFIG_KEYS = (
    "roles_path", "collections_paths", "collections_path",
    "vault_password_file", "callback_plugins",
    "action_plugins", "lookup_plugins", "filter_plugins",
    "test_plugins", "connection_plugins",
    "inventory_plugins", "module_utils", "library",
    "inventory", "private_key_file", "galaxy_servers",
    "url")


def ansible_config_hashes(home: str = "") -> list:
    """Ansible 設定の実行・信頼設定のハッシュ。

    ~/.ansible.cfg の roles_path・collections_paths・
    各種プラグイン置き場・library・module_utils は
    ansible が読み込んで実行するコードの置き場を決め、
    vault_password_file は実行されうるスクリプトを、
    inventory・private_key_file・Galaxy サーバーの
    url は接続先と鍵を決める。host_key_checking を
    切る行は接続先確認を外す。これらを足したり
    書き換えたりされても巡回が沈黙していた。キーと
    値の組は中身を残さずハッシュだけを baseline へ
    登録し、巡回で未登録の組を数える。token 等の
    秘密はハッシュも含め一切読まない。コメント行
    では鳴らさない。置き場が無い場合は空。FIFO・
    デバイス・巨大ファイルは例外で止める (沈黙で
    見逃さない)。
    """
    base = home or os.path.expanduser("~")
    path = os.path.join(base, ".ansible.cfg")
    hashes = set()
    if not os.path.lexists(path):
        return []
    text = _read_regular_file_capped(
        path, _ANSIBLE_CONFIG_MAX_BYTES).decode(
            "utf-8", "surrogateescape")
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") \
                or stripped.startswith(";"):
            continue
        if stripped.startswith("[") \
                and stripped.endswith("]"):
            section = stripped[1:-1].strip().lower()
            continue
        if "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        key = key.strip().lower()
        value = value.strip().strip("\"'")
        if not value:
            continue
        if key == "host_key_checking":
            if value.lower() not in ("false", "no", "0"):
                continue
        elif key not in _ANSIBLE_CONFIG_KEYS:
            continue
        if key == "url" and not section.startswith(
                "galaxy_server"):
            continue
        if len(hashes) >= _ANSIBLE_CONFIG_MAX_ENTRIES:
            raise ValueError("Ansible 設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("ansible-config" + chr(0) + section + chr(0)
             + key + chr(0) + value).encode(
                 "utf-8", "surrogateescape")).hexdigest())
    return sorted(hashes)


_VAGRANT_CONFIG_MAX_BYTES = 4 * 1024 * 1024
_VAGRANT_CONFIG_MAX_ENTRIES = 1000


def vagrant_config_hashes(home: str = "") -> list:
    """Vagrant 設定の実行・信頼設定のハッシュ。

    ~/.vagrant.d/Vagrantfile は全ての vagrant 実行で
    読み込まれる Ruby コードで、plugins.json の
    installed は読み込まれるプラグイン (gem) と
    その取得先 (sources)・require を決める。これらを
    足したり書き換えたりされても巡回が沈黙していた。
    行・項目の組は中身を残さずハッシュだけを
    baseline へ登録し、巡回で未登録の組を数える。
    コメント行では鳴らさない。置き場が無い場合は空。
    FIFO・デバイス・巨大ファイル・壊れた JSON は
    例外で止める (沈黙で見逃さない)。
    """
    base = home or os.path.expanduser("~")
    root = os.path.join(base, ".vagrant.d")
    hashes = set()

    def add(kind, value):
        if len(hashes) >= _VAGRANT_CONFIG_MAX_ENTRIES:
            raise ValueError("Vagrant 設定項目が多すぎる")
        hashes.add(hashlib.sha256(
            ("vagrant-config" + chr(0) + kind + chr(0)
             + value).encode(
                 "utf-8", "surrogateescape")).hexdigest())

    vagrantfile = os.path.join(root, "Vagrantfile")
    if os.path.lexists(vagrantfile):
        text = _read_regular_file_capped(
            vagrantfile,
            _VAGRANT_CONFIG_MAX_BYTES).decode(
                "utf-8", "surrogateescape")
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            add("vagrantfile-line", stripped)
    plugins = os.path.join(root, "plugins.json")
    if os.path.lexists(plugins):
        raw = _read_regular_file_capped(
            plugins, _VAGRANT_CONFIG_MAX_BYTES)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("plugins.json の形が違う")
        installed = data.get("installed", {})
        if not isinstance(installed, dict):
            raise ValueError("plugins.json の形が違う")
        for name in sorted(installed):
            entry = installed[name]
            if not isinstance(entry, dict):
                raise ValueError("plugins.json の形が違う")
            parts = [name]
            for key in ("gem_version", "require"):
                value = entry.get(key)
                if value is not None:
                    if not isinstance(value, str):
                        raise ValueError(
                            "plugins.json の形が違う")
                    parts.append(key + "=" + value)
            sources = entry.get("sources", [])
            if not isinstance(sources, list) or not all(
                    isinstance(v, str) for v in sources):
                raise ValueError("plugins.json の形が違う")
            parts.extend("source=" + v for v in sources)
            add("plugin", chr(0).join(parts))
    return sorted(hashes)

_PACKER_PLUGINS_MAX_ENTRIES = 1000
_PACKER_PLUGINS_MAX_SCAN = 5000
_PACKER_PLUGINS_ROOTS = (
    (".config", "packer", "plugins"),
    (".packer.d", "plugins"),
    ("AppData", "Roaming", "packer.d", "plugins"),
)


def packer_plugins_hashes(home: str = "") -> list:
    """Packer プラグイン実行ファイルのハッシュ。

    ~/.config/packer/plugins (旧 ~/.packer.d/plugins、
    Windows は AppData/Roaming/packer.d/plugins) 配下の
    packer-plugin-* は、次に packer を実行したときに
    そのまま起動される実行ファイルで、配下に足したり
    既存を差し替えたりされても巡回が沈黙していた。
    置き場からの相対パス・リンク先・中身のハッシュだけを
    baseline へ登録し、巡回で未登録の組を数える。
    名前・中身は残さない。削除では鳴らさない。
    FIFO・デバイス・壊れたリンク・読めない置き場は
    例外で止める (沈黙で見逃さない)。置き場が無い
    場合は空。
    """
    base = home or os.path.expanduser("~")
    hashes = set()
    scanned = [0]

    def add(rel, target, digest):
        if len(hashes) >= _PACKER_PLUGINS_MAX_ENTRIES:
            raise ValueError("Packer プラグインが多すぎる")
        hashes.add(hashlib.sha256(
            ("packer-plugins" + chr(0) + rel + chr(0)
             + target + chr(0) + digest).encode(
                 "utf-8", "surrogateescape")).hexdigest())

    def hash_file(path):
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
            | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("通常ファイルでない")
            digest = hashlib.sha256()
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                digest.update(chunk)
            return digest.hexdigest()
        finally:
            os.close(fd)

    def walk(root, rel_root, dir_path, rel_dir):
        scanned[0] += 1
        if scanned[0] > _PACKER_PLUGINS_MAX_SCAN:
            raise ValueError("Packer プラグインの置き場が多すぎる")
        with os.scandir(dir_path) as entries:
            ordered = sorted(entries, key=lambda e: e.name)
        for entry in ordered:
            rel = rel_dir + "/" + entry.name
            if entry.is_dir(follow_symlinks=False):
                walk(root, rel_root, entry.path, rel)
                continue
            target = os.readlink(entry.path) \
                if entry.is_symlink() else ""
            add(rel_root + "/" + rel, target,
                hash_file(entry.path))

    for parts in _PACKER_PLUGINS_ROOTS:
        root = os.path.join(base, *parts)
        if not os.path.lexists(root):
            continue
        if not os.path.isdir(root):
            raise ValueError("Packer プラグイン置き場の形が違う")
        walk(root, "/".join(parts), root, "")
    return sorted(hashes)


def build_baseline(events, authorized_fingerprints=(),
                   authorized_key_entries=None,
                   user_units=None, crontab=None, shell_rc=None,
                   autostart=None, git_config=None,
                   environment_d=None, ssh_config=None,
                   dbus_services=None,
                   desktop_entries=None,
                   python_startup=None,
                   native_messaging=None,
                   fish_startup=None,
                   gradle_init=None,
                   editor_startup=None,
                   terminal_startup=None,
                   credential_exec=None,
                   session_startup=None,
                   systemd_generators=None,
                   package_config=None,
                   alt_shell_startup=None,
                   windows_autostart=None,
                   windows_tasks=None,
                   windows_services=None,
                   windows_registry_persistence=None,
                   windows_wmi_persistence=None,
                   ld_preload=None,
                   system_cron=None,
                   system_units=None,
                   pam_config=None,
                   sudoers_config=None,
                   privileged_accounts=None,
                   udev_rules=None,
                   kernel_module_config=None,
                   apt_config=None,
                   system_shell_startup=None,
                   ca_trust=None,
                   name_resolution=None,
                   system_package_repos=None,
                   system_generators=None,
                   polkit_rules=None,
                   network_hooks=None,
                   logrotate_config=None,
                   sysctl_config=None,
                   sysv_init=None,
                   tmpfiles_sysusers=None,
                   boot_hooks=None,
                   boot_loader=None,
                   motd_scripts=None,
                   binfmt_config=None,
                   scheduled_jobs=None,
                   launchd_jobs=None,
                   audit_config=None,
                   syslog_config=None,
                   firewall_config=None,
                   vpn_config=None,
                   fail2ban_config=None,
                   cloud_init_config=None,
                   container_runtime_config=None,
                   mail_config=None,
                   web_server_config=None,
                   database_config=None,
                   directory_service_config=None,
                   display_manager_config=None,
                   file_sharing_config=None,
                   proxy_config=None,
                   dns_server_config=None,
                   dhcp_server_config=None,
                   time_sync_config=None,
                   backup_config=None,
                   monitoring_config=None,
                   message_broker_config=None,
                   ci_runner_config=None,
                   mac_policy_config=None,
                   package_signing_keys=None,
                   account_defaults=None,
                   mount_config=None,
                   openssl_config=None,
                   gnupg_config=None,
                   ssh_host_trust=None,
                   http_client_config=None,
                   browser_extensions=None,
                   ide_extensions=None,
                   mcp_servers=None,
                   agent_hooks=None,
                   agent_permissions=None,
                   agent_instructions=None,
                   dev_autoexec=None,
                   kubeconfig_trust=None,
                   helm_repos=None,
                   terraform_config=None,
                   ansible_config=None,
                   vagrant_config=None,
                   packer_plugins=None) -> tuple:
    """成功ログインと公開鍵指紋から baseline と件数サマリを作る。

    入れるのは成功があり、無効ユーザー試行が無く、失敗が
    FAILURE_BURST 未満の接続元と、その成功鍵指紋、および
    authorized_keys の指紋。除外した成功接続元は件数だけ返す。
    """
    for fingerprint in authorized_fingerprints:
        if not isinstance(fingerprint, str) or not _FINGERPRINT.fullmatch(
                fingerprint):
            raise ValueError("鍵指紋の形が違う")
    if authorized_key_entries is not None:
        for entry in authorized_key_entries:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError("鍵+オプション組の形が違う")
    if crontab is not None:
        for line in crontab:
            if not isinstance(line, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", line):
                raise ValueError("crontab の組の形が違う")
    if user_units is not None:
        for unit in user_units:
            if not isinstance(unit, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", unit):
                raise ValueError("user ユニットの組の形が違う")
    if shell_rc is not None:
        for line in shell_rc:
            if not isinstance(line, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", line):
                raise ValueError("シェル起動ファイルの組の形が違う")
    if autostart is not None:
        for entry in autostart:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError("autostart の組の形が違う")
    if git_config is not None:
        for entry in git_config:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError("git 設定の組の形が違う")
    if environment_d is not None:
        for entry in environment_d:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError("environment.d の組の形が違う")
    if ssh_config is not None:
        for entry in ssh_config:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError("SSH 設定の組の形が違う")
    if dbus_services is not None:
        for entry in dbus_services:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError("D-Bus サービスの組の形が違う")
    if desktop_entries is not None:
        for entry in desktop_entries:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError("デスクトップ項目の組の形が違う")
    if python_startup is not None:
        for entry in python_startup:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError("Python 起動時実行の組の形が違う")
    if native_messaging is not None:
        for entry in native_messaging:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "Native Messaging ホストの組の形が違う")
    if fish_startup is not None:
        for entry in fish_startup:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError("fish 起動ファイルの組の形が違う")
    if gradle_init is not None:
        for entry in gradle_init:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "Gradle 初期化スクリプトの組の形が違う")
    if editor_startup is not None:
        for entry in editor_startup:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "エディタ起動ファイルの組の形が違う")
    if terminal_startup is not None:
        for entry in terminal_startup:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "tmux/screen 起動ファイルの組の形が違う")
    if credential_exec is not None:
        for entry in credential_exec:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "資格情報の実行系設定の組の形が違う")
    if session_startup is not None:
        for entry in session_startup:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "ログイン時起動スクリプトの組の形が違う")
    if systemd_generators is not None:
        for entry in systemd_generators:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "systemd generator の組の形が違う")
    if package_config is not None:
        for entry in package_config:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "パッケージ取得先設定の組の形が違う")
    if alt_shell_startup is not None:
        for entry in alt_shell_startup:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "代替シェル起動ファイルの組の形が違う")
    if windows_autostart is not None:
        for entry in windows_autostart:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "Windows 自動起動項目の組の形が違う")
    if windows_tasks is not None:
        for entry in windows_tasks:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "Windows タスク定義の組の形が違う")
    if windows_services is not None:
        for entry in windows_services:
            if not isinstance(entry, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", entry):
                raise ValueError(
                    "Windows サービス登録の組の形が違う")
    for values, label in (
            (windows_registry_persistence,
             "Windows レジストリ永続化項目"),
            (windows_wmi_persistence,
             "Windows WMI イベント購読"),
            (ld_preload, "ld.so.preload・検索パス"),
            (system_cron, "システム cron 項目"),
            (system_units, "システム systemd ユニット"),
            (pam_config, "PAM 設定項目"),
            (sudoers_config, "sudoers 設定項目"),
            (privileged_accounts, "特権アカウント項目"),
            (udev_rules, "udev ルール項目"),
            (kernel_module_config,
             "カーネルモジュール設定項目"),
            (apt_config, "apt 設定項目"),
            (system_shell_startup,
             "システム共通シェル起動項目"),
            (ca_trust, "CA信頼アンカー項目"),
            (name_resolution, "名前解決設定項目"),
            (system_package_repos,
             "システムパッケージ取得先項目"),
            (system_generators,
             "システム systemd generator 項目"),
            (polkit_rules, "polkit ルール項目"),
            (network_hooks, "ネットワークフック項目"),
            (logrotate_config, "logrotate 設定項目"),
            (sysctl_config, "sysctl 設定項目"),
            (sysv_init, "SysV init 項目"),
            (tmpfiles_sysusers,
             "tmpfiles/sysusers 設定項目"),
            (boot_hooks, "起動イメージ生成フック項目"),
            (boot_loader, "ブートローダー設定項目"),
            (motd_scripts, "MOTD スクリプト項目"),
            (binfmt_config, "binfmt 設定項目"),
            (scheduled_jobs, "at/incron 項目"),
            (launchd_jobs, "launchd 項目"),
            (audit_config, "監査設定項目"),
            (syslog_config, "ログデーモン設定項目"),
            (firewall_config, "ファイアウォール設定項目"),
            (vpn_config, "VPN 設定項目"),
            (fail2ban_config,
             "fail2ban 設定項目"),
            (cloud_init_config,
             "cloud-init 設定項目"),
            (container_runtime_config,
             "コンテナ実行基盤設定項目"),
            (mail_config, "メール転送設定項目"),
            (web_server_config,
             "Webサーバー設定項目"),
            (database_config,
             "DBサーバー設定項目"),
            (directory_service_config,
             "ディレクトリ認証設定項目"),
            (display_manager_config,
             "ディスプレイマネージャー設定項目"),
            (file_sharing_config,
             "ファイル共有設定項目"),
            (proxy_config, "プロキシ設定項目"),
            (dns_server_config,
             "DNSサーバー設定項目"),
            (dhcp_server_config,
             "DHCPサーバー設定項目"),
            (time_sync_config,
             "時刻同期設定項目"),
            (backup_config,
             "バックアップ設定項目"),
            (monitoring_config,
             "監視設定項目"),
            (message_broker_config,
             "メッセージ基盤設定項目"),
            (ci_runner_config,
             "CIランナー設定項目"),
            (mac_policy_config,
             "強制アクセス制御設定項目"),
            (account_defaults,
             "アカウント既定値項目"),
            (mount_config,
             "マウント設定項目"),
            (openssl_config,
             "OpenSSL設定項目"),
            (gnupg_config,
             "GnuPG設定項目"),
            (ssh_host_trust,
             "SSHホスト信頼項目"),
            (http_client_config,
             "HTTPクライアント設定項目"),
            (browser_extensions,
             "ブラウザ拡張機能項目"),
            (ide_extensions,
             "IDE拡張機能項目"),
            (mcp_servers,
             "MCPサーバー項目"),
            (agent_hooks,
             "AIエージェントhooks項目"),
            (agent_permissions,
             "AIエージェント権限項目"),
            (agent_instructions,
             "AIエージェント指示項目"),
            (dev_autoexec,
             "開発ツール自動実行項目"),
            (kubeconfig_trust,
             "kubeconfig接続先項目"),
            (helm_repos,
             "Helmリポジトリ項目"),
            (terraform_config,
             "Terraform CLI設定項目"),
            (ansible_config,
             "Ansible設定項目"),
            (vagrant_config,
             "Vagrant設定項目"),
            (packer_plugins,
             "Packerプラグイン項目")):
        if values is not None:
            for entry in values:
                if not isinstance(entry, str) \
                        or not re.fullmatch(
                            r"[0-9a-f]{64}", entry):
                    raise ValueError(
                        f"{label}の組の形が違う")
    # 同じログを重ねて渡した場合や --log と journald の範囲が
    # 重なった場合、同じ認証行が2回入る。失敗件数が二重に
    # 数えられると FAILURE_BURST に届いて本人の接続元まで
    # 既知から外れるため、record_shadow と同じ同一性で
    # 重複を除いてから集計する
    seen_identities = set()
    unique_events = []
    for event in events:
        identity = event.identity()
        if identity in seen_identities:
            continue
        seen_identities.add(identity)
        unique_events.append(event)
    events = unique_events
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
    # 空でも「登録済みで0件」として残す。鍵ファイルが無い
    # 機体でキーを落とすと、後から既知指紋の鍵を制限なしで
    # 足されても指紋判定で沈黙する
    if authorized_key_entries is not None:
        baseline["known_authorized_key_entries"] = sorted(
            set(authorized_key_entries))
    if user_units is not None:
        baseline["known_user_units"] = sorted(set(user_units))
    if crontab is not None:
        baseline["known_crontab"] = sorted(set(crontab))
    if shell_rc is not None:
        baseline["known_shell_rc"] = sorted(set(shell_rc))
    if autostart is not None:
        baseline["known_autostart"] = sorted(set(autostart))
    if git_config is not None:
        baseline["known_git_config"] = sorted(set(git_config))
    if environment_d is not None:
        baseline["known_environment_d"] = sorted(
            set(environment_d))
    if ssh_config is not None:
        baseline["known_ssh_config"] = sorted(set(ssh_config))
    if dbus_services is not None:
        baseline["known_dbus_services"] = sorted(
            set(dbus_services))
    if desktop_entries is not None:
        baseline["known_desktop_entries"] = sorted(
            set(desktop_entries))
    if python_startup is not None:
        baseline["known_python_startup"] = sorted(
            set(python_startup))
    if native_messaging is not None:
        baseline["known_native_messaging"] = sorted(
            set(native_messaging))
    if fish_startup is not None:
        baseline["known_fish_startup"] = sorted(
            set(fish_startup))
    if gradle_init is not None:
        baseline["known_gradle_init"] = sorted(set(gradle_init))
    if editor_startup is not None:
        baseline["known_editor_startup"] = sorted(
            set(editor_startup))
    if terminal_startup is not None:
        baseline["known_terminal_startup"] = sorted(
            set(terminal_startup))
    if credential_exec is not None:
        baseline["known_credential_exec"] = sorted(
            set(credential_exec))
    if session_startup is not None:
        baseline["known_session_startup"] = sorted(
            set(session_startup))
    if systemd_generators is not None:
        baseline["known_systemd_generators"] = sorted(
            set(systemd_generators))
    if package_config is not None:
        baseline["known_package_config"] = sorted(
            set(package_config))
    if alt_shell_startup is not None:
        baseline["known_alt_shell_startup"] = sorted(
            set(alt_shell_startup))
    if windows_autostart is not None:
        baseline["known_windows_autostart"] = sorted(
            set(windows_autostart))
    if windows_tasks is not None:
        baseline["known_windows_tasks"] = sorted(
            set(windows_tasks))
    if windows_services is not None:
        baseline["known_windows_services"] = sorted(
            set(windows_services))
    if windows_registry_persistence is not None:
        baseline["known_windows_registry_persistence"] = \
            sorted(set(windows_registry_persistence))
    if windows_wmi_persistence is not None:
        baseline["known_windows_wmi_persistence"] = \
            sorted(set(windows_wmi_persistence))
    if ld_preload is not None:
        baseline["known_ld_preload"] = sorted(set(ld_preload))
    if system_cron is not None:
        baseline["known_system_cron"] = sorted(set(system_cron))
    if system_units is not None:
        baseline["known_system_units"] = sorted(
            set(system_units))
    if pam_config is not None:
        baseline["known_pam_config"] = sorted(set(pam_config))
    if sudoers_config is not None:
        baseline["known_sudoers_config"] = sorted(
            set(sudoers_config))
    if privileged_accounts is not None:
        baseline["known_privileged_accounts"] = sorted(
            set(privileged_accounts))
    if udev_rules is not None:
        baseline["known_udev_rules"] = sorted(set(udev_rules))
    if kernel_module_config is not None:
        baseline["known_kernel_module_config"] = sorted(
            set(kernel_module_config))
    if apt_config is not None:
        baseline["known_apt_config"] = sorted(set(apt_config))
    if system_shell_startup is not None:
        baseline["known_system_shell_startup"] = sorted(
            set(system_shell_startup))
    if ca_trust is not None:
        baseline["known_ca_trust"] = sorted(set(ca_trust))
    if name_resolution is not None:
        baseline["known_name_resolution"] = sorted(
            set(name_resolution))
    if system_package_repos is not None:
        baseline["known_system_package_repos"] = sorted(
            set(system_package_repos))
    if system_generators is not None:
        baseline["known_system_generators"] = sorted(
            set(system_generators))
    if polkit_rules is not None:
        baseline["known_polkit_rules"] = sorted(
            set(polkit_rules))
    if network_hooks is not None:
        baseline["known_network_hooks"] = sorted(
            set(network_hooks))
    if logrotate_config is not None:
        baseline["known_logrotate_config"] = sorted(
            set(logrotate_config))
    if sysctl_config is not None:
        baseline["known_sysctl_config"] = sorted(
            set(sysctl_config))
    if sysv_init is not None:
        baseline["known_sysv_init"] = sorted(set(sysv_init))
    if tmpfiles_sysusers is not None:
        baseline["known_tmpfiles_sysusers"] = sorted(
            set(tmpfiles_sysusers))
    if boot_hooks is not None:
        baseline["known_boot_hooks"] = sorted(set(boot_hooks))
    if boot_loader is not None:
        baseline["known_boot_loader"] = sorted(
            set(boot_loader))
    if motd_scripts is not None:
        baseline["known_motd_scripts"] = sorted(
            set(motd_scripts))
    if binfmt_config is not None:
        baseline["known_binfmt_config"] = sorted(
            set(binfmt_config))
    if scheduled_jobs is not None:
        baseline["known_scheduled_jobs"] = sorted(
            set(scheduled_jobs))
    if launchd_jobs is not None:
        baseline["known_launchd_jobs"] = sorted(
            set(launchd_jobs))
    if audit_config is not None:
        baseline["known_audit_config"] = sorted(
            set(audit_config))
    if syslog_config is not None:
        baseline["known_syslog_config"] = sorted(
            set(syslog_config))
    if firewall_config is not None:
        baseline["known_firewall_config"] = sorted(
            set(firewall_config))
    if vpn_config is not None:
        baseline["known_vpn_config"] = sorted(
            set(vpn_config))
    if fail2ban_config is not None:
        baseline["known_fail2ban_config"] = sorted(
            set(fail2ban_config))
    if cloud_init_config is not None:
        baseline["known_cloud_init_config"] = sorted(
            set(cloud_init_config))
    if container_runtime_config is not None:
        baseline["known_container_runtime_config"] = sorted(
            set(container_runtime_config))
    if mail_config is not None:
        baseline["known_mail_config"] = sorted(
            set(mail_config))
    if web_server_config is not None:
        baseline["known_web_server_config"] = sorted(
            set(web_server_config))
    if database_config is not None:
        baseline["known_database_config"] = sorted(
            set(database_config))
    if directory_service_config is not None:
        baseline["known_directory_service_config"] = sorted(
            set(directory_service_config))
    if display_manager_config is not None:
        baseline["known_display_manager_config"] = sorted(
            set(display_manager_config))
    if file_sharing_config is not None:
        baseline["known_file_sharing_config"] = sorted(
            set(file_sharing_config))
    if proxy_config is not None:
        baseline["known_proxy_config"] = sorted(
            set(proxy_config))
    if dns_server_config is not None:
        baseline["known_dns_server_config"] = sorted(
            set(dns_server_config))
    if dhcp_server_config is not None:
        baseline["known_dhcp_server_config"] = sorted(
            set(dhcp_server_config))
    if time_sync_config is not None:
        baseline["known_time_sync_config"] = sorted(
            set(time_sync_config))
    if backup_config is not None:
        baseline["known_backup_config"] = sorted(
            set(backup_config))
    if monitoring_config is not None:
        baseline["known_monitoring_config"] = sorted(
            set(monitoring_config))
    if message_broker_config is not None:
        baseline["known_message_broker_config"] = sorted(
            set(message_broker_config))
    if ci_runner_config is not None:
        baseline["known_ci_runner_config"] = sorted(
            set(ci_runner_config))
    if mac_policy_config is not None:
        baseline["known_mac_policy_config"] = sorted(
            set(mac_policy_config))
    if package_signing_keys is not None:
        baseline["known_package_signing_keys"] = sorted(
            set(package_signing_keys))
    if account_defaults is not None:
        baseline["known_account_defaults"] = sorted(
            set(account_defaults))
    if mount_config is not None:
        baseline["known_mount_config"] = sorted(
            set(mount_config))
    if openssl_config is not None:
        baseline["known_openssl_config"] = sorted(
            set(openssl_config))
    if gnupg_config is not None:
        baseline["known_gnupg_config"] = sorted(
            set(gnupg_config))
    if ssh_host_trust is not None:
        baseline["known_ssh_host_trust"] = sorted(
            set(ssh_host_trust))
    if http_client_config is not None:
        baseline["known_http_client_config"] = sorted(
            set(http_client_config))
    if browser_extensions is not None:
        baseline["known_browser_extensions"] = sorted(
            set(browser_extensions))
    if ide_extensions is not None:
        baseline["known_ide_extensions"] = sorted(
            set(ide_extensions))
    if mcp_servers is not None:
        baseline["known_mcp_servers"] = sorted(
            set(mcp_servers))
    if agent_hooks is not None:
        baseline["known_agent_hooks"] = sorted(
            set(agent_hooks))
    if agent_permissions is not None:
        baseline["known_agent_permissions"] = sorted(
            set(agent_permissions))
    if agent_instructions is not None:
        baseline["known_agent_instructions"] = sorted(
            set(agent_instructions))
    if dev_autoexec is not None:
        baseline["known_dev_autoexec"] = sorted(
            set(dev_autoexec))
    if kubeconfig_trust is not None:
        baseline["known_kubeconfig_trust"] = sorted(
            set(kubeconfig_trust))
    if helm_repos is not None:
        baseline["known_helm_repos"] = sorted(
            set(helm_repos))
    if terraform_config is not None:
        baseline["known_terraform_config"] = sorted(
            set(terraform_config))
    if ansible_config is not None:
        baseline["known_ansible_config"] = sorted(
            set(ansible_config))
    if vagrant_config is not None:
        baseline["known_vagrant_config"] = sorted(
            set(vagrant_config))
    if packer_plugins is not None:
        baseline["known_packer_plugins"] = sorted(
            set(packer_plugins))
    summary = {
        "events": len(events),
        "successes": successes,
        "sources": len(sources),
        "fingerprints": len(fingerprints),
        "log_fingerprints": len(log_fingerprints),
        "authorized_fingerprints": len(set(authorized_fingerprints)),
        "user_units": len(set(user_units)) if user_units else 0,
        "crontab": len(set(crontab)) if crontab else 0,
        "shell_rc": len(set(shell_rc)) if shell_rc else 0,
        "autostart": len(set(autostart)) if autostart else 0,
        "git_config": len(set(git_config)) if git_config else 0,
        "environment_d": len(set(environment_d))
        if environment_d else 0,
        "ssh_config": len(set(ssh_config)) if ssh_config else 0,
        "dbus_services": len(set(dbus_services))
        if dbus_services else 0,
        "desktop_entries": len(set(desktop_entries))
        if desktop_entries else 0,
        "python_startup": len(set(python_startup))
        if python_startup else 0,
        "native_messaging": len(set(native_messaging))
        if native_messaging else 0,
        "fish_startup": len(set(fish_startup))
        if fish_startup else 0,
        "gradle_init": len(set(gradle_init))
        if gradle_init else 0,
        "editor_startup": len(set(editor_startup))
        if editor_startup else 0,
        "terminal_startup": len(set(terminal_startup))
        if terminal_startup else 0,
        "credential_exec": len(set(credential_exec))
        if credential_exec else 0,
        "session_startup": len(set(session_startup))
        if session_startup else 0,
        "systemd_generators": len(set(systemd_generators))
        if systemd_generators else 0,
        "package_config": len(set(package_config))
        if package_config else 0,
        "alt_shell_startup": len(set(alt_shell_startup))
        if alt_shell_startup else 0,
        "windows_autostart": len(set(windows_autostart))
        if windows_autostart else 0,
        "windows_tasks": len(set(windows_tasks))
        if windows_tasks else 0,
        "windows_services": len(set(windows_services))
        if windows_services else 0,
        "windows_registry_persistence":
            len(set(windows_registry_persistence))
            if windows_registry_persistence else 0,
        "windows_wmi_persistence":
            len(set(windows_wmi_persistence))
            if windows_wmi_persistence else 0,
        "ld_preload": len(set(ld_preload)) if ld_preload else 0,
        "system_cron": len(set(system_cron))
        if system_cron else 0,
        "system_units": len(set(system_units))
        if system_units else 0,
        "pam_config": len(set(pam_config))
        if pam_config else 0,
        "sudoers_config": len(set(sudoers_config))
        if sudoers_config else 0,
        "privileged_accounts":
            len(set(privileged_accounts))
            if privileged_accounts else 0,
        "udev_rules": len(set(udev_rules))
        if udev_rules else 0,
        "kernel_module_config":
            len(set(kernel_module_config))
            if kernel_module_config else 0,
        "apt_config": len(set(apt_config))
        if apt_config else 0,
        "system_shell_startup":
            len(set(system_shell_startup))
            if system_shell_startup else 0,
        "ca_trust": len(set(ca_trust)) if ca_trust else 0,
        "name_resolution":
            len(set(name_resolution))
            if name_resolution else 0,
        "system_package_repos":
            len(set(system_package_repos))
            if system_package_repos else 0,
        "system_generators":
            len(set(system_generators))
            if system_generators else 0,
        "polkit_rules":
            len(set(polkit_rules)) if polkit_rules else 0,
        "network_hooks":
            len(set(network_hooks)) if network_hooks else 0,
        "logrotate_config":
            len(set(logrotate_config))
            if logrotate_config else 0,
        "sysctl_config":
            len(set(sysctl_config)) if sysctl_config else 0,
        "sysv_init":
            len(set(sysv_init)) if sysv_init else 0,
        "tmpfiles_sysusers":
            len(set(tmpfiles_sysusers))
            if tmpfiles_sysusers else 0,
        "boot_hooks":
            len(set(boot_hooks)) if boot_hooks else 0,
        "boot_loader":
            len(set(boot_loader)) if boot_loader else 0,
        "motd_scripts":
            len(set(motd_scripts)) if motd_scripts else 0,
        "binfmt_config":
            len(set(binfmt_config)) if binfmt_config else 0,
        "scheduled_jobs":
            len(set(scheduled_jobs)) if scheduled_jobs else 0,
        "launchd_jobs":
            len(set(launchd_jobs)) if launchd_jobs else 0,
        "audit_config":
            len(set(audit_config)) if audit_config else 0,
        "syslog_config":
            len(set(syslog_config)) if syslog_config else 0,
        "firewall_config":
            len(set(firewall_config)) if firewall_config else 0,
        "vpn_config":
            len(set(vpn_config)) if vpn_config else 0,
        "fail2ban_config":
            len(set(fail2ban_config))
            if fail2ban_config else 0,
        "cloud_init_config":
            len(set(cloud_init_config))
            if cloud_init_config else 0,
        "container_runtime_config":
            len(set(container_runtime_config))
            if container_runtime_config else 0,
        "mail_config":
            len(set(mail_config)) if mail_config else 0,
        "web_server_config":
            len(set(web_server_config))
            if web_server_config else 0,
        "database_config":
            len(set(database_config))
            if database_config else 0,
        "directory_service_config":
            len(set(directory_service_config))
            if directory_service_config else 0,
        "display_manager_config":
            len(set(display_manager_config))
            if display_manager_config else 0,
        "file_sharing_config":
            len(set(file_sharing_config))
            if file_sharing_config else 0,
        "proxy_config":
            len(set(proxy_config)) if proxy_config else 0,
        "dns_server_config":
            len(set(dns_server_config))
            if dns_server_config else 0,
        "dhcp_server_config":
            len(set(dhcp_server_config))
            if dhcp_server_config else 0,
        "time_sync_config":
            len(set(time_sync_config))
            if time_sync_config else 0,
        "backup_config":
            len(set(backup_config))
            if backup_config else 0,
        "monitoring_config":
            len(set(monitoring_config))
            if monitoring_config else 0,
        "message_broker_config":
            len(set(message_broker_config))
            if message_broker_config else 0,
        "ci_runner_config":
            len(set(ci_runner_config))
            if ci_runner_config else 0,
        "mac_policy_config":
            len(set(mac_policy_config))
            if mac_policy_config else 0,
        "account_defaults":
            len(set(account_defaults))
            if account_defaults else 0,
        "mount_config":
            len(set(mount_config))
            if mount_config else 0,
        "openssl_config":
            len(set(openssl_config))
            if openssl_config else 0,
        "gnupg_config":
            len(set(gnupg_config))
            if gnupg_config else 0,
        "ssh_host_trust":
            len(set(ssh_host_trust))
            if ssh_host_trust else 0,
        "http_client_config":
            len(set(http_client_config))
            if http_client_config else 0,
        "browser_extensions":
            len(set(browser_extensions))
            if browser_extensions else 0,
        "ide_extensions":
            len(set(ide_extensions))
            if ide_extensions else 0,
        "mcp_servers":
            len(set(mcp_servers))
            if mcp_servers else 0,
        "agent_hooks":
            len(set(agent_hooks))
            if agent_hooks else 0,
        "agent_permissions":
            len(set(agent_permissions))
            if agent_permissions else 0,
        "agent_instructions":
            len(set(agent_instructions))
            if agent_instructions else 0,
        "dev_autoexec":
            len(set(dev_autoexec))
            if dev_autoexec else 0,
        "kubeconfig_trust":
            len(set(kubeconfig_trust))
            if kubeconfig_trust else 0,
        "helm_repos":
            len(set(helm_repos))
            if helm_repos else 0,
        "terraform_config":
            len(set(terraform_config))
            if terraform_config else 0,
        "ansible_config":
            len(set(ansible_config))
            if ansible_config else 0,
        "vagrant_config":
            len(set(vagrant_config))
            if vagrant_config else 0,
        "packer_plugins":
            len(set(packer_plugins))
            if packer_plugins else 0,
        "excluded_sources": excluded_sources,
        "excluded_successes": excluded_successes,
    }
    return baseline, summary


def write_baseline(path: str, baseline: dict) -> None:
    """baseline を 0600 で書く。既存は上書きしない。

    本体を fsync し、親ディレクトリも固定してから完了とする。
    固定に失敗したら成功にしない (書き出し先は例外文に出さない)。
    """
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(baseline, f, ensure_ascii=False, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    try:
        ledger.fsync_directory(parent)
    except OSError:
        raise OSError(
            "guardian baseline書き出し先を固定できない") from None


def replace_baseline(path: str, baseline: dict) -> None:
    """既存 baseline を原子的に差し替える (init --upgrade 用)。

    同じ置き場に 0600 の一時ファイルで書き切ってから rename
    する。途中で失敗したら元ファイルはそのまま残る。
    """
    parent = os.path.dirname(os.path.abspath(path))
    tmp, fd = _open_exclusive_tmp(path)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(baseline, f, ensure_ascii=False, indent=2)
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
    try:
        ledger.fsync_directory(parent)
    except OSError:
        raise OSError(
            "guardian baseline書き出し先を固定できない") from None


# Windows OpenSSH のイベントログ取得は固定コマンドだけを使う。
# 対象ホストと鍵の置き場は呼び出し側が渡し、遠隔で実行する
# 内容はここで固定する (任意コマンド実行の入口にしない)。
# 件数上限は認証行で絞った後に効かせる。Get-WinEvent の
# -MaxEvents を先に付けると、接続・切断等の非認証イベントで
# 枠が埋まり、直近の成功・失敗を取りこぼして沈黙しうる
_WINDOWS_REMOTE = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
    "Get-WinEvent -LogName 'OpenSSH/Operational' "
    "| Where-Object {{ $_.Message -match 'Accepted|Failed|Invalid user' }} "
    "| Select-Object -First {max_events} "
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
    # リモート側はUTF-8出力を強制している。端末既定
    # (日本語Windowsのcp932等) で読むと文字化け・復号失敗
    # になるため、受け側もUTF-8に固定し壊れたバイトは置換する
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace",
                          timeout=120, check=False)
    if proc.returncode != 0:
        raise OSError(
            f"Windows SSHログ取得が失敗した (exit {proc.returncode})")
    # Get-WinEvent は新しい順に返し、Select-Object -First は
    # 認証行の直近分を取る。集計 (成功で解消されない失敗の数え方) は時系列順
    # 前提のため、直近分を取ったうえで古い順へ戻す
    return parse_lines(reversed(proc.stdout.splitlines()))


def collect_windows_event_log(max_events: int = 1000, *,
                              platform_name: str | None = None,
                              runner=None) -> list:
    """Windows単体でOpenSSH/Operationalをローカル読み取りする。

    SSH経由の collect_windows_ssh と同じ固定スクリプトを、
    ローカルの powershell.exe へ引数配列で渡すだけ。任意の
    コマンドは受け付けず、設定変更もしない。Windows以外では
    読めないものとして止める (空を「イベントなし」と誤読
    させない)。
    """
    if not 1 <= int(max_events) <= 10000:
        raise ValueError("max_events が範囲外")
    if (platform_name if platform_name is not None
            else os.name) != "nt":
        raise OSError("WindowsイベントログはWindowsでのみ読める")
    run = runner if runner is not None else subprocess.run
    proc = run(
        ["powershell.exe", "-NoProfile", "-NonInteractive",
         "-Command", _WINDOWS_REMOTE.format(
             max_events=int(max_events))],
        capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=120, check=False)
    if proc.returncode != 0:
        raise OSError(
            "Windowsイベントログ取得が失敗した "
            f"(exit {proc.returncode})")
    # Get-WinEvent は新しい順に返し、Select-Object -First は
    # 認証行の直近分を取る。集計 (成功で解消されない失敗の数え方) は時系列順
    # 前提のため、直近分を取ったうえで古い順へ戻す
    return parse_lines(reversed(proc.stdout.splitlines()))


# journalctl 出力の上限。capture_output は出力全体をメモリへ
# 溜めるため、攻撃で認証行が膨れた機体では巡回自体がメモリを
# 食い潰す (合成で9MiBが全部入ることを実測)。上限を超えたら
# 一部だけ読んで「異常なし」にせず、確認できなかったことにする
_JOURNAL_MAX_BYTES = 8 * 1024 * 1024
_JOURNAL_STDERR_MAX_BYTES = 64 * 1024


def _run_journal_capped(cmd, timeout=60, *,
                        stdout_cap=_JOURNAL_MAX_BYTES,
                        stderr_cap=_JOURNAL_STDERR_MAX_BYTES,
                        overflow_error=None):
    """journalctl を上限つきで実行し CompletedProcess 形で返す。

    stdout は上限までだけ保持し、超えたらプロセスグループごと
    止めて OSError (overflow_error 指定時はその例外)。stderr は
    先頭だけ保持して読み切る (権限不足の Hint 確認用。パイプ
    詰まりで止まらないため)。crontab 読み取りも同じ経路を使う。
    """
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, start_new_session=True)
    kept = {"stdout": bytearray(), "stderr": bytearray()}
    caps = {"stdout": stdout_cap, "stderr": stderr_cap}
    overflow = threading.Event()

    def kill_group():
        try:
            if hasattr(os, "killpg"):
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass

    def drain(name, stream):
        try:
            while True:
                chunk = stream.read1(65536)
                if not chunk:
                    return
                room = caps[name] - len(kept[name])
                if room > 0:
                    kept[name].extend(chunk[:room])
                if len(chunk) > room and name == "stdout":
                    overflow.set()
                    kill_group()
                    return
        except (OSError, ValueError):
            return

    readers = [threading.Thread(target=drain, args=(name, stream),
                                 daemon=True)
               for name, stream in (("stdout", proc.stdout),
                                    ("stderr", proc.stderr))]
    for reader in readers:
        reader.start()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_group()
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001 回収失敗で元の失敗を消さない
            pass
        raise
    for reader in readers:
        reader.join(timeout=2)
    if overflow.is_set():
        raise overflow_error or OSError(
            "journalctl の出力が大きすぎる")
    return subprocess.CompletedProcess(
        cmd, proc.returncode,
        stdout=bytes(kept["stdout"]).decode("utf-8", "replace"),
        stderr=bytes(kept["stderr"]).decode("utf-8", "replace"))


def collect_journal(since: str = "24 hours ago", runner=None) -> list:
    """journald の sshd ログを読む。固定引数のみ、シェルは使わない。

    OpenSSH 9.8 で接続ごとの処理が sshd-session へ、10.0 で
    認証が sshd-auth へ分かれ、Accepted / Failed 等の認証行は
    そちらの名前で記録される。_COMM=sshd だけでは新しい
    OpenSSH の機体で認証行を全て取りこぼし、成功も失敗急増も
    無いように見える。同じ欄の繰り返しは OR になるため、
    旧名と新名を並べてどの版でも読めるようにする。

    sshd はシステム側のジャーナルに記録される。--system を
    付けないと、システム側を読む権限の無い一般ユーザーでは
    自分のジャーナルだけが対象になり、終了コード0・認証行
    0件で「異常なし」に見えてしまう (失敗急増を見逃す)。
    --system を付ければ権限が無い場合は終了コード非0で
    確認できなかったことになる。権限不足の案内 (Hint) が
    標準エラーに出た場合も、読めたことにしない。
    """
    run = runner if runner is not None else _run_journal_capped
    proc = run(
        ["journalctl", "--system", "--no-pager", "-o", "short-iso",
         "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth",
         "--since", since],
        timeout=60)
    if proc.returncode != 0:
        raise OSError(
            f"journalctl が失敗した (exit {proc.returncode})")
    # 差し替え runner の出力も上限で確かめる (上限超えを一部
    # だけ読んで「異常なし」にしない)
    if len((proc.stdout or "").encode("utf-8", "replace")) \
            > _JOURNAL_MAX_BYTES:
        raise OSError("journalctl の出力が大きすぎる")
    if "not seeing messages from other users" in (proc.stderr or ""):
        raise OSError("journalctl でシステム側のログを読めていない")
    return parse_lines((proc.stdout or "").splitlines())


def false_positive_report(rows, *, chain_ok: bool = True) -> dict:
    """boundary 行への本人の反応から誤報率を出す。

    ok = 問題なし = 誤報。fix / stop = 本物として数える。
    反応が MIN_RATE_SAMPLE 件未満の間は率を出さず件数だけ返す
    (反応10件超)。対応する観測行が無い反応は数えない。
    fix は内訳 (judgment / wording / unspecified) も最新申告だけで
    数え、誤報率と並べて返す。分類なしの旧 fix は unspecified。
    台帳チェーンが切れている (chain_ok=False) 間は、壊れた行より
    前の確認済み行だけでも誤報率を確定表示しない (率は None)。
    """
    observations = {}
    latest = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        task_id = row.get("task_id") or ""
        if row.get("action") in OBSERVATION_ACTIONS and task_id:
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
    allow = sum(1 for row in observations.values()
                if row.get("decision") == policy.ALLOW)
    deny = sum(1 for row in observations.values()
               if row.get("decision") == policy.DENY)
    return {
        "observations": len(observations),
        "boundary": len(boundary),
        "allow": allow,
        "deny": deny,
        # 判定が読めない観測も内訳へ入れ、allow / boundary /
        # deny / unknown の合計が観測数と合うようにする
        # (週次・dashboard の見出しと同じ物差し)。
        "unknown": len(observations) - allow - len(boundary) - deny,
        "reacted": reacted,
        "reactions": {name: reactions.get(name, 0)
                      for name in ("ok", "fix", "stop", "none")},
        "false_positives": false_positives,
        "fix_kinds": {name: fix_kinds.get(name, 0)
                      for name in feedback.FIX_KIND_KEYS},
        "false_positive_rate": (
            false_positives / reacted
            if chain_ok and reacted >= MIN_RATE_SAMPLE else None),
        "by_rule": {rule: dict(counts)
                    for rule, counts in sorted(by_rule.items())},
        "chain_ok": chain_ok,
    }


def report(path: str = ledger.DEFAULT_LEDGER) -> dict:
    ok, rows, _reason = ledger.verified_rows(path)
    return false_positive_report(rows, chain_ok=ok)
