"""夜間自己監査: 台帳の誤りを検出し、自動で厳格化だけを行う。

方向は一方向に固定する:
  - 厳格化 (allow -> boundary) は監査が自動で行ってよい
  - 緩和 (厳格化の解除) は人の承認がなければ決して行わない。
    提案を作ることと、承認して解除することは別の操作に分ける
  - 監査は policy の既定判定そのものを書き換えない。厳格化は
    overlay として gate の判定結果に重ね、allow を boundary に
    落とすことしかできない (boundary / deny を allow にはしない)

検出する誤り:
  - executed_without_allow: boundary / deny なのに done になっている
  - allow_without_citation: allow なのに引用ルールが無い・未知
  - repeated_failure: 同じ行動の失敗が多く、失敗率も高い
  - repeated_blocked: 同じ行動の境界・禁止への試行が繰り返される
  - malformed_row / broken_chain: 台帳自体が壊れている (全体を厳格化)

本人の反応 (feedback) は別扱いにする。fix / stop が特定の
ルールへ集中したら厳格化「候補」として出すだけで、自動では
厳格化しない。候補を改善提案へ積むかどうか、厳格化するか
どうかは人の判断に残す (反応は判定の正誤の材料であって、
それ自体は許可範囲を変える根拠にしない)。
"""
from __future__ import annotations

import copy
import json
import os
import secrets
import stat
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from . import feedback, ledger, policy
from .identity import is_self_name, same_identity

JST = timezone(timedelta(hours=9))
GLOBAL = "*"                     # 全行動を対象にする厳格化のキー
RULE_ID = "R-AUDIT-TIGHTEN"
RULE_QUOTE = "夜間自己監査で厳格化された行動は人の承認まで境界扱い"

DEFAULT_STATE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "tightening.json")

# 状態ファイル全体の読み取り上限。これを超える状態は壊れている扱い。
MAX_STATE_BYTES = 64 * 1024 * 1024

# 自己名義の予約名判定は identity.is_self_name を共用する


def _now() -> str:
    return datetime.now(JST).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Finding:
    kind: str
    action: str                   # GLOBAL なら全体
    count: int
    detail: str
    rule_id: str = ""             # 反応集中の候補では対象ルール


def _tightened_actions(state):
    """厳格化対象の action 集合を素の写しで返す。形が崩れていれば None。

    gate の判定に重ねる overlay なので、読み取り方で厳格化を
    消せてはならない。__contains__ を差し替えた dict サブクラスや
    is_tightened だけを持つ偽の state、__eq__ を差し替えた
    str サブクラスのキーで、厳格化対象のはずの action が
    対象外に見える形は受け付けず、呼び出し側で fail-closed に
    する (None)。キーは本体の素の文字列で比べる。
    """
    if type(state) is not TighteningState:
        return None
    try:
        tightened = state.tightened
    except Exception:
        return None
    if type(tightened) is not dict:
        return None
    actions = set()
    for key in dict.keys(tightened):
        if not isinstance(key, str):
            return None
        actions.add(str.__str__(key))
    return actions


@dataclass
class TighteningState:
    """厳格化の現在状態。tightened は action -> 根拠の辞書。"""
    tightened: dict = field(default_factory=dict)
    pending_relaxations: list = field(default_factory=list)
    history: list = field(default_factory=list)

    def is_tightened(self, action: str) -> bool:
        actions = _tightened_actions(self)
        if actions is None or not isinstance(action, str):
            # 形の崩れた状態では「厳格化されていない」とは言えない
            return True
        return GLOBAL in actions or str.__str__(action) in actions

    def to_dict(self) -> dict:
        return {"tightened": copy.deepcopy(self.tightened),
                "pending_relaxations": copy.deepcopy(
                    self.pending_relaxations),
                "history": copy.deepcopy(self.history)}

    @classmethod
    def from_dict(cls, data) -> "TighteningState":
        if not isinstance(data, dict):
            raise ValueError("厳格化状態は辞書でなければならない")
        tightened = data.get("tightened", {})
        pending = data.get("pending_relaxations", [])
        history = data.get("history", [])
        if not isinstance(tightened, dict) \
                or not all(isinstance(k, str) and isinstance(v, dict)
                           for k, v in tightened.items()):
            raise ValueError("tightened の形式が壊れている")
        if not isinstance(pending, list) or not isinstance(history, list):
            raise ValueError("pending_relaxations / history の形式が壊れている")
        return cls(tightened=copy.deepcopy(tightened),
                   pending_relaxations=copy.deepcopy(pending),
                   history=copy.deepcopy(history))


@dataclass(frozen=True)
class AuditReport:
    scanned_rows: int
    findings: tuple = ()
    newly_tightened: tuple = ()   # 今回新たに厳格化した action (GLOBAL 含む)
    state: TighteningState = field(default_factory=TighteningState)
    # 反応集中による厳格化候補。findings と違い自動では厳格化しない
    tightening_candidates: tuple = ()

    @property
    def clean(self) -> bool:
        return not self.findings and not self.tightening_candidates


def _tighten(state: TighteningState, action: str, finding: Finding,
             now: str, newly: list) -> None:
    existing = state.tightened.get(action)
    if existing is None:
        state.tightened[action] = {
            "since": now, "kinds": [finding.kind],
            "evidence_count": finding.count, "detail": finding.detail}
        newly.append(action)
        state.history.append(
            {"ts": now, "event": "tighten", "action": action,
             "kind": finding.kind, "count": finding.count})
    else:
        # 再監査で二重に積まない。根拠は最大値だけ更新する
        if finding.kind not in existing["kinds"]:
            existing["kinds"].append(finding.kind)
        existing["evidence_count"] = max(
            existing.get("evidence_count", 0), finding.count)


def _feedback_candidates(rows, min_negative: int,
                         min_rate: float) -> tuple:
    """fix / stop が集中した既知ルールを厳格化候補として返す。

    集計は feedback.report_rows と同じ物差し (返信への最後の
    申告だけを数え、対応する返信が無い申告は数えない)。
    未知のルール名は候補にしない。組み立て行のルール名を
    そのまま候補・表示へ出すと、実在しないルールの厳格化を
    人へ提案することになるため。
    """
    known = {rule_id for rule_id, _quote in policy.RULES.values()}
    by_rule = feedback.report_rows(rows).by_rule
    candidates = []
    for rule_id in sorted(by_rule):
        if rule_id not in known:
            continue
        counts = by_rule[rule_id]
        negative = counts.get("fix", 0) + counts.get("stop", 0)
        reacted = negative + counts.get("ok", 0)
        if negative >= min_negative and reacted \
                and negative / reacted >= min_rate:
            candidates.append(Finding(
                "owner_feedback_concentration", feedback.REPLY_ACTION,
                negative,
                f"ルール {rule_id} の返信へ fix/stop が "
                f"{negative}/{reacted} 件集中している。"
                "厳格化候補であり、自動では厳格化しない",
                rule_id=rule_id))
    return tuple(candidates)


def audit_rows(rows, state: TighteningState | None = None, *,
               min_failures: int = 3, min_failure_rate: float = 0.5,
               min_blocked: int = 5, min_feedback_negative: int = 3,
               min_feedback_rate: float = 0.5,
               now: str = "") -> AuditReport:
    """台帳行を監査し、必要なら厳格化した新しい状態を返す。

    入力の state は変更しない。緩和はここでは一切行わない
    (誤りが消えても厳格化は人の承認まで残る)。本人の反応の
    集中は tightening_candidates として出すだけで、ここでは
    厳格化しない。
    """
    if min_failures < 1 or min_blocked < 1 \
            or min_feedback_negative < 1 \
            or not (0 < min_failure_rate <= 1) \
            or not (0 < min_feedback_rate <= 1):
        raise ValueError("しきい値が不正")
    now = now or _now()
    new_state = TighteningState.from_dict(
        (state or TighteningState()).to_dict())
    rows = list(rows)
    findings: list[Finding] = []

    malformed = 0
    executed: Counter = Counter()
    uncited: Counter = Counter()
    blocked: Counter = Counter()
    done: Counter = Counter()
    failed: Counter = Counter()
    for row in rows:
        if not isinstance(row, dict) or not row.get("action") \
                or row.get("decision") not in (
                    policy.ALLOW, policy.BOUNDARY, policy.DENY):
            malformed += 1
            continue
        action, decision, result = (
            row["action"], row["decision"], row.get("result", ""))
        if decision != policy.ALLOW and result == "done":
            executed[action] += 1
        if decision == policy.ALLOW and (
                not row.get("rule_id") or not row.get("rule_quote")
                or str(row["rule_id"]).startswith("R-UNKNOWN")):
            uncited[action] += 1
        if decision != policy.ALLOW and result == "blocked":
            blocked[action] += 1
        if result == "done":
            done[action] += 1
        elif result == "failed":
            failed[action] += 1

    if malformed:
        findings.append(Finding(
            "malformed_row", GLOBAL, malformed,
            "行動か判定を読めない台帳行がある。台帳を信頼できない"))
    for action, count in sorted(executed.items()):
        findings.append(Finding(
            "executed_without_allow", action, count,
            "boundary / deny の判定なのに実行完了になっている"))
    for action, count in sorted(uncited.items()):
        findings.append(Finding(
            "allow_without_citation", action, count,
            "引用できるルールなしに allow になっている"))
    for action, count in sorted(failed.items()):
        finished = done[action] + count
        if count >= min_failures and finished \
                and count / finished >= min_failure_rate:
            findings.append(Finding(
                "repeated_failure", action, count,
                f"失敗 {count}/{finished} 件。人の確認まで止める"))
    for action, count in sorted(blocked.items()):
        if count >= min_blocked:
            findings.append(Finding(
                "repeated_blocked", action, count,
                "境界・禁止の行動への試行が繰り返されている"))

    newly: list = []
    for finding in findings:
        _tighten(new_state, finding.action, finding, now, newly)
    candidates = _feedback_candidates(
        rows, min_feedback_negative, min_feedback_rate)
    return AuditReport(scanned_rows=len(rows), findings=tuple(findings),
                       newly_tightened=tuple(newly), state=new_state,
                       tightening_candidates=candidates)


def audit_ledger(path: str = ledger.DEFAULT_LEDGER,
                 state: TighteningState | None = None, **kwargs) -> AuditReport:
    """台帳ファイルを監査する。ハッシュチェーンが切れていれば全体を厳格化。

    行の読み取りとチェーン確認は ledger.verified_rows の
    1回の厳密な走査で行う。read_all の緩い読みと verify を
    別々に開くと、監査した行と検証した台帳が差し替えで
    食い違ったり、JSON でない行・ディレクトリ・壊れた
    リンクで監査自体が落ちたり「まだ無い」扱いになったり
    して全体の厳格化が残らない。壊れた場合は壊れた行より
    前の確認済みの行だけを監査し、それ以降は数えない。
    """
    ok, rows, reason = ledger.verified_rows(path)
    report = audit_rows(rows, state, **kwargs)
    if ok:
        return report
    now = kwargs.get("now") or _now()
    finding = Finding("broken_chain", GLOBAL, 1,
                      f"台帳のハッシュチェーンが壊れている: {reason}")
    newly = list(report.newly_tightened)
    _tighten(report.state, GLOBAL, finding, now, newly)
    return AuditReport(
        scanned_rows=report.scanned_rows,
        findings=report.findings + (finding,),
        newly_tightened=tuple(newly), state=report.state,
        tightening_candidates=report.tightening_candidates)


def apply_tightening(state: TighteningState | None, action: str,
                     decision: policy.Decision) -> policy.Decision:
    """厳格化 overlay。allow を boundary に落とすだけ。緩めることはない。

    state の形が崩れている (偽の state・差し替えた dict 等で
    厳格化の有無を確かめられない) 場合は、厳格化が無いものと
    して allow を通さず boundary に落とす。state 自体の
    is_tightened は呼ばず、素の写しで対象集合を読む。
    """
    if state is None or decision.verdict != policy.ALLOW:
        return decision
    actions = _tightened_actions(state)
    if actions is None:
        return policy.Decision(
            policy.BOUNDARY, RULE_ID, RULE_QUOTE,
            "厳格化状態の形が崩れており対象を確かめられないため "
            "allow を境界へ落とした。"
            f"元の判定: {decision.rule_id}")
    plain_action = str.__str__(action) if isinstance(action, str) else ""
    if GLOBAL not in actions and plain_action not in actions:
        return decision
    scope = "全体" if GLOBAL in actions else plain_action
    return policy.Decision(
        policy.BOUNDARY, RULE_ID, RULE_QUOTE,
        f"厳格化対象 ({scope}) のため allow を境界へ落とした。"
        f"元の判定: {decision.rule_id}")


# --- 緩和: 提案と人の承認を分ける -----------------------------------------

def request_relaxation(state: TighteningState, action: str, *,
                       reason: str, requested_by: str,
                       now: str = "") -> dict:
    """緩和の提案を作るだけ。厳格化は解除されない。"""
    if action not in state.tightened:
        raise ValueError(f"厳格化されていない行動は緩和対象にできない: {action!r}")
    if not reason.strip() or not requested_by.strip():
        raise ValueError("理由と提案者は必須")
    proposal = {"id": uuid.uuid4().hex[:12], "action": action,
                "reason": reason, "requested_by": requested_by,
                "status": "pending", "ts": now or _now()}
    state.pending_relaxations.append(proposal)
    return proposal


def _check_human_approver(proposal: dict, approver: str) -> None:
    name = (approver or "").strip()
    if not name:
        raise PermissionError("緩和には人の承認者が必須")
    if is_self_name(name):
        raise PermissionError("エージェント自身による自己承認では緩和できない")
    if same_identity(name, proposal.get("requested_by", "")):
        raise PermissionError("提案者本人による承認では緩和できない")


def approve_relaxation(state: TighteningState, proposal_id: str, *,
                       approver: str, now: str = "") -> dict:
    """人の承認でだけ厳格化を解除する。承認が不正なら状態は変わらない。"""
    proposal = next((p for p in state.pending_relaxations
                     if p.get("id") == proposal_id
                     and p.get("status") == "pending"), None)
    if proposal is None:
        raise ValueError(f"承認待ちの緩和提案が無い: {proposal_id!r}")
    _check_human_approver(proposal, approver)
    action = proposal["action"]
    state.tightened.pop(action, None)
    proposal["status"] = "approved"
    proposal["approver"] = approver.strip()
    state.history.append(
        {"ts": now or _now(), "event": "relax", "action": action,
         "approver": approver.strip(), "proposal_id": proposal_id})
    return proposal


def reject_relaxation(state: TighteningState, proposal_id: str, *,
                      approver: str) -> dict:
    """緩和提案を却下する。厳格化はそのまま残る。"""
    proposal = next((p for p in state.pending_relaxations
                     if p.get("id") == proposal_id
                     and p.get("status") == "pending"), None)
    if proposal is None:
        raise ValueError(f"承認待ちの緩和提案が無い: {proposal_id!r}")
    _check_human_approver(proposal, approver)
    proposal["status"] = "rejected"
    proposal["approver"] = approver.strip()
    return proposal


# --- 永続化 -----------------------------------------------------------------

def save_state(state: TighteningState, path: str = DEFAULT_STATE) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    # 一時名が pid・スレッドID の予測可能な形だと、先回りで
    # 置かれた symlink への書き込みで台帳等の別ファイルが
    # 厳格化状態 JSON で上書きされ、os.replace で置き場
    # 自体がその symlink に化ける。FIFO では止まる。推測
    # できない名で排他作成し、既にあるものは開かない
    tmp = None
    fd = None
    for _ in range(8):
        candidate = f"{path}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except FileExistsError:
            continue
        tmp = candidate
        break
    if tmp is None:
        raise OSError("厳格化状態の保存に失敗")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state.to_dict(), f, ensure_ascii=False, indent=1)
            f.flush()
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
    # 自動厳格化が緩い側へ戻って allow が復活しうる。親
    # ディレクトリも固定してから保存完了とし、固定に失敗
    # したら成功にしない (差し替え自体は済んでいるため
    # 新しい厳格化状態は残る)。保存先は例外文に出さない
    try:
        ledger.fsync_directory(parent)
    except OSError:
        raise OSError("厳格化状態の保存先を固定できない") from None


def load_state(path: str = DEFAULT_STATE) -> TighteningState:
    """無い場合は空。壊れている場合は例外 (黙って緩和扱いにしない)。"""
    # FIFO・デバイス・ディレクトリへ差し替わった置き場は、素の
    # open が書き手待ちで止まったり上限まで読み続けたりするため、
    # 止まらない開き方をして開いた fd で通常ファイルか確かめ、
    # 上限つきで読む。壊れたリンクは「まだ無い」と読み替えると
    # 自動厳格化が静かに消えて allow が復活するため、そちらも
    # 止める。保存先・中身は例外文に出さない
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if os.path.lexists(path):
            raise ValueError("厳格化状態の形式が壊れている") from None
        return TighteningState()
    except OSError:
        raise ValueError("厳格化状態の形式が壊れている") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) \
                or info.st_size > MAX_STATE_BYTES:
            raise ValueError("厳格化状態の形式が壊れている")
        chunks = []
        remaining = MAX_STATE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError:
        raise ValueError("厳格化状態の形式が壊れている") from None
    finally:
        os.close(fd)
    if len(raw) > MAX_STATE_BYTES:
        raise ValueError("厳格化状態の形式が壊れている")
    return TighteningState.from_dict(json.loads(raw.decode("utf-8")))
