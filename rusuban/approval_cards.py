"""承認カード: 作用・宛先・根拠・巻き戻し可否を1枚で承認/却下する。

分離を固定する:
  - カードを作ること (実行者) と、承認すること (人) と、
    実際に実行すること (別途 gate 経由) は別の操作
  - このモジュールはカードを保持し、承認/却下を記録するだけ。
    承認されても自動では何も実行せず、許可範囲も広がらない
  - 承認は対象操作の effect_digest に束縛される。宛先や内容が
    変わった操作には使えず、期限切れ・使用済みの承認も使えない
  - deny の行動にはカードを作らない (人の承認でも通さない)。
    allow の行動にカードは要らない。カードは boundary 専用
  - 依頼者本人とエージェント自身の名義では承認できない
  - 内容の生文は保持しない。要約とダイジェストだけを残す
  - path で永続化する場合はプロセス間ロックを取り、操作のたびに
    ディスクから読み直す。別プロセスが消費済みの承認を、古い
    メモリ状態からもう一度消費したり上書きで戻したりできない
  - 消費後の停止は reconcile_consumed() で台帳と照合して分類する
    だけ。承認の復活・自動再実行はせず、結果不明は人の確認に回す
  - 再発行 reissue_consumed() は、未実行が台帳で裏付けられる分類
    (blocked / intent無し) で、人が未実行を確認した場合だけ、
    旧カードを消費済みのまま残して新しい pending カードを作る。
    新カードも改めて人の承認が要り、自動では実行しない
  - 消費済みカードは build_proof() / write_proof_file() で
    オフライン検証可能な証明ファイルへ出せる。証明は引数束縛
    (effect_digest)・承認者・消費の記録へ HMAC を付けたもので、
    verify_proof() はカード置き場・台帳・通信なしに、鍵と
    (任意で) 操作そのものだけで改変と流用を検出する。鍵を
    持つ者は偽造もできるため、公開鍵方式の否認防止ではない
  - intent のみで結果不明な場合は confirm_intent_outcome() で、
    人が宛先側等で外部確認した結果 (実行済み / 未実行) と理由を
    旧カードへ記録するだけ。台帳へ done / failed を捏造せず、
    自動再試行もしない。未実行と記録された場合だけ再発行できる
  - agent-approval-gate 型の差分: consume(tier=...) は消費の直前に
    現行 policy (厳格化 overlay 含む) で再検証し、deny 化・allow 化・
    引用ルールの変更があれば承認を消費せず止める (承認時点の判定を
    そのまま実行許可にしない)。timeout / done 記録失敗等で作用の
    有無が分からない場合は mark_effect_uncertain() で
    effect_uncertain としてカード自体に保持し、人が外部確認して
    resolve_effect_uncertain() で解くまで再発行を止める。保持も
    解除も実行・自動再試行はしない
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import hmac
import json
import os
import secrets
import stat
import threading
import unicodedata
import uuid

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

from . import gate, ledger, policy
from .identity import (  # noqa: F401  (照合は identity が正)
    _SELF_APPROVER_NAMES, _identity_key, _identity_variants,
    _is_self_name, _same_identity)

JST = timezone(timedelta(hours=9))
DEFAULT_APPROVAL_CARDS = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "approval_cards.json")

STATUSES = frozenset(
    {"pending", "approved", "rejected", "expired", "consumed"})
# 作用の有無が分からない理由の分類。生の例外文・入力は残さない
EFFECT_UNCERTAIN_REASONS = frozenset({
    "timeout", "done_record_failed", "intent_only",
    "handler_outcome_unknown"})
DEFAULT_TTL_SECONDS = 24 * 60 * 60
MAX_CARDS_BYTES = 64 * 1024 * 1024

def _now_dt() -> datetime:
    return datetime.now(JST)


def _fmt(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


@dataclass
class ApprovalCard:
    action: str                    # policy の行動種別
    destination: str               # 宛先 (scope / target の表示)
    summary: str                   # 内容の要約 (生文は残さない)
    reason: str                    # なぜこの作用が要るか (根拠)
    requested_by: str
    effect_digest: str             # gate.Operation のダイジェスト
    rule_id: str = ""              # 判定で引用したルール
    rule_quote: str = ""
    evidence: list = field(default_factory=list)   # 根拠への参照文字列
    reversible: bool = False
    rollback_plan: str = ""        # 巻き戻し可能なら、その方法
    status: str = "pending"        # STATUSES のいずれか
    decided_by: str = ""
    decided_at: str = ""
    decision_reason: str = ""
    consumed_by: str = ""
    consumed_at: str = ""
    # intent のみで止まった場合の人の外部確認 (空 = 未確認)
    recovery_outcome: str = ""     # "executed" / "not_executed"
    recovery_confirmed_by: str = ""
    recovery_confirmed_at: str = ""
    recovery_reason: str = ""
    recovery_task_id: str = ""
    # 作用の有無が分からない保持 (空 = 保持なし)。消費済みでのみ立つ
    effect_state: str = ""         # "" / "effect_uncertain"
    effect_uncertain_reason: str = ""
    effect_uncertain_at: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created_at: str = field(default_factory=lambda: _fmt(_now_dt()))
    expires_at: str = ""

    @property
    def executed(self) -> bool:
        """このモジュールは実行を行わない。承認済みでも未実行。"""
        return False

    def is_expired(self, now: datetime | None = None) -> bool:
        if not self.expires_at:
            return False
        return (now or _now_dt()) >= datetime.fromisoformat(self.expires_at)


class ApprovalCards:
    """承認カードの置き場。path を渡すと JSON へ永続化する。"""

    def __init__(self, path: str | None = None):
        if path and not ledger.locking_available():
            raise RuntimeError(
                "プロセス間ロックが使えない環境では永続化できない")
        self.path = path
        self._lock = threading.Lock()
        self._cards: dict[str, ApprovalCard] = {}
        if path:
            self._cards = self._load()

    def _load(self) -> dict[str, ApprovalCard]:
        """ディスクの現在状態を読む。壊れていれば例外で止める。

        FIFO・デバイス・ディレクトリへ差し替わった保存先は、素の
        open が書き手待ちで止まったり上限まで読み続けたりするため、
        止まらない開き方をして開いた fd で通常ファイルか確かめ、
        上限つきで読む。保存先・中身は例外文に出さない。
        """
        if not self.path:
            return {}
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
            | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(self.path, flags)
        except FileNotFoundError:
            return {}
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("承認カードの保存先が通常ファイルでない")
            if info.st_size > MAX_CARDS_BYTES:
                raise ValueError("承認カードの保存先が大きすぎる")
            chunks = []
            remaining = MAX_CARDS_BYTES + 1
            while remaining > 0:
                chunk = os.read(fd, min(remaining, 1024 * 1024))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
        finally:
            os.close(fd)
        if len(data) > MAX_CARDS_BYTES:
            raise ValueError("承認カードの保存先が大きすぎる")
        rows = json.loads(data)
        if not isinstance(rows, list):
            raise ValueError("承認カードの形式が壊れている")
        cards: dict[str, ApprovalCard] = {}
        for row in rows:
            card = self._from_row(row)
            if card.id in cards:
                raise ValueError(f"カード id が重複している: {card.id}")
            cards[card.id] = card
        return cards

    @contextlib.contextmanager
    def _locked(self):
        """スレッド間＋プロセス間ロックの中で最新状態を読み直す。

        読み直しをロックの外ですると、確認と消費の間に別プロセスが
        消費できてしまう。確認・変更・保存までを1つの区間にする。
        """
        with self._lock:
            if not self.path:
                yield
                return
            os.makedirs(os.path.dirname(os.path.abspath(self.path)),
                        exist_ok=True)
            # ロック先が FIFO・デバイスへ差し替わっていると素の
            # open が書き手待ちで止まるため、止まらない開き方を
            # して通常ファイルか確かめてからロックを取る
            lock_fd = os.open(
                self.path + ".lock",
                os.O_RDWR | os.O_CREAT
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0), 0o600)
            if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
                os.close(lock_fd)
                raise ValueError(
                    "承認カードのロック先が通常ファイルでない")
            with os.fdopen(lock_fd, "a+", encoding="utf-8") as lock_f:
                ledger.lock_exclusive(lock_f.fileno())
                try:
                    self._cards = self._load()
                    yield
                finally:
                    ledger.unlock(lock_f.fileno())

    @staticmethod
    def _from_row(row) -> ApprovalCard:
        if not isinstance(row, dict):
            raise ValueError("承認カードの形式が壊れている")
        try:
            card = ApprovalCard(**row)
        except TypeError as exc:
            raise ValueError("承認カードの形式が壊れている") from exc
        if card.status not in STATUSES \
                or card.recovery_outcome not in ("", "executed",
                                                 "not_executed") \
                or card.effect_state not in ("", "effect_uncertain") \
                or (card.effect_state == "effect_uncertain"
                    and (card.status != "consumed"
                         or card.effect_uncertain_reason
                         not in EFFECT_UNCERTAIN_REASONS)) \
                or (not card.effect_state
                    and card.effect_uncertain_reason) \
                or not card.action.strip() \
                or not card.destination.strip() \
                or not card.effect_digest.strip() \
                or not card.requested_by.strip():
            raise ValueError("承認カードの形式が壊れている")
        return card

    def _save(self) -> None:
        if not self.path:
            return
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        # 一時名が pid・スレッドID の予測可能な形だと、先回りで
        # 置かれた symlink への書き込みで台帳等の別ファイルが
        # カード JSON で上書きされ、os.replace でカード置き場
        # 自体がその symlink に化ける。FIFO ではロック保持の
        # まま止まる。推測できない名で排他作成し、既にある
        # ものは開かない
        tmp = None
        fd = None
        for _ in range(8):
            candidate = f"{self.path}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(candidate,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_NOFOLLOW", 0), 0o600)
            except FileExistsError:
                continue
            tmp = candidate
            break
        if tmp is None:
            raise OSError("approval cards save failed")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump([asdict(c) for c in self._cards.values()],
                          f, ensure_ascii=False, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            # 差し替え前の失敗では本体は旧状態のまま。tmp を
            # 残すと未確定の消費済み状態が置き場に残るため片付ける
            # (片付け自体の失敗で元の例外を差し替えない)
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        # ファイル本体の fsync と os.replace だけでは、差し替え後の
        # ディレクトリ登録が停電・クラッシュで旧ファイルへ戻り、
        # 消費済みの承認が承認済みとして復活して再消費できることが
        # ある。親ディレクトリも固定してから保存完了とし、固定に
        # 失敗したら成功にしない (呼び出し側は実行へ進まない。
        # 差し替え自体は済んでいるため消費済み状態は残る)。
        # 保存先は例外文に出さない
        try:
            ledger.fsync_directory(parent)
        except OSError:
            raise OSError("承認カードの保存先を固定できない") from None

    def _expire_stale(self, now: datetime) -> None:
        changed = False
        for card in self._cards.values():
            if card.status == "pending" and card.is_expired(now):
                card.status = "expired"
                changed = True
        if changed:
            self._save()

    # --- カードを作る ---------------------------------------------------

    def request(self, op: gate.Operation, *, summary: str, reason: str,
                requested_by: str, evidence=(), reversible: bool = False,
                rollback_plan: str = "", tier: str = "light",
                ttl_seconds: int = DEFAULT_TTL_SECONDS,
                now: datetime | None = None,
                tightening=None) -> ApprovalCard:
        """boundary の操作について承認カードを作る。何も実行しない。

        同じ操作 (同じダイジェスト) の承認済み未消費・承認待ちが
        既にあれば、新しいカードを重ねずそれを返す (承認済みを
        優先する)。新カードを重ねると古い承認が未消費のまま残り、
        同じ作用をもう1回実行できる材料になるため。消費済み・
        却下・期限切れのときだけ新規 pending を作る。ただし同じ
        ダイジェストの消費済みカードが effect_uncertain を保持中
        なら新規発行も既存 pending / approved の再利用も止める
        (reissue_consumed だけ止めても request 経由で同じ作用の
        新カードを作れば再発行停止を迂回できるため。人の外部
        確認で解いてから発行する)。期限を過ぎた
        承認済みは expired へ落として再利用しない。
        tightening を渡すと厳格化 overlay 込みで判定する。厳格化で
        boundary へ落ちた allow 作用 (cache 再生等) にもカードを
        作れるようにするためで、判定を緩める方向には働かない。
        消費側 (gate.execute_with_approved) にも同じ tightening を
        渡すこと。渡さなければ再検証で allow となり消費されない。
        """
        if not summary.strip() or not reason.strip() \
                or not requested_by.strip():
            raise ValueError("要約・根拠・依頼者は必須")
        destination = op.scope.strip() or op.target.strip()
        if not destination:
            raise ValueError("宛先 (scope か target) が必須")
        if reversible and not rollback_plan.strip():
            raise ValueError("巻き戻し可能なら巻き戻し方法が必須")
        if ttl_seconds <= 0:
            raise ValueError("期限は正の秒数で指定する")
        decision = gate.evaluate_operation(
            op, tier, reversible=reversible, tightening=tightening)
        if decision.verdict == policy.DENY:
            raise PermissionError(
                f"deny の行動には承認カードを作れない: "
                f"{decision.rule_id} {decision.rule_quote}")
        if decision.verdict == policy.ALLOW:
            raise ValueError(
                "許可範囲内の行動に承認カードは要らない (gate で実行する)")
        now = now or _now_dt()
        card = ApprovalCard(
            action=op.action, destination=destination,
            summary=summary.strip(), reason=reason.strip(),
            requested_by=requested_by.strip(),
            effect_digest=op.effect_digest(),
            rule_id=decision.rule_id, rule_quote=decision.rule_quote,
            evidence=[str(e) for e in evidence],
            reversible=bool(reversible),
            rollback_plan=rollback_plan.strip(),
            created_at=_fmt(now),
            expires_at=_fmt(now + timedelta(seconds=ttl_seconds)))
        with self._locked():
            self._expire_stale(now)
            # effect_uncertain 保持中は同じ作用の新規発行・再利用
            # を止める。作用済みか分からないまま新カード
            # を承認・実行すると二重作用になる
            if any(c.status == "consumed"
                   and c.effect_state == "effect_uncertain"
                   and c.effect_digest == card.effect_digest
                   for c in self._cards.values()):
                raise PermissionError(
                    "effect_uncertain 保持中は同じ作用の承認カードを"
                    "発行できない (人の外部確認で解いてから)")
            existing = self._reusable_for_digest(
                card.effect_digest, now)
            if existing is not None:
                return copy.deepcopy(existing)
            self._cards[card.id] = card
            self._save()
            return copy.deepcopy(card)

    def _reusable_for_digest(self, digest: str, now: datetime):
        """同じダイジェストで再利用できる既存カードを返す。

        ロックの中で呼ぶ。承認済み未消費を承認待ちより優先し、
        同じ状態では古い順。期限を過ぎた承認済みは expired へ
        落として保存し、再利用しない (承認待ちの期限切れは
        _expire_stale が落とす)。消費済み・却下は対象外。
        """
        changed = False
        for existing in self._cards.values():
            if existing.status == "approved" \
                    and existing.effect_digest == digest \
                    and existing.is_expired(now):
                existing.status = "expired"
                changed = True
        if changed:
            self._save()
        for status in ("approved", "pending"):
            rows = [c for c in self._cards.values()
                    if c.status == status
                    and c.effect_digest == digest]
            if rows:
                rows.sort(key=lambda c: (c.created_at, c.id))
                return rows[0]
        return None

    def approved_for(self, op: gate.Operation, *,
                     now: datetime | None = None):
        """同じ作用 (同じダイジェスト) の承認済み未消費カードを返す。

        判定が deny へ変わって実行できなかった承認を、boundary
        へ戻った再試行で同じカードのまま使えるようにするため。
        新しいカードを重ねて作ると、古い承認が未消費のまま残り
        同じ作用をもう1回実行できる材料になる。期限切れは
        expired へ落として返さない。無ければ None。
        """
        digest = op.effect_digest()
        now = now or _now_dt()
        with self._locked():
            self._expire_stale(now)
            existing = self._reusable_for_digest(digest, now)
            if existing is None or existing.status != "approved":
                return None
            return copy.deepcopy(existing)

    # --- 承認待ちに出す -------------------------------------------------

    def pending(self, *, now: datetime | None = None) -> list:
        """承認待ちを古い順に返す。期限切れは expired へ落とす。"""
        with self._locked():
            self._expire_stale(now or _now_dt())
            rows = [c for c in self._cards.values()
                    if c.status == "pending"]
            rows.sort(key=lambda c: (c.created_at, c.id))
            return copy.deepcopy(rows)

    def get(self, card_id: str) -> ApprovalCard:
        with self._locked():
            try:
                return copy.deepcopy(self._cards[card_id])
            except KeyError:
                raise ValueError(f"カードが無い: {card_id!r}") from None

    @staticmethod
    def render(card: ApprovalCard) -> str:
        """カード1枚の表示文。送信はしない (出すだけ)。"""
        if card.reversible:
            rollback = f"巻き戻し可能: {card.rollback_plan}"
        else:
            rollback = "巻き戻し不可"
        lines = [
            f"承認カード id={card.id} [{card.status}]",
            f"作用: {card.action}",
            f"宛先: {card.destination}",
            f"内容: {card.summary}",
            f"根拠: {card.reason}",
            f"判定: {card.rule_id} {card.rule_quote}",
        ]
        if card.evidence:
            lines.append("証拠: " + ", ".join(card.evidence))
        lines += [
            rollback,
            f"依頼者: {card.requested_by} 期限: {card.expires_at}",
        ]
        if card.effect_state == "effect_uncertain":
            lines.append(
                "作用の有無が不明 (effect_uncertain: "
                f"{card.effect_uncertain_reason})。"
                "人の外部確認まで再発行・再試行しない")
        if card.status == "pending":
            lines.append("承認 / 却下 (却下は理由必須) のどちらかで答える")
        elif card.decided_by:
            lines.append(
                f"判断: {card.status} by {card.decided_by} "
                f"at {card.decided_at}"
                + (f" 理由: {card.decision_reason}"
                   if card.decision_reason else ""))
        return "\n".join(lines)

    def render_pending(self, *, now: datetime | None = None) -> str:
        rows = self.pending(now=now)
        if not rows:
            return "承認待ちのカードはありません。"
        return "\n\n".join(self.render(c) for c in rows)

    def summary(self, *, now: datetime | None = None) -> dict:
        """承認待ち・期限切れ未処理を読み取り専用で数える。

        pending() と違い期限切れを expired へ落として保存しない
        (見るだけの操作で置き場を書き換えない)。保存済み expired と、
        pending / approved のまま期限を過ぎたものを合わせて
        expired_unprocessed とし、期限の近い順に並べる。承認・却下・
        実行はここでは行わず、本人の操作に残す。effect_digest や
        内容の生文は出さない (要約まで)。
        """
        now = now or _now_dt()
        # 保存は os.replace で原子的に差し替わるため、ロックなしの
        # 読み取りでも途中状態は見えない。.lock も作らない
        cards = (list(self._load().values()) if self.path
                 else list(self._cards.values()))
        counts = {"pending": 0, "expired_unprocessed": 0,
                  "approved_unconsumed": 0, "rejected": 0,
                  "consumed": 0, "effect_uncertain": 0,
                  "total": len(cards)}
        rows = []
        for card in cards:
            try:
                expires = (datetime.fromisoformat(card.expires_at)
                           if card.expires_at else None)
            except ValueError:
                expires = None
            overdue = expires is not None and now >= expires
            if card.status == "expired" or (
                    overdue and card.status in ("pending", "approved")):
                state = "expired_unprocessed"
            elif card.status == "pending":
                state = "pending"
            elif card.status == "approved":
                state = "approved_unconsumed"
            else:
                state = card.status
            counts[state] += 1
            if card.effect_state == "effect_uncertain":
                counts["effect_uncertain"] += 1
            if state in ("pending", "expired_unprocessed"):
                rows.append({
                    "id": card.id, "state": state,
                    "stored_status": card.status,
                    "action": card.action,
                    "destination": card.destination,
                    "summary": card.summary,
                    "reason": card.reason,
                    "requested_by": card.requested_by,
                    "created_at": card.created_at,
                    "expires_at": card.expires_at,
                    "seconds_remaining": (
                        int((expires - now).total_seconds())
                        if expires is not None else None),
                    "reversible": bool(card.reversible),
                    "rollback_plan": (card.rollback_plan
                                      if card.reversible else ""),
                })
        rows.sort(key=lambda r: (r["expires_at"] or "9999",
                                 r["created_at"], r["id"]))
        pending_rows = [r for r in rows if r["state"] == "pending"]
        # 期限間近 (1時間以内) の承認待ちだけを強調する。期限切れ・
        # 承認済み未消費・期限不明は混ぜない。判断は本人の操作に残す
        soon = [r for r in pending_rows
                if r["seconds_remaining"] is not None
                and 0 <= r["seconds_remaining"] <= 3600]
        rollback_text = self._rollback_text
        guidance = self._expired_guidance(rows)
        expired_rows = [r for r in rows
                        if r["state"] == "expired_unprocessed"]

        return {
            "generated_at": _fmt(now),
            "counts": counts,
            "next_expiry": (pending_rows[0]["expires_at"]
                            if pending_rows else None),
            "expiring_soon": {
                "within_seconds": 3600,
                "count": len(soon),
                # 期限が近いものは、作用・宛先・巻き戻し可否まで
                # 1画面で判断できる材料を添える (承認・却下はしない)
                "cards": [{
                    "id": r["id"],
                    "action": r["action"],
                    "destination": r["destination"],
                    "summary": r["summary"],
                    "reversible": r["reversible"],
                    "rollback": rollback_text(r),
                    "expires_at": r["expires_at"],
                    "seconds_remaining": r["seconds_remaining"],
                    "one_screen": (
                        f"{r['action']} -> {r['destination']} / "
                        + rollback_text(r)
                        + f" / 残り{r['seconds_remaining']}秒"
                          f" (期限 {r['expires_at']})"),
                } for r in soon],
                "decision_for_human": (
                    "期限までに承認・却下するか、期限切れにして"
                    "必要なら新規発行するかは本人が決める。"
                    "ここでは承認・却下しない"),
                "read_only": True,
                "approval_or_rejection_included": False,
            },
            "cards": rows,
            "expired_guidance": guidance,
            "decision_priority": self._decision_priority(
                soon, expired_rows),
            "read_only": True,
            "approval_or_rejection_included": False,
        }

    @staticmethod
    def _rollback_text(r) -> str:
        if r["reversible"] and r["rollback_plan"]:
            return f"巻き戻し可能: {r['rollback_plan']}"
        if r["reversible"]:
            return "巻き戻し可能と申告だが方法が未記録 (要確認)"
        return "巻き戻し不可"

    @staticmethod
    def _decision_priority(soon, expired) -> dict | None:
        """期限間近と期限切れ未処理が同時にあるときの判断順序。

        期限間近はまだ承認・却下が効き、過ぎるとその判断自体が
        できなくなるため先に置く。期限切れは既に承認・消費できず
        放置で実行されることもないため、再発行か放置かの判断は
        後でよい。順序の提示だけで、承認・却下・再発行はしない。
        片方しか無いときは順序付けが要らないため None。
        """
        if not soon or not expired:
            return None
        nearest = min(r["seconds_remaining"] for r in soon)
        return {
            "order": [
                {
                    "rank": 1,
                    "kind": "expiring_soon",
                    "count": len(soon),
                    "card_ids": [r["id"] for r in soon],
                    "nearest_seconds_remaining": nearest,
                    "decision": "期限までに承認・却下するか決める",
                    "why": ("まだ期限内で判断が効く。過ぎると承認・"
                            "却下できず、再発行か放置かの判断へ移る"),
                },
                {
                    "rank": 2,
                    "kind": "expired_unprocessed",
                    "count": len(expired),
                    "card_ids": [r["id"] for r in expired],
                    "decision": ("まだ必要なら新規発行＋再承認、"
                                 "不要なら放置するか決める"),
                    "why": ("既に承認・消費できず、放置で実行される"
                            "こともないため期限間近の後でよい"),
                },
            ],
            "one_screen": (
                f"判断順序: 1 期限間近{len(soon)}件"
                f" (最短残り{nearest}秒) → "
                f"2 期限切れ未処理{len(expired)}件"
                " (再発行か放置か)"),
            "decision_for_human": (
                "順序は目安であり、承認・却下・再発行・放置の"
                "判断と操作は本人が行う。ここでは実行しない"),
            "read_only": True,
            "approval_or_rejection_included": False,
            "reissue_included": False,
        }

    @staticmethod
    def _reissue_draft(r) -> dict:
        """期限切れカードの再発行コマンド下書き (形だけ、発行しない)。

        作用・宛先・要約・根拠・巻き戻し可否は旧カードから引き継ぐ。
        内容の生文はカードに保持していないため引き継げず、宛先が
        scope / target のどちらだったかも残っていない。どちらも
        本人が今の内容で再指定する前提のプレースホルダにし、その
        まま実行できる形にはしない (旧内容の流用・自動再発行防止)。
        新規発行しても改めて人の承認が要る。
        """
        inherited = {
            "action": r["action"],
            "destination": r["destination"],
            "summary": r["summary"],
            "reason": r.get("reason", ""),
            "requested_by": r["requested_by"],
            "reversible": r["reversible"],
            "rollback_plan": r["rollback_plan"],
        }
        command = (
            "ApprovalCards(<カード置き場>).request("
            f"gate.Operation(action={r['action']!r}, "
            f"scope=<宛先 {r['destination']!r} を scope/target の"
            "どちらに置くか本人が確認>, "
            "target=<同左>, "
            "payload_text=<今の内容を本人が再指定。旧カードには"
            "生文が無い>), "
            f"summary={r['summary']!r}, "
            f"reason={inherited['reason']!r}, "
            f"requested_by={r['requested_by']!r}, "
            f"reversible={r['reversible']!r}, "
            f"rollback_plan={r['rollback_plan']!r}, "
            "ttl_seconds=<新しい期限を秒で本人が指定>)")
        return {
            "inherited": inherited,
            "command_template": command,
            "must_respecify": [
                "payload_text (内容の生文は旧カードに保持していない)",
                "宛先を scope / target のどちらに置くか",
                "ttl_seconds (新しい期限)",
                "作用・宛先・内容が今も同じかの確認",
            ],
            "draft_only": True,
            "issued": False,
            "approval_required_after_issue": True,
            "note": ("下書きの形だけを示す。発行・承認は本人の操作で、"
                     "発行しても改めて人の承認が要る"),
        }

    @staticmethod
    def _expired_guidance(rows) -> dict | None:
        """期限切れ未処理の次の一手を読み取り専用で切り分ける。

        未承認のまま期限切れ (pending / expired) と、承認済みだが
        未消費のまま期限切れ (approved) では意味が違う。どちらも
        このカード経由では実行されておらず、期限切れカード自体は
        承認も消費もできない。まだ必要なら新規カードを発行して
        改めて人の承認を受けるしかなく、不要なら放置してよい
        (放置で実行されることはない)。再発行・承認はここでは
        行わず、本人の操作に残す。effect_uncertain は消費済みの
        別扱いで、ここには混ぜない。
        """
        expired = [r for r in rows
                   if r["state"] == "expired_unprocessed"]
        if not expired:
            return None
        guidance_cards = []
        for r in expired:
            if r["stored_status"] == "approved":
                category = "approved_expired"
                next_step = (
                    "承認は期限切れで消費できない。まだ必要なら"
                    "新規カードを発行し、改めて承認を受ける。"
                    "不要なら放置してよい (未消費のため、この"
                    "カード経由では実行されていない)")
            else:
                category = "unapproved_expired"
                next_step = (
                    "未承認のまま期限切れ。まだ必要なら新規"
                    "カードを発行し、改めて承認を受ける。"
                    "不要なら放置してよい (承認されていない"
                    "ため実行されていない)")
            overdue = (-r["seconds_remaining"]
                       if r["seconds_remaining"] is not None
                       and r["seconds_remaining"] < 0 else None)
            rollback = ApprovalCards._rollback_text(r)
            when = (f"期限超過{overdue}秒" if overdue is not None
                    else "期限超過秒数不明")
            guidance_cards.append({
                "id": r["id"], "category": category,
                # 再発行か放置かを決める材料を1画面に添える。
                # 再発行・承認自体はここでは行わない
                "action": r["action"],
                "destination": r["destination"],
                "summary": r["summary"],
                "reversible": r["reversible"],
                "rollback": rollback,
                "expires_at": r["expires_at"],
                "seconds_overdue": overdue,
                "one_screen": (
                    f"{r['action']} -> {r['destination']} / "
                    + rollback
                    + f" / {when} (期限 {r['expires_at'] or '不明'})"),
                "reissue_draft": ApprovalCards._reissue_draft(r),
                "next_step": next_step})
        return {
            "unapproved_expired": sum(
                1 for c in guidance_cards
                if c["category"] == "unapproved_expired"),
            "approved_expired": sum(
                1 for c in guidance_cards
                if c["category"] == "approved_expired"),
            "cards": guidance_cards,
            "decision_for_human": (
                "各カードについて、作用がまだ必要か、宛先・内容が"
                "今も同じかを本人が決める。変わっていれば旧カード"
                "の流用ではなく、今の内容で新規発行する"),
            "leave_as_is": (
                "不要なものは放置してよい。期限切れカードは承認も"
                "消費もできず、放置で実行されることはない"),
            "do_not": [
                "期限切れカードを承認・消費しようとしない",
                "期限を書き換えて延命しない",
                "作用不明 (effect_uncertain) のカードをこの案内で"
                "再発行しない (外部確認が先)",
            ],
            "read_only": True,
            "reissue_or_approval_included": False,
        }

    # --- 人の判断 -------------------------------------------------------

    def _decide(self, card_id: str, *, approver: str, status: str,
                reason: str, now: datetime | None) -> ApprovalCard:
        now = now or _now_dt()
        with self._locked():
            self._expire_stale(now)
            card = self._cards.get(card_id)
            if card is None or card.status != "pending":
                raise ValueError(f"承認待ちのカードが無い: {card_id!r}")
            # 型の検証は状態を変える前に終える。非文字列の reason で
            # 代入の途中に例外が出ると、保存されていないのにメモリ上
            # だけ approved になったカードが残り消費できてしまう
            if not isinstance(approver, str):
                raise PermissionError("判断には人の名前が必須")
            if not isinstance(reason, str):
                raise ValueError("判断の理由は文字列でなければならない")
            name = approver.strip()
            if not _identity_key(name):
                raise PermissionError("判断には人の名前が必須")
            if _is_self_name(name):
                raise PermissionError(
                    "エージェント自身による自己承認はできない")
            if _same_identity(name, card.requested_by):
                raise PermissionError("依頼者本人による承認はできない")
            if status == "rejected" and not reason.strip():
                raise ValueError("却下には理由が必須")
            # 状態を記録するだけ。実行・許可の変更はしない
            card.status = status
            card.decided_by = name
            card.decided_at = _fmt(now)
            card.decision_reason = reason.strip()
            try:
                self._save()
            except BaseException:
                # 差し替え前失敗ではファイルは pending のまま、
                # 差し替え後 (親dir固定) 失敗では判断済みが残る。
                # メモリだけ判断済みにするとファイルと食い違うため、
                # 保存済み状態へ読み戻してから元の失敗を上げる
                # (読み戻し自体の失敗で元の例外を差し替えない)
                if self.path:
                    try:
                        self._cards = self._load()
                    except Exception:  # noqa: BLE001
                        pass
                raise
            return copy.deepcopy(card)

    def approve(self, card_id: str, *, approver: str, reason: str = "",
                now: datetime | None = None) -> ApprovalCard:
        """承認を記録する。実行は別途 gate 経由で人が指示する。"""
        return self._decide(card_id, approver=approver,
                            status="approved", reason=reason, now=now)

    def reject(self, card_id: str, *, approver: str, reason: str,
               now: datetime | None = None) -> ApprovalCard:
        return self._decide(card_id, approver=approver,
                            status="rejected", reason=reason, now=now)

    # --- 承認の照合 (実行はしない) --------------------------------------

    def consume(self, card_id: str, op: gate.Operation, *,
                consumer: str,
                now: datetime | None = None,
                tier: str | None = None, tightening=None,
                recipient_allowlisted: bool = False,
                reversible: bool | None = None) -> ApprovalCard:
        """承認がこの操作そのものに使えるか照合し、1回だけ消費する。

        宛先・内容・作用が承認時と違えば (ダイジェスト不一致) 使えない。
        ここでは実行しない。実行は gate 経由の別操作である。

        tier を渡すと消費の直前 (ロックの中) に現行 policy と
        厳格化 overlay で再検証する。承認後に判定が deny へ変わった、
        allow になって承認が不要になった、引用ルールが変わった
        場合は、承認を消費せず止める (古い承認を現行の許可範囲の
        外・別の根拠へ流用しない。allow 化した操作は承認なしで
        gate へ回し、deny 化・ルール変更は新しい判断を人に求める)。
        tier 未指定は従来どおりダイジェスト・期限・状態だけを見る。
        ただし承認の素性 (承認者が依頼者・予約名でないこと、
        作成・判断・期限の時刻が時刻帯つきで読め、作成≦判断≦
        現在≦期限の順に並ぶこと、人が承認時に見た表示欄
        (作用・宛先・要約・根拠・巻き戻し可否と方法) が実行
        対象と一致すること、消費・外部確認の記録がまだ無く
        根拠参照が文字列のリストであること、同じ作用の
        承認済みカードが重複しておらず判断後に同じ作用が
        消費されておらず effect_uncertain 保持中の消費済みが
        無いこと) は tier の有無によらず常に
        再検証する。保存先へ手で置いた・書き換えた承認済み
        カードは _decide を通っていないため、状態とダイジェスト
        だけでは自己承認・無期限承認・未来日付の判断や、表示と
        違う作用・宛先への承認、重複承認による二重実行と
        区別できないためである。
        tier 指定時は引用ルール (rule_id と rule_quote) も空や
        不一致を許さず、現行判定の引用と完全一致を要求する。
        """
        now = now or _now_dt()
        if now.tzinfo is None or now.utcoffset() is None:
            now = now.replace(tzinfo=JST)
        with self._locked():
            card = self._cards.get(card_id)
            if card is None:
                raise ValueError(f"カードが無い: {card_id!r}")
            if card.status != "approved":
                raise PermissionError(
                    f"承認済みでないカードは使えない: {card.status}")
            decided_by = card.decided_by.strip() \
                if isinstance(card.decided_by, str) else ""
            requested_by = card.requested_by.strip() \
                if isinstance(card.requested_by, str) else ""
            def _aware(value):
                if not isinstance(value, str) or not value.strip():
                    return None
                try:
                    parsed = datetime.fromisoformat(value)
                except ValueError:
                    return None
                if parsed.tzinfo is None \
                        or parsed.utcoffset() is None:
                    return None
                return parsed

            created_at = _aware(card.created_at)
            decided_at = _aware(card.decided_at)
            expires_at = _aware(card.expires_at)
            if not _identity_key(decided_by) \
                    or not _identity_key(requested_by) \
                    or _is_self_name(decided_by) \
                    or _same_identity(decided_by, requested_by) \
                    or created_at is None or decided_at is None \
                    or expires_at is None \
                    or not created_at <= decided_at <= now \
                    or decided_at > expires_at:
                raise PermissionError(
                    "承認の素性が確認できないカードは使えない "
                    "(承認者・判断時刻・期限の再検証)")
            if card.is_expired(now):
                card.status = "expired"
                self._save()
                raise PermissionError("承認の期限が切れている")
            if op.effect_digest() != card.effect_digest:
                raise PermissionError(
                    "承認した操作と違う (作用・宛先・内容の変更)")
            # 人が承認時に見た表示欄が実行対象と一致するか。
            # ダイジェストが合っていても、作用・宛先の表示が
            # 違う・要約や根拠が空のカードは、request を通って
            # いない組み立てであり、承認の対象表示と実行が
            # 食い違ったまま通さない
            destination = (op.scope.strip()
                           if isinstance(op.scope, str) else "") \
                or (op.target.strip()
                    if isinstance(op.target, str) else "")
            if card.action != op.action \
                    or card.destination != destination \
                    or not isinstance(card.summary, str) \
                    or not card.summary.strip() \
                    or not isinstance(card.reason, str) \
                    or not card.reason.strip() \
                    or not isinstance(card.reversible, bool) \
                    or (card.reversible
                        and not (isinstance(card.rollback_plan, str)
                                 and card.rollback_plan.strip())):
                raise PermissionError(
                    "承認カードの表示欄が実行対象と一致しない "
                    "(作用・宛先・要約・根拠・巻き戻しの再検証)")
            # 承認済みの段階では、消費・外部確認・effect_uncertain
            # の記録はまだ無いはずであり、根拠参照は文字列の
            # リスト、判断理由は文字列のはずである。既に消費済み
            # の記録や実行済みの確認が付いた承認済みカードは
            # _decide / consume を通っていない組み立てであり、
            # 二重実行の材料にしない
            if card.consumed_by != "" or card.consumed_at != "" \
                    or card.recovery_outcome != "" \
                    or card.recovery_confirmed_by != "" \
                    or card.recovery_confirmed_at != "" \
                    or card.recovery_reason != "" \
                    or card.recovery_task_id != "" \
                    or card.effect_state != "" \
                    or card.effect_uncertain_reason != "" \
                    or card.effect_uncertain_at != "" \
                    or not isinstance(card.decision_reason, str) \
                    or not isinstance(card.evidence, list) \
                    or not all(isinstance(e, str)
                               for e in card.evidence):
                raise PermissionError(
                    "承認カードの段階記録が承認済みの形と一致しない "
                    "(消費・外部確認・根拠参照の再検証)")
            # 同じ作用の承認済みカードがもう1枚ある・判断より後に
            # 同じ作用が既に消費されている・effect_uncertain を
            # 保持中の消費済みがある場合は使えない。request は
            # 同じダイジェストの既存カードを再利用して重ねず、
            # effect_uncertain 保持中は新規発行も止めるため、
            # 手で置いた重複承認で同じ作用を2回実行させない。
            # 消費後に改めて依頼・承認されたカードは判断時刻が
            # 前の消費より後になるため通る (同じ秒は区別できない
            # ため止めない)。期限を過ぎただけの承認済みは
            # 重複として数えない
            for other in self._cards.values():
                if other.id == card.id \
                        or other.effect_digest != card.effect_digest:
                    continue
                if other.status == "approved":
                    other_expires = _aware(other.expires_at)
                    if other_expires is None or other_expires > now:
                        raise PermissionError(
                            "同じ作用の承認済みカードが重複している")
                elif other.status == "consumed":
                    if other.effect_state == "effect_uncertain":
                        raise PermissionError(
                            "effect_uncertain 保持中は同じ作用の"
                            "承認を使えない "
                            "(人の外部確認で解いてから)")
                    other_consumed = _aware(other.consumed_at)
                    if other_consumed is None \
                            or other_consumed > decided_at:
                        raise PermissionError(
                            "同じ作用はこの承認の判断後に既に"
                            "消費されている (古い重複承認)")
            if not (consumer or "").strip():
                raise PermissionError("消費には実行者の名前が必須")
            if tier is not None:
                decision = gate.evaluate_operation(
                    op, tier,
                    recipient_allowlisted=(
                        recipient_allowlisted is True),
                    reversible=(card.reversible
                                if reversible is None
                                else reversible is True),
                    tightening=tightening)
                if decision.verdict == policy.DENY:
                    raise PermissionError(
                        "実行直前の再検証で deny になっているため"
                        f"承認を使えない: {decision.rule_id}")
                if decision.verdict == policy.ALLOW:
                    raise PermissionError(
                        "実行直前の再検証で allow になっており"
                        "承認は不要 (消費せず gate で実行する): "
                        f"{decision.rule_id}")
                if decision.rule_id != card.rule_id \
                        or decision.rule_quote != card.rule_quote:
                    raise PermissionError(
                        "実行直前の再検証で引用ルールが変わっている"
                        f"ため承認を使えない: {card.rule_id} -> "
                        f"{decision.rule_id}")
            card.status = "consumed"
            card.consumed_by = consumer.strip()
            card.consumed_at = _fmt(now)
            self._save()
            return copy.deepcopy(card)

    # --- effect_uncertain の保持と人の外部確認による解除 ---------------

    def mark_effect_uncertain(self, card_id: str, *, reason_class: str,
                              now: datetime | None = None) -> ApprovalCard:
        """消費済み承認の作用の有無が不明であることを保持する。

        timeout や done 記録失敗のように、作用が起きた可能性を
        排除できないときに呼ぶ。理由は分類だけを残し、例外文や
        入力は写さない。保持中は再発行できず、自動再試行の根拠
        にもならない。既に保持中なら最初の記録を保って冪等に返し、
        人の外部確認が記録済みのカードへは後から立てない。
        実行・承認の復活はしない。
        """
        if reason_class not in EFFECT_UNCERTAIN_REASONS:
            raise ValueError(
                "effect_uncertain の理由は分類で指定する: "
                + ", ".join(sorted(EFFECT_UNCERTAIN_REASONS)))
        now = now or _now_dt()
        with self._locked():
            card = self._cards.get(card_id)
            if card is None or card.status != "consumed":
                raise ValueError(f"消費済みカードが無い: {card_id!r}")
            if card.effect_state == "effect_uncertain":
                return copy.deepcopy(card)
            if card.recovery_outcome:
                raise PermissionError(
                    "人の外部確認が記録済みのカードへ"
                    "effect_uncertain は立てられない")
            card.effect_state = "effect_uncertain"
            card.effect_uncertain_reason = reason_class
            card.effect_uncertain_at = _fmt(now)
            self._save()
            return copy.deepcopy(card)

    def effect_uncertain_cards(self) -> list:
        """effect_uncertain を保持中の消費済みカードを古い順に返す。"""
        with self._locked():
            rows = [c for c in self._cards.values()
                    if c.effect_state == "effect_uncertain"]
            rows.sort(key=lambda c: (c.effect_uncertain_at, c.id))
            return copy.deepcopy(rows)

    def resolve_effect_uncertain(self, card_id: str, *,
                                 confirmed_by: str, outcome: str,
                                 confirmation_reason: str,
                                 now: datetime | None = None
                                 ) -> ApprovalCard:
        """effect_uncertain を人の外部確認で解く。実行はしない。

        宛先側の記録等で人が確かめた結果 (executed / not_executed)
        と理由を記録して保持を解くだけで、台帳へ done / failed を
        捏造せず、承認の復活・自動再試行もしない。executed と
        記録されたカードは保持が解けても再発行できない
        (reissue_consumed が recovery_outcome で止める)。
        intent のみの場合の確認は confirm_intent_outcome() でも
        よく、そちらも保持を解く。
        """
        name = (confirmed_by or "").strip()
        if not _identity_key(name) or _is_self_name(name):
            raise PermissionError("結果の確認には人の名前が必須")
        if outcome not in ("executed", "not_executed"):
            raise ValueError("結果は executed / not_executed のどちらか")
        if not (confirmation_reason or "").strip():
            raise ValueError("外部確認した理由が必須")
        now = now or _now_dt()
        with self._locked():
            card = self._cards.get(card_id)
            if card is None or card.status != "consumed":
                raise ValueError(f"消費済みカードが無い: {card_id!r}")
            if card.effect_state != "effect_uncertain":
                raise PermissionError(
                    "effect_uncertain を保持していないカードは"
                    "この経路では解けない")
            if _same_identity(name, card.requested_by):
                raise PermissionError("依頼者本人による確認はできない")
            if card.recovery_outcome \
                    and card.recovery_outcome != outcome:
                raise PermissionError(
                    "記録済みの確認結果と食い違う結果へは"
                    "書き換えられない")
            card.recovery_outcome = outcome
            card.recovery_confirmed_by = name
            card.recovery_confirmed_at = _fmt(now)
            card.recovery_reason = confirmation_reason.strip()
            card.effect_state = ""
            card.effect_uncertain_reason = ""
            card.effect_uncertain_at = ""
            self._save()
            return copy.deepcopy(card)

    # --- 消費と台帳の照合 (回復の材料。実行も復活もしない) -------------

    def reconcile_consumed(self, ledger_path: str) -> list:
        """消費済みカードを台帳 intent / done / failed と照合する。

        消費から intent 記録までの間、または intent から結果記録
        までの間にプロセスが止まると、承認だけ消費されて実行
        されたか分からない状態が残る。ここでは読み取り専用で
        分類だけを返し、承認を approved へ戻したり再実行したり
        しない (進行中の実行と区別できないため、復活は人の判断)。

        state:
          done / failed: intent と結果が同じ task_id でそろっている
          blocked_not_executed: gate が止めた行だけ (handler 未実行)
          consumed_no_intent: 台帳に対応行が無い (消費直後の停止か、
            intent 記録前の失敗。実行された証拠は無いが断定しない)
          intent_only_outcome_unknown: intent のみ。handler が
            作用したか分からないため自動再試行してはいけない
          recovered_executed / recovered_not_executed: intent のみ
            だが人が外部確認した結果を記録済み (done / failed が
            後から現れた場合はそちらを優先する)
          outcome_without_intent / multiple_tasks / mismatch:
            対応付けが崩れている (digest・承認者・hash の不一致含む)
          unknown_or_unconsumed_card: 台帳が指す承認が消費済み
            カードとしてこの置き場に無い

        台帳の読み取りは verified_rows の厳密な走査1回で行う。
        read_all の緩い読みでは空行・重複キー・整形し直しを
        見逃し、壊れたリンクは「まだ無い」扱いになるため、
        実行済みの行が隠れた台帳でも blocked / intent無しと
        分類して再発行の根拠にしかねない。走査を通らない
        台帳では消費済みカードをすべて mismatch とし、
        再発行・結果確認の根拠にしない (まだ無い記録先と
        空の既存ファイルは従来どおり intent無しとして扱う)。
        """
        with self._locked():
            cards = copy.deepcopy(list(self._cards.values()))
        consumed = {c.id: c for c in cards if c.status == "consumed"}
        ledger_ok, ledger_rows, _reason = ledger.verified_rows(
            ledger_path)
        rows_by_card: dict = {}
        malformed = 0
        for row in ledger_rows:
            detail = row.get("detail") if isinstance(row, dict) else None
            if not isinstance(detail, dict) \
                    or "approval_id" not in detail:
                continue
            approval_id = detail.get("approval_id")
            if type(approval_id) is not str or not approval_id:
                malformed += 1
                continue
            rows_by_card.setdefault(approval_id, []).append(row)

        out = []
        for card in sorted(consumed.values(),
                           key=lambda c: (c.consumed_at, c.id)):
            rows = rows_by_card.pop(card.id, [])
            results = [r.get("result") for r in rows]
            task_ids = sorted({r.get("task_id") for r in rows
                               if type(r.get("task_id")) is str})
            mismatch = any(
                not ledger.hash_matches(r)
                or r.get("effect_digest") != card.effect_digest
                or r.get("detail", {}).get("approval_digest")
                != card.effect_digest
                or r.get("detail", {}).get("approver") != card.decided_by
                for r in rows)
            if mismatch or not ledger_ok:
                state = "mismatch"
            elif not rows:
                state = "consumed_no_intent"
            elif len(task_ids) != 1:
                state = "multiple_tasks"
            elif set(results) == {"intent", "done"}:
                state = "done"
            elif set(results) == {"intent", "failed"}:
                state = "failed"
            elif set(results) == {"blocked"}:
                state = "blocked_not_executed"
            elif set(results) == {"intent"}:
                if card.recovery_outcome in ("executed", "not_executed") \
                        and card.recovery_task_id in task_ids:
                    state = f"recovered_{card.recovery_outcome}"
                else:
                    state = "intent_only_outcome_unknown"
            elif "intent" not in results:
                state = "outcome_without_intent"
            else:
                state = "mismatch"
            out.append({
                "card_id": card.id,
                "state": state,
                "effect_state": card.effect_state,
                "task_ids": task_ids,
                "results": results,
                # effect_uncertain 保持中は台帳分類がどうでも
                # 人の外部確認が要る (自動再試行の根拠にしない)
                "needs_attention": (
                    card.effect_state == "effect_uncertain"
                    or state not in (
                        "done", "failed", "recovered_executed",
                        "recovered_not_executed")),
                # 照合だけでは進行中と停止を区別できないため、
                # どの分類でも自動再試行・承認復活の根拠にしない
                "safe_to_retry": False,
            })
        for approval_id in sorted(rows_by_card):
            rows = rows_by_card[approval_id]
            out.append({
                "card_id": approval_id,
                "state": "unknown_or_unconsumed_card",
                "task_ids": sorted({r.get("task_id") for r in rows
                                    if type(r.get("task_id")) is str}),
                "results": [r.get("result") for r in rows],
                "needs_attention": True,
                "safe_to_retry": False,
            })
        if malformed:
            out.append({
                "card_id": "",
                "state": "mismatch",
                "task_ids": [],
                "results": [],
                "needs_attention": True,
                "safe_to_retry": False,
            })
        return out

    def confirm_intent_outcome(self, card_id: str, *,
                               ledger_path: str, confirmed_by: str,
                               outcome: str, confirmation_reason: str,
                               now: datetime | None = None) -> ApprovalCard:
        """intent のみで結果不明な消費済み承認へ、人の外部確認を記録する。

        台帳だけでは handler が作用したか分からないため、宛先側の
        記録等で人が確かめた結果 (executed / not_executed) と理由を
        旧カードへ残すだけ。台帳へ done / failed 行を捏造せず、
        承認の復活・自動再試行・実行はしない。同じ結果の再記録は
        冪等に返し、食い違う結果への書き換えは受け付けない。
        """
        name = (confirmed_by or "").strip()
        if not _identity_key(name) or _is_self_name(name):
            raise PermissionError("結果の確認には人の名前が必須")
        if outcome not in ("executed", "not_executed"):
            raise ValueError("結果は executed / not_executed のどちらか")
        if not (confirmation_reason or "").strip():
            raise ValueError("外部確認した理由が必須")
        rows = {r["card_id"]: r
                for r in self.reconcile_consumed(ledger_path)}
        row = rows.get(card_id)
        if row is None:
            raise ValueError(f"消費済みカードが無い: {card_id!r}")
        if row["state"] in ("recovered_executed",
                            "recovered_not_executed"):
            recorded = row["state"].removeprefix("recovered_")
            if recorded != outcome:
                raise PermissionError(
                    "記録済みの確認結果と食い違う結果へは書き換えられない")
            return self.get(card_id)
        if row["state"] != "intent_only_outcome_unknown" \
                or len(row["task_ids"]) != 1:
            raise PermissionError(
                "intentのみで結果不明な分類でのみ確認を記録できる: "
                f"{row['state']}")
        now = now or _now_dt()
        with self._locked():
            card = self._cards.get(card_id)
            if card is None or card.status != "consumed":
                raise ValueError(f"消費済みカードが無い: {card_id!r}")
            if _same_identity(name, card.requested_by):
                raise PermissionError("依頼者本人による確認はできない")
            if card.recovery_outcome:
                if card.recovery_outcome != outcome:
                    raise PermissionError(
                        "記録済みの確認結果と食い違う結果へは"
                        "書き換えられない")
                return copy.deepcopy(card)
            card.recovery_outcome = outcome
            card.recovery_confirmed_by = name
            card.recovery_confirmed_at = _fmt(now)
            card.recovery_reason = confirmation_reason.strip()
            card.recovery_task_id = row["task_ids"][0]
            # 人の外部確認が記録できたので effect_uncertain の
            # 保持は解く (再発行可否は分類と結果で別に決まる)
            card.effect_state = ""
            card.effect_uncertain_reason = ""
            card.effect_uncertain_at = ""
            self._save()
            return copy.deepcopy(card)

    # --- 再発行 (旧承認は復活させず、新規 pending を作るだけ) ----------

    def reissue_consumed(self, card_id: str, op: gate.Operation, *,
                         ledger_path: str, confirmed_by: str,
                         confirmation_reason: str,
                         tier: str = "light",
                         ttl_seconds: int = DEFAULT_TTL_SECONDS,
                         now: datetime | None = None) -> ApprovalCard:
        """消費済みだが未実行と確認できた承認を、新規カードへ再発行する。

        旧カードは consumed のまま残し、approved へ戻さない。
        再発行できるのは reconcile_consumed() が
        blocked_not_executed (gate が止め handler 未実行) か
        consumed_no_intent (intent 行が無く gate 経由の実行開始の
        証拠が無い) か recovered_not_executed (intent のみだが
        confirm_intent_outcome() で未実行の外部確認を記録済み) と
        分類し、かつ人が未実行を確認して理由を残した場合だけ。
        結果未確認の intent のみ・done / failed・対応付け崩れ等
        では、作用済みの可能性を排除できないため再発行しない。
        新カードは pending で、改めて人の承認が要る。実行はしない。
        同じ旧カードへの再発行を繰り返しても、後継の pending /
        approved カードがあればそれを返し、二重に作らない。
        """
        name = (confirmed_by or "").strip()
        if not _identity_key(name) or _is_self_name(name):
            raise PermissionError("未実行の確認には人の名前が必須")
        if not (confirmation_reason or "").strip():
            raise ValueError("未実行を確認した理由が必須")
        if ttl_seconds <= 0:
            raise ValueError("期限は正の秒数で指定する")
        rows = {r["card_id"]: r
                for r in self.reconcile_consumed(ledger_path)}
        row = rows.get(card_id)
        if row is None:
            raise ValueError(f"消費済みカードが無い: {card_id!r}")
        if row["state"] not in ("blocked_not_executed",
                                "consumed_no_intent",
                                "recovered_not_executed"):
            raise PermissionError(
                "未実行と確認できない分類では再発行できない: "
                f"{row['state']}")
        decision = gate.evaluate_operation(op, tier)
        if decision.verdict != policy.BOUNDARY:
            raise PermissionError(
                "現在の判定が boundary でない操作は再発行しない: "
                f"{decision.verdict} {decision.rule_id}")
        now = now or _now_dt()
        marker = f"reissue_of:{card_id}"
        with self._locked():
            self._expire_stale(now)
            old = self._cards.get(card_id)
            if old is None or old.status != "consumed":
                raise ValueError(f"消費済みカードが無い: {card_id!r}")
            if old.effect_state == "effect_uncertain":
                raise PermissionError(
                    "effect_uncertain 保持中は再発行できない "
                    "(人の外部確認で解いてから)")
            if old.recovery_outcome == "executed":
                raise PermissionError(
                    "実行済みと外部確認された承認は再発行できない")
            if op.effect_digest() != old.effect_digest:
                raise PermissionError(
                    "承認した操作と違う (作用・宛先・内容の変更)")
            for existing in self._cards.values():
                if existing.status in ("pending", "approved") and (
                        marker in existing.evidence
                        or (existing.status == "pending"
                            and existing.effect_digest
                            == old.effect_digest)):
                    return copy.deepcopy(existing)
            card = ApprovalCard(
                action=old.action, destination=old.destination,
                summary=old.summary, reason=old.reason,
                requested_by=old.requested_by,
                effect_digest=old.effect_digest,
                rule_id=decision.rule_id,
                rule_quote=decision.rule_quote,
                evidence=[*old.evidence, marker,
                          f"reissue_state:{row['state']}",
                          f"reissue_confirmed_by:{name}",
                          "reissue_confirmation:"
                          f"{confirmation_reason.strip()}"],
                reversible=old.reversible,
                rollback_plan=old.rollback_plan,
                created_at=_fmt(now),
                expires_at=_fmt(now + timedelta(seconds=ttl_seconds)))
            self._cards[card.id] = card
            self._save()
            return copy.deepcopy(card)


# --- オフライン検証可能な承認証明 (Tracekit 型の差分) -------------------
# 引数束縛 (effect_digest) と1回限り消費は既存の request / consume が
# 担う。ここで足すのは、消費済みの事実をカード置き場・台帳へ
# 問い合わせずに確かめられる証明ファイルだけ。承認済み未消費の
# カードは証明にしない (証明自体が再利用可能な許可証になるため)。

PROOF_SCHEMA = "orin.approval-proof.v1"
# 証明は短い14欄だけ。読み込み上限はこの大きさで足りる
MAX_PROOF_BYTES = 1024 * 1024
_PROOF_FIELDS = (
    "schema", "card_id", "action", "destination", "effect_digest",
    "rule_id", "requested_by", "approver", "decided_at", "expires_at",
    "consumed_by", "consumed_at", "status")
_MIN_PROOF_KEY_BYTES = 16


def _proof_key_bytes(key) -> bytes:
    if isinstance(key, str):
        raw = key.encode("utf-8")
    elif isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
    else:
        raise ValueError("証明の鍵は文字列かバイト列で渡す")
    if len(raw) < _MIN_PROOF_KEY_BYTES:
        raise ValueError(
            f"証明の鍵は {_MIN_PROOF_KEY_BYTES} バイト以上にする")
    return raw


def _proof_mac(fields: dict, key: bytes) -> str:
    canonical = json.dumps(
        fields, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")
    return hmac.new(key, PROOF_SCHEMA.encode("ascii") + b"\n" + canonical,
                    hashlib.sha256).hexdigest()


def build_proof(card: ApprovalCard, *, key) -> dict:
    """消費済みカードの証明を作る。実行も許可の変更もしない。"""
    raw_key = _proof_key_bytes(key)
    if card.status != "consumed" or not card.decided_by.strip() \
            or not card.decided_at or not card.consumed_by.strip() \
            or not card.consumed_at or not card.effect_digest.strip():
        raise PermissionError(
            "証明にできるのは承認・消費の記録がそろった消費済み"
            "カードだけ")
    fields = {
        "schema": PROOF_SCHEMA,
        "card_id": card.id,
        "action": card.action,
        "destination": card.destination,
        "effect_digest": card.effect_digest,
        "rule_id": card.rule_id,
        "requested_by": card.requested_by,
        "approver": card.decided_by,
        "decided_at": card.decided_at,
        "expires_at": card.expires_at,
        "consumed_by": card.consumed_by,
        "consumed_at": card.consumed_at,
        "status": card.status,
    }
    return {**fields, "mac": _proof_mac(fields, raw_key)}


def verify_proof(proof, *, key, op: gate.Operation | None = None) -> dict:
    """証明をオフラインで検証する。置き場・台帳・通信は使わない。

    op を渡すと、その操作の引数束縛 (effect_digest) と証明が
    一致するかまで確かめる。結果は {valid, reason} で、改変・
    鍵違い・流用は例外にせず valid=False と理由の分類で返す。
    """
    raw_key = _proof_key_bytes(key)
    if not isinstance(proof, dict) \
            or set(proof) != {*_PROOF_FIELDS, "mac"} \
            or not all(isinstance(proof[f], str) for f in _PROOF_FIELDS) \
            or proof["schema"] != PROOF_SCHEMA \
            or not isinstance(proof["mac"], str):
        return {"valid": False, "reason": "malformed"}
    fields = {f: proof[f] for f in _PROOF_FIELDS}
    if not hmac.compare_digest(proof["mac"],
                               _proof_mac(fields, raw_key)):
        return {"valid": False, "reason": "bad_mac"}
    if proof["status"] != "consumed" or not proof["approver"].strip() \
            or not proof["consumed_by"].strip() \
            or not proof["effect_digest"].strip():
        return {"valid": False, "reason": "not_consumed"}
    try:
        decided = datetime.fromisoformat(proof["decided_at"])
        consumed = datetime.fromisoformat(proof["consumed_at"])
        expires = (datetime.fromisoformat(proof["expires_at"])
                   if proof["expires_at"] else None)
    except ValueError:
        return {"valid": False, "reason": "malformed"}
    if consumed < decided or (expires is not None
                              and consumed >= expires):
        return {"valid": False, "reason": "time_order"}
    if op is not None and not hmac.compare_digest(
            op.effect_digest(), proof["effect_digest"]):
        return {"valid": False, "reason": "digest_mismatch"}
    return {"valid": True, "reason": "ok"}


def write_proof_file(path: str, card: ApprovalCard, *, key) -> dict:
    """証明を JSON ファイルへ書く。既存ファイルは上書きしない。

    本体を fsync し、親ディレクトリも固定してから完了とする。
    本体だけでは新規証明のディレクトリ登録が停電・クラッシュで
    消え、承認証明が無かったことになりうる。固定に失敗したら
    成功にしない (書き出し先は例外文に出さない)。
    """
    proof = build_proof(card, key=key)
    parent = os.path.dirname(os.path.abspath(path))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(proof, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    try:
        ledger.fsync_directory(parent)
    except OSError:
        raise OSError("承認証明の書き出し先を固定できない") from None
    return proof


def verify_proof_file(path: str, *, key,
                      op: gate.Operation | None = None) -> dict:
    """証明ファイルを読んでオフライン検証する。

    証明ファイルが FIFO・デバイスへ差し替わっていると素の open
    は書き手待ちで止まり (合成で実測: 3秒で戻らない)、巨大な
    ファイルでは上限なくメモリへ入る。カード置き場の読みと
    同じく止まらない開き方で通常ファイルか確かめ、上限つきで
    読む。読めない・壊れている場合は理由を malformed に寄せ、
    パス・中身は出さない。
    """
    malformed = {"valid": False, "reason": "malformed"}
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return malformed
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) \
                or info.st_size > MAX_PROOF_BYTES:
            return malformed
        chunks = []
        remaining = MAX_PROOF_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
    except OSError:
        return malformed
    finally:
        os.close(fd)
    if len(data) > MAX_PROOF_BYTES:
        return malformed
    try:
        proof = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        return malformed
    return verify_proof(proof, key=key, op=op)
