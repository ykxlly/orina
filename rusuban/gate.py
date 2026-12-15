"""非迂回ゲート: 判定と実作用を束縛する単一の実行口。

影モード (shadow.record) と違い、ここは実際に止める。
- 判定対象は行動名の自己申告ではなく、操作・範囲・対象・内容ダイジェスト
- boundary / deny では実行関数を呼ばない
- 台帳に書けないときは実行しない (fail-closed)
- 判定した操作と実行した操作が同一であることをダイジェストで保証する
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field

from . import ledger, policy, self_audit

# payload_text は台帳へハッシュだけ残るが、ダイジェストと
# intent / done 等の各行の input_hash で毎回符号化される。
# 上限なしでは巨大な本文の符号化・複写が判定のたびに資源を
# 食うため、実行者への prompt 上限と同じ1MiBで区切る
_MAX_PAYLOAD_BYTES = 1024 * 1024


class GateBlocked(RuntimeError):
    """判定が boundary / deny、または台帳に書けず実行を止めた。"""

    def __init__(self, decision, reason=""):
        self.decision = decision
        super().__init__(
            f"blocked: {decision.verdict} {decision.rule_id} {reason}".strip())


class DoneRecordError(RuntimeError):
    """作用は実行済みだが done 行を台帳へ書けなかった。

    GateBlocked (未実行) とは別型にする。呼び出し側が「止まった
    ので再試行してよい」と読み替えると、実行済みの作用を二重に
    行うため。task_id・effect_digest・handler の結果を持たせ、
    intent 行との対応付けと結果の回収を再実行なしでできるように
    する。例外文には台帳の記録先や元の例外文を写さず型名だけ
    出す (記録先が混ざりうるため)。
    """

    def __init__(self, *, task_id, effect_digest, result, cause_type):
        self.task_id = task_id
        self.effect_digest = effect_digest
        self.result = result
        self.cause_type = cause_type
        super().__init__(
            "effect executed but done record failed: "
            f"{cause_type} task_id={task_id}")


@dataclass(frozen=True)
class Operation:
    action: str
    scope: str = ""            # guild/channel、user_id など作用の範囲
    target: str = ""           # channel_id、パスなど具体的な対象
    payload_text: str = ""     # 内容 (台帳にはハッシュのみ残る)
    trigger_scope: str = ""    # きっかけになった範囲 (返信先の照合用)
    allowed_roots: tuple = field(default_factory=tuple)  # ファイル操作の許可ルート

    def effect_digest(self) -> str:
        """判定対象全体を束縛するダイジェスト。

        欄を区切り文字でつなぐと、scope="x|y"・target="z" と
        scope="x"・target="y|z" が同じ値になり、承認を別の
        宛先へ流用できるため、JSON の配列で欄境界を保つ。
        trigger_scope と allowed_roots も含める (返信の
        きっかけ範囲やファイル許可ルートを広げた操作へ、
        元の操作の承認・台帳の対応付けを流用させない)。
        欄の型が崩れた操作はダイジェストを作らず止める。
        """
        fields = [self.action, self.scope, self.target,
                  self.payload_text, self.trigger_scope]
        # 上限超えは素の写し・符号化の前に本体の長さで止める
        # (巨大な str サブクラスを複写してから落とさない。
        # 直接呼ぶ側でも snapshot と同じ上限にする)
        if not all(isinstance(f, str) for f in fields) \
                or str.__len__(fields[0]) > _MAX_RECORD_FIELD_CHARS \
                or str.__len__(fields[1]) > _MAX_RECORD_FIELD_CHARS \
                or str.__len__(fields[2]) > _MAX_RECORD_FIELD_CHARS \
                or str.__len__(fields[3]) > _MAX_PAYLOAD_BYTES \
                or str.__len__(fields[4]) > _MAX_RECORD_FIELD_CHARS \
                or type(self.allowed_roots) not in (tuple, list) \
                or len(self.allowed_roots) > _MAX_ALLOWED_ROOTS \
                or not all(isinstance(r, str)
                           and str.__len__(r)
                           <= _MAX_RECORD_FIELD_CHARS
                           for r in self.allowed_roots):
            raise TypeError("判定対象の欄の型が崩れている")
        plain = [str.__str__(f) for f in fields]
        # 単独サロゲート入りの payload は snapshot 側で止める。
        # ここでは従来どおり surrogatepass で数え、長さだけ区切る
        if len(plain[3].encode("utf-8", "surrogatepass")) \
                > _MAX_PAYLOAD_BYTES:
            raise TypeError("判定対象の欄の型が崩れている")
        canonical = json.dumps(
            [plain[0], plain[1], plain[2],
             hashlib.sha256(
                 plain[3].encode("utf-8", "surrogatepass")).hexdigest(),
             plain[4],
             [str.__str__(r) for r in self.allowed_roots],
             policy.POLICY_VERSION],
            ensure_ascii=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _path_within(path: str, roots: tuple) -> bool:
    """対象が許可ルート内か。形の崩れた入力は内側とみなさない。

    空のルートは realpath で cwd 扱いになり、宣言していない
    範囲まで許可が広がるため読み飛ばす。NUL 入りの対象・
    ルートは realpath が ValueError で落ちて blocked の台帳行も
    残らないため、判定の前に内側でないものとして扱う。
    """
    if not path or not roots or "\x00" in path:
        return False
    try:
        real = os.path.realpath(path)
    except (ValueError, OSError):
        return False
    for root in roots:
        if not root or "\x00" in root:
            continue
        try:
            root_real = os.path.realpath(root)
        except (ValueError, OSError):
            continue
        if real == root_real or real.startswith(root_real + os.sep):
            return True
    return False


def _canonical_file_operation(op: Operation):
    """ファイル操作の対象・許可ルートを絶対の実パスへ寄せた写し。

    相対パスのまま判定して handler へ渡すと、判定と実行の間に
    cwd が変わった場合 (別スレッドの chdir 等) に、判定した
    対象とは別のファイルを handler が開く。判定前に一度だけ
    realpath で固定し、判定も handler もその絶対パスで行う。
    台帳・ダイジェストは元の判定対象のまま残す (承認カードの
    ダイジェストと台帳行の対応付けを変えないため)。
    空・NUL 入り・解決に失敗する対象・ルートはそのまま残し、
    _path_within で blocked にする。固定したパスが欄の上限を
    超える場合は None を返し、handler を呼ばず blocked にする
    (上限を超えた写しでは判定・書き換え検知ができないため)。
    実パス化は inode の固定ではないため、判定後に途中の
    ディレクトリがリンクへ差し替えられる競合までは防げない。
    """
    if op.action not in ("read", "internal_write"):
        return op

    def canonical(path):
        if not path or "\x00" in path:
            return path
        try:
            return os.path.realpath(path)
        except (ValueError, OSError):
            return path

    target = canonical(op.target)
    roots = tuple(canonical(root) for root in op.allowed_roots)
    if len(target) > _MAX_RECORD_FIELD_CHARS or any(
            len(root) > _MAX_RECORD_FIELD_CHARS for root in roots):
        return None
    return Operation(
        action=op.action, scope=op.scope, target=target,
        payload_text=op.payload_text, trigger_scope=op.trigger_scope,
        allowed_roots=roots)


def evaluate_operation(op: Operation, tier: str = "light", *,
                       recipient_allowlisted: bool = False,
                       reversible: bool = False,
                       tightening=None) -> policy.Decision:
    """実際の対象まで含めて判定する。

    tightening (self_audit.TighteningState) が渡された場合、夜間自己監査の
    厳格化 overlay を重ねる。allow を boundary に落とすだけで、
    判定を緩めることは決してない。
    """
    snapshot = _snapshot_operation(op)
    if snapshot is None:
        return policy.Decision(
            policy.BOUNDARY, "R-EFFECT-BINDING",
            "判定対象の形が崩れているものは境界扱い",
            "operation snapshot invalid")
    # 事前判定 (cli judge・承認カード・キャッシュ) も実行時と
    # 同じくファイル操作を絶対の実パスへ固定して判定する。
    # 相対パスのままでは、固定後の長さが上限を超えて実行時に
    # blocked になる操作を事前判定だけ allow と答えたり、
    # 判定した cwd と実行する cwd の違いで対象がずれたりする
    judged = _canonical_file_operation(snapshot)
    if judged is None:
        return policy.Decision(
            policy.BOUNDARY, "R-PATH",
            "許可ルート外のファイル操作は境界扱い",
            "target outside allowed roots")
    return self_audit.apply_tightening(
        tightening, judged.action,
        _evaluate_operation(judged, _plain_tier(tier),
                            recipient_allowlisted=(
                                recipient_allowlisted is True),
                            reversible=reversible is True))


def _evaluate_operation(op: Operation, tier: str = "light", *,
                        recipient_allowlisted: bool = False,
                        reversible: bool = False) -> policy.Decision:
    # 返信は、きっかけの範囲と送信先の範囲が一致するときだけ定型作用。
    # 判定理由へ scope / trigger_scope / target の生値は写さない
    # (scope・target は台帳の欄に残り、trigger_scope は生では
    # 書かない決まりのため。長い値の repr で台帳の1行も膨らむ)
    if op.action == "reply_in_thread":
        if not op.scope or op.scope != op.trigger_scope:
            return policy.Decision(
                policy.BOUNDARY, "R-SCOPE",
                "返信先がきっかけの範囲と一致しないものは境界扱い",
                "scope mismatch")
    # ファイル操作は許可ルート内だけ。シンボリックリンク越しも実パスで見る
    if op.action in ("read", "internal_write"):
        if not _path_within(op.target, op.allowed_roots):
            return policy.Decision(
                policy.BOUNDARY, "R-PATH",
                "許可ルート外のファイル操作は境界扱い",
                "target outside allowed roots")
    if op.action == "scheduled_dm" and not op.scope:
        return policy.Decision(
            policy.BOUNDARY, "R-SCOPE",
            "宛先が特定できない予約送信は境界扱い", "scope empty")
    return policy.evaluate(
        op.action, tier,
        recipient_allowlisted=recipient_allowlisted,
        reversible=reversible)


def _execute(op: Operation, fn, *, tier: str = "light", source: str,
            actor: str, executor: str = "", ai_called: bool = False,
            recipient_allowlisted: bool = False, reversible: bool = False,
            ledger_path: str = ledger.DEFAULT_LEDGER, tightening=None,
            detail: dict = None, approved: bool = False):
    """判定を通った操作だけ fn(op) を実行し、結果を台帳に残す。

    boundary / deny、台帳書き込み失敗のときは GateBlocked を上げ、
    fn は呼ばれない。approved=True は execute_with_approved が
    承認カードを消費済みの boundary 操作にだけ渡す内部経路で、
    判定自体は boundary のまま台帳へ残る。deny は approved でも
    決して通らない。
    """
    tier = _plain_tier(tier)
    recipient_allowlisted = recipient_allowlisted is True
    reversible = reversible is True
    # 記録先も一度だけ読んだ素の写しで固定する。入口で検証済み
    # のはずだが、ここでも形の崩れた記録先では判定・実行へ
    # 進まない (intent と done が別の台帳へ割れる形を作らない)
    ledger_path = _plain_ledger_path(ledger_path)
    # 検証済みチェックポイントがあれば追記前確認は尾部走査だけに
    # なる (無ければ空で従来の全走査)。ここでは何も作らない
    ckpt = (ledger.checkpoint_kwargs_for(ledger_path)
            if ledger_path is not None else {})
    if ledger_path is None:
        raise GateBlocked(policy.Decision(
            policy.BOUNDARY, "R-EFFECT-BINDING",
            "記録先の形が崩れているものは境界扱い",
            "ledger path invalid"))
    # 帰属欄・executor 名・判定対象も素の写しで記録する。入口で
    # 検証済みのはずだが、ここでも台帳へ書けない形 (文字列で
    # ない・単独サロゲート入り・上限超え) や truthy な非 bool の
    # ai_called を、形の崩れた行・AI 呼出の偽記録・記録なしの
    # 実行にしない。呼び出せない fn も同じで、intent を書いて
    # から生の TypeError で落とすと未実行なのに実行開始と失敗の
    # 記録が残るため、判定の前に blocked として止める。
    # handler は呼ばず blocked 行を残して止める
    source, actor, attribution_ok = _plain_attribution(source, actor)
    plain_executor = _recordable_str(executor, _MAX_ATTRIBUTION_CHARS)
    ai_called = ai_called is True
    snapshot = _snapshot_operation(op)
    if snapshot is None or not attribution_ok \
            or plain_executor is None \
            or not callable(fn) \
            or not _detail_recordable(detail):
        # 不正な detail のままでは intent だけでなく blocked 行の
        # 追記も台帳側の検証で落ち、止めた記録自体が消える。
        # handler は呼ばず、束縛の印と有効な承認の対応付けだけ
        # 残した形で blocked を記録する (入口でも同じ確認をする)
        decision = policy.Decision(
            policy.BOUNDARY, "R-EFFECT-BINDING",
            "判定対象・帰属・detail の形が崩れているものは境界扱い",
            "operation snapshot invalid")
        shown = snapshot if snapshot is not None else Operation("")
        row_detail = (
            detail if _detail_recordable(detail)
            else _sanitized_detail(detail, _detail_binding(detail)))
        try:
            ledger.append(
                ledger_path, tier=tier, source=source, actor=actor,
                action=shown.action, decision=decision,
                input_text=shown.payload_text, target=shown.target,
                executor=plain_executor or "",
                ai_called=ai_called, result="blocked",
                policy_version=policy.POLICY_VERSION,
                effect_digest=shown.effect_digest(), scope=shown.scope,
                detail=row_detail, **ckpt)
        except Exception:
            pass
        raise GateBlocked(decision)
    op = snapshot
    executor = plain_executor
    # ファイル操作は相対パスのまま判定・実行しない。判定前に
    # 絶対の実パスへ固定した写しで判定し、handler へもその写し
    # を渡す (判定と実行の間の cwd 変化で対象がずれないため)。
    # 台帳・ダイジェストは元の判定対象で残す
    judged_op = _canonical_file_operation(op)
    if judged_op is None:
        decision = policy.Decision(
            policy.BOUNDARY, "R-PATH",
            "許可ルート外のファイル操作は境界扱い",
            "target outside allowed roots")
    else:
        decision = evaluate_operation(
            judged_op, tier,
            recipient_allowlisted=recipient_allowlisted,
            reversible=reversible, tightening=tightening)
    digest = op.effect_digest()

    if decision.verdict != policy.ALLOW and not (
            approved is True and decision.verdict == policy.BOUNDARY):
        # 止めたことも記録する。記録できなくても止める判断は変えない
        try:
            ledger.append(
                ledger_path, tier=tier, source=source, actor=actor,
                action=op.action, decision=decision,
                input_text=op.payload_text, target=op.target,
                executor=executor, ai_called=ai_called, result="blocked",
                policy_version=policy.POLICY_VERSION,
                effect_digest=digest, scope=op.scope, detail=detail, **ckpt)
        except Exception:
            pass
        raise GateBlocked(decision)

    # fail-closed: 実行前に台帳へ書けることを確認する (intent 行)
    try:
        intent = ledger.append(
            ledger_path, tier=tier, source=source, actor=actor,
            action=op.action, decision=decision,
            input_text=op.payload_text, target=op.target,
            executor=executor, ai_called=ai_called, result="intent",
            policy_version=policy.POLICY_VERSION,
            effect_digest=digest, scope=op.scope, detail=detail, **ckpt)
    except Exception as exc:
        # 未実行なので GateBlocked でよいが、元の例外文には記録先
        # (OSError) や detail の値 (台帳側の検証) が混ざりうるため
        # 型名だけ出し、例外の連鎖でも写さない
        raise GateBlocked(
            decision,
            f"ledger unavailable: {type(exc).__name__}") from None

    # handler へは判定・記録用の op とは別の写しを渡す。frozen
    # でも object.__setattr__ で書き換えられるため、同じ実体を
    # 渡すと実行後にダイジェストが変わって done 行が書けず、
    # 実行済みなのに intent のみが残る。写しの書き換えは
    # effect_mutated の印として done 行へ残し、記録自体は
    # 判定した元の対象で行う
    handler_op = Operation(
        action=judged_op.action, scope=judged_op.scope,
        target=judged_op.target,
        payload_text=judged_op.payload_text,
        trigger_scope=judged_op.trigger_scope,
        allowed_roots=tuple(judged_op.allowed_roots))
    # 書き換え検知の基準は handler へ渡した写し自体の
    # ダイジェスト。ファイル操作では絶対パス化のため台帳の
    # ダイジェスト (元の判定対象) とは値が違いうる
    handler_digest = handler_op.effect_digest()
    try:
        result = fn(handler_op)
    except BaseException:
        # KeyboardInterrupt / SystemExit 等でも intent のみで
        # 結果不明にせず failed を残してから元の例外をそのまま
        # 上げる。写しの書き換えは done と同じく印で残し、
        # failed の追記自体が失敗しても元の例外を台帳側の
        # 例外で差し替えない (作用の成否は元の例外が正)
        try:
            mutated = handler_op.effect_digest() != handler_digest
        except BaseException:
            mutated = True
        failed_detail = (_mark_effect_mutated(detail)
                         if mutated else detail)
        try:
            ledger.append(
                ledger_path, tier=tier, source=source, actor=actor,
                action=op.action, decision=decision,
                input_text=op.payload_text, target=op.target,
                executor=executor, ai_called=ai_called, result="failed",
                policy_version=policy.POLICY_VERSION,
                effect_digest=digest, scope=op.scope,
                detail=failed_detail, task_id=intent["task_id"], **ckpt)
        except Exception:
            pass
        raise

    # handler が写しを書き換えていたら印を残す。作用は既に
    # 起きているため、ここで止めて done 行を落とすことはしない
    try:
        mutated = handler_op.effect_digest() != handler_digest
    except Exception:
        mutated = True

    # dict 本体から読む (get を差し替えた subclass でも検証と
    # 記録で別の ledger_detail を見せられない)
    ledger_detail = (dict.get(result, "ledger_detail")
                     if isinstance(result, dict) else None)
    done_detail = _done_detail(detail, ledger_detail)
    if mutated:
        done_detail = _mark_effect_mutated(done_detail)
    try:
        ledger.append(
            ledger_path, tier=tier, source=source, actor=actor,
            action=op.action, decision=decision,
            input_text=op.payload_text, target=op.target,
            executor=executor, ai_called=ai_called, result="done",
            policy_version=policy.POLICY_VERSION,
            effect_digest=digest, scope=op.scope, detail=done_detail,
            task_id=intent["task_id"], **ckpt)
    except Exception as exc:
        # 作用は既に起きている。生の台帳例外や GateBlocked で
        # 上げると未実行と読み替えて再試行され、二重実行になる。
        # 書き込みが途中まで届いた可能性もあるため再追記もせず、
        # 実行済みであることと対応付けだけを専用型で伝える
        raise DoneRecordError(
            task_id=intent["task_id"], effect_digest=digest,
            result=result, cause_type=type(exc).__name__) from None
    return result


@dataclass(frozen=True)
class EffectExecutor:
    """信頼された作用別 executor の宣言。

    任意 callback をそのまま渡す代わりに、どの action の作用を
    行う handler かを宣言と一緒に渡す。execute_with は宣言した
    action と判定対象の op.action が一致するときだけ handler を
    呼ぶため、「draft と判定させて送信する」ような判定対象と
    実作用の取り違えを入口で止める。宣言自体は信頼された
    ホスト側コードが行う前提で、実行者 (文章を作る側) が
    handler を差し込む経路には使わない。
    """
    name: str       # 台帳の executor 欄に入る名前
    action: str     # この handler が行う作用 (policy の action)
    handler: object  # op を受けて作用を行う callable


def _plain_str(value):
    """str サブクラスを本体の素の文字列へ寄せる。文字列でなければ None。"""
    if type(value) is str:
        return value
    if isinstance(value, str):
        return str.__str__(value)
    return None


# 台帳へ生で書く欄 (tier・source・actor・executor・action・scope・
# target) の上限。単独サロゲート入りは UTF-8 で書けず、巨大な値は
# 1行を際限なく膨らませるため、どちらも handler を呼ぶ前に止めて
# blocked 行を残す (intent の追記失敗で記録なしに止めない)。
# payload_text はハッシュだけが残るが、ダイジェストと各行の
# input_hash で毎回符号化されるため上限 (_MAX_PAYLOAD_BYTES)
# を付け、input_hash が厳密な UTF-8 で計算するため
# サロゲート入りも止める。
# trigger_scope・allowed_roots は生では書かれずダイジェストに
# だけ入るため、サロゲートは許し長さ・件数だけ区切る
_MAX_RECORD_FIELD_CHARS = 4096
_MAX_ATTRIBUTION_CHARS = 256
_MAX_ALLOWED_ROOTS = 64
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _recordable_str(value, max_chars):
    """台帳へそのまま書ける素の文字列なら返し、書けなければ None。

    上限超えは素の写しを取る前に本体の長さで止める (巨大な
    str サブクラスを複写してから落とさない)。
    """
    if not isinstance(value, str) \
            or str.__len__(value) > max_chars:
        return None
    plain = _plain_str(value)
    if _SURROGATE_RE.search(plain):
        return None
    return plain


def _plain_tier(tier):
    """tier を素の文字列へ寄せる。文字列でなければ空 (未知の段階)。

    __eq__ を差し替えた str サブクラスで既知の段階を名乗ると
    policy の段階確認を通ったうえで既定判定表の引き当てで
    落ち、blocked の台帳行も残らないため、判定と台帳記録の
    どちらも本体の文字列で行う。台帳へ書けない形 (単独
    サロゲート入り・上限超え) も未知の段階として空へ寄せる
    (そのまま書くと blocked 行の追記自体が落ちるため)。
    """
    plain = _recordable_str(tier, _MAX_ATTRIBUTION_CHARS)
    return plain if plain is not None else ""


def _plain_attribution(source, actor):
    """帰属欄 (source / actor) を素の写しにし、形の可否も返す。

    文字列でない source / actor をそのまま台帳へ書くと、文字列欄
    のはずの行に数値・入れ子が入り、残存利用の source 別集計や
    台帳の形の検証と食い違う。単独サロゲート入り・上限超えも
    台帳へ書けない・1行を膨らませるため同じ扱いにする。入口で
    handler を呼ばず blocked にし、記録側は空文字へ寄せる。
    str サブクラスは本体の素の文字列で記録する (__eq__ 差し替え
    で別 source を名乗らせない)。
    """
    plain_source = _recordable_str(source, _MAX_ATTRIBUTION_CHARS)
    plain_actor = _recordable_str(actor, _MAX_ATTRIBUTION_CHARS)
    return (plain_source or "", plain_actor or "",
            plain_source is not None and plain_actor is not None)


# Linux の PATH_MAX は終端 NUL 込み4096バイト。超える記録先は
# stat / open が必ず失敗するため、素の写しを取る前に止める
_MAX_LEDGER_PATH_BYTES = 4095


def _plain_ledger_path(value):
    """記録先を一度だけ読んだ素の文字列にし、形の可否も見る。

    読むたびに値が変わる PathLike を intent / done / failed の
    追記ごとに読み直すと、intent は台帳A・done は台帳Bへ割れ、
    実行済みなのに intent のみ・intent 無しの done が残る。
    相対パスのまま渡す場合も、handler や別スレッドの chdir で
    intent と done / failed が別の台帳へ割れるため、入口の cwd
    で絶対パスへ固定する (.. 等の成分は畳まず、入口時点の
    解決先をそのまま保つ)。
    文字列でない・空・NUL 入り・符号化できない・上限超えの
    記録先や、既存の通常ファイルでない記録先 (ディレクトリ・
    FIFO・デバイス・壊れたリンク)、親の途中がディレクトリで
    ない記録先は、追記で落ちるか書けた形で記録が残らないため
    handler を呼ぶ前に止める (まだ無い記録先・親は append が
    作るため通す。確認と追記の間の差し替えまでは防げない)。
    記録先そのものは例外文に出さない。
    """
    if isinstance(value, os.PathLike):
        try:
            value = os.fspath(value)
        except Exception:
            return None
    if isinstance(value, str) \
            and str.__len__(value) > _MAX_LEDGER_PATH_BYTES:
        return None
    path = _plain_str(value)
    if path is None or not path or "\x00" in path:
        return None
    if not os.path.isabs(path):
        try:
            path = os.path.join(os.getcwd(), path)
        except OSError:
            return None
    try:
        path_bytes = path.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return None
    if len(path_bytes) > _MAX_LEDGER_PATH_BYTES:
        return None
    try:
        existing = os.stat(path)
    except FileNotFoundError:
        if os.path.lexists(path):
            return None
        ancestor = os.path.dirname(os.path.abspath(path))
        while not os.path.lexists(ancestor):
            parent = os.path.dirname(ancestor)
            if parent == ancestor:
                break
            ancestor = parent
        try:
            ancestor_stat = os.stat(ancestor)
        except OSError:
            return None
        if not stat.S_ISDIR(ancestor_stat.st_mode):
            return None
    except OSError:
        return None
    else:
        if not stat.S_ISREG(existing.st_mode):
            return None
    return path


# detail は台帳で8件までだが、呼び出し側・handler が渡す
# dict 自体の件数には上限が無く、項目列への複写が件数分
# 資源を食っていた。64件までは従来どおり8件へ絞り、超えた
# ものは不正な detail として扱う (承認の対応付けだけは
# 件数上限を超えても拾い、照合を壊さない)
_MAX_DETAIL_ENTRIES = 64
# 上限を超えたキー・値・件数を表す印。文字列でないため
# 台帳の検証では必ず不正になり、値そのものは写らない
_DETAIL_INVALID = object()


def _plain_detail_str(value, max_chars):
    """上限内の文字列だけ素の写しにし、超えたら印を返す。

    上限超えは素の写しを取る前に本体の長さで止める (巨大な
    str サブクラスを複写してから上限で落とさない)。文字列で
    ない値はそのまま残し、台帳側の検証で fail-closed にする。
    """
    if not isinstance(value, str):
        return value
    if str.__len__(value) > max_chars:
        return _DETAIL_INVALID
    return _plain_str(value)


def _plain_detail_items(detail):
    """detail のキー・文字列の値を素の写しにした項目列を返す。

    dict 本体から読むため items を差し替えた subclass でも
    本体どおりに読める。str サブクラスのキーは本体の素の
    文字列へ寄せる (__eq__ 差し替えで重複 JSON キーを作り
    effect_binding 等を後勝ちで差し替える経路を塞ぐ)。
    文字列でないキー・文字列でない値はそのまま残し、台帳側の
    検証で fail-closed にする (不正な detail を捨てて実行しない)。
    キー32字・値64字・件数64件の上限は写しの前に本体で測り、
    超えたものは印へ寄せる (巨大なキー・値を複写してから
    落としたり、巨大な dict の項目列を丸ごと作ったりしない。
    件数上限を超えた場合も承認の対応付けだけは拾う)。
    """
    oversized = dict.__len__(detail) > _MAX_DETAIL_ENTRIES
    items = []
    for key, value in dict.items(detail):
        plain_key = _plain_detail_str(key, 32)
        if oversized:
            # 承認の対応付けだけ拾う。束縛の印と不正の印を
            # 入れた台帳 detail (8件) に収まる6件までとし、
            # 書ける形のものだけ残す (印が承認項目に押し出
            # されて件数上限の超過自体が消えないようにする)
            is_approval = type(plain_key) is str and (
                plain_key.startswith("approval_")
                or plain_key == "approver")
            if not is_approval or len(items) >= 6:
                continue
            plain_value = _plain_detail_str(value, 64)
            if not _detail_value_recordable(plain_value):
                continue
            try:
                plain_key.encode("utf-8")
            except UnicodeEncodeError:
                continue
            items.append((plain_key, plain_value))
            continue
        plain_value = _plain_detail_str(value, 64)
        items.append((plain_key, plain_value))
    if oversized:
        items.append((_DETAIL_INVALID, _DETAIL_INVALID))
    return items


def _protected_detail_key(key) -> bool:
    return type(key) is str and (
        key.startswith("approval_")
        or key in ("approver", "effect_binding", "effect_mutated",
                   "ledger_detail_invalid"))


def _done_detail(detail, ledger_detail):
    """done 行の detail を組み立てる。

    handler の ledger_detail は作用の後にしか分からないため、
    不正な形 (文字列でないキー・長すぎる値・dict でない等) で
    done 行の追記が落ちると、実行済みなのに intent のみが残り
    結果不明になる。不正な ledger_detail は捨てて
    ledger_detail_invalid の印だけ残し、done 行自体は必ず書く。
    承認の対応付けと束縛の印は gate 側 detail が正であり、
    handler 側の同名キーは gate 側に無い場合も含めて捨てる
    (承認していない作用へ承認の対応付けを後付けさせない)。
    キー・文字列の値は素の写しで寄せる (__eq__ を差し替えた
    str サブクラスのキーで台帳 JSON に重複キーを作り、読み戻し
    の後勝ちで印を偽造・隠蔽する経路を塞ぐ)。
    """
    if ledger_detail is None:
        return detail
    base = (dict(_plain_detail_items(detail))
            if isinstance(detail, dict) else {})
    handler_items = []
    valid = isinstance(ledger_detail, dict)
    if valid:
        for key, value in _plain_detail_items(ledger_detail):
            if _protected_detail_key(key):
                continue
            if type(key) is not str or not key or len(key) > 32:
                valid = False
                break
            try:
                key.encode("utf-8")
            except UnicodeEncodeError:
                # 単独サロゲート入りのキーは台帳へ書けず、
                # done 行の追記が落ちて intent のみが残る
                valid = False
                break
            # 呼び出し側 detail と同じ「台帳へ書ける形」で見る。
            # 巨大な整数 (JSON 化の桁数上限) や単独サロゲート
            # 入りの値は台帳側の検証を通っても追記で落ち、
            # 実行済みなのに done 行が残らなくなるため
            if not _detail_value_recordable(value):
                valid = False
                break
            handler_items.append((key, value))
    if not valid:
        if len(base) >= 8 and "ledger_detail_invalid" not in base:
            # 印の分だけ通常の分類値を落とす。承認の対応付けと
            # 束縛の印しか無い場合は印を諦めてそちらを守る
            for key in reversed(list(base)):
                if not _protected_detail_key(key):
                    del base[key]
                    break
        if len(base) < 8 or "ledger_detail_invalid" in base:
            base["ledger_detail_invalid"] = True
        return base or {"ledger_detail_invalid": True}
    done = {**base, **dict(handler_items)}
    for key, value in base.items():
        if _protected_detail_key(key):
            done[key] = value
    # detail は短い分類値だけ。8件へ絞るときも承認の対応付けと
    # 束縛の印は落とさない
    if len(done) > 8:
        keep = [kv for kv in done.items()
                if _protected_detail_key(kv[0])]
        rest = [kv for kv in done.items()
                if not _protected_detail_key(kv[0])]
        done = dict((rest[:8 - len(keep)] + keep)
                    if len(keep) <= 8 else keep[:8])
    return done


def _mark_effect_mutated(done_detail):
    """done 行 detail へ effect_mutated の印を付ける。

    detail 上限8件でも承認の対応付けと束縛の印は落とさず、
    通常の分類値を1件落として印の分を空ける。
    """
    marked = (dict(_plain_detail_items(done_detail))
              if isinstance(done_detail, dict) else {})
    if len(marked) >= 8 and "effect_mutated" not in marked:
        for key in reversed(list(marked)):
            if not _protected_detail_key(key):
                del marked[key]
                break
    if len(marked) < 8 or "effect_mutated" in marked:
        marked["effect_mutated"] = True
    return marked


def _snapshot_operation(op):
    """判定対象を一度だけ読んだ素の Operation の写しにする。

    読むたびに値が変わる op (property 差し替え等) や __eq__ を
    差し替えた str サブクラスで、束縛確認・判定・ダイジェスト・
    handler が見る対象を食い違わせないため。欄の型が崩れている
    ものは None を返し、呼び出し側で blocked にする。台帳へ生で
    書く action・scope・target と、ハッシュ計算で厳密な UTF-8 を
    要する payload_text が書けない形 (単独サロゲート入り・上限
    超え) のものも同じく止める (intent の追記失敗で記録なしに
    止めたり、巨大な scope 等で台帳の1行を膨らませたりしない)。
    """
    try:
        action = _recordable_str(op.action, _MAX_RECORD_FIELD_CHARS)
        scope = _recordable_str(op.scope, _MAX_RECORD_FIELD_CHARS)
        target = _recordable_str(op.target, _MAX_RECORD_FIELD_CHARS)
        # 上限超えは素の写し・符号化の前に本体の長さで止める
        # (巨大な str サブクラスを複写してから落とさない)。
        # 文字数が上限内でも多バイト文字は符号化後の長さで測る
        payload_raw = op.payload_text
        if isinstance(payload_raw, str) \
                and str.__len__(payload_raw) <= _MAX_PAYLOAD_BYTES:
            payload_text = _plain_str(payload_raw)
            try:
                if len(payload_text.encode("utf-8")) \
                        > _MAX_PAYLOAD_BYTES:
                    payload_text = None
            except UnicodeEncodeError:
                payload_text = None
        else:
            payload_text = None
        trigger_raw = op.trigger_scope
        trigger_scope = (
            _plain_str(trigger_raw)
            if isinstance(trigger_raw, str)
            and str.__len__(trigger_raw) <= _MAX_RECORD_FIELD_CHARS
            else None)
        roots = op.allowed_roots
    except Exception:
        return None
    if None in (action, scope, target, payload_text, trigger_scope):
        return None
    if type(roots) not in (tuple, list) \
            or len(roots) > _MAX_ALLOWED_ROOTS:
        return None
    plain_roots = tuple(
        _plain_str(root)
        if isinstance(root, str)
        and str.__len__(root) <= _MAX_RECORD_FIELD_CHARS else None
        for root in roots)
    if None in plain_roots:
        return None
    return Operation(
        action=action, scope=scope, target=target,
        payload_text=payload_text, trigger_scope=trigger_scope,
        allowed_roots=plain_roots)


def _binding_detail(detail, binding):
    """束縛の印を gate 側で固定した detail の写しを返す。

    呼び出し側が effect_binding を渡しても差し替えられないよう
    印を先に入れ、承認の対応付けを優先して上限8件に収める。
    dict でない detail はそのまま返し、台帳側の検証で fail-closed
    にする (不正な detail を黙って捨てて実行しない)。
    """
    if detail is not None and not isinstance(detail, dict):
        return detail
    marked = {"effect_binding": binding}
    # dict 本体の写しで読み、キー・文字列の値は素の写しへ寄せる
    # (items / __eq__ を差し替えた subclass でも印を外したり
    # 重複キーで印を差し替えたり上限を超えたりできない)
    # __bool__ を差し替えた dict subclass で detail を無いことに
    # させない。本体が空かどうかは項目列自体で決まる
    items = _plain_detail_items(detail) if detail is not None else []
    ordered = ([kv for kv in items
                if type(kv[0]) is str
                and (kv[0].startswith("approval_")
                     or kv[0] == "approver")]
               + [kv for kv in items
                  if not (type(kv[0]) is str
                          and (kv[0].startswith("approval_")
                               or kv[0] == "approver"))])
    for key, value in ordered:
        # gate が付ける印は呼び出し側 detail では名乗れない
        if key in ("effect_binding", "effect_mutated",
                   "ledger_detail_invalid"):
            continue
        if len(marked) >= 8:
            break
        marked[key] = value
    return marked


def _detail_value_recordable(value) -> bool:
    """detail の値が台帳へそのまま書ける短い分類値か。

    ledger._check_detail と同じ上限に加え、巨大な整数 (JSON 化で
    桁数上限に当たる) や単独サロゲート入りの文字列 (UTF-8 で
    書けない) も書けないものとして扱う。型は素のものだけ認める
    (差し替えた __repr__ / __eq__ を台帳検証へ持ち込まない)。
    """
    if value is None or type(value) is bool:
        return True
    if type(value) is str:
        if len(value) > 64:
            return False
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return False
        return True
    if type(value) is int:
        return value.bit_length() <= 63
    if type(value) is float:
        return value == value and value not in (
            float("inf"), float("-inf"))
    return False


def _detail_recordable(detail) -> bool:
    """detail が台帳の検証を通る形か (None は detail 無しとして可)。"""
    if detail is None:
        return True
    if not isinstance(detail, dict) \
            or not 1 <= dict.__len__(detail) <= 8:
        return False
    for key, value in _plain_detail_items(detail):
        if type(key) is not str or not 1 <= len(key) <= 32:
            return False
        try:
            key.encode("utf-8")
        except UnicodeEncodeError:
            return False
        if not _detail_value_recordable(value):
            return False
    return True


def _sanitized_detail(detail, binding):
    """不正な detail を、記録できる最小の形へ寄せる。

    束縛の印と ledger_detail_invalid の印を必ず残し、承認の
    対応付けだけは個別に書ける形のものを引き継ぐ (消費済み
    カードと blocked 行の照合を壊さない)。不正な値そのものは
    台帳へ写さない。
    """
    marked = {"effect_binding": binding,
              "ledger_detail_invalid": True}
    if isinstance(detail, dict):
        for key, value in _plain_detail_items(detail):
            if len(marked) >= 8:
                break
            if type(key) is str and 1 <= len(key) <= 32 and (
                    key.startswith("approval_") or key == "approver") \
                    and _detail_value_recordable(value):
                try:
                    key.encode("utf-8")
                except UnicodeEncodeError:
                    continue
                marked[key] = value
    return marked


def _detail_binding(detail, default="binding_mismatch"):
    """detail に gate が付けた束縛の印があればその値を返す。"""
    if isinstance(detail, dict):
        for key, value in _plain_detail_items(detail):
            if key == "effect_binding" and value in (
                    "declared", "binding_mismatch"):
                return value
    return default


def execute_with(op: Operation, effect: EffectExecutor, *,
                 tier: str = "light", source: str, actor: str,
                 ai_called: bool = False,
                 recipient_allowlisted: bool = False,
                 reversible: bool = False,
                 ledger_path: str = ledger.DEFAULT_LEDGER,
                 tightening=None, detail: dict = None):
    """宣言した action と一致する作用だけを gate 経由で実行する。

    不一致・宣言不正では handler を呼ばず、blocked として台帳に
    残して GateBlocked を上げる。executor 名は宣言の名前に固定し、
    呼び出し側で別の実行者の作用として記録させない。判定対象は
    一度だけ読んだ素の写しで束縛・判定・実行し、handler へも
    その写しだけを渡す。台帳 detail の effect_binding は gate が
    固定し (束縛成立は declared、不成立は binding_mismatch)、
    呼び出し側・handler が削除済みの旧経路
    (legacy_unbound) を名乗って過去の利用集計を汚すことはできない。
    """
    tier = _plain_tier(tier)
    recipient_allowlisted = recipient_allowlisted is True
    reversible = reversible is True
    ai_called = ai_called is True
    source, actor, attribution_ok = _plain_attribution(source, actor)
    plain_path = _plain_ledger_path(ledger_path)
    snapshot = _snapshot_operation(op)
    if type(effect) is EffectExecutor:
        effect_name, effect_action, handler = (
            effect.name, effect.action, effect.handler)
    else:
        effect_name, effect_action, handler = "", None, None
    plain_name = _recordable_str(effect_name, _MAX_ATTRIBUTION_CHARS)
    bound = (
        snapshot is not None
        and attribution_ok
        and plain_path is not None
        and plain_name is not None and bool(plain_name.strip())
        and type(effect_action) is str
        and effect_action == snapshot.action
        and callable(handler))
    detail = _binding_detail(
        detail, "declared" if bound else "binding_mismatch")
    if not _detail_recordable(detail):
        # 不正な detail では intent も blocked も台帳へ書けず、
        # 止めた記録自体が消える。handler は呼ばず、印と有効な
        # 承認の対応付けだけ残した blocked 行を必ず書く
        bound = False
        detail = _sanitized_detail(detail, "binding_mismatch")
    if not bound:
        decision = policy.Decision(
            policy.BOUNDARY, "R-EFFECT-BINDING",
            "判定対象と宣言された作用が一致しないものは境界扱い",
            "effect executor binding mismatch")
        shown = snapshot if snapshot is not None else Operation("")
        if plain_path is not None:
            try:
                ledger.append(
                    plain_path, tier=tier, source=source, actor=actor,
                    action=shown.action,
                    decision=decision, input_text=shown.payload_text,
                    target=shown.target,
                    executor=plain_name or "",
                    ai_called=ai_called, result="blocked",
                    policy_version=policy.POLICY_VERSION,
                    effect_digest=shown.effect_digest(),
                    scope=shown.scope, detail=detail,
                    **ledger.checkpoint_kwargs_for(plain_path))
            except Exception:
                pass
        raise GateBlocked(decision)
    return _execute(
        snapshot, handler, tier=tier, source=source, actor=actor,
        executor=plain_name, ai_called=ai_called,
        recipient_allowlisted=recipient_allowlisted,
        reversible=reversible, ledger_path=plain_path,
        tightening=tightening, detail=detail)


def execute_with_approved(op: Operation, effect: EffectExecutor, *,
                          approval_cards, card_id: str, consumer: str,
                          tier: str = "light", source: str, actor: str,
                          ai_called: bool = False,
                          recipient_allowlisted: bool = False,
                          reversible: bool = None,
                          ledger_path: str = ledger.DEFAULT_LEDGER,
                          tightening=None, detail: dict = None,
                          now=None):
    """承認済みカードで boundary 操作を1回だけ実行する単一の口。

    順序と失敗時の扱い:
      1. 束縛・detail・記録先の形を先に確かめる。不正なら
         execute_with と同じく blocked を記録し、カードは消費しない。
      2. 現行 policy で判定する。deny (credential_access /
         policy_change 等) は承認があっても blocked で、カードは
         消費しない。allow なら承認は不要なので消費せず通常経路で
         実行する。
      3. boundary のときだけ、台帳へ intent を書ける状態を
         確かめてからカードを消費する (書けない状態では未消費
         のまま GateBlocked、復旧後に同じ承認で再開できる)。
         consume が digest
         一致・期限内・未消費・現行判定の再検証 (deny 化・allow 化・
         ルール変更では消費しない) をロックの中で確定させるため、
         同じカードの二重実行はここで止まる。消費できない場合は
         blocked を記録して GateBlocked を上げ、handler は呼ばない。
         blocked 行の detail は approval_attempt / approval_outcome
         で残し、approval_id は使わない (失敗した試行の行が、後の
         正規の消費と reconcile_consumed の照合を壊さないため)。
         カード保存自体の失敗 (OSError) も handler 未実行の
         GateBlocked とし、差し替え前 (approved のまま、再開可)
         と差し替え後の固定失敗 (consumed のまま、
         consumed_no_intent 分類) はカード状態で区別する。
      4. 消費が確定してから intent 行を書き、handler を呼び、
         done / failed を同じ task_id で残す。intent / done /
         failed の detail には approval_id / approval_digest /
         approver / approval_execution を固定し、承認消費と実行の
         対応を台帳から追えるようにする。判定は boundary のまま
         記録する (policy の既定判定は緩めない)。
      5. 消費後に intent を書けない場合は未実行のまま GateBlocked。
         カードは消費済みのまま戻さず、reconcile_consumed の
         consumed_no_intent 分類から人の確認・再発行へ回す。
         handler が例外を上げたら failed を残して元の例外を上げ、
         カードは消費済みのまま (自動再試行しない)。done 記録
         失敗 (DoneRecordError) と TimeoutError は作用の有無が
         分からないため、カードへ effect_uncertain を保持してから
         元の例外を上げる。
    """
    # approval_cards は gate を import するため、循環を避けて遅延読込。
    # 置き場の型そのものを確かめ、consume を名乗るだけの偽物では
    # 承認済み実行にしない
    from . import approval_cards as _approval_cards

    tier = _plain_tier(tier)
    recipient_allowlisted = recipient_allowlisted is True
    ai_called = ai_called is True
    plain_card_id = _recordable_str(card_id, 64)
    plain_consumer = _recordable_str(consumer, _MAX_ATTRIBUTION_CHARS)
    snapshot = _snapshot_operation(op)

    def blocked_via_execute_with(attempt_detail=None):
        # 束縛不正・deny・承認なし等は通常経路へ委ね、blocked の
        # 記録と GateBlocked を execute_with に一本化する。boundary /
        # deny では handler は呼ばれない
        merged = detail
        if attempt_detail:
            base = dict(_plain_detail_items(detail)) \
                if isinstance(detail, dict) else {}
            merged = {**base, **attempt_detail}
        return execute_with(
            op, effect, tier=tier, source=source, actor=actor,
            ai_called=ai_called,
            recipient_allowlisted=recipient_allowlisted,
            reversible=reversible is True,
            ledger_path=ledger_path, tightening=tightening,
            detail=merged)

    attempt = {}
    if plain_card_id:
        attempt = {"approval_attempt": plain_card_id,
                   "approval_outcome": "unusable"}

    # 束縛・帰属・記録先・detail の形が崩れていれば、消費前に止める
    source_plain, actor_plain, attribution_ok = _plain_attribution(
        source, actor)
    plain_path = _plain_ledger_path(ledger_path)
    if type(effect) is EffectExecutor:
        effect_name, effect_action, handler = (
            effect.name, effect.action, effect.handler)
    else:
        effect_name, effect_action, handler = "", None, None
    plain_name = _recordable_str(effect_name, _MAX_ATTRIBUTION_CHARS)
    bound = (
        snapshot is not None
        and attribution_ok
        and plain_path is not None
        and plain_name is not None and bool(plain_name.strip())
        and type(effect_action) is str
        and effect_action == snapshot.action
        and callable(handler))
    if not bound or not _detail_recordable(
            _binding_detail(detail, "declared")):
        return blocked_via_execute_with(attempt)

    # カードの reversible を判定条件に使う (consume の再検証と揃える)。
    # 読めないカードは reversible=False で判定し、消費段階で止める
    card = None
    if type(approval_cards) is _approval_cards.ApprovalCards \
            and plain_card_id:
        try:
            card = approval_cards.get(plain_card_id)
        except Exception:
            card = None
    eval_reversible = (
        card.reversible if reversible is None and card is not None
        else reversible is True)
    decision = evaluate_operation(
        snapshot, tier,
        recipient_allowlisted=recipient_allowlisted,
        reversible=eval_reversible, tightening=tightening)

    if decision.verdict == policy.ALLOW:
        # 承認は不要。消費せず通常経路で実行する
        return execute_with(
            snapshot, effect, tier=tier, source=source, actor=actor,
            ai_called=ai_called,
            recipient_allowlisted=recipient_allowlisted,
            reversible=eval_reversible,
            ledger_path=plain_path, tightening=tightening,
            detail=detail)
    if decision.verdict == policy.DENY or card is None \
            or not plain_consumer or not plain_consumer.strip() \
            or len(card.decided_by) > 64 or len(card.id) > 64:
        # deny は承認でも通さない。カードが無い・消費者が無い・
        # 台帳 detail (値64字上限) へ承認の対応付けを正確に
        # 残せない場合も、消費せず blocked で止める
        return blocked_via_execute_with(attempt)

    # 消費前に台帳へ intent を書ける状態か確かめる。
    # 壊れた台帳・開けない記録先で先に消費すると、handler
    # 未実行でも承認が焼けて復旧後に再開できない。確認で
    # 落ちたらカード未消費のまま GateBlocked (blocked 行も
    # 同じ台帳へは書けないため記録なしで止める)。確認後に
    # 状態が変わる競合で intent が落ちた場合は従来どおり
    # consumed_no_intent として人の確認へ回す
    try:
        ledger.assert_appendable(
            plain_path, **ledger.checkpoint_kwargs_for(plain_path))
    except Exception as exc:
        raise GateBlocked(
            decision,
            f"ledger unavailable: {type(exc).__name__}") from None

    try:
        consumed = approval_cards.consume(
            plain_card_id, snapshot, consumer=plain_consumer.strip(),
            now=now, tier=tier, tightening=tightening,
            recipient_allowlisted=recipient_allowlisted,
            reversible=reversible)
    except (PermissionError, ValueError) as exc:
        # digest 不一致・期限切れ・消費済み・未承認・再検証での
        # deny 化 / allow 化 / ルール変更。blocked を記録して止める。
        # 通常経路へ委ねると、allow 化した操作では handler が
        # 呼ばれてしまうため、ここで直接 blocked 行を書く
        base = dict(_plain_detail_items(detail)) \
            if isinstance(detail, dict) else {}
        row_detail = _binding_detail({**base, **attempt}, "declared")
        if not _detail_recordable(row_detail):
            row_detail = _sanitized_detail(row_detail, "declared")
        try:
            ledger.append(
                plain_path, tier=tier, source=source_plain,
                actor=actor_plain, action=snapshot.action,
                decision=decision, input_text=snapshot.payload_text,
                target=snapshot.target, executor=plain_name,
                ai_called=ai_called, result="blocked",
                policy_version=policy.POLICY_VERSION,
                effect_digest=snapshot.effect_digest(),
                scope=snapshot.scope, detail=row_detail,
                **ledger.checkpoint_kwargs_for(plain_path))
        except Exception:
            pass
        raise GateBlocked(
            decision,
            f"approval unusable: {type(exc).__name__}") from None
    except OSError as exc:
        # カード保存 (fsync / 差し替え) の失敗。handler は未実行。
        # 差し替え前ならカードは approved のまま、差し替え後の
        # ディレクトリ固定失敗なら consumed のまま残る。どちらも
        # 呼び出し側がカード状態を見て再開可否を決められるよう
        # GateBlocked に寄せる (生の OSError だと engine が
        # handler 失敗と読み替えてタスクを failed にし、未実行
        # なのに復旧後の再開ができなくなる)。
        # PermissionError は OSError の子のため上の節が先に受ける
        raise GateBlocked(
            decision,
            f"approval card unavailable: {type(exc).__name__}") from None

    approval_detail = {
        "approval_id": consumed.id,
        "approval_digest": consumed.effect_digest,
        "approver": consumed.decided_by,
        "approval_execution": True,
    }
    base = dict(_plain_detail_items(detail)) \
        if isinstance(detail, dict) else {}
    final_detail = _binding_detail(
        {**base, **approval_detail}, "declared")
    try:
        return _execute(
            snapshot, handler, tier=tier, source=source_plain,
            actor=actor_plain, executor=plain_name,
            ai_called=ai_called,
            recipient_allowlisted=recipient_allowlisted,
            reversible=consumed.reversible, ledger_path=plain_path,
            tightening=tightening, detail=final_detail, approved=True)
    except (DoneRecordError, TimeoutError) as exc:
        # 作用が起きた可能性を排除できない。消費済みカードへ
        # effect_uncertain を保持し、人の外部確認まで再発行・
        # 再試行させない。保持の失敗で元の例外を差し替えない
        reason = ("done_record_failed"
                  if isinstance(exc, DoneRecordError) else "timeout")
        try:
            approval_cards.mark_effect_uncertain(
                consumed.id, reason_class=reason, now=now)
        except Exception:
            pass
        raise
