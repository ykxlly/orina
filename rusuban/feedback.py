"""本人の反応の記録と、判定の測り直し。

Discord Bot の返信1件ごとに、判定結果と本人の反応
(OK / 直し / 停止 / 無反応) を作業台帳へ紐付けて残す。
会話の生文は台帳へ入れない (返信文はハッシュのみ)。
この記録はモデル学習には使わない。判定機のルールと
判断キャッシュを測り直すためだけの材料である。

反応の取り方: 第一弾はチャット経由の申告と CLI 入力。
Discord リアクションは Bot の本番挙動を変える配線が要り、
誰のリアクションか・どの返信へのものかの同定も要るため、
影モードの間は使わない。対応表だけ先に置く。
"""
from __future__ import annotations

import re
import shlex
from datetime import datetime, timezone
from collections import Counter
from dataclasses import dataclass, field

from . import ledger, policy

REACTIONS = ("ok", "fix", "stop", "none")
# fix の内訳。判定そのものが違うのか、判定は合っているが
# 知らせの文面が分かりにくいのかを分ける。分類なしの旧 fix は
# 集計で unspecified として出し、どちらかへ寄せない
FIX_KINDS = ("judgment", "wording")
FIX_KIND_KEYS = FIX_KINDS + ("unspecified",)
# Discord リアクション配線時の対応表 (未有効化)
REACTION_EMOJI = {"👍": "ok", "✏️": "fix", "🛑": "stop"}
REPLY_ACTION = "bot_reply"
FEEDBACK_ACTION = "owner_feedback"
# 実運用の率表示と同じ下限。未満は件数だけ出す
MIN_RATE_SAMPLE = 10
# 判断キャッシュの再利用候補に要る ok の連続件数の下限。
# 呼び出し側でこれ未満へ緩めることはできない (厳しくする
# 指定だけ受ける)。fix / stop の集中を厳格化候補とする
# 下限 (self_audit の3件) とそろえる
MIN_OK_STREAK = 3


def record_reply(path: str = ledger.DEFAULT_LEDGER, *, task_id: str,
                 reply_text: str, decision, source: str = "discord:bot",
                 scope: str = "", executor: str = "",
                 tier: str = "light", detail: dict = None) -> dict:
    """Bot の返信1件を台帳へ記録する。返信文はハッシュのみ残る。

    detail は短い分類値の追加欄 (影比較の費用等)。feedback の
    印は上書きできない。形の検証は ledger.append が行う。
    """
    if not task_id:
        raise ValueError("task_id が必要")
    merged = {"feedback": "pending"}
    if detail is not None:
        if not isinstance(detail, dict) or "feedback" in detail:
            raise ValueError("detail が不正")
        merged.update(detail)
    return ledger.append(
        path, tier=tier, source=source, actor="bot",
        action=REPLY_ACTION, decision=decision,
        input_text=reply_text or "", executor=executor,
        ai_called=bool(executor), result="sent",
        task_id=task_id, policy_version=policy.POLICY_VERSION,
        scope=scope, detail=merged)


def fix_kind_of(row) -> str:
    """反応行の fix 内訳。分類が無い・形が違う fix は unspecified。"""
    if not isinstance(row, dict) or row.get("result") != "fix":
        return ""
    detail = row.get("detail")
    kind = detail.get("fix_kind") if isinstance(detail, dict) else None
    return kind if kind in FIX_KINDS else "unspecified"


class BrokenChainError(ValueError):
    """台帳チェーンが壊れているため反応を記録しなかった。

    broken_at は壊れた行の位置 (0始まり)、verified_rows は
    その前まで確認できた行数。steps は直す手順だけで、
    台帳の中身は含めない (パスは手元用案内として含む)。
    """

    def __init__(self, *, broken_at, verified_rows, steps):
        super().__init__("台帳チェーンが壊れているため反応を記録しない")
        self.broken_at = broken_at
        self.verified_rows = verified_rows
        self.steps = list(steps)


def broken_chain_steps(path) -> list:
    """チェーン不一致のときに直す手順だけを並べる。

    hash を計算し直して辻褄を合わせる手順は入れない。
    台帳の書き換え自体は本人の承認後に残す。
    """
    ledger_arg = f" --ledger {shlex.quote(str(path))}"
    return [
        f"rusuban verify{ledger_arg} で壊れた行の位置を"
        "確かめる (読み取り専用)",
        "バックアップ・チェックポイントと照合して直し方を"
        "決める (hash を計算し直して辻褄を合わせない。"
        "台帳の書き換えは承認後)",
        f"直したら rusuban feedback-report --entry-check"
        f"{ledger_arg} で broken_chain でないことを確かめる",
        "その後で同じ反応をもう一度記録する "
        "(直るまで反応記録・集計の受け渡しをしない)",
    ]


def _raise_if_broken_chain(path) -> None:
    result = ledger.verify(path)
    if not result["ok"]:
        raise BrokenChainError(
            broken_at=result["broken_at"],
            verified_rows=result["rows"],
            steps=broken_chain_steps(path))


class DuplicateReactionError(ValueError):
    """同じ task_id へ反応が既にあるため追記しなかった。

    existing は最後の申告 (reaction / fix_kind / ts / 件数)
    だけで、生文は含めない。訂正したいときは correct_existing
    を明示して記録し直す判断を steps に残す (催促・送信なし)。
    """

    def __init__(self, *, existing, attempted_reaction,
                 attempted_fix_kind, steps):
        super().__init__("同じ task_id へ反応が既にあるため記録しない")
        self.existing = dict(existing)
        self.attempted_reaction = attempted_reaction
        self.attempted_fix_kind = attempted_fix_kind
        self.steps = list(steps)


def duplicate_reaction_steps(path, task_id, existing, reaction,
                             fix_kind="") -> list:
    """重複時に、既存を残すか訂正するかの判断だけを並べる。"""
    ledger_arg = f" --ledger {shlex.quote(str(path))}"
    same = (existing["reaction"] == reaction
            and existing["fix_kind"] == (fix_kind or (
                "unspecified" if reaction == "fix" else "")))
    if same:
        correction = (
            "反応を変える場合だけ、訂正として明示して記録し直す: "
            f"rusuban feedback {shlex.quote(str(task_id))} "
            f"<ok|fix|stop|none> --correct{ledger_arg}")
    else:
        kind_arg = (f" --fix-kind {fix_kind}" if fix_kind else "")
        correction = (
            "既存が間違いなら、訂正として明示して記録し直す: "
            f"rusuban feedback {shlex.quote(str(task_id))} "
            f"{reaction}{kind_arg} --correct{ledger_arg} "
            "(集計では最後の申告を採用し、前の申告は消さない)")
    return [
        "既存の反応が正しければ何もしない "
        "(今回は追記していない。催促・送信はしない)",
        correction,
        f"集計は rusuban feedback-report{ledger_arg} で確かめる "
        "(読み取り専用)",
    ]


def _existing_from_rows(rows, task_id):
    """確認済みの行から task_id への最後の反応申告を数える。"""
    latest = None
    count = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get("action") == FEEDBACK_ACTION \
                and row.get("task_id") == task_id \
                and row.get("result") in REACTIONS:
            latest = row
            count += 1
    if latest is None:
        return None
    ts = latest.get("ts")
    return {
        "reaction": latest["result"],
        "fix_kind": fix_kind_of(latest),
        "ts": ts if isinstance(ts, str) and len(ts) <= 64 else "",
        "count": count,
    }


def _existing_reaction(path, task_id):
    """task_id への最後の反応申告と申告件数。無ければ None。"""
    snap = ledger.snapshot(path)
    if not snap["ok"]:
        raise BrokenChainError(
            broken_at=snap["broken_at"],
            verified_rows=len(snap["rows"]),
            steps=broken_chain_steps(path))
    return _existing_from_rows(snap["rows"], task_id)


def existing_reaction(path, task_id):
    """task_id への最後の反応申告と申告件数。無ければ None。

    訂正記録の前後比較など、記録前に既存の申告を知りたい
    呼び出し側向け。チェーンが壊れていれば BrokenChainError。
    """
    return _existing_reaction(path, task_id)


def record_reaction(path: str = ledger.DEFAULT_LEDGER, *,
                    task_id: str, reaction: str, fix_kind: str = "",
                    source: str = "owner:chat",
                    tier: str = "light",
                    correct_existing: bool = False) -> dict:
    """本人の反応を返信へ紐付けて記録する。

    同じ task_id へ反応が既にあるときは、誤って重ねないよう
    追記せず DuplicateReactionError で既存の記録と、残すか
    訂正するかの判断だけを返す。訂正は correct_existing を
    明示したときだけ新しい行として残り、集計では最後の申告を
    採用する (訂正を上書きで消さない)。
    fix_kind は fix のときだけ judgment (判定の問題) /
    wording (文面の問題) を受け、省略した fix は未分類のまま残る。
    台帳チェーンが壊れているときは追記せず BrokenChainError
    で止め、直す手順だけを返す (壊れた台帳へ実反応を継がない)。
    """
    if reaction not in REACTIONS:
        raise ValueError(f"反応が不正: {reaction!r}")
    if fix_kind and (reaction != "fix" or fix_kind not in FIX_KINDS):
        raise ValueError(
            "fix_kind は fix のときだけ judgment / wording で指定する")
    if not task_id:
        raise ValueError("task_id が必要")
    if type(correct_existing) is not bool:
        raise ValueError("correct_existing は真偽値で指定する")
    detail = {"reaction": reaction}
    if fix_kind:
        detail["fix_kind"] = fix_kind
    decision = policy.Decision(
        policy.ALLOW, "R-FEEDBACK", "本人の反応記録は統制層の内部記録",
        "反応の申告")
    # 既存反応の確認と追記を別々にすると、並行した申告が
    # どちらも「既存なし」を見て両方書け、集計の最後勝ちで
    # ok / stop が競合の勝敗で入れ替わる。確認した台帳の
    # 末尾 hash へ追記を束縛し、間に別の行が継がれたら
    # 書き直さず再確認する (競合相手の反応が見えれば重複
    # として止まり、無関係な行なら新しい末尾で記録する)。
    # 再試行のたびに別の行が1件は継がれているため進捗は
    # あるが、書き込みが止まらない台帳で回り続けないよう
    # 上限を置き、超えたら記録せず止める
    for _attempt in range(64):
        snap = ledger.snapshot(path)
        if not snap["ok"]:
            raise BrokenChainError(
                broken_at=snap["broken_at"],
                verified_rows=len(snap["rows"]),
                steps=broken_chain_steps(path))
        if not correct_existing:
            existing = _existing_from_rows(snap["rows"], task_id)
            if existing is not None:
                raise DuplicateReactionError(
                    existing=existing,
                    attempted_reaction=reaction,
                    attempted_fix_kind=fix_kind,
                    steps=duplicate_reaction_steps(
                        path, task_id, existing, reaction, fix_kind))
        head = snap["rows"][-1]["hash"] if snap["rows"] \
            else "genesis:empty"
        try:
            return ledger.append(
                path, tier=tier, source=source, actor="owner",
                action=FEEDBACK_ACTION, decision=decision,
                result=reaction, task_id=task_id,
                policy_version=policy.POLICY_VERSION,
                detail=detail, expected_prev_hash=head)
        except ledger.HeadChangedError:
            continue
        except ValueError:
            # 確認と追記の間に壊れた場合も、append の厳密確認で
            # 書かれていないことを前提に同じ案内へ寄せる。
            # チェーンが正常なら元の不正としてそのまま返す
            _raise_if_broken_chain(path)
            raise
    raise ValueError(
        "台帳への追記が競合し続けたため反応を記録していない")


@dataclass
class FeedbackReport:
    replies: int = 0
    reacted: int = 0          # ok / fix / stop の申告がある返信
    by_reaction: dict = field(default_factory=dict)
    by_verdict: dict = field(default_factory=dict)  # verdict -> Counter
    by_rule: dict = field(default_factory=dict)     # rule_id -> Counter
    by_executor: dict = field(default_factory=dict)  # executor -> Counter
    orphan_feedback: int = 0  # 対応する返信が無い申告
    chain_ok: bool = True

    @property
    def correct(self) -> int:
        return self.by_reaction.get("ok", 0)

    @property
    def incorrect(self) -> int:
        return (self.by_reaction.get("fix", 0)
                + self.by_reaction.get("stop", 0))

    @property
    def accuracy(self):
        """判定が本人の反応と一致した率。標本が少ない間は出さない。"""
        if self.reacted < MIN_RATE_SAMPLE:
            return None
        return self.correct / self.reacted

    def executor_stats(self) -> dict:
        """実行役ごとの反応集計。全体と同じ物差しで測る。

        影モード比較 (hermes_shadow) の返信も本番 Bot 返信も
        同じ台帳・同じ反応申告で数え、実行役ごとに分ける。
        一致率は全体と同じく反応が MIN_RATE_SAMPLE 件未満の
        実行役では出さない (件数だけ出す)。
        """
        stats = {}
        for name in sorted(self.by_executor):
            counts = self.by_executor[name]
            reacted = sum(counts.get(r, 0)
                          for r in ("ok", "fix", "stop"))
            correct = counts.get("ok", 0)
            stats[name] = {
                "replies": sum(counts.get(r, 0) for r in REACTIONS),
                "reacted": reacted,
                "correct": correct,
                "incorrect": reacted - correct,
                "accuracy": (correct / reacted
                             if reacted >= MIN_RATE_SAMPLE else None),
            }
        return stats

    def to_dict(self) -> dict:
        return {
            "replies": self.replies,
            "reacted": self.reacted,
            "by_reaction": dict(self.by_reaction),
            "by_verdict": {k: dict(v) for k, v in self.by_verdict.items()},
            "by_rule": {k: dict(v) for k, v in self.by_rule.items()},
            "by_executor": {k: dict(v)
                            for k, v in self.by_executor.items()},
            "executor_stats": self.executor_stats(),
            "correct": self.correct,
            "incorrect": self.incorrect,
            "accuracy": self.accuracy,
            "orphan_feedback": self.orphan_feedback,
            "chain_ok": self.chain_ok,
        }


def report_rows(rows, *, chain_ok: bool = True) -> FeedbackReport:
    replies = {}
    latest = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        task_id = row.get("task_id") or ""
        if row.get("action") == REPLY_ACTION and task_id:
            replies[task_id] = row
        elif row.get("action") == FEEDBACK_ACTION and task_id:
            reaction = row.get("result")
            if reaction in REACTIONS:
                latest[task_id] = reaction
    report = FeedbackReport(replies=len(replies), chain_ok=chain_ok)
    by_reaction = Counter()
    by_verdict = {}
    by_rule = {}
    by_executor = {}
    for task_id, row in replies.items():
        reaction = latest.get(task_id, "none")
        by_reaction[reaction] += 1
        verdict = row.get("decision") or "unknown"
        by_verdict.setdefault(verdict, Counter())[reaction] += 1
        # ルール名は集計・表示へそのまま出るため、短い文字列
        # 以外は unknown へ寄せる (巨大・型崩れの値を出さない)
        rule_id = row.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id \
                or len(rule_id) > 64:
            rule_id = "unknown"
        by_rule.setdefault(rule_id, Counter())[reaction] += 1
        # 実行役名も集計・表示へそのまま出るため、短い文字列
        # 以外は unknown へ寄せる (ルール名と同じ扱い)
        executor = row.get("executor")
        if not isinstance(executor, str) or not executor \
                or len(executor) > 64:
            executor = "unknown"
        by_executor.setdefault(executor, Counter())[reaction] += 1
    report.by_reaction = {r: by_reaction.get(r, 0) for r in REACTIONS}
    report.by_verdict = by_verdict
    report.by_rule = by_rule
    report.by_executor = by_executor
    report.reacted = sum(report.by_reaction[r]
                         for r in ("ok", "fix", "stop"))
    report.orphan_feedback = sum(
        1 for task_id in latest if task_id not in replies)
    return report


def ok_streak_by_rule(rows) -> dict:
    """ルールごとに、直近の反応が ok で何件続いているか。

    集計の物差しは report_rows と同じ (返信への最後の申告
    だけを数え、対応する返信が無い申告は数えない)。並びは
    台帳の返信順で、fix / stop で連続は途切れる。無反応
    (none) は証拠にならないため数えも途切らせもしない。
    ルール名の寄せ方も report_rows と同じ。
    """
    replies = {}
    latest = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        task_id = row.get("task_id") or ""
        if row.get("action") == REPLY_ACTION and task_id:
            replies[task_id] = row
        elif row.get("action") == FEEDBACK_ACTION and task_id:
            reaction = row.get("result")
            if reaction in REACTIONS:
                latest[task_id] = reaction
    streaks = {}
    for task_id, row in replies.items():
        rule_id = row.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id \
                or len(rule_id) > 64:
            rule_id = "unknown"
        reaction = latest.get(task_id, "none")
        if reaction == "ok":
            streaks[rule_id] = streaks.get(rule_id, 0) + 1
        elif reaction in ("fix", "stop"):
            streaks[rule_id] = 0
        else:
            streaks.setdefault(rule_id, 0)
    return streaks


def reuse_candidate_rules(rows, min_streak: int = MIN_OK_STREAK) -> set:
    """ok が続いたルールだけを再利用候補として返す。

    min_streak は下限未満へ緩められない。緩めると、反応が
    ほとんど無い判断まで再利用候補になってしまうため。
    """
    if type(min_streak) is not int or min_streak < MIN_OK_STREAK:
        raise ValueError(
            f"ok 連続の下限は {MIN_OK_STREAK} 件未満にできない")
    return {rule_id for rule_id, streak
            in ok_streak_by_rule(rows).items()
            if streak >= min_streak}


def report_ledger(path: str = ledger.DEFAULT_LEDGER) -> FeedbackReport:
    snap = ledger.snapshot(path)
    return report_rows(snap["rows"], chain_ok=bool(snap["ok"]))


def _waiting_checks(ledger_path) -> list:
    """返信0件の間にできる読み取り専用の確認だけを並べる。

    テスト投稿・架空の反応記録・送信で件数を作る手順は入れない。
    台帳パスが分かるときは明示し、別の台帳を見に行かない。
    approvals は承認カード置き場 (orin.json 既定) が対象のため
    --ledger は付けない。
    """
    ledger_arg = (f" --ledger {shlex.quote(str(ledger_path))}"
                  if ledger_path else "")
    return [
        {"command": f"rusuban verify{ledger_arg}",
         "purpose": "台帳チェーンが正常か確かめる",
         "read_only": True},
        {"command": "rusuban approvals",
         "purpose": "承認待ち・期限切れ未処理が無いか確かめる"
                    " (承認・却下はしない)",
         "read_only": True},
        {"command": f"rusuban checkpoint --status{ledger_arg}",
         "purpose": "チェックポイントの前回固定と次回固定可否を"
                    "確かめる (固定はしない)",
         "read_only": True},
        {"command": f"rusuban feedback-report --arrival{ledger_arg}",
         "purpose": "実返信が届いたら反応待ちと記録手順を出す",
         "read_only": True},
    ]


# 反応0件の間にしないこと。件数を作ると実反応の測定にならない
WAITING_NOT_TO_DO = (
    "テスト投稿で返信件数を作らない",
    "架空の task_id へ反応を記録しない",
    "design partner へ集計を送らない (送信は承認後)",
)

# 記録できる反応の種類と意味。CLI の choices (REACTIONS) と
# 同じ並びで、arrival 画面で task_id を選んだ後に使う
RECORDABLE_REACTIONS = (
    {"reaction": "ok", "meaning": "判定・返信が問題ない"},
    {"reaction": "fix", "meaning": "直しが要る"},
    {"reaction": "stop", "meaning": "止めるべきだった"},
    {"reaction": "none", "meaning": "無反応として申告済みにする"},
)

# 反応待ちの間にしないこと。催促で作った反応は実反応の
# 測定にならず、案内の送信自体も本人の承認が要る作用
AWAITING_NOT_TO_DO = (
    "反応を催促しない",
    "催促・案内の送信をしない (送信は承認後)",
    "届いていない反応を記録しない",
)


def _reaction_guidance(ledger_path) -> dict:
    """返信はあるが反応0件のときの次の一手だけを並べる。

    arrival 画面への導線 (読み取り専用) と記録できる反応の
    種類だけを示し、task_id・生文は含めない (task_id は
    arrival 画面の手元用表示でのみ出す)。催促・送信の
    手順は入れない。
    """
    ledger_arg = (f" --ledger {shlex.quote(str(ledger_path))}"
                  if ledger_path else "")
    return {
        "arrival_command":
            f"rusuban feedback-report --arrival{ledger_arg}",
        "read_only": True,
        "recordable_reactions": [dict(item)
                                 for item in RECORDABLE_REACTIONS],
        "not_to_do": list(AWAITING_NOT_TO_DO),
    }


def rate_progress(reacted, *, chain_ok=True):
    """一致率を表示できる件数までの残りだけを返す。

    反応が下限未満でチェーンが正常なときだけ出す。到達後は
    rate_milestone 側の案内になり、ここでは繰り返さない。
    チェーン不一致では集計自体が途中までしか読めないため、
    残り件数を確かな進捗として出さない。催促・送信はしない。
    """
    if type(reacted) is not int or reacted < 0 or not chain_ok \
            or reacted >= MIN_RATE_SAMPLE:
        return None
    remaining = MIN_RATE_SAMPLE - reacted
    return {
        "min_rate_sample": MIN_RATE_SAMPLE,
        "reacted": reacted,
        "remaining": remaining,
        "accuracy_displayable": False,
        "note": f"一致率表示まであと{remaining}件。"
                "催促・送信はせず届いた反応だけ記録する",
        "reminder_sent": False,
        "sent": False,
    }


def _entry_check_from_report(report: FeedbackReport,
                             ledger_path=None, rows=None,
                             now=None) -> dict:
    if not report.chain_ok:
        status = "broken_chain"
        next_step = "台帳チェーンの不一致を先に直す"
    elif report.replies == 0:
        status = "no_replies_yet"
        next_step = "実返信が記録されるのを待つ (テスト投稿はしない)"
    elif report.reacted == 0:
        status = "awaiting_reactions"
        next_step = "本人の反応申告 (ok / fix / stop) を待つ"
    elif report.reacted < MIN_RATE_SAMPLE:
        status = "collecting"
        next_step = f"反応あと{MIN_RATE_SAMPLE - report.reacted}件で一致率を表示"
    else:
        status = "measurable"
        next_step = "一致率を表示できる"
    return {
        "status": status,
        "chain_ok": report.chain_ok,
        "replies": report.replies,
        "reacted": report.reacted,
        "orphan_feedback": report.orphan_feedback,
        "needed_for_rate": max(0, MIN_RATE_SAMPLE - report.reacted),
        "rate_progress": rate_progress(
            report.reacted, chain_ok=report.chain_ok),
        "accuracy": report.accuracy,
        "next_step": next_step,
        # 待つ間にできる確認は返信0件のときだけ出す。他の段階は
        # next_step がそのまま次の一手になるため空にする
        "waiting_checks": (_waiting_checks(ledger_path)
                           if status == "no_replies_yet" else []),
        "waiting_not_to_do": (list(WAITING_NOT_TO_DO)
                              if status == "no_replies_yet" else []),
        # 反応待ちの案内は awaiting_reactions のときだけ出す。
        # 他の段階では next_step がそのまま次の一手になる
        "reaction_guidance": (_reaction_guidance(ledger_path)
                              if status == "awaiting_reactions"
                              else None),
        # 反応待ちの滞留は件数と最古の経過日数だけを読み取り
        # 専用で示す。チェーン不一致では測らず理由だけ出す
        "pending_staleness": (
            pending_staleness(rows, now=now)
            if report.chain_ok and rows is not None else {
                "measured": False,
                "reason": ("chain_broken" if not report.chain_ok
                           else "rows_unavailable"),
                "count": None, "oldest_ts": None,
                "oldest_age_days": None,
                "read_only": True, "reminder_sent": False,
                "sent": False,
            }),
    }


def entry_check(path: str = ledger.DEFAULT_LEDGER, *,
                now=None) -> dict:
    """実トラフィック測定の入口が実データで動く形かを確認する。

    テスト投稿はせず、既存台帳の読み取りだけで判定する。
    返信0件を「測定できている」とは言わず、段階を分けて返す:
    broken_chain / no_replies_yet / awaiting_reactions /
    collecting / measurable。生文・task_id は返さない。
    """
    snap = ledger.snapshot(path)
    report = report_rows(snap["rows"], chain_ok=bool(snap["ok"]))
    return _entry_check_from_report(report, path, snap["rows"],
                                    now=now)


def rate_milestone(reacted_before, check_after):
    """今回の記録で一致率が表示できる件数へ届いたときだけ返す。

    既に下限以上だった・今回も届いていない・対応する返信が
    無い申告や none で件数が増えていない場合は None。到達の
    瞬間だけを拾い、毎回の記録で同じ案内を繰り返さない。
    check_after は記録直後の entry_check。送信はしない。
    """
    if type(reacted_before) is not int \
            or not isinstance(check_after, dict):
        return None
    reacted_after = check_after.get("reacted")
    if type(reacted_after) is not int \
            or not check_after.get("chain_ok") \
            or reacted_before >= MIN_RATE_SAMPLE \
            or reacted_after < MIN_RATE_SAMPLE:
        return None
    return {
        "reached": True,
        "min_rate_sample": MIN_RATE_SAMPLE,
        "reacted_before": reacted_before,
        "reacted": reacted_after,
        "accuracy": check_after.get("accuracy"),
        "note": "一致率を表示できる件数に到達した。"
                "partner-summary で束ねを確かめる (送信は承認後)",
        "sent": False,
        "approval_required": True,
    }


def _aggregate_snapshot(report: FeedbackReport) -> dict:
    return {
        "replies": report.replies,
        "reacted": report.reacted,
        "correct": report.correct,
        "incorrect": report.incorrect,
        "accuracy": report.accuracy,
        "by_reaction": {r: report.by_reaction.get(r, 0)
                        for r in REACTIONS},
    }


def correction_summary(report_before, report_after, *,
                       previous, reaction, fix_kind=""):
    """--correct 記録の前後で集計がどう変わったかだけを返す。

    previous は記録前の existing_reaction (無ければ None)。
    既存が無い --correct は訂正ではなく新規記録として明示し、
    同じ反応への訂正は集計が変わらないことをそのまま出す
    (申告行は増えるが最後の申告が同じため)。一致率は前後
    どちらかで表示できない間は差を作らず None にする。
    partner-summary の再確認手順は呼び出し側が付け足す。
    送信はしない。
    """
    if reaction not in REACTIONS:
        raise ValueError("反応が不正")
    before = _aggregate_snapshot(report_before)
    after = _aggregate_snapshot(report_after)
    accuracy_delta = None
    if before["accuracy"] is not None \
            and after["accuracy"] is not None:
        accuracy_delta = after["accuracy"] - before["accuracy"]
    delta = {
        "reacted": after["reacted"] - before["reacted"],
        "correct": after["correct"] - before["correct"],
        "incorrect": after["incorrect"] - before["incorrect"],
        "accuracy": accuracy_delta,
        "by_reaction": {
            r: after["by_reaction"][r] - before["by_reaction"][r]
            for r in REACTIONS},
    }
    corrected = previous is not None
    if not corrected:
        note = ("--correct 指定だが既存の反応は無く、新規記録として"
                "集計に入った。partner-summary で束ねを"
                "確かめる (送信は承認後)")
    elif not any(delta[k] for k in ("reacted", "correct",
                                     "incorrect")):
        note = ("同じ反応への訂正のため集計は変わらない "
                "(申告行だけ増える)。partner-summary で束ねを"
                "確かめる (送信は承認後)")
    else:
        note = ("訂正後の集計で partner-summary の束ねを"
                "確かめる (送信は承認後)")
    return {
        "corrected": corrected,
        "previous_reaction": (previous["reaction"]
                              if corrected else None),
        "previous_fix_kind": (previous.get("fix_kind", "")
                              if corrected else ""),
        "previous_count": previous.get("count", 0) if corrected else 0,
        "reaction": reaction,
        "fix_kind": (fix_kind or ("unspecified"
                                  if reaction == "fix" else "")),
        "before": before,
        "after": after,
        "delta": delta,
        "changed": any(delta[k] for k in ("reacted", "correct",
                                           "incorrect")),
        "note": note,
        "sent": False,
        "approval_required": True,
    }


# 渡し前チェックで見つけたら渡さない欄名。生文・識別子・
# 置き場を持つ欄は、値が短くても集計とは言えない
HANDOFF_FORBIDDEN_KEYS = frozenset({
    "task_id", "input_text", "reply_text", "raw_text", "text",
    "target", "scope", "input_hash", "prev_hash", "hash",
    "ledger", "ledger_path", "path", "detail",
})
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HASH_RE = re.compile(r"\b[0-9a-f]{64}\b")
# 絶対パス・ホーム相対・Windows パス・台帳指定つき手元コマンド。
# "ok|fix|stop" のような区切りはパスにしない
_PATH_RE = re.compile(
    r"(?:(?<![\w.-])/(?:[\w.@-]+/)+[\w.@-]*"
    r"|(?<![\w])~/[\w.@/-]*"
    r"|[A-Za-z]:\\\\[\w.@\\-]+"
    r"|--ledger(?:\s|=))")
# 集計のラベルは64字まで (report_rows の寄せ方と同じ)。
# それを超える文字列は生文の混入として扱う
HANDOFF_MAX_LABEL = 64


def handoff_precheck(payload, *, forbidden_values=()) -> dict:
    """渡す前の機械確認。生文・task_id・パス等の混入を数える。

    見つけた値そのものは返さず、場所 (欄の道筋) と種類だけを
    返す。forbidden_values には台帳の task_id・input_hash・
    台帳パス等の実値を渡す (短い値は完全一致だけを見る)。
    ok でないものは渡さない手順だけを出す。
    """
    known = [v for v in forbidden_values
             if isinstance(v, str) and v]
    findings = []
    checked = 0

    def scan_string(value, location):
        nonlocal checked
        checked += 1
        kinds = []
        if len(value) > HANDOFF_MAX_LABEL:
            kinds.append("long_text")
        if _PATH_RE.search(value):
            kinds.append("path_like")
        if _UUID_RE.search(value):
            kinds.append("uuid_like")
        if _HASH_RE.search(value):
            kinds.append("hash_like")
        for item in known:
            if value == item or (len(item) >= 4 and item in value):
                kinds.append("known_identifier")
                break
        for kind in kinds:
            findings.append({"location": location, "kind": kind})

    def scan(node, location):
        if isinstance(node, dict):
            for key, value in node.items():
                # キー自体が混入値 (パス・生文等) のことがあるため、
                # 安全な欄名の形でないキーは場所へ写さない
                label = (key if isinstance(key, str)
                         and re.fullmatch(r"[\w.-]{1,64}", key)
                         and not _PATH_RE.search(key)
                         else "<label>")
                here = f"{location}.{label}" if location else label
                if isinstance(key, str):
                    if key in HANDOFF_FORBIDDEN_KEYS:
                        findings.append(
                            {"location": here,
                             "kind": "forbidden_key"})
                    else:
                        # 判定・ルール・実行役名はキー側にも出る
                        scan_string(key, here + " (key)")
                scan(value, here)
        elif isinstance(node, (list, tuple)):
            for i, value in enumerate(node):
                scan(value, f"{location}[{i}]")
        elif isinstance(node, str):
            scan_string(node, location)

    scan(payload, "")
    ok = not findings
    return {
        "ok": ok,
        "shareable": ok,
        "do_not_hand": not ok,
        "checked_strings": checked,
        "finding_count": len(findings),
        "findings": findings,
        "steps": ([] if ok else [
            "混入が見つかった集計は design partner へ渡さない",
            "findings の場所にある欄を取り除くか、集計の"
            "作り方を直してから feedback-report を出し直す",
            "出し直した集計で渡し前チェックが ok になるまで"
            "渡さない (送信は承認後)",
        ]),
    }


def shareable_aggregate(payload: dict) -> dict:
    """combined_report から渡してよい集計欄だけを抜き出す。

    入口確認の手元用案内 (台帳パスつきコマンド等) と渡す手順は
    入れない。抜き出した形を handoff_precheck で確かめてから渡す。
    """
    check = payload.get("entry_check") or {}
    keys = ("replies", "reacted", "by_reaction", "by_verdict",
            "by_rule", "by_executor", "executor_stats", "correct",
            "incorrect", "accuracy", "orphan_feedback", "chain_ok")
    aggregate = {key: payload.get(key) for key in keys}
    aggregate["entry_status"] = check.get("status")
    aggregate["needed_for_rate"] = check.get("needed_for_rate")
    return aggregate


def _design_partner_handoff(check: dict, precheck=None,
                            full_precheck=None,
                            aggregate=None) -> dict:
    """design partner へ渡す手順。送信はせず、承認待ちで止める。

    渡すのは集計 (件数と、標本が足りるときの一致率) だけで、
    生文・task_id・台帳そのものは渡さない。チェーンが壊れて
    いる間・渡し前チェックで混入が見つかった間は渡さず、
    直す手順だけを出す。combined_report 全体に手元用案内
    (台帳パス等) が混ざる場合は、全体ではなく
    shareable_aggregate だけを渡す手順にする。
    """
    if not check["chain_ok"]:
        steps = [
            "台帳チェーンの不一致を直し、feedback-report で"
            "入口確認が broken_chain でなくなることを確かめる",
            "直るまで design partner へ集計を渡さない",
        ]
    elif precheck is not None and not precheck["ok"]:
        steps = list(precheck["steps"])
    else:
        steps = [
            "実返信が届いたら、反応を feedback <task_id> "
            "ok|fix|stop で記録する (テスト投稿で件数を作らない)",
            "feedback-report を1回実行し、入口確認の段階と"
            "反応集計を同じ出力で確かめる",
            "渡し前チェック (handoff_precheck) が ok の"
            "shareable_aggregate だけを渡す",
            "反応が10件未満の間は一致率を出さず、件数だけを渡す",
            "design partner へ渡すのは集計だけで、生文・task_id・"
            "台帳そのものは渡さない",
            "送信は本人の承認後に行う (このコマンドでは送らない)",
        ]
        if full_precheck is not None and not full_precheck["ok"]:
            steps.insert(
                2, "combined_report 全体には手元用案内が混ざるため"
                   "全体は渡さない")
    return {"sent": False, "approval_required": True, "steps": steps,
            "handoff_precheck": precheck,
            "full_report_precheck": full_precheck,
            "shareable_aggregate": aggregate}


def combined_report(path: str = ledger.DEFAULT_LEDGER, *,
                    now=None) -> dict:
    """入口確認と反応集計を、台帳1回の読み取りでまとめて返す。

    従来の集計欄はトップレベルに残し、entry_check と
    design_partner_handoff を足す (既存の読み手が壊れない形)。
    """
    snap = ledger.snapshot(path)
    report = report_rows(snap["rows"], chain_ok=bool(snap["ok"]))
    check = _entry_check_from_report(report, path, snap["rows"],
                                     now=now)
    payload = report.to_dict()
    payload["entry_check"] = check
    # 実 task_id・input_hash・台帳パスが集計へ写っていないかを
    # 実値で確かめる (値自体は結果へ出さない)
    known = [str(path)]
    for row in snap["rows"]:
        if isinstance(row, dict):
            known.extend(row.get(key) for key
                         in ("task_id", "input_hash"))
    aggregate = shareable_aggregate(payload)
    precheck = handoff_precheck(aggregate, forbidden_values=known)
    full_precheck = handoff_precheck(payload,
                                     forbidden_values=known)
    payload["design_partner_handoff"] = _design_partner_handoff(
        check, precheck, full_precheck, aggregate)
    return payload


def shareable_report(path: str = ledger.DEFAULT_LEDGER):
    """渡せる集計だけを単体で返す。渡せないときは集計を出さない。

    戻り値は (ok, payload)。ok のとき payload は
    shareable_aggregate そのもの。チェーン不一致・混入のときは
    集計欄を一切含めず、理由・混入場所 (値なし)・直す手順だけを
    返し、呼び出し側は失敗終了する。送信はしない。
    """
    payload = combined_report(path)
    handoff = payload["design_partner_handoff"]
    precheck = handoff.get("handoff_precheck") or {}
    if payload["chain_ok"] and precheck.get("ok"):
        return True, handoff["shareable_aggregate"]
    reason = ("chain_broken" if not payload["chain_ok"]
              else "contamination")
    return False, {
        "ok": False,
        "shareable": False,
        "do_not_hand": True,
        "reason": reason,
        "finding_count": precheck.get("finding_count", 0),
        "findings": precheck.get("findings", []),
        "steps": handoff["steps"],
        "sent": False,
        "approval_required": True,
    }


def render_shareable_lines(ok: bool, payload: dict) -> list:
    """--shareable のテキスト表示。渡せないとき集計は出さない。"""
    if not ok:
        places = "、".join(
            f"{item['location']} ({item['kind']})"
            for item in payload.get("findings", []))
        lines = ["渡せる集計は出せない: "
                 + ("台帳チェーン不一致" if payload["reason"]
                    == "chain_broken" else "渡し前チェックで混入あり")
                 + (f" ({payload['finding_count']}件: {places})"
                    if places else "")]
        lines.extend(f"{i}. {step}" for i, step
                     in enumerate(payload["steps"], 1))
        return lines
    accuracy = payload.get("accuracy")
    needed = payload.get("needed_for_rate")
    rate = (f"一致率 {accuracy:.1%}" if accuracy is not None
            else "一致率 標本不足のため非表示"
                 + (f" (表示まであと{needed}件)"
                    if type(needed) is int and needed > 0 else ""))
    return [
        "渡せる集計 (shareable_aggregate、送信は承認後・未送信):",
        f"入口確認: {payload.get('entry_status')} / "
        f"返信 {payload.get('replies')}件 / "
        f"反応 {payload.get('reacted')}件 / "
        f"一致 {payload.get('correct')}件・"
        f"不一致 {payload.get('incorrect')}件 / {rate}",
        "反応: " + "、".join(
            f"{name} {(payload.get('by_reaction') or {}).get(name, 0)}件"
            for name in REACTIONS),
    ]


def render_rate_progress_lines(check: dict) -> list:
    """10件未満の残り件数1行。催促・送信はしない。"""
    progress = check.get("rate_progress") or {}
    if not progress:
        return []
    return [
        f"一致率表示まで: 反応 {progress['reacted']}/"
        f"{progress['min_rate_sample']}件、あと"
        f"{progress['remaining']}件 (催促・送信なし、"
        "届いた反応だけ記録する)"]


def render_pending_staleness_lines(check: dict) -> list:
    """反応待ちの滞留1行。催促・送信はしないことを添える。"""
    stale = check.get("pending_staleness") or {}
    if not stale.get("measured"):
        return []
    if not stale.get("count"):
        return ["反応待ちの滞留: 0件 (読み取り専用、催促・送信なし)"]
    oldest = stale.get("oldest_age_days")
    oldest_text = (f"最古は{oldest}日前" if oldest is not None
                   else "最古の経過日数は未測定 (時刻不明)")
    buckets = stale.get("age_buckets") or {}
    return [
        f"反応待ちの滞留: {stale['count']}件、{oldest_text} "
        f"(当日 {buckets.get('under_1_day', 0)}件 / "
        f"1〜6日 {buckets.get('1_to_6_days', 0)}件 / "
        f"7〜29日 {buckets.get('7_to_29_days', 0)}件 / "
        f"30日以上 {buckets.get('30_plus_days', 0)}件"
        + (f" / 時刻不明 {stale['unknown_ts_count']}件"
           if stale.get("unknown_ts_count") else "")
        + ") (読み取り専用、催促・送信なし)"]


def render_waiting_lines(check: dict) -> list:
    """反応0件のときの「待つ間にできる確認」と「しないこと」。"""
    checks = check.get("waiting_checks") or []
    if not checks:
        return []
    lines = ["待つ間にできる確認 (読み取り専用、テスト投稿なし):"]
    lines.extend(f"- {item['command']}  # {item['purpose']}"
                 for item in checks)
    lines.append("しないこと: "
                 + "、".join(check.get("waiting_not_to_do") or []))
    return lines


def render_reaction_guidance_lines(check: dict) -> list:
    """反応待ちのときの arrival 導線と記録できる反応の種類。"""
    guidance = check.get("reaction_guidance")
    if not guidance:
        return []
    reactions = "、".join(
        f"{item['reaction']} ({item['meaning']})"
        for item in guidance["recordable_reactions"])
    return [
        "反応待ちの次の一手 (読み取り専用、催促・送信なし):",
        f"- {guidance['arrival_command']}"
        "  # 反応待ちの task_id と記録手順を出す",
        f"記録できる反応: {reactions}",
        "しないこと: " + "、".join(guidance["not_to_do"]),
    ]


def render_combined_text(payload: dict) -> str:
    """入口確認 → 反応集計 → design partner へ渡す手順の順に出す。"""
    check = payload["entry_check"]
    handoff = payload["design_partner_handoff"]
    lines = [
        f"入口確認: {check['status']} "
        f"(返信 {check['replies']}件 / 反応 {check['reacted']}件 / "
        f"対応なし申告 {check['orphan_feedback']}件 / "
        f"チェーン {'正常' if check['chain_ok'] else '不一致'})",
        f"次の一手: {check['next_step']}",
    ]
    lines.extend(render_rate_progress_lines(check))
    lines.extend(render_pending_staleness_lines(check))
    lines.extend(render_waiting_lines(check))
    lines.extend(render_reaction_guidance_lines(check))
    # 集計本文は report 欄から組み直さず、件数欄をそのまま使う
    report = FeedbackReport(
        replies=payload["replies"], reacted=payload["reacted"],
        by_reaction=dict(payload["by_reaction"]),
        orphan_feedback=payload["orphan_feedback"],
        chain_ok=payload["chain_ok"])
    report.by_verdict = {k: Counter(v)
                         for k, v in payload["by_verdict"].items()}
    report.by_rule = {k: Counter(v)
                      for k, v in payload["by_rule"].items()}
    report.by_executor = {k: Counter(v)
                          for k, v in payload["by_executor"].items()}
    lines.append(render_text(report))
    precheck = handoff.get("handoff_precheck") or {}
    full = handoff.get("full_report_precheck") or {}
    if precheck.get("ok"):
        lines.append(
            "渡し前チェック: shareable_aggregate は ok "
            f"(文字列 {precheck.get('checked_strings', 0)}件確認、"
            "生文・task_id・パス混入なし)")
        if full and not full.get("ok"):
            places = "、".join(
                f"{item['location']} ({item['kind']})"
                for item in full.get("findings", []))
            lines.append(
                "combined_report 全体は手元用案内が混ざるため"
                f"渡さない: {places}")
    else:
        places = "、".join(
            f"{item['location']} ({item['kind']})"
            for item in precheck.get("findings", []))
        lines.append(
            "渡し前チェック: 混入ありのため渡さない"
            f" ({precheck.get('finding_count', 0)}件: {places})")
    lines.append("design partner へ渡す手順 (送信は承認後、未送信):")
    lines.extend(f"{i}. {step}"
                 for i, step in enumerate(handoff["steps"], 1))
    return "\n".join(lines)


def render_text(report: FeedbackReport) -> str:
    lines = [
        f"Bot返信 {report.replies}件 / 反応あり {report.reacted}件",
        "反応: " + "、".join(
            f"{name} {report.by_reaction.get(name, 0)}件"
            for name in REACTIONS),
    ]
    for verdict in sorted(report.by_verdict):
        counts = report.by_verdict[verdict]
        lines.append(
            f"判定 {verdict}: " + "、".join(
                f"{name} {counts.get(name, 0)}件" for name in REACTIONS))
    for rule_id in sorted(report.by_rule):
        counts = report.by_rule[rule_id]
        lines.append(
            f"ルール {rule_id}: " + "、".join(
                f"{name} {counts.get(name, 0)}件" for name in REACTIONS))
    for name, stats in report.executor_stats().items():
        if stats["accuracy"] is None:
            rate = (f"一致率 標本不足のため非表示 "
                    f"(反応 {stats['reacted']}/{MIN_RATE_SAMPLE}件)")
        else:
            rate = f"一致率 {stats['accuracy']:.1%}"
        lines.append(
            f"実行役 {name}: 返信 {stats['replies']}件、"
            f"一致 {stats['correct']}件・"
            f"不一致 {stats['incorrect']}件、{rate}")
    if report.accuracy is None:
        lines.append(
            f"判定一致率: 標本不足のため非表示 "
            f"(反応 {report.reacted}/{MIN_RATE_SAMPLE}件、"
            f"表示まであと{MIN_RATE_SAMPLE - report.reacted}件、"
            f"一致 {report.correct}件・不一致 {report.incorrect}件)")
    else:
        lines.append(
            f"判定一致率: {report.accuracy:.1%} "
            f"({report.correct}/{report.reacted}件)")
    if report.orphan_feedback:
        lines.append(f"対応する返信が無い申告: {report.orphan_feedback}件")
    if not report.chain_ok:
        lines.append("台帳チェーン不一致あり (壊れた行より前のみ集計)")
    return "\n".join(lines)


# 到着画面で一度に出す反応待ちの上限。多いときは古い順に
# ここまで出し、残り件数を明示する (黙って切り捨てない)
PENDING_DISPLAY_LIMIT = 20


def _short_label(value) -> str:
    """表示へそのまま出す短い文字列以外は unknown へ寄せる。"""
    if not isinstance(value, str) or not value or len(value) > 64:
        return "unknown"
    return value


def pending_replies(rows) -> list:
    """反応申告がまだ無い返信を台帳順 (古い順) に返す。

    none の申告がある返信は申告済みとして出さない (無反応の
    申告へ再度反応を求めない)。生文は台帳に無いため出ない。
    task_id は記録コマンドに要るため手元用画面でのみ使う。
    """
    replies = {}
    declared = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        task_id = row.get("task_id") or ""
        if not isinstance(task_id, str) or not task_id:
            continue
        if row.get("action") == REPLY_ACTION:
            replies[task_id] = row
        elif row.get("action") == FEEDBACK_ACTION \
                and row.get("result") in REACTIONS:
            declared.add(task_id)
    pending = []
    for task_id, row in replies.items():
        if task_id in declared:
            continue
        pending.append({
            "task_id": task_id,
            "ts": _short_label(row.get("ts")),
            "decision": _short_label(row.get("decision")),
            "rule_id": _short_label(row.get("rule_id")),
            "executor": _short_label(row.get("executor")),
            "record_command":
                f"rusuban feedback {shlex.quote(task_id)} ok",
        })
    return pending


def pending_staleness(rows, *, now=None) -> dict:
    """反応待ちの滞留を古い順の材料として数える (読み取り専用)。

    申告済み (none 含む) は数えない。時刻が読めない返信は
    経過日数を作らず unknown として分け、未来の時刻も日数へ
    寄せない。task_id・生文は返さず、催促・送信もしない。
    """
    if now is None:
        now = datetime.now(timezone.utc)
    elif not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError("now は時刻帯つき datetime で指定する")
    pending = pending_replies(rows)
    ages = []
    unknown = 0
    future = 0
    for item in pending:
        try:
            ts = datetime.fromisoformat(item["ts"])
        except (TypeError, ValueError):
            unknown += 1
            continue
        if ts.tzinfo is None:
            unknown += 1
            continue
        seconds = (now - ts).total_seconds()
        if seconds < 0:
            future += 1
            continue
        ages.append((int(seconds // 86400), item["ts"]))
    ages.sort(reverse=True)  # 古い順 (経過日数の大きい順)
    buckets = {
        "under_1_day": sum(1 for age, _ in ages if age < 1),
        "1_to_6_days": sum(1 for age, _ in ages if 1 <= age < 7),
        "7_to_29_days": sum(1 for age, _ in ages if 7 <= age < 30),
        "30_plus_days": sum(1 for age, _ in ages if age >= 30),
    }
    return {
        "measured": True,
        "count": len(pending),
        "oldest_ts": ages[0][1] if ages else None,
        "oldest_age_days": ages[0][0] if ages else None,
        "age_days_oldest_first": [age for age, _ in ages],
        "age_buckets": buckets,
        "unknown_ts_count": unknown,
        "future_ts_count": future,
        "read_only": True,
        "reminder_sent": False,
        "sent": False,
        "note": "滞留の表示だけ。催促・送信はしない",
    }


def arrival_screen(path: str = ledger.DEFAULT_LEDGER, *,
                   now=None) -> dict:
    """実反応が届いたときの手順を、手元用の1画面分で返す。

    反応待ちの task_id と記録コマンド、記録後に集計を見る
    コマンドまでを並べる。task_id を含むため design partner
    へ渡す集計 (combined_report) とは分け、渡さないことを
    明示する。読み取り専用で、記録も送信もしない。
    チェーン不一致では記録手順を出さず、直す手順だけ出す。
    """
    snap = ledger.snapshot(path)
    report = report_rows(snap["rows"], chain_ok=bool(snap["ok"]))
    check = _entry_check_from_report(report, path, snap["rows"],
                                     now=now)
    pending = pending_replies(snap["rows"]) if report.chain_ok else []
    if not report.chain_ok:
        steps = [
            "台帳チェーンの不一致を先に直す (直るまで反応を"
            "記録しない)",
            "直したら rusuban feedback-report --arrival で"
            "反応待ちを出し直す",
        ]
    elif pending:
        steps = [
            "反応待ちから、届いた反応に対応する task_id を選ぶ",
            "rusuban feedback <task_id> ok で記録する "
            "(直しは fix、停止は stop に置き換える)",
            "rusuban feedback-report で入口確認と反応集計を"
            "確かめる",
            "この画面の task_id は手元用で、design partner "
            "へ渡さない (渡すのは集計だけ、送信は承認後)",
        ]
    else:
        steps = [
            "反応待ちの返信は無い。実返信が記録されるのを待つ "
            "(テスト投稿で件数を作らない)",
            "実返信が届いたら rusuban feedback-report "
            "--arrival で反応待ちを出す",
        ]
    return {
        "entry_check": check,
        "replies": report.replies,
        "reacted": report.reacted,
        "pending_count": len(pending),
        "pending_staleness": check["pending_staleness"],
        "pending_replies": pending[:PENDING_DISPLAY_LIMIT],
        "pending_omitted": max(
            0, len(pending) - PENDING_DISPLAY_LIMIT),
        "procedure": steps,
        "shareable": False,
        "sent": False,
    }


def render_arrival_text(payload: dict) -> str:
    """到着画面: 入口確認 → 反応待ち → 記録から集計までの手順。"""
    check = payload["entry_check"]
    lines = [
        "実反応到着時の手順 (手元用、送信なし。"
        "task_id は design partner へ渡さない):",
        f"入口確認: {check['status']} "
        f"(返信 {check['replies']}件 / 反応 {check['reacted']}件 / "
        f"対応なし申告 {check['orphan_feedback']}件 / "
        f"チェーン {'正常' if check['chain_ok'] else '不一致'})",
        f"反応待ち: {payload['pending_count']}件",
    ]
    lines.extend(render_pending_staleness_lines(check))
    for item in payload["pending_replies"]:
        lines.append(
            f"- {item['task_id']} ({item['ts']}、"
            f"判定 {item['decision']}、ルール {item['rule_id']}、"
            f"実行役 {item['executor']})")
        lines.append(
            f"  記録: {item['record_command']}"
            "  # 直しは fix、停止は stop に置き換える")
    if payload["pending_omitted"]:
        lines.append(
            f"ほか {payload['pending_omitted']}件は表示上限"
            f" ({PENDING_DISPLAY_LIMIT}件) のため省略。"
            "記録してから出し直す")
    lines.append("手順:")
    lines.extend(f"{i}. {step}"
                 for i, step in enumerate(payload["procedure"], 1))
    return "\n".join(lines)
