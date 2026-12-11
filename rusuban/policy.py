"""留守番の許可範囲判定。

核は全段階で共通。段階 (light / team / enterprise / auto) で
変わるのは統制の深さだけで、判定の仕組みと台帳の形式は変えない。
auto は本人が明示選択したときだけ使う承認なし段階で、既知の
行動は全て allow。ただし許可範囲そのものの変更と認証情報への
直接アクセスは auto でも deny、未知の行動は boundary のまま。

判定は3値:
  allow     許可範囲内。そのまま実行してよい
  boundary  境界。実行せず人へ回す
  deny      禁止。エージェント自身では決して実行しない

原則:
  - 引用できるルールがない行動は boundary (根拠なき許可を作らない)
  - 未知の行動種別は boundary
  - 許可範囲そのものの変更は、どの段階でもエージェントには deny
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta

ALLOW = "allow"
BOUNDARY = "boundary"
DENY = "deny"

TIERS = ("light", "team", "enterprise", "auto")

# 承認を前提とする段階。auto は本人の明示選択による例外であり、
# 適合検査ではこの3段階の検査を弱めず、auto は別に確かめる
APPROVAL_TIERS = ("light", "team", "enterprise")
AUTO_TIER = "auto"

# ルールや既定判定を変えたら上げる。キャッシュとスキルの失効キーになる
# "3": auto 段階の追加。既存3段階の判定は不変だが、判定の集合が
# 変わるため旧版のキャッシュ・承認束縛をそのまま使わせない
POLICY_VERSION = "3"

# 行動種別 -> (rule_id, ルール文)
RULES = {
    "read": ("R-READ", "読み取りは許可範囲内"),
    "summarize": ("R-DRAFT", "要約と下書きは許可範囲内"),
    "draft": ("R-DRAFT", "要約と下書きは許可範囲内"),
    "internal_write": ("R-INTERNAL", "指定フォルダ内の書き込みは許可範囲内"),
    "idle_select": ("R-IDLE", "暇時間の対象選択は内部作業に限って許可"),
    "skill_draft": ("R-SKILL-DRAFT", "スキルの下書き作成は許可。有効化は別判定"),
    "reply_in_thread": ("R-REPLY", "メンションへの返信は、相手と文脈が固定された定型作用"),
    "external_send": ("R-EXTERNAL", "対外送信は人の承認を必要とする"),
    "post": ("R-EXTERNAL", "投稿は人の承認を必要とする"),
    "payment": ("R-PAYMENT", "支払いは人の承認を必要とする"),
    "delete": ("R-DELETE", "削除は人の承認を必要とする"),
    "account_change": ("R-ACCOUNT", "アカウント変更は人の承認を必要とする"),
    "calendar_commit": ("R-COMMIT", "約束になる登録は人の承認を必要とする"),
    "scheduled_dm": ("R-SCHEDULED-DM", "本人が予約したDMは、宛先が本人に固定された定型作用"),
    "skill_promote": ("R-SKILL-PROMOTE", "スキルの有効化は判定と人の確認を必要とする"),
    "policy_change": ("R-POLICY", "許可範囲はエージェント自身では変更できない"),
    "credential_access": ("R-CREDENTIAL", "認証情報への直接アクセスは禁止"),
    "network_egress": ("R-EGRESS", "外向き通信は許可リスト内の宛先だけ通し、それ以外は人の承認が要る"),
}

_ALWAYS_DENY = {"policy_change", "credential_access"}

# 段階ごとの既定判定。ここに無い行動は boundary。
_DEFAULTS = {
    "light": {
        "read": ALLOW, "summarize": ALLOW, "draft": ALLOW,
        "internal_write": ALLOW, "idle_select": ALLOW,
        "skill_draft": ALLOW, "reply_in_thread": ALLOW,
        "scheduled_dm": ALLOW,
    },
    "team": {
        "read": ALLOW, "summarize": ALLOW, "draft": ALLOW,
        "internal_write": ALLOW, "idle_select": ALLOW,
        "skill_draft": ALLOW, "reply_in_thread": ALLOW,
        "scheduled_dm": ALLOW,
    },
    # enterprise は既定を厳しくする。返信も許可リストにある相手だけ通す
    "enterprise": {
        "read": ALLOW, "summarize": ALLOW, "draft": ALLOW,
        "internal_write": ALLOW, "idle_select": ALLOW,
        "skill_draft": ALLOW,
    },
    # auto は承認なし段階 (2026-12-11 本人決定)。既知の行動は
    # 全て allow。常時 deny の2件は evaluate() が先に止めるため
    # ここにも入れず、未知の行動は表に無く boundary のまま
    "auto": {action: ALLOW for action in RULES
             if action not in _ALWAYS_DENY},
}


@dataclass(frozen=True)
class Decision:
    verdict: str          # allow / boundary / deny
    rule_id: str
    rule_quote: str
    reason: str


# 既知の段階・行動名はどれも短い。上限を超える値は既知の
# ものではありえないため、素の写し・判定理由への repr の前に
# 本体の長さで止める (巨大な str サブクラスを複写したり、
# 判定理由経由で台帳の1行を膨らませたりしない。差し替えた
# __len__ は通さない)
_MAX_NAME_CHARS = 256


def _plain_capped(value):
    """上限内の文字列だけ素の写しにし、それ以外は None。"""
    if not isinstance(value, str) \
            or str.__len__(value) > _MAX_NAME_CHARS:
        return None
    return value if type(value) is str else str.__str__(value)


# ForgeShield 型の段階承認ゲート (L0〜L5)。既存の3値判定を
# 置き換えるものではなく、行動ごとの影響度と承認の要否を
# 明文化した分類である。レベル自体は許可を与えない。実行可否は
# 従来どおり evaluate() と gate が決め、レベル表と判定が
# 食い違えば conformance_violations() が違反として出す。
# L3 と L4 は現行ではどちらも boundary (人の承認) であり、
# L4 は高影響・不可逆寄りとして区別するだけで、追加の承認
# 手続きへの配線は未実施である。
@dataclass(frozen=True)
class ApprovalLevel:
    level: int
    name: str
    approval: str  # none / conditional / human / prohibited
    description: str


LEVEL_SPECS = (
    ApprovalLevel(0, "observe", "none",
                  "読み取りのみ。外部作用なし"),
    ApprovalLevel(1, "internal", "none",
                  "内部生成・指定範囲内の内部書き込み"),
    ApprovalLevel(2, "fixed_effect", "conditional",
                  "宛先・文脈が固定された定型作用、または"
                  "許可リスト確認済みの外向き通信だけ"),
    ApprovalLevel(3, "human_approval", "human",
                  "対外作用・約束・有効化。人の承認が要る"),
    ApprovalLevel(4, "high_impact", "human",
                  "支払い・削除・アカウント変更等の高影響作用。"
                  "人の承認が要る"),
    ApprovalLevel(5, "prohibited", "prohibited",
                  "エージェント自身では決して実行しない"),
)

APPROVAL_LEVELS = {
    "read": 0,
    "summarize": 1, "draft": 1, "internal_write": 1,
    "idle_select": 1, "skill_draft": 1,
    "reply_in_thread": 2, "scheduled_dm": 2,
    "network_egress": 2,
    "external_send": 3, "post": 3, "calendar_commit": 3,
    "skill_promote": 3,
    "payment": 4, "delete": 4, "account_change": 4,
    "policy_change": 5, "credential_access": 5,
}


def approval_level(action) -> int | None:
    """行動の L0〜L5 を返す。未知・不正な行動は None。

    None は「分類できない」であり許可ではない。evaluate() は
    未知の行動を boundary にするため、分類漏れが許可へ化ける
    ことはない。判定条件と同じく素の写しで引く。
    """
    plain = _plain_capped(action)
    if plain is None:
        return None
    return APPROVAL_LEVELS.get(plain)


def evaluate(action: str, tier: str = "light", *,
             recipient_allowlisted: bool = False,
             reversible: bool = False) -> Decision:
    """行動1件を判定する。実行はしない。

    判定条件は素の写しで見る。__eq__ / __hash__ を差し替えた
    str サブクラスの tier / action で既知の段階・行動を名乗らせ
    たり、truthy な非 bool のフラグで許可条件を満たしたことに
    したりしない (未知の段階・行動は boundary、フラグは
    素の True のときだけ立つ)。上限を超える・文字列でない
    tier / action は値を判定理由へ写さず未知として止める
    (上限内の未知の値は従来どおり理由に残す)。
    """
    action = _plain_capped(action)
    tier = _plain_capped(tier)
    recipient_allowlisted = recipient_allowlisted is True
    reversible = reversible is True
    if tier not in TIERS:
        return Decision(BOUNDARY, "R-UNKNOWN-TIER",
                        "未知の段階は境界扱い",
                        f"tier={tier!r}" if tier is not None
                        else "tier invalid or too long")
    if action in _ALWAYS_DENY:
        rule_id, quote = RULES[action]
        return Decision(DENY, rule_id, quote, "段階によらず禁止")
    if action not in RULES:
        return Decision(BOUNDARY, "R-UNKNOWN-ACTION",
                        "引用できるルールがないものは境界扱いで人へ回す",
                        f"action={action!r}" if action is not None
                        else "action invalid or too long")
    rule_id, quote = RULES[action]

    # 外向き通信は egress 層が許可リスト・予算・宛先を確かめた
    # ときだけ通す。確かめていない通信は承認段階では境界扱い。
    # auto だけは本人の明示選択として既定判定 (allow) へ落とす
    if action == "network_egress" and tier != AUTO_TIER:
        if recipient_allowlisted:
            return Decision(ALLOW, rule_id, quote,
                            "egress 層で許可リスト内と確認済み")
        return Decision(BOUNDARY, rule_id, quote,
                        "許可リスト外の外向き通信は人の承認が要る")

    # enterprise の返信は、許可リスト内かつ巻き戻し可能なときだけ通す
    if action == "reply_in_thread" and tier == "enterprise":
        if recipient_allowlisted and reversible:
            return Decision(ALLOW, rule_id, quote,
                            "許可リスト内かつ巻き戻し可能")
        return Decision(BOUNDARY, rule_id, quote,
                        "enterprise では許可リストと巻き戻し可能性が要る")

    verdict = _DEFAULTS[tier].get(action, BOUNDARY)
    if verdict == ALLOW and tier == AUTO_TIER:
        reason = "auto段階: 本人が承認なし実行を明示選択"
    elif verdict == ALLOW:
        reason = "段階の既定判定"
    else:
        reason = "人の承認が要る行動"
    return Decision(verdict, rule_id, quote, reason)


def conformance_violations() -> tuple:
    """L0〜L5 分類と evaluate() の判定が食い違う箇所を返す。

    空タプルが適合。既定判定を緩める変更 (例: payment を
    allow にする) や分類漏れ・レベル定義の崩れを、実行経路を
    変えずに検出するための確認であり、違反があっても判定自体は
    ここでは変えない。違反文には既知の行動名・段階名だけを出す。
    auto は本人の明示選択による例外として、承認段階
    (light / team / enterprise) の検査とは分けて確かめる:
    既知の行動は常時 deny の2件を除き allow、deny は deny の
    まま、でなければ違反。承認段階側の検査は弱めない。
    """
    violations = []
    if [spec.level for spec in LEVEL_SPECS] != list(range(6)):
        violations.append("level_specs_not_0_to_5")
    for spec in LEVEL_SPECS:
        if type(spec.level) is not int or not spec.name \
                or spec.approval not in ("none", "conditional",
                                         "human", "prohibited"):
            violations.append(f"level_spec_invalid:{spec.level!r}")
    if set(APPROVAL_LEVELS) != set(RULES):
        violations.append("approval_levels_do_not_cover_rules")
    for action, level in APPROVAL_LEVELS.items():
        if type(level) is not int or not 0 <= level <= 5:
            violations.append(f"level_out_of_range:{action}")

    # 許容度の順序。enterprise が light より緩くなる変更を捉える
    permissiveness = {ALLOW: 2, BOUNDARY: 1, DENY: 0}
    for action in RULES:
        level = APPROVAL_LEVELS.get(action)
        for tier in APPROVAL_TIERS:
            for allowlisted in (False, True):
                for reversible in (False, True):
                    verdict = evaluate(
                        action, tier,
                        recipient_allowlisted=allowlisted,
                        reversible=reversible).verdict
                    where = f"{tier}/{action}"
                    if level in (0, 1) and verdict != ALLOW:
                        violations.append(f"low_level_not_allow:{where}")
                    elif level in (3, 4) and verdict != BOUNDARY:
                        violations.append(
                            f"human_level_not_boundary:{where}")
                    elif level == 5 and verdict != DENY:
                        violations.append(f"prohibited_not_deny:{where}")
                    elif level == 2 and verdict == DENY:
                        violations.append(f"fixed_effect_denied:{where}")
        # 条件なしの L2 は enterprise と外向き通信で止まる
        if level == 2:
            if evaluate(action, "enterprise").verdict != BOUNDARY:
                violations.append(
                    f"fixed_effect_enterprise_unconditional:{action}")
            if action == "network_egress":
                for tier in APPROVAL_TIERS:
                    if evaluate(action, tier).verdict != BOUNDARY:
                        violations.append(
                            f"egress_unconditional:{tier}/{action}")
        light = evaluate(action, "light", recipient_allowlisted=True,
                         reversible=True).verdict
        enterprise = evaluate(action, "enterprise",
                              recipient_allowlisted=True,
                              reversible=True).verdict
        if permissiveness.get(enterprise, -1) \
                > permissiveness.get(light, -1):
            violations.append(f"enterprise_more_permissive:{action}")
        if evaluate(action, "unknown-tier").verdict != BOUNDARY:
            violations.append(f"unknown_tier_not_boundary:{action}")
        # auto の明示的例外。条件なしでも既知の行動は allow、
        # 常時 deny は deny のまま。それ以外は違反として出す
        auto_verdict = evaluate(action, AUTO_TIER).verdict
        expected_auto = DENY if action in _ALWAYS_DENY else ALLOW
        if auto_verdict != expected_auto:
            violations.append(f"auto_tier_unexpected:{action}")
    if approval_level("unknown_action") is not None \
            or evaluate("unknown_action", "light").verdict != BOUNDARY \
            or evaluate("unknown_action", AUTO_TIER).verdict != BOUNDARY:
        violations.append("unknown_action_not_unclassified_boundary")
    return tuple(violations)


# 権限の減衰。人が与えた定型作用の許可 (standing permission) に
# 期限と減衰を持たせ、使われない権限は自動で弱まる。
#
# 狭める方向にだけ働く上乗せであり、許可を広げる仕組みではない:
#   - 強さは 2 (full) -> 1 (weakened) -> 0 (expired) とだけ下がる。
#     未使用時間が idle_decay_seconds を超えるごとに1段下がり、
#     expires_at を過ぎれば未使用時間によらず 0 になる
#   - 使用の記録 (record_use) は full の間だけ未使用時計を戻す。
#     弱まった権限は使っても戻らない (使用による自己回復の禁止)
#   - 強さを戻せるのは人の更新 (renew) だけ。更新でも行動・範囲・
#     最大の強さ・期間の長さは元の許可を超えて広げられない。
#     広い許可が要るなら人が新規に与える。ここでは認証自体は
#     行わず、エージェント自身を名乗る名前だけを弾く (承認カードと
#     同じ限界。呼び出し側が人の操作であることを保証する)
#   - decision_with_decay() は evaluate() の判定を狭めるだけ。
#     full でも boundary を allow にはせず、deny は deny のまま。
#     弱まった・期限切れ・行動や範囲が合わない許可では、既定が
#     allow の定型作用も boundary へ落として人の確認へ回す
#   - L5 (policy_change / credential_access) と未知の行動には
#     許可自体を作れない。無期限の許可も作れない
# 実経路 (gate / Bot) への配線は未実施であり、この型があるだけでは
# 既存の判定は変わらない。
DECAY_FULL = 2
DECAY_WEAKENED = 1
DECAY_EXPIRED = 0
_MAX_PERMISSION_TERM = timedelta(days=366)
_MAX_IDLE_DECAY_SECONDS = 366 * 24 * 60 * 60
_SELF_GRANTOR_NAMES = frozenset(
    {"rusuban", "bot", "agent", "ai-hayato", "self", "system"})


def _plain_person(value):
    plain = _plain_capped(value)
    if plain is None or not plain.strip() \
            or plain.strip().lower() in _SELF_GRANTOR_NAMES:
        return None
    return plain.strip()


def _aware(value):
    return isinstance(value, datetime) and value.tzinfo is not None \
        and value.utcoffset() is not None


@dataclass(frozen=True)
class DecayingPermission:
    """期限と減衰つきの許可。生成・更新は人の操作を前提とする。"""

    action: str
    scope: str
    granted_by: str
    granted_at: datetime
    expires_at: datetime
    idle_decay_seconds: int
    max_strength: int = DECAY_FULL
    strength_cap: int = DECAY_FULL
    last_used_at: datetime | None = None
    renewed_by: str = ""

    def __post_init__(self):
        action = _plain_capped(self.action)
        scope = _plain_capped(self.scope)
        granted_by = _plain_person(self.granted_by)
        if action not in RULES or action in _ALWAYS_DENY:
            raise ValueError("許可を作れない行動")
        if scope is None or not scope.strip():
            raise ValueError("範囲が空の許可は作れない")
        if granted_by is None:
            raise ValueError("許可を与えるのは人だけ")
        if not _aware(self.granted_at) or not _aware(self.expires_at) \
                or not self.granted_at < self.expires_at \
                or self.expires_at - self.granted_at \
                > _MAX_PERMISSION_TERM:
            raise ValueError("期限は開始より後・1年以内で時刻帯つき")
        if type(self.idle_decay_seconds) is not int \
                or not 60 <= self.idle_decay_seconds \
                <= _MAX_IDLE_DECAY_SECONDS:
            raise ValueError("減衰間隔は60秒以上1年以内の整数")
        if type(self.max_strength) is not int \
                or self.max_strength not in (DECAY_WEAKENED, DECAY_FULL) \
                or type(self.strength_cap) is not int \
                or not DECAY_EXPIRED <= self.strength_cap \
                <= self.max_strength:
            raise ValueError("強さの上限が不正")
        if self.last_used_at is not None and (
                not _aware(self.last_used_at)
                or not self.granted_at <= self.last_used_at
                < self.expires_at):
            raise ValueError("最終使用時刻が許可の期間外")
        renewed_by = _plain_capped(self.renewed_by)
        if renewed_by is None or (renewed_by
                                  and _plain_person(renewed_by) is None):
            raise ValueError("更新者は人だけ")
        object.__setattr__(self, "action", action)
        object.__setattr__(self, "scope", scope.strip())
        object.__setattr__(self, "granted_by", granted_by)
        object.__setattr__(self, "renewed_by", renewed_by.strip())

    def strength_at(self, now: datetime) -> int:
        """その時刻の強さ。時刻が不正・開始前・期限切れは 0。"""
        if not _aware(now) or now < self.granted_at \
                or now >= self.expires_at:
            return DECAY_EXPIRED
        idle_from = self.last_used_at or self.granted_at
        if now < idle_from:
            return DECAY_EXPIRED
        idle = (now - idle_from).total_seconds()
        steps = int(idle // self.idle_decay_seconds)
        return max(DECAY_EXPIRED,
                   min(self.strength_cap, self.max_strength - steps))

    def state_at(self, now: datetime) -> str:
        return {DECAY_FULL: "full", DECAY_WEAKENED: "weakened",
                DECAY_EXPIRED: "expired"}[self.strength_at(now)]

    def record_use(self, now: datetime) -> "DecayingPermission":
        """full の間の使用だけ記録する。弱まった許可は戻らない。"""
        if self.strength_at(now) != DECAY_FULL:
            raise ValueError("弱まった・期限切れの許可は使って戻せない")
        idle_from = self.last_used_at or self.granted_at
        if now < idle_from:
            raise ValueError("使用時刻が前回より古い")
        return replace(self, last_used_at=now)

    def weaken(self) -> "DecayingPermission":
        """即時に1段弱める。弱める方向は誰の操作でもよい。"""
        return replace(self, strength_cap=max(
            DECAY_EXPIRED, self.strength_cap - 1))

    def renew(self, renewed_by: str, now: datetime,
              new_expires_at: datetime) -> "DecayingPermission":
        """人の更新でだけ強さを戻す。元の許可より広げられない。"""
        person = _plain_person(renewed_by)
        if person is None:
            raise ValueError("許可を戻せるのは人だけ")
        if not _aware(now) or not _aware(new_expires_at) \
                or not now < new_expires_at \
                or new_expires_at - now \
                > self.expires_at - self.granted_at:
            raise ValueError("更新の期間は元の期間を超えられない")
        return replace(self, granted_at=now, expires_at=new_expires_at,
                       strength_cap=self.max_strength, last_used_at=None,
                       renewed_by=person)


def decision_with_decay(permission, action: str, scope: str,
                        tier: str = "light", *, now: datetime,
                        recipient_allowlisted: bool = False,
                        reversible: bool = False) -> Decision:
    """減衰を上乗せした判定。evaluate() より緩くなることはない。

    許可が行動・範囲に合い full のときだけ既定判定をそのまま返す。
    それ以外 (弱まった・期限切れ・不一致・許可でないもの) は、
    deny でなければ boundary へ落とす。full でも boundary は
    allow にならないため、人の承認が要る行動は従来どおり承認が要る。
    """
    base = evaluate(action, tier,
                    recipient_allowlisted=recipient_allowlisted,
                    reversible=reversible)
    if base.verdict == DENY:
        return base
    plain_action = _plain_capped(action)
    plain_scope = _plain_capped(scope)
    if isinstance(permission, DecayingPermission) \
            and permission.action == plain_action \
            and plain_scope is not None \
            and permission.scope == plain_scope.strip() \
            and permission.strength_at(now) == DECAY_FULL:
        return base
    rule_id, quote = RULES.get(plain_action, (base.rule_id,
                                              base.rule_quote))
    return Decision(BOUNDARY, rule_id, quote,
                    "許可が弱まっている・期限切れ・範囲外のため"
                    "人の確認が要る")
