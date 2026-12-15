"""design partner 導入支援キットの雛形と検証。

docs/orina-design-partner.md の通過条件 (導入30分以内・反応
合計30件・5人中3人が2週間継続) を、そのまま数えられる形で
記録するための土台。入れてよいのは匿名スロット (p1 等)、
導入チェックリストの段階と状態、詰まりの分類と失った分数、
ok / fix / stop の件数と fix の内訳 (判定 / 文面 / 未分類)、
継続可否の分類だけで、氏名・連絡先・
生のIP・ユーザー名・ログ本文・自由記述は入れない。検証は
未知キー・値らしき文字列・分類外の値・チェックリストと
詰まり記録の食い違いを、値を文面へ出さずに拒否する
(fail-closed)。未開始の placeholder は導入完了にも反応にも
数えず、誤報率は反応10件以下では出さない。送信・公開・
対処の実行はしない。
"""

import datetime
import json
import os
import re
import shlex
import stat
import statistics
from . import ledger

# weekly-summary の期間は日本時間の日付で出る。転記側の
# 「今日」はJST日付と端末現地日の遅い方にする。遅れた地域では
# JST当日が、進んだ地域 (UTC+14等) では現地当日の開始日が
# 未来扱いで拒否されないため。
JST = datetime.timezone(datetime.timedelta(hours=9))


def _today_date(moment=None):
    """日付のみ項目の「今日」はJST日付と端末現地日の遅い方。"""
    if moment is None:
        moment = datetime.datetime.now().astimezone()
    return max(moment.astimezone(JST).date(), moment.date())

SCHEMA_VERSION = 1
MAX_BYTES = 64 * 1024
MAX_PARTNERS = 50
MAX_STUCK = 100
SETUP_LIMIT_MINUTES = 30
REACTION_TARGET = 30
FALSE_POSITIVE_FLOOR = 11  # 反応10件超で表示
# 反応ゼロがこの日数以上続いたら声かけ下書きの対象にする。
ZERO_REACTION_OUTREACH_DAYS = 7
# 次回 partner へ先に渡す事前チェックは、上位3分類まで。
# 多くすると導入前の負担になるため、残りは手順側で直す。
NEXT_PARTNER_CHECKLIST_LIMIT = 3
DRAFT_LANGUAGES = ("ja", "en")
# Day 7 / 14 の節目。partner-kit-check の件数と
# partner-kit-reminders の下書きは同じ判定・同じ既定の窓
# (期限切れ・当日・2日以内) で数え、食い違わせない。
REMINDER_MILESTONES = ((7, "day7"), (14, "day14"))
MILESTONE_DUE_WITHIN_DAYS = 2

# 導入チェックリスト。必須3段階 (install / init / first_check)
# が済んで初めて「導入完了」と数える。残りは2週間の運用確認。
STEPS = ("install", "init", "first_check", "report", "react",
         "notify_draft", "weekly_summary")
REQUIRED_STEPS = ("install", "init", "first_check")
STEP_STATUSES = ("done", "blocked", "skipped", "not_started")
# 詰まりの分類は固定の語彙だけ。自由文を許すと値や生の
# 識別子が混ざるため、直す側が分類で数えられる形にする。
STUCK_CATEGORIES = ("python_version", "command_not_found",
                    "permission", "log_source_missing",
                    "baseline_empty", "config", "docs_unclear",
                    "notification_setup", "other")
CONTINUATION = ("continuing", "stopped", "undecided", "not_reached")
PRICE_BANDS = ("none", "under_500", "500_1000", "1000_3000",
               "over_3000", "undecided", "not_asked")
# 回答として数える帯。not_asked は未回答 (まだ聞いていない
# 分を含む) で、記録だけでは聞いた人数は分からない。
PRICE_ANSWER_BANDS = PRICE_BANDS[:-1]
PRICE_PAYING_BANDS = ("under_500", "500_1000", "1000_3000",
                      "over_3000")

PARTNER_KEYS = ("slot", "started_on", "setup_minutes", "checklist",
                "stuck", "reactions", "fix_kinds", "day7", "day14",
                "price_band")
CHECKLIST_KEYS = ("step", "status", "minutes")
STUCK_KEYS = ("step", "category", "minutes_lost", "resolved",
              "help_needed")
REACTION_KEYS = ("ok", "fix", "stop")
# fix の内訳。判定の問題か文面の問題かを分け、分類の無い
# fix は unspecified (未分類) へ寄せる。合計は fix 件数と一致。
FIX_KIND_KEYS = ("judgment", "wording", "unspecified")
TOP_KEYS = ("schema_version", "partners")

_SLOT = re.compile(r"^p[0-9]{1,3}$")
_SECRET_LIKE = (
    re.compile(r"-----BEGIN"),
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"),
    re.compile(r"https?://"),
    re.compile(r"\b[A-Za-z0-9+/=_-]{32,}\b"),
)


class KitError(ValueError):
    """記録が読めない・形が違う。値は文面へ出さない。"""


def template() -> dict:
    """匿名スロット1件分の記入例。実在の相手・実績は含まない。

    started_on が null の行は未開始の placeholder で、導入・
    反応・継続のどれにも数えない。
    """
    return {
        "schema_version": SCHEMA_VERSION,
        "partners": [{
            "slot": "p1",
            "started_on": None,
            "setup_minutes": None,
            "checklist": [
                {"step": step, "status": "not_started",
                 "minutes": None}
                for step in STEPS
            ],
            "stuck": [],
            "reactions": {"ok": 0, "fix": 0, "stop": 0},
            "fix_kinds": {"judgment": 0, "wording": 0,
                          "unspecified": 0},
            "day7": "not_reached",
            "day14": "not_reached",
            "price_band": "not_asked",
        }],
    }


def _check_no_secret_like(value) -> None:
    if isinstance(value, str):
        for pattern in _SECRET_LIKE:
            if pattern.search(value):
                raise KitError(
                    "記録に値らしき文字列がある。分類だけを書く")


def _int_or_none(value, key, low, high):
    if value is None:
        return None
    if (not isinstance(value, int) or isinstance(value, bool)
            or not low <= value <= high):
        raise KitError(f"{key} は{low}-{high}の整数か null で書く")
    return value


def _validate_partner(item, as_of) -> dict:
    if not isinstance(item, dict) or set(item) - set(PARTNER_KEYS):
        raise KitError("partner に未知のキーがある。値は持たない")
    for value in item.values():
        _check_no_secret_like(value)
    slot = item.get("slot")
    if not isinstance(slot, str) or not _SLOT.match(slot):
        raise KitError("slot は p1 のような匿名スロットで書く")
    started_on = item.get("started_on")
    if started_on is not None:
        try:
            started = datetime.date.fromisoformat(started_on)
        except (TypeError, ValueError):
            raise KitError(
                "started_on は YYYY-MM-DD か null で書く") from None
        if started > as_of:
            raise KitError("started_on が未来になっている")
    setup_minutes = _int_or_none(
        item.get("setup_minutes"), "setup_minutes", 0, 24 * 60)
    for key in ("day7", "day14"):
        if item.get(key) not in CONTINUATION:
            raise KitError(f"{key} が分類の語彙にない")
    if item.get("price_band") not in PRICE_BANDS:
        raise KitError("price_band が分類の語彙にない")

    checklist = item.get("checklist")
    if not isinstance(checklist, list) or len(checklist) > len(STEPS):
        raise KitError("checklist は段階ごとの配列で書く")
    steps = {}
    for entry in checklist:
        if (not isinstance(entry, dict)
                or set(entry) - set(CHECKLIST_KEYS)):
            raise KitError("checklist に未知のキーがある")
        for value in entry.values():
            _check_no_secret_like(value)
        step = entry.get("step")
        if step not in STEPS or step in steps:
            raise KitError("checklist の step が重複か分類外")
        if entry.get("status") not in STEP_STATUSES:
            raise KitError("checklist の status が分類の語彙にない")
        minutes = _int_or_none(entry.get("minutes"), "minutes",
                               0, 24 * 60)
        if entry["status"] == "done" and minutes is None:
            raise KitError("done の段階は minutes を書く")
        if entry["status"] == "not_started" and minutes is not None:
            raise KitError("not_started の段階は minutes を null で書く")
        steps[step] = {"step": step, "status": entry["status"],
                       "minutes": minutes}
    if set(steps) != set(STEPS):
        raise KitError("checklist は全段階を1件ずつ書く")

    stuck = item.get("stuck")
    if not isinstance(stuck, list) or len(stuck) > MAX_STUCK:
        raise KitError("stuck は100件以下の配列で書く")
    stuck_out = []
    for entry in stuck:
        if not isinstance(entry, dict) or set(entry) - set(STUCK_KEYS):
            raise KitError("stuck に未知のキーがある。自由記述は持たない")
        for value in entry.values():
            _check_no_secret_like(value)
        if entry.get("step") not in STEPS:
            raise KitError("stuck の step が分類の語彙にない")
        if entry.get("category") not in STUCK_CATEGORIES:
            raise KitError("stuck の category が分類の語彙にない")
        minutes_lost = _int_or_none(
            entry.get("minutes_lost"), "minutes_lost", 0, 24 * 60)
        if minutes_lost is None:
            raise KitError("minutes_lost は整数で書く")
        for key in ("resolved", "help_needed"):
            if not isinstance(entry.get(key), bool):
                raise KitError(f"{key} は true / false で書く")
        # 未解決の詰まりがある段階を done とは書けない。
        if (not entry["resolved"]
                and steps[entry["step"]]["status"] == "done"):
            raise KitError(
                "未解決の詰まりがある段階は done にできない")
        stuck_out.append({
            "step": entry["step"], "category": entry["category"],
            "minutes_lost": minutes_lost,
            "resolved": entry["resolved"],
            "help_needed": entry["help_needed"],
        })
    # blocked の段階には、理由になる詰まり記録が要る。
    stuck_steps = {s["step"] for s in stuck_out}
    for step in STEPS:
        if (steps[step]["status"] == "blocked"
                and step not in stuck_steps):
            raise KitError("blocked の段階は stuck 記録が要る")

    reactions = item.get("reactions")
    if (not isinstance(reactions, dict)
            or set(reactions) != set(REACTION_KEYS)):
        raise KitError("reactions は ok / fix / stop の件数で書く")
    reactions_out = {}
    for key in REACTION_KEYS:
        count = _int_or_none(reactions.get(key), key, 0, 10 ** 6)
        if count is None:
            raise KitError("reactions の件数は整数で書く")
        reactions_out[key] = count

    # fix_kinds が無い旧記録は、fix 全件を未分類として読む。
    # 分類済みの内訳を推測で作らない。書く場合は合計が
    # fix 件数と一致しなければ、取りこぼしとして止める。
    fix_kinds = item.get("fix_kinds")
    if fix_kinds is None:
        fix_kinds_out = {"judgment": 0, "wording": 0,
                         "unspecified": reactions_out["fix"]}
    else:
        if (not isinstance(fix_kinds, dict)
                or set(fix_kinds) != set(FIX_KIND_KEYS)):
            raise KitError(
                "fix_kinds は judgment / wording / unspecified "
                "の件数で書く")
        fix_kinds_out = {}
        for key in FIX_KIND_KEYS:
            count = _int_or_none(fix_kinds.get(key), key, 0, 10 ** 6)
            if count is None:
                raise KitError("fix_kinds の件数は整数で書く")
            fix_kinds_out[key] = count
        if sum(fix_kinds_out.values()) != reactions_out["fix"]:
            raise KitError("fix_kinds の合計が fix 件数と食い違う")

    required_done = all(steps[s]["status"] == "done"
                        for s in REQUIRED_STEPS)
    if started_on is None:
        # 未開始の placeholder。実績の形を取らせない。
        if (setup_minutes is not None or stuck_out
                or any(reactions_out.values())
                or item["day7"] != "not_reached"
                or item["day14"] != "not_reached"
                or item["price_band"] != "not_asked"
                or any(s["status"] != "not_started"
                       for s in steps.values())):
            raise KitError(
                "started_on が null の行は未開始として空で書く")
    else:
        if required_done and setup_minutes is None:
            raise KitError(
                "必須段階が済んだら setup_minutes を書く")
        if setup_minutes is not None and not required_done:
            raise KitError(
                "setup_minutes は必須段階が済んでから書く")
        if setup_minutes is not None and (
                sum(s["minutes_lost"] for s in stuck_out)
                > setup_minutes):
            raise KitError(
                "詰まりで失った分数の合計が setup_minutes を超える")
        if (item["day14"] != "not_reached"
                and item["day7"] == "not_reached"):
            raise KitError("day14 より先に day7 を書く")
    return {
        "slot": slot, "started_on": started_on,
        "setup_minutes": setup_minutes,
        "checklist": [steps[s] for s in STEPS],
        "stuck": stuck_out, "reactions": reactions_out,
        "fix_kinds": fix_kinds_out,
        "day7": item["day7"], "day14": item["day14"],
        "price_band": item["price_band"],
    }


def _as_of_date(as_of):
    if isinstance(as_of, str):
        try:
            as_of = datetime.date.fromisoformat(as_of)
        except ValueError:
            raise KitError("as_of は YYYY-MM-DD で書く") from None
    if as_of is not None and not isinstance(as_of, datetime.date):
        raise KitError("as_of は YYYY-MM-DD で書く")
    return as_of or _today_date()


def validate(data, as_of=None) -> dict:
    """記録を検証して正規化した dict を返す。"""
    if not isinstance(data, dict) or set(data) - set(TOP_KEYS):
        raise KitError("記録の形が違う")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise KitError("schema_version が合わない")
    partners = data.get("partners")
    if not isinstance(partners, list) or len(partners) > MAX_PARTNERS:
        raise KitError("partners は50件以下の配列で書く")
    as_of = _as_of_date(as_of)
    out = [_validate_partner(item, as_of) for item in partners]
    slots = [p["slot"] for p in out]
    if len(set(slots)) != len(slots):
        raise KitError("slot が重複している")
    return {"schema_version": SCHEMA_VERSION, "partners": out}


def _zero_reaction_top_fix_hint(top_fix, lang):
    """反応ゼロ下書きへ添える、直す順番の上位1分類の確認文。

    添えるのは上位1分類 (段階と予防の確認文) だけ。件数・
    人数・失った分数・slot は内部の集計なので本文へ入れず、
    2分類目以降も出さない。詰まり記録が無ければ作らない。
    該当しない相手が飛ばせる形にし、詰まっていると決め
    つけない。
    """
    if not top_fix:
        return None
    item = _checklist_item(top_fix["step"], top_fix["category"],
                           lang)
    if lang == "en":
        return (f"If setup is where you are stuck, one point "
                f"past setups often got stuck on is worth "
                f"checking first (skip it if it does not "
                f"apply): {top_fix['step']}: {item}")
    return (f"もし導入で止まっているなら、過去の導入で詰まりが"
            f"多かった点として、まず1つだけ確認してください"
            f"（該当しなければ飛ばしてください）: "
            f"{top_fix['step']}: {item}")


def _zero_reaction_draft(days, lang, top_fix=None):
    # 下書きは継続日数と、あれば直す順番の上位1分類だけで
    # 作る。slot は宛先の対応付け用に外側へ置き、本文へ
    # 開始日・導入状態・連絡先・集計の件数や分数は入れない。
    hint = _zero_reaction_top_fix_hint(top_fix, lang)
    if lang == "en":
        return (f"Orina design partner check-in. It has been "
                f"{days} days since you started, and no reaction "
                f"is on record on our side yet (this may just be "
                f"a transcription lag). If you are stuck on "
                f"setup, getting no notifications, or unsure how "
                f"to react, please reply in one line. If you "
                f"have already reacted, or want to stop, a "
                f"one-line reply helps too. If you reply, we "
                f"will record it as a reaction and not repeat "
                f"this no-reaction check. "
                + (hint + " " if hint else "")
                + "Do not send raw logs or IPs.")
    return (f"Orina design partner の確認です。開始から{days}日"
            f"たちましたが、こちら側の記録では反応がまだ見えて"
            f"いません（転記前の分があれば行き違いです）。"
            f"導入で詰まっている、通知が来ていない、反応の"
            f"返し方が分からない、のどれかあれば一言ください。"
            f"すでに反応済みの場合や、やめる場合も一言もらえる"
            f"と助かります。返信をもらえれば反応として記録し、"
            f"この反応ゼロの確認は繰り返しません。"
            + (hint if hint else "")
            + "生ログやIPは送らないでください。")


def _fix_kind_draft(fix, lang):
    # 下書きは fix 件数だけで作る。slot は宛先の対応付け用に
    # 外側へ置き、本文へ開始日・連絡先・値は入れない。覚えて
    # いない分を推測で分類させず、未分類のまま残す道も出す。
    if lang == "en":
        return (f"Orina design partner check-in. Our record "
                f"shows {fix} fix reaction(s) from you, but "
                f"none of them say whether the problem was the "
                f"judgment itself or the wording. If you "
                f"remember, please reply with counts only, "
                f"e.g. \"judgment 2, wording 1\": judgment "
                f"means the alert itself was wrong, wording "
                f"means the alert was right but hard to "
                f"understand. If you do not remember, saying "
                f"so is fine; please do not guess. Next time, "
                f"`orina react <8-character code> fix "
                f"--fix-kind judgment` (or `wording`) records "
                f"it on the spot. Do not send raw logs, IPs, "
                f"or setting values.")
    return (f"Orina design partner の確認です。こちら側の記録では"
            f" fix の反応が{fix}件ありますが、判定そのものの"
            f"問題か、文面の問題かがまだ分かれていません。"
            f"覚えていれば「判定2・文面1」のように件数だけ"
            f"返してください。判定は知らせ自体が間違っていた"
            f"場合、文面は知らせは合っていたが分かりにくかった"
            f"場合です。覚えていない場合はそのままで構いません。"
            f"推測で分けなくて大丈夫です。次回は "
            f"`orina react <8字コード> fix --fix-kind judgment`"
            f"（文面なら `wording`）でその場で残せます。"
            f"生ログ・IP・設定の値は送らないでください。")


def _price_validation_draft(lang):
    # 下書きは価格帯の選択肢だけで作る。slot は宛先の対応付け
    # 用に外側へ置き、本文へ slot・開始日・連絡先・値は
    # 入れない。価格帯は記録の price_band 語彙 (none /
    # under_500 / 500_1000 / 1000_3000 / over_3000 /
    # undecided) へそのまま転記できる形で聞く。断っても
    # 継続確認・詰まり対応は止めず、回答で課金・契約には
    # ならないと明記する。
    if lang == "en":
        return ("Orina design partner check-in. Thank you for "
                "using it so far. To check pricing, if you were "
                "to keep using it for a monthly fee, which band "
                "fits? Please reply with the band only: would "
                "not pay / under 500 yen a month / 500-1,000 yen "
                "/ 1,000-3,000 yen / over 3,000 yen / not sure "
                "yet. Saying you would not pay, or not answering, "
                "does not stop our continuation check-ins or "
                "support if you get stuck, and replying does "
                "not start a charge or a contract. Do not send "
                "raw logs, IPs, or setting values.")
    return ("Orina design partner の確認です。これまで使って"
            "いただきありがとうございます。価格の確認として、"
            "月額で使い続けるならどの価格帯が合いますか。"
            "価格帯だけ返してください: 払わない / 月500円未満"
            " / 月500〜1,000円 / 月1,000〜3,000円 / "
            "月3,000円超 / まだ決められない。払わないと"
            "答えても、答えなくても、継続確認や詰まったときの"
            "対応は止めません。回答で課金や契約が始まることも"
            "ありません。生ログ・IP・設定の値は送らないで"
            "ください。")



def _price_followup_draft(lang):
    # 払う帯の回答が0件のときの聞き取り。価格交渉や値下げ
    # 提案にはせず、詰まりと価値の不足を分類で返してもらう。
    # slot・開始日・連絡先・値は本文へ入れない。答えなくても
    # 継続確認・詰まり対応は止めず、回答で課金・契約には
    # ならないと明記する。
    if lang == "en":
        return ("Orina design partner check-in. Thank you for "
                "answering the pricing question. This is not a "
                "price negotiation; to fix what is not working, "
                "where does it fall short? Please reply with "
                "one category, or one short line: got stuck "
                "during setup / notifications do not arrive or "
                "are hard to understand / the judgments do not "
                "fit / the reason to keep using it is weak / "
                "something else. If one thing improved, what "
                "would it be? Not answering does not stop our "
                "continuation check-ins or support if you get "
                "stuck, and replying does not start a charge "
                "or a contract. Do not send raw logs, IPs, or "
                "setting values.")
    return ("Orina design partner の確認です。価格の質問への"
            "回答ありがとうございます。価格交渉ではなく、"
            "足りていない点を直すための聞き取りです。どこが"
            "詰まっているか、価値が足りないか、次の分類か"
            "一言で返してください: 導入で詰まった / 通知が"
            "届かない・分かりにくい / 判定が合わない / "
            "使い続ける理由が弱い / その他。1つ直るなら"
            "何が直るとよいですか。答えなくても継続確認や"
            "詰まったときの対応は止めません。回答で課金や"
            "契約が始まることもありません。生ログ・IP・"
            "設定の値は送らないでください。")


def _milestone_due(doc, as_of, within_days):
    """期限が近い・過ぎた未記録の節目を partner ごとに1件出す。

    最初の未記録の節目だけを出し (day7 未記録で day14 は
    出さない)、day7 で stopped の partner へ day14 は出さない。
    未開始 placeholder は出さない。partner-kit-check の件数と
    partner-kit-reminders の下書きで共用する。
    """
    due = []
    for partner in doc["partners"]:
        if partner["started_on"] is None:
            continue
        started = datetime.date.fromisoformat(partner["started_on"])
        for days, key in REMINDER_MILESTONES:
            if partner[key] != "not_reached":
                if partner[key] == "stopped":
                    break
                continue
            due_on = started + datetime.timedelta(days=days)
            days_until = (due_on - as_of).days
            if days_until <= within_days:
                due.append({
                    "slot": partner["slot"],
                    "milestone": key,
                    "due_on": due_on.isoformat(),
                    "status": ("overdue" if days_until < 0
                               else "due" if days_until == 0
                               else "upcoming"),
                    "days_until": days_until,
                })
            break
    due.sort(key=lambda d: (d["due_on"], d["slot"]))
    return due


def _stuck_next_action(step, category, lang):
    """未解決の詰まり分類ごとの次の一手 (partner へ送る下書き)。

    分類と段階だけで作り、slot・開始日・連絡先・値は入れない。
    権限変更や実送信のような実行は指示せず、確認と再実行の
    形だけを出す。permission と docs_unclear は段階で意味が
    変わるため段階で分ける。
    """
    if lang == "en":
        actions = {
            "python_version":
                "Please check that `python3 --version` is 3.10 "
                "or later. If creating the venv fails, install "
                "python3-venv first, then retry "
                "`python3 -m venv ~/.orina-venv`. Reply with "
                "only whether it worked.",
            "command_not_found":
                "Please retry with the full path "
                "`~/.orina-venv/bin/orina`. If that works, add "
                "`~/.orina-venv/bin` to your shell PATH. Reply "
                "with only whether it worked.",
            "log_source_missing":
                "If journald or the sshd log is unavailable, "
                "retry with a readable log file, e.g. "
                "`orina init --log /var/log/auth.log` or "
                "`orina check --log /var/log/auth.log`. Do not "
                "send the log itself; reply with only whether "
                "it worked.",
            "baseline_empty":
                "No successful login or public key was found to "
                "build the baseline from, so nothing was "
                "written. Please prepare another successful "
                "login or a public key and retry with `--log` "
                "or `--authorized-keys`. Do not use a period "
                "with logins you do not recognise.",
            "config":
                "Please run `orina doctor` (and `orina "
                "notify-check` for notification settings) and "
                "fix only the item names and states it reports. "
                "Do not send setting values. If it reports wide "
                "config permissions, the `chmod 600` it shows "
                "is yours to run.",
            "notification_setup":
                "Please run `orina notify-check`. One ready "
                "channel (Discord or LINE) is enough; the "
                "other channel is not required. Only if "
                "neither is ready, fix the missing or "
                "malformed item names for the one channel "
                "you choose. Do not send tokens or "
                "destination values, and do not send a real "
                "notification yet; check `orina "
                "notify-draft` first.",
            "other":
                "Please reply with only the step name and which "
                "kind of error it was, in one line. Do not send "
                "raw logs, IPs, or secret values; we will "
                "classify it on our side.",
        }
        if category == "permission":
            if step == "install":
                return ("Please do not install into the system "
                        "Python; use the dedicated venv from the "
                        "quickstart (`python3 -m venv "
                        "~/.orina-venv`, then install into it). "
                        "Reply with only whether it worked.")
            if step == "notify_draft":
                return ("Please run `orina notify-check`; if it "
                        "reports wide config permissions, the "
                        "`chmod 600` command it shows is yours "
                        "to run. Do not send setting values.")
            return ("Please check the location and read "
                    "permission of the log file, and retry with "
                    "a readable one via `--log`. Do not change "
                    "permissions on our say-so, and do not send "
                    "the log itself.")
        if category == "docs_unclear":
            if step == "notify_draft":
                return ("An empty draft usually means nothing "
                        "has been observed yet. Please run "
                        "`orina init`, then `orina check`, then "
                        "`orina notify-draft` again, in that "
                        "order.")
            if step == "first_check":
                return ("Please run `orina init` before "
                        "`orina check`; without a baseline every "
                        "login looks unknown. Then retry the "
                        "check.")
            return ("Please retry just this one step from the "
                    "quickstart, and reply with only the step "
                    "name where it stops.")
        return actions[category]
    actions = {
        "python_version":
            "`python3 --version` が3.10以上か確認してください。"
            "venv が作れない場合は python3-venv の導入が先で、"
            "その後 `python3 -m venv ~/.orina-venv` を再実行"
            "してください。結果は成功したかどうかだけ返して"
            "ください。",
        "command_not_found":
            "フルパスの `~/.orina-venv/bin/orina` で再実行して"
            "ください。通ればシェルの PATH へ "
            "`~/.orina-venv/bin` を足してください。結果は成功"
            "したかどうかだけ返してください。",
        "log_source_missing":
            "journald や sshd ログが読めない場合は、読めるログ"
            "ファイルで `orina init --log /var/log/auth.log` "
            "または `orina check --log /var/log/auth.log` を"
            "再実行してください。ログ自体は送らず、結果は成功"
            "したかどうかだけ返してください。",
        "baseline_empty":
            "成功ログインも公開鍵も見つからず、何も書かれてい"
            "ません。別の成功ログインか公開鍵を用意して "
            "`--log` / `--authorized-keys` を付けて再実行して"
            "ください。心当たりのないログインが混ざる期間は"
            "使わないでください。",
        "config":
            "`orina doctor`（通知設定なら `orina notify-check`）"
            "で不足の項目名と状態だけを確認して直してください。"
            "設定の値は送らないでください。設定権限が広いと"
            "出たら、表示される `chmod 600` の実行はそちらで"
            "お願いします。",
        "notification_setup":
            "`orina notify-check` を確認してください。"
            "Discord か LINE のどちらか1経路が送れる形なら"
            "足り、もう一方の設定は必須ではありません。"
            "どちらも送れない場合だけ、選んだ1経路の"
            "不足・形違いの項目名を直してください。"
            "トークンや送信先の値は送らず、実送信はまだ"
            "しないでください。`orina notify-draft` で"
            "下書きを確認してください。",
        "other":
            "詰まった段階名と、どんな種類のエラーかを一言だけ"
            "返してください。生ログ・IP・秘密情報の値は送ら"
            "ないでください。分類はこちらで行います。",
    }
    if category == "permission":
        if step == "install":
            return ("システムの Python へ直接入れず、クイック"
                    "スタートの専用 venv（`python3 -m venv "
                    "~/.orina-venv` へ入れる形）で再実行して"
                    "ください。結果は成功したかどうかだけ返して"
                    "ください。")
        if step == "notify_draft":
            return ("`orina notify-check` を実行し、設定権限が"
                    "広いと出たら表示される `chmod 600` の実行は"
                    "そちらでお願いします。設定の値は送らないで"
                    "ください。")
        return ("ログファイルの場所と読み取り権限を確認し、"
                "読めるものを `--log` で指定して再実行して"
                "ください。こちらの指示で権限は変えず、ログ"
                "自体も送らないでください。")
    if category == "docs_unclear":
        if step == "notify_draft":
            return ("下書きが空なのは、まだ何も観測していない"
                    "ためだと思われます。`orina init` → "
                    "`orina check` → `orina notify-draft` の順で"
                    "再実行してください。")
        if step == "first_check":
            return ("`orina check` の前に `orina init` を実行"
                    "してください。ベースラインが無いと全件が"
                    "未知に見えます。その後 check を再実行して"
                    "ください。")
        return ("クイックスタートのこの段階だけを再実行し、"
                "止まる段階名だけ返してください。")
    return actions[category]


def _checklist_item(step, category, lang):
    """次回 partner 向け事前チェックの1項目 (予防の形)。

    詰まった相手への次の一手 (_stuck_next_action) と違い、
    まだ始めていない相手が先に確かめる形で書く。分類と
    段階だけで作り、件数・分数・slot・値は入れない。
    permission と docs_unclear は段階で分ける。
    """
    if lang == "en":
        items = {
            "python_version":
                "Check `python3 --version` is 3.10 or later "
                "before starting; if venv creation fails, "
                "install python3-venv first.",
            "command_not_found":
                "If `orina` is not found, use the full path "
                "`~/.orina-venv/bin/orina` (or add "
                "`~/.orina-venv/bin` to PATH).",
            "log_source_missing":
                "Have a readable sshd log ready; if journald "
                "is unavailable, pass it with `--log` "
                "(e.g. `/var/log/auth.log`).",
            "baseline_empty":
                "Make sure the log period contains a "
                "successful login of your own, or have a "
                "public key ready for `--authorized-keys`.",
            "config":
                "After setup, run `orina doctor` and fix only "
                "the item names and states it reports.",
            "notification_setup":
                "For notifications, run `orina notify-check` "
                "first; one ready channel (Discord or LINE) "
                "is enough and the other is not required. "
                "Check `orina notify-draft` before any real "
                "send.",
            "other":
                "If anything stops, note only the step name "
                "and the kind of error.",
        }
        if category == "permission":
            if step == "install":
                return ("Install into the dedicated venv "
                        "(`python3 -m venv ~/.orina-venv`), "
                        "not the system Python.")
            if step == "notify_draft":
                return ("If `orina notify-check` reports wide "
                        "config permissions, run the "
                        "`chmod 600` command it shows.")
            return ("Check the log file is readable by your "
                    "user before starting; pass a readable "
                    "one with `--log` if not.")
        if category == "docs_unclear":
            if step == "notify_draft":
                return ("An empty draft usually means nothing "
                        "observed yet: run `orina init`, then "
                        "`orina check`, then `orina "
                        "notify-draft`, in that order.")
            if step == "first_check":
                return ("Run `orina init` before `orina "
                        "check`; without a baseline every "
                        "login looks unknown.")
            return ("Follow the quickstart one step at a "
                    "time, in order, without skipping ahead.")
        return items[category]
    items = {
        "python_version":
            "始める前に `python3 --version` が3.10以上か確認"
            "してください。venv が作れない場合は python3-venv "
            "の導入が先です。",
        "command_not_found":
            "`orina` が見つからない場合はフルパスの "
            "`~/.orina-venv/bin/orina` を使うか、"
            "`~/.orina-venv/bin` を PATH へ足してください。",
        "log_source_missing":
            "読める sshd ログを用意してください。journald が"
            "使えない場合は `--log`（例: `/var/log/auth.log`）"
            "で指定します。",
        "baseline_empty":
            "ログの期間に自分の成功ログインが含まれるか、"
            "`--authorized-keys` 用の公開鍵を用意して"
            "ください。",
        "config":
            "設定後は `orina doctor` を実行し、表示される"
            "項目名と状態だけを直してください。",
        "notification_setup":
            "通知は先に `orina notify-check` を確認して"
            "ください。Discord か LINE のどちらか1経路が"
            "送れる形なら足り、もう一方は必須では"
            "ありません。実送信の前に `orina notify-draft` "
            "で下書きを見てください。",
        "other":
            "止まったら、段階名とエラーの種類だけを控えて"
            "ください。",
    }
    if category == "permission":
        if step == "install":
            return ("システムの Python ではなく、専用 venv"
                    "（`python3 -m venv ~/.orina-venv`）へ"
                    "入れてください。")
        if step == "notify_draft":
            return ("`orina notify-check` で設定権限が広いと"
                    "出たら、表示される `chmod 600` を実行"
                    "してください。")
        return ("始める前にログファイルが自分のユーザーで"
                "読めるか確認し、読めなければ読めるものを "
                "`--log` で指定してください。")
    if category == "docs_unclear":
        if step == "notify_draft":
            return ("下書きが空なのは未観測のことが多いため、"
                    "`orina init` → `orina check` → "
                    "`orina notify-draft` の順で進めて"
                    "ください。")
        if step == "first_check":
            return ("`orina check` の前に `orina init` を実行"
                    "してください。ベースラインが無いと全件が"
                    "未知に見えます。")
        return ("クイックスタートを飛ばさず、段階の順に"
                "1つずつ進めてください。")
    return items[category]


def _next_partner_checklist(setup_fix_priority, lang):
    """上位分類を次回 partner の導入前チェック案内へ直す。

    選ぶのは setup_fix_priority の上位3分類まで。案内文の
    並びは優先順ではなく導入の段階順にし、始める相手が
    上から確認できる形にする。件数・人数・分数は根拠として
    外側の items へ残し、案内文へは入れない (内部の集計を
    相手へ見せない)。詰まり記録が無ければ作らない。
    下書きのみで送信はしない。
    """
    top = setup_fix_priority[:NEXT_PARTNER_CHECKLIST_LIMIT]
    if not top:
        return [], None
    ordered = sorted(
        top, key=lambda a: (STEPS.index(a["step"]),
                            a["priority"]))
    items = [{
        "priority": a["priority"], "step": a["step"],
        "category": a["category"], "count": a["count"],
        "partners": a["partners"],
        "minutes_lost": a["minutes_lost"],
        "item": _checklist_item(a["step"], a["category"], lang),
    } for a in ordered]
    if lang == "en":
        lines = [
            "Before you start Orina as a design partner, "
            "please check these points first (past setups "
            "often got stuck here; skip any that do not "
            "apply):"]
        lines += [f"- [ ] {i['step']}: {i['item']}"
                  for i in items]
        lines.append(
            "If you get stuck, reply with only the step name "
            "and the kind of error. Do not send raw logs, "
            "IPs, tokens, or setting values.")
    else:
        lines = [
            "Orina design partner の導入前チェックです。"
            "過去の導入で詰まりが多かった点を先に確認して"
            "ください（該当しないものは飛ばしてください）。"]
        lines += [f"- [ ] {i['step']}: {i['item']}"
                  for i in items]
        lines.append(
            "詰まったら、段階名とエラーの種類だけを返して"
            "ください。生ログ・IP・トークンや設定の値は"
            "送らないでください。")
    return items, "\n".join(lines)


def _outreach_draft(entry, stuck_actions, lang, top_fix=None):
    """声かけ先1人分の理由を1通にまとめた下書き。

    詰まりの次の一手・Day 7/14 期限・反応ゼロを理由の順に
    並べ、同じ partner へ何通も送らずに済む形にする。反応
    ゼロで本人の未解決の詰まりが無いときだけ、直す順番の
    上位1分類の確認文を添える (詰まりがある相手へは本人の
    次の一手が既にあるため重ねない)。slot は
    宛先の対応付け用に外側へ置き、本文へ slot・開始日・
    連絡先・値は入れない (期限日と開始からの日数は入れる)。
    下書きのみで送信はしない。
    """
    due = entry["milestone_due"]
    zero_days = entry["zero_reaction_days"]
    hint = (_zero_reaction_top_fix_hint(top_fix, lang)
            if zero_days is not None and not stuck_actions
            else None)
    if lang == "en":
        sections = []
        if stuck_actions:
            sections.append(
                "About where setup is stuck: "
                + " ".join(stuck_actions))
            # 詰まり理由で外れる条件を下書き本文にも添える。
            # 全て解消の記録でこの詰まりの確認は繰り返さず
            # (他の理由の声かけまで止めるとは言わない)、
            # 一部だけ解消・まだ支援が要る場合は残る分だけ
            # 確認を続ける。
            sections.append(
                "If all of this is already resolved, say so "
                "and we will record it and not repeat this "
                "stuck check. If only part is resolved, or "
                "you still need help, a one-line reply is "
                "enough and we will keep checking only what "
                "remains.")
        if due:
            when = {"overdue": "the deadline has passed",
                    "due": "today is the deadline",
                    "upcoming": "the deadline is near"}[
                        due["status"]]
            if due["milestone"] == "day7":
                sections.append(
                    f"Day 7 check-in (due {due['due_on']}, "
                    f"{when}): are you continuing or stopping, "
                    f"and why in one line? Please also send "
                    f"the output of `orina weekly-summary "
                    f"--days 7 --json`.")
            else:
                sections.append(
                    f"Day 14 check-in (due {due['due_on']}, "
                    f"{when}): will you keep using it, and if "
                    f"you would pay, how much? Please also "
                    f"send the output of `orina "
                    f"weekly-summary --days 14 --json`.")
            # 期限理由で外れる条件を下書き本文にも添える。
            # 継続・未定の記録でこの期限の確認は繰り返さず
            # (他の理由の声かけまで止めるとは言わない)、
            # 停止の記録では以降の声かけ自体をしない。
            sections.append(
                "If you are continuing or undecided, say so "
                "and we will record it and not repeat this "
                "deadline check. If you are stopping, a "
                "one-line reply is enough and we will not "
                "check in again.")
        if zero_days is not None:
            sections.append(
                f"It has been {zero_days} days since you "
                f"started, and no reaction is on record on "
                f"our side yet (this may just be a "
                f"transcription lag). If you have already "
                f"reacted, or want to stop, a one-line reply "
                f"helps too.")
            # 反応ゼロ理由で外れる条件を下書き本文にも添える。
            # 返信を反応として記録すればこの反応ゼロの確認は
            # 繰り返さず (他の理由の声かけまで止めるとは
            # 言わない)。
            sections.append(
                "If you reply, we will record it as a "
                "reaction and not repeat this no-reaction "
                "check.")
        return ("Orina design partner check-in, combining "
                "everything into one message. "
                + " ".join(sections)
                + " Do not send raw logs or IPs.")
    sections = []
    if stuck_actions:
        sections.append(
            "導入で詰まっている点について: "
            + "".join(stuck_actions))
        # 詰まり理由で外れる条件を下書き本文にも添える。
        # 全て解消の記録でこの詰まりの確認は繰り返さず
        # (他の理由の声かけまで止めるとは言わない)、
        # 一部だけ解消・まだ支援が要る場合は残る分だけ
        # 確認を続ける。
        sections.append(
            "上記が全て解消していれば、その旨を返してもらえれば"
            "記録し、この詰まりの確認は繰り返しません。"
            "一部だけ解消した場合や、まだ支援が要る場合も"
            "その旨だけ返してください。残る分だけ確認を"
            "続けます。")
    if due:
        when = {"overdue": "期限を過ぎています",
                "due": "今日が期限です",
                "upcoming": "期限が近づいています"}[due["status"]]
        if due["milestone"] == "day7":
            sections.append(
                f"Day 7 の確認です（期限: {due['due_on']}、"
                f"{when}）。続けるか、やめるか、理由を一言"
                f"ください。あわせて `orina weekly-summary "
                f"--days 7 --json` の出力を送ってください。")
        else:
            sections.append(
                f"Day 14 の確認です（期限: {due['due_on']}、"
                f"{when}）。継続利用するか、払うならいくらか"
                f"教えてください。あわせて `orina "
                f"weekly-summary --days 14 --json` の出力を"
                f"送ってください。")
        # 期限理由で外れる条件を下書き本文にも添える。
        # 継続・未定の記録でこの期限の確認は繰り返さず
        # (他の理由の声かけまで止めるとは言わない)、
        # 停止の記録では以降の声かけ自体をしない。
        sections.append(
            "続ける場合も、まだ決められない場合も、その旨を"
            "返してもらえれば記録し、この期限の確認は"
            "繰り返しません。やめる場合はその旨だけ返して"
            "ください。以降の声かけはしません。")
    if zero_days is not None:
        sections.append(
            f"開始から{zero_days}日たちましたが、こちら側の"
            f"記録では反応がまだ見えていません（転記前の分が"
            f"あれば行き違いです）。すでに反応済みの場合や、"
            f"やめる場合も一言もらえると助かります。"
            f"返信をもらえれば反応として記録し、"
            f"この反応ゼロの確認は繰り返しません。"
            + (hint or ""))
    return ("Orina design partner の確認です。まとめて"
            "伺います。" + "".join(sections)
            + "生ログやIPは送らないでください。")


def _today_first_outreach(outreach_queue, reactions_total=None,
                          slot_reactions=None):
    """声かけ先一覧の先頭1件だけを今日の一手として指す。

    下書きは新しく作らず既存の outreach_queue[0].draft を指す
    (同じ文面を二重に持たない)。残りは件数だけを出し、今日の
    一手には含めない。送信はしない。記録後の確認に使うため、
    記録前の反応合計と対象 slot 分の件数、理由ごとに記録で
    消える条件も添える (反応を記録しても詰まりが未解決なら
    声かけ先に残るのが正常で、外れたとは言わない)。
    """
    if not outreach_queue:
        return None
    first = outreach_queue[0]
    # 声かけ後に記録する欄は理由で出し分ける。返信が来て
    # 初めて reactions を1件数え、無返信は反応に数えない
    # (声かけ自体を実反応にしない)。自由記述は持たず、
    # 分類と件数・状態だけを同じ記録の slot 行へ書く。
    fields = [
        {"field": "reactions",
         "categories": list(REACTION_KEYS),
         "when": "reply_received"},
        {"field": "fix_kinds",
         "categories": list(FIX_KIND_KEYS),
         "when": "reactions_fix"},
    ]
    if "unresolved_stuck" in first["reasons"]:
        fields.append(
            {"field": "stuck",
             "categories": ["resolved", "help_needed"],
             "when": "stuck_status_changed"})
        fields.append(
            {"field": "checklist",
             "categories": list(STEP_STATUSES),
             "when": "step_status_changed"})
    due = first.get("milestone_due")
    if due:
        fields.append(
            {"field": due["milestone"],
             "categories": [c for c in CONTINUATION
                            if c != "not_reached"],
             "when": "continuation_answered"})
    # 理由が消える条件は理由ごとに違う。反応の記録だけで
    # 消えるのは反応ゼロだけ。期限は継続の記録、詰まりは
    # resolved の記録があって初めて消え、help_needed の
    # まま残るのは記録漏れではない。
    reason_checks = []
    for reason in first["reasons"]:
        if reason == "zero_reaction":
            reason_checks.append({
                "reason": reason,
                "removed_when": "reaction_recorded"})
        elif reason == "milestone_due":
            reason_checks.append({
                "reason": reason,
                "removed_when": "continuation_recorded",
                "slot_removed_when": "stopped_recorded"})
        elif reason == "unresolved_stuck":
            reason_checks.append({
                "reason": reason,
                "removed_when": "stuck_resolved_recorded",
                "stays_when": "help_needed_recorded"})
    # 今日の一手が期限理由のとき、下書きに添える条件を
    # 記録側の言葉でも分ける。continuing / undecided の
    # 記録で消えるのはこの期限理由だけで、他の理由が
    # 残れば声かけ先には残る。stopped の記録では理由に
    # よらず声かけ先自体から外れ、無返信では外れない。
    # 今日の一手が詰まり理由のとき、下書きに添える条件を
    # 記録側の言葉でも分ける。未解決の全てを resolved と
    # 記録して初めてこの詰まり理由が消え、一部だけの
    # resolved や help_needed の記録では残る。他の理由が
    # 残れば声かけ先には残り、無返信では外れない。
    draft_stuck_note = None
    stuck = first.get("unresolved_stuck")
    if stuck:
        draft_stuck_note = {
            "unresolved_count": stuck["count"],
            "all_resolved_recorded":
                "this_stuck_reason_removed",
            "partially_resolved_or_help_needed_recorded":
                "stuck_reason_stays",
            "other_reasons_may_keep_slot":
                len(first["reasons"]) > 1,
            "no_reply": "stays_on_outreach_queue",
            "draft_states_condition": True,
        }
    draft_milestone_note = None
    if due:
        draft_milestone_note = {
            "milestone": due["milestone"],
            "continuing_or_undecided_recorded":
                "this_deadline_reason_removed",
            "other_reasons_may_keep_slot":
                len(first["reasons"]) > 1,
            "stopped_recorded":
                "slot_removed_from_outreach_queue",
            "no_reply": "stays_on_outreach_queue",
            "draft_states_condition": True,
        }
    # 今日の一手が反応ゼロ理由のとき、下書きに添える条件を
    # 記録側の言葉でも分ける。返信を反応として1件記録すれば
    # 消えるのはこの反応ゼロ理由だけで、他の理由が残れば
    # 声かけ先には残る。無返信では外れない (声かけ自体は
    # 反応に数えない)。
    draft_zero_reaction_note = None
    if first.get("zero_reaction_days") is not None:
        draft_zero_reaction_note = {
            "zero_reaction_days": first["zero_reaction_days"],
            "reaction_recorded":
                "this_zero_reaction_reason_removed",
            "other_reasons_may_keep_slot":
                len(first["reasons"]) > 1,
            "no_reply": "stays_on_outreach_queue",
            "draft_states_condition": True,
        }
    # 理由が複数併存するとき、下書きで触れる順番は1つだけに
    # 絞る (詰まり→Day 7/14 期限→反応ゼロ。下書き本文の
    # 並びと一致させ、別の順番は提示しない)。理由が1つだけ
    # のときは順番の提示自体を出さない。
    draft_reason_order = None
    if len(first["reasons"]) > 1:
        canonical = ("unresolved_stuck", "milestone_due",
                     "zero_reaction")
        order = [r for r in canonical
                 if r in first["reasons"]]
        removed_when = {c["reason"]: c["removed_when"]
                        for c in reason_checks}
        # 順番どおり送った後は、理由ごとの記録で消えた分を
        # 除いても残る理由は元の順番の位置のまま確かめる
        # (詰め直して何番目か分からなくしない)。stopped の
        # 記録だけは残りの位置によらず声かけ先自体から外れる。
        draft_reason_order = {
            "order": order,
            "reason_count": len(first["reasons"]),
            "single_order": True,
            "draft_follows_order": True,
            "other_orders_included": False,
            "verify_after_recording": {
                "positions": [
                    {"position": i,
                     "reason": reason,
                     "removed_when": removed_when[reason],
                     "remaining_positions_if_removed": [
                         j for j, _ in enumerate(order, 1)
                         if j != i],
                     "remaining_reasons_if_removed": [
                         r for r in order if r != reason]}
                    for i, reason in enumerate(order, 1)],
                "remaining_reasons_keep_original_positions":
                    True,
                "all_removed_means": "off_outreach_queue",
                "stopped_recorded_means": (
                    "off_outreach_queue_regardless_of_"
                    "remaining_positions"
                    if "milestone_due" in order else None),
            },
            "sent": False,
        }
    slot_before = (slot_reactions or {}).get(first["slot"])
    verify = {
        "reactions_total_before": reactions_total,
        "reactions_total_after_reply": (
            reactions_total + 1
            if reactions_total is not None else None),
        "slot_reactions_before": slot_before,
        "slot_reactions_after_reply": (
            slot_before + 1 if slot_before is not None else None),
        "reason_checks": reason_checks,
        "all_reasons_removed_means": "off_outreach_queue",
        "reactions_not_increased_means": "recording_missing",
    }
    return {
        "slot": first["slot"],
        "priority": first["priority"],
        "days_since_start": first["days_since_start"],
        "reasons": list(first["reasons"]),
        "draft_ref": "outreach_queue[0].draft",
        "draft_stuck_note": draft_stuck_note,
        "draft_milestone_note": draft_milestone_note,
        "draft_zero_reaction_note": draft_zero_reaction_note,
        "draft_reason_order": draft_reason_order,
        "remaining_partners": len(outreach_queue) - 1,
        "record_after_outreach": {
            "record_to": f"partners[{first['slot']}]",
            "fields": fields,
            "no_reply": "record_nothing",
            "free_text": False,
            "verify_after_recording": verify,
        },
    }


def _next_outreach_condition(doc, as_of, outreach_queue):
    """今日の一手が無いとき、次の候補ができる条件を1件に絞る。

    日付で入るのは反応ゼロ7日と Day 7/14 期限の確認窓
    (期限の2日前) だけで、最も早い日とその理由・人数を出す。
    未解決の詰まりは日付によらず、記録された時点で候補に
    なる。stopped 済みと未開始からは候補を作らないため、
    対象が残らなければ新しい partner の開始が要ると分ける。
    送信はしない。
    """
    if outreach_queue:
        return None
    active = [p for p in doc["partners"]
              if p["started_on"]
              and p["day7"] != "stopped"
              and p["day14"] != "stopped"]
    if not active:
        return {
            "earliest_on": None,
            "days_until": None,
            "triggers": [],
            "immediate_trigger": None,
            "needs_new_partner_start": True,
        }
    dated = []
    for p in active:
        started = datetime.date.fromisoformat(p["started_on"])
        if not sum(p["reactions"].values()):
            on = started + datetime.timedelta(
                days=ZERO_REACTION_OUTREACH_DAYS)
            if on > as_of:
                dated.append((on, "zero_reaction", None))
        for days, key in REMINDER_MILESTONES:
            if p[key] != "not_reached":
                continue
            on = started + datetime.timedelta(
                days=days - MILESTONE_DUE_WITHIN_DAYS)
            if on > as_of:
                dated.append((on, "milestone_due", key))
            break
    triggers = []
    earliest = None
    if dated:
        earliest = min(on for on, _, _ in dated)
        grouped = {}
        for on, reason, milestone in dated:
            if on != earliest:
                continue
            item = grouped.setdefault((reason, milestone), {
                "reason": reason, "partners": 0})
            if milestone:
                item["milestone"] = milestone
            item["partners"] += 1
        triggers = [grouped[key] for key in sorted(
            grouped, key=lambda k: (k[0], k[1] or ""))]
    return {
        "earliest_on": (
            earliest.isoformat() if earliest else None),
        "days_until": (
            (earliest - as_of).days if earliest else None),
        "triggers": triggers,
        "immediate_trigger": "unresolved_stuck_recorded",
        "needs_new_partner_start": False,
    }


def summarize(data, as_of=None, lang="ja") -> dict:
    """検証済み記録の集計。分類・件数・分数だけを出す。

    通過条件は分母がそろうまで met とは言わず unmeasured に
    する (導入は開始者全員の完了、継続は5人の day14 到達)。
    反応ゼロが7日以上続く partner には、slot と継続日数と、
    詰まり記録があれば導入手順を直す順番の上位1分類だけから
    声かけ下書きを作る (stopped 済みへは作らない。件数・
    分数は本文へ入れない)。
    下書きのみで送信はしない。未解決の詰まりには分類ごとの
    次の一手を slot つきで出す (stopped 済みへは作らない)。
    fix があるのに内訳が未分類だけの partner には、判定か
    文面かの分類依頼下書きを slot つきで出す (同上)。
    声かけ先は未解決の詰まり・Day 7/14 期限・反応ゼロを
    slot ごとに1件へ統合し、優先順の一覧でも出す。各件には
    理由を1通にまとめた声かけ下書きを slot つきで添える
    (本文に slot・開始日は入れない)。通過条件が全て達成
    したときだけ、既存 partner (stopped 済みと価格帯を
    聞き済みを除く) へ価格検証の声かけ下書きを slot つきで
    出す (本文に slot・開始日は入れない)。price_band の
    回答分布 (回答人数・帯別件数・未回答) は gates の達成に
    よらず価格検証として出し、回答が無ければ未測定と分ける。
    """
    if lang not in DRAFT_LANGUAGES:
        raise KitError("lang は ja / en で書く")
    as_of = _as_of_date(as_of)
    doc = validate(data, as_of=as_of)
    started = [p for p in doc["partners"] if p["started_on"]]
    # 導入手順を直す順番。全 partner の詰まり (解決済み・
    # stopped 済み含む。手順改善の材料なので声かけ対象の
    # 絞り込みとは分ける) を段階・分類でまとめ、失った分数
    # 合計→件数→人数の順に並べる。未解決の内訳も併記し、
    # 既に解けた分だけで上位に来たのか分かる形にする。
    fix_grouped = {}
    for p in started:
        for s in p["stuck"]:
            key = (s["step"], s["category"])
            item = fix_grouped.setdefault(key, {
                "step": s["step"], "category": s["category"],
                "count": 0, "slots": set(), "minutes_lost": 0,
                "unresolved_count": 0,
                "unresolved_minutes_lost": 0,
                "help_needed_count": 0,
                "next_action": _stuck_next_action(
                    s["step"], s["category"], lang),
            })
            item["count"] += 1
            item["slots"].add(p["slot"])
            item["minutes_lost"] += s["minutes_lost"]
            if not s["resolved"]:
                item["unresolved_count"] += 1
                item["unresolved_minutes_lost"] += (
                    s["minutes_lost"])
            item["help_needed_count"] += (
                1 if s["help_needed"] else 0)
    setup_fix_priority = sorted(
        fix_grouped.values(),
        key=lambda a: (-a["minutes_lost"], -a["count"],
                       -len(a["slots"]),
                       STEPS.index(a["step"]), a["category"]))
    for index, item in enumerate(setup_fix_priority, 1):
        item["priority"] = index
        item["partners"] = len(item.pop("slots"))
    (next_partner_checklist_items,
     next_partner_checklist_draft) = _next_partner_checklist(
         setup_fix_priority, lang)
    # 反応ゼロ声かけへ添えるのは直す順番の上位1分類だけ。
    setup_fix_top = ({"priority": setup_fix_priority[0]["priority"],
                      "step": setup_fix_priority[0]["step"],
                      "category":
                          setup_fix_priority[0]["category"]}
                     if setup_fix_priority else None)
    # 反応ゼロ継続。記録上の reactions 合計が0の開始者だけを
    # 開始日からの日数で並べ、声かけと打ち切りの判断材料に
    # する。転記が済んでいない分は実際とずれるため、記録上と
    # 明示する。未開始 placeholder と反応済みは入れない。
    # stopped 済みも隠さず継続状態つきで出し、声かけ対象と
    # 混同しないようにする。
    zero_reaction = [{
        "slot": p["slot"],
        "started_on": p["started_on"],
        "days_since_start": (
            as_of - datetime.date.fromisoformat(
                p["started_on"])).days,
        "setup_completed": p["setup_minutes"] is not None,
        "day7": p["day7"],
        "day14": p["day14"],
    } for p in started if not sum(p["reactions"].values())]
    zero_reaction.sort(
        key=lambda z: (-z["days_since_start"], z["slot"]))
    # 声かけ下書き。7日以上反応ゼロで、stopped 済みでない
    # partner だけ。stopped へ声かけを重ねない。並びは
    # 反応ゼロ継続と同じ長い順。
    zero_reaction_outreach = [{
        "slot": z["slot"],
        "days_since_start": z["days_since_start"],
        "setup_fix_top": setup_fix_top,
        "draft": _zero_reaction_draft(
            z["days_since_start"], lang,
            top_fix=setup_fix_top),
    } for z in zero_reaction
        if z["days_since_start"] >= ZERO_REACTION_OUTREACH_DAYS
        and z["day7"] != "stopped" and z["day14"] != "stopped"]
    # Day 7 / 14 の期限が近い・過ぎた未記録の節目。
    # partner-kit-reminders の既定の窓と同じ判定で数える。
    milestone_due = _milestone_due(
        doc, as_of, MILESTONE_DUE_WITHIN_DAYS)
    # 未解決の詰まりへの次の一手。同じ partner・段階・分類の
    # 重なりは1件へまとめ (件数と失った分数は合計、支援要は
    # どれか1件でもあれば立てる)、支援が要るもの・失った
    # 分数が多いものを先に出す。stopped 済みへ声かけを
    # 重ねないため対象から外す。下書きのみで送信はしない。
    grouped = {}
    for p in started:
        if p["day7"] == "stopped" or p["day14"] == "stopped":
            continue
        for entry in p["stuck"]:
            if entry["resolved"]:
                continue
            key = (p["slot"], entry["step"], entry["category"])
            item = grouped.setdefault(key, {
                "slot": p["slot"], "step": entry["step"],
                "category": entry["category"], "count": 0,
                "minutes_lost": 0, "help_needed": False,
                "days_since_start": (
                    as_of - datetime.date.fromisoformat(
                        p["started_on"])).days,
                "next_action": _stuck_next_action(
                    entry["step"], entry["category"], lang),
            })
            item["count"] += 1
            item["minutes_lost"] += entry["minutes_lost"]
            item["help_needed"] = (item["help_needed"]
                                   or entry["help_needed"])
    unresolved_stuck_actions = sorted(
        grouped.values(),
        key=lambda a: (not a["help_needed"], -a["minutes_lost"],
                       a["slot"], STEPS.index(a["step"]),
                       a["category"]))
    # fix 内訳の分類依頼。fix があるのに判定・文面がどちらも
    # 0件 (全件未分類) の partner だけが対象で、一部でも
    # 分類済みの partner へは重ねない。stopped 済みへも
    # 作らない。fix が多い順。下書きのみで送信はしない。
    fix_kind_outreach = sorted(({
        "slot": p["slot"],
        "fix": p["reactions"]["fix"],
        "unspecified": p["fix_kinds"]["unspecified"],
        "days_since_start": (
            as_of - datetime.date.fromisoformat(
                p["started_on"])).days,
        "draft": _fix_kind_draft(p["reactions"]["fix"], lang),
    } for p in started
        if p["reactions"]["fix"] > 0
        and not p["fix_kinds"]["judgment"]
        and not p["fix_kinds"]["wording"]
        and p["day7"] != "stopped" and p["day14"] != "stopped"),
        key=lambda o: (-o["fix"], -o["days_since_start"],
                       o["slot"]))
    # 声かけ先の統合一覧。未解決の詰まり・Day 7/14 期限・
    # 反応ゼロ7日以上を slot ごとに1件へまとめ、同じ partner
    # へ何度も声かけしないよう理由を並べて優先順に出す。
    # 優先は 支援要の詰まり → 期限切れ → 当日期限/詰まり →
    # 反応ゼロ → 近日期限 で、同順位は理由が多い・失った分数
    # が多い・期限が古い・反応ゼロが長い順。各件へ理由を1通に
    # まとめた下書きを添え、同じ partner へ何通も送らずに
    # 済む形にする (本文に slot・開始日は入れない)。
    # stopped 済みは各節と同じく対象に入らない。送信はしない。
    started_days = {
        p["slot"]: (as_of - datetime.date.fromisoformat(
            p["started_on"])).days for p in started}
    queue_by_slot = {}

    def queue_entry(slot):
        return queue_by_slot.setdefault(slot, {
            "slot": slot,
            "days_since_start": started_days[slot],
            "reasons": [],
            "unresolved_stuck": None,
            "milestone_due": None,
            "zero_reaction_days": None,
        })

    queue_stuck_actions = {}
    for action in unresolved_stuck_actions:
        queue_stuck_actions.setdefault(
            action["slot"], []).append(action["next_action"])
        entry = queue_entry(action["slot"])
        if entry["unresolved_stuck"] is None:
            entry["reasons"].append("unresolved_stuck")
            entry["unresolved_stuck"] = {
                "count": 0, "minutes_lost": 0,
                "help_needed": False, "items": []}
        stuck = entry["unresolved_stuck"]
        stuck["count"] += action["count"]
        stuck["minutes_lost"] += action["minutes_lost"]
        stuck["help_needed"] = (stuck["help_needed"]
                                or action["help_needed"])
        stuck["items"].append(
            f"{action['step']}/{action['category']}")
    for due in milestone_due:
        entry = queue_entry(due["slot"])
        entry["reasons"].append("milestone_due")
        entry["milestone_due"] = {
            "milestone": due["milestone"],
            "due_on": due["due_on"],
            "status": due["status"],
            "days_until": due["days_until"],
        }
    for outreach in zero_reaction_outreach:
        entry = queue_entry(outreach["slot"])
        entry["reasons"].append("zero_reaction")
        entry["zero_reaction_days"] = outreach["days_since_start"]

    def queue_tier(entry):
        stuck = entry["unresolved_stuck"]
        due = entry["milestone_due"]
        if stuck and stuck["help_needed"]:
            return 0
        if due and due["status"] == "overdue":
            return 1
        if stuck or (due and due["status"] == "due"):
            return 2
        if entry["zero_reaction_days"] is not None:
            return 3
        return 4

    outreach_queue = sorted(
        queue_by_slot.values(),
        key=lambda e: (
            queue_tier(e), -len(e["reasons"]),
            -(e["unresolved_stuck"]["minutes_lost"]
              if e["unresolved_stuck"] else 0),
            e["milestone_due"]["days_until"]
            if e["milestone_due"] else 999,
            -(e["zero_reaction_days"] or 0), e["slot"]))
    for index, entry in enumerate(outreach_queue, 1):
        entry["priority"] = index
        entry["zero_reaction_setup_fix_top"] = (
            setup_fix_top
            if entry["zero_reaction_days"] is not None
            and not queue_stuck_actions.get(entry["slot"])
            else None)
        entry["draft"] = _outreach_draft(
            entry, queue_stuck_actions.get(entry["slot"], []),
            lang, top_fix=setup_fix_top)
    completed = [p for p in started
                 if p["setup_minutes"] is not None]
    setup = [p["setup_minutes"] for p in completed]
    stuck_by_step, stuck_by_category = {}, {}
    unresolved = help_needed = 0
    for p in started:
        for s in p["stuck"]:
            stuck_by_step[s["step"]] = stuck_by_step.get(
                s["step"], 0) + 1
            stuck_by_category[s["category"]] = (
                stuck_by_category.get(s["category"], 0) + 1)
            unresolved += 0 if s["resolved"] else 1
            help_needed += 1 if s["help_needed"] else 0
    reactions = {k: sum(p["reactions"][k] for p in started)
                 for k in REACTION_KEYS}
    fix_kinds = {k: sum(p["fix_kinds"][k] for p in started)
                 for k in FIX_KIND_KEYS}
    total_reactions = sum(reactions.values())
    day14_reached = [p for p in started
                     if p["day14"] != "not_reached"]
    continuing = sum(1 for p in day14_reached
                     if p["day14"] == "continuing")

    def gate(measured, met):
        if not measured:
            return "unmeasured"
        return "met" if met else "unmet"

    # 通過条件の未達理由。分母不足 (まだ測れない) と実績不足
    # (測れた範囲ですでに足りない) を分け、次に集める量を
    # 添える。分母がそろう前でも実績不足が確定している分
    # (30分超過が既にある等) は both として隠さない。
    # 反応30件は件数そのものが条件なので、不足は分母不足
    # (標本不足) で、判定の質の実績不足とは言わない。
    over_30 = sum(1 for m in setup if m > SETUP_LIMIT_MINUTES)
    gates = {
        "setup_all_within_30": gate(
            bool(started) and len(completed) == len(started),
            all(m <= SETUP_LIMIT_MINUTES for m in setup)),
        "reactions_30": gate(
            bool(started), total_reactions >= REACTION_TARGET),
        "continuing_3_of_5": gate(
            len(day14_reached) >= 5, continuing >= 3),
    }

    def shortfall(denominator_short, performance_short):
        if denominator_short and performance_short:
            return "both"
        if denominator_short:
            return "denominator_short"
        if performance_short:
            return "performance_short"
        return None

    # next_to_collect の割り当て。量だけでなく、誰から集める
    # かを slot で出す。導入は未完了の本人からしか集められず
    # 1人1件。反応は1人が何件でも出せるため割当ではなく
    # 優先順 (導入完了で反応ゼロが長い順、次に反応が少ない
    # 順、導入未完了は導入が先) で、stopped 済みへは寄せない。
    # 継続は day14 未到達で day7 stopped でない partner が
    # 候補で、期限を過ぎて記録が無い分を先に出す。候補で
    # 足りない分は未開始 placeholder、それでも足りない分は
    # 新規 partner の必要人数として分ける。
    def days_since(p):
        return (as_of - datetime.date.fromisoformat(
            p["started_on"])).days

    placeholders = [p for p in doc["partners"]
                    if not p["started_on"]]
    setup_incomplete = sorted(
        (p for p in started if p["setup_minutes"] is None),
        key=lambda p: (-days_since(p), p["slot"]))
    setup_collect = [{
        "slot": p["slot"], "reason": "setup_incomplete",
        "days_since_start": days_since(p),
        "blocked_steps": [s["step"] for s in p["checklist"]
                          if s["status"] == "blocked"],
        "unresolved_stuck": sum(
            1 for s in p["stuck"] if not s["resolved"]),
    } for p in setup_incomplete]
    if not started:
        setup_collect = [{
            "slot": p["slot"], "reason": "not_started",
            "days_since_start": None,
            "blocked_steps": [], "unresolved_stuck": 0,
        } for p in placeholders]
    reactions_needed = max(0, REACTION_TARGET - total_reactions)
    reaction_candidates = sorted(
        (p for p in started
         if p["day7"] != "stopped" and p["day14"] != "stopped"),
        key=lambda p: (
            p["setup_minutes"] is None,
            sum(p["reactions"].values()) > 0,
            sum(p["reactions"].values()),
            -days_since(p), p["slot"]))
    reactions_collect = [{
        "slot": p["slot"],
        "reason": ("setup_incomplete"
                   if p["setup_minutes"] is None else
                   "zero_reaction"
                   if not sum(p["reactions"].values()) else
                   "few_reactions"),
        "reactions": sum(p["reactions"].values()),
        "days_since_start": days_since(p),
        "setup_completed": p["setup_minutes"] is not None,
    } for p in reaction_candidates] if reactions_needed else []
    if reactions_needed and not reactions_collect:
        reactions_collect = [{
            "slot": p["slot"], "reason": "not_started",
            "reactions": 0, "days_since_start": None,
            "setup_completed": False,
        } for p in placeholders]
    reached_needed = max(0, 5 - len(day14_reached))
    continuing_needed = max(0, 3 - continuing)
    # day14 undecided は到達済みで継続の確定だけが残るため
    # 先に出す。到達の候補には数えず、継続の候補にだけ数える。
    continuing_candidates = sorted(
        (p for p in started
         if (p["day14"] == "not_reached"
             and p["day7"] != "stopped")
         or p["day14"] == "undecided"),
        key=lambda p: (p["day14"] != "undecided",
                       -days_since(p), p["slot"]))
    continuing_collect = [{
        "slot": p["slot"],
        "reason": ("day14_undecided"
                   if p["day14"] == "undecided" else
                   "day14_record_overdue"
                   if days_since(p) >= 14 else
                   "day14_not_yet_due"),
        "days_since_start": days_since(p),
        "days_until_day14": max(0, 14 - days_since(p)),
        "day7": p["day7"],
    } for p in continuing_candidates] \
        if (reached_needed or continuing_needed) else []
    reached_potential = sum(
        1 for c in continuing_collect
        if c["reason"] != "day14_undecided")
    continuing_potential = len(continuing_collect)
    if (reached_needed > reached_potential
            or continuing_needed > continuing_potential):
        continuing_collect += [{
            "slot": p["slot"], "reason": "not_started",
            "days_since_start": None,
            "days_until_day14": None, "day7": p["day7"],
        } for p in placeholders]
        reached_potential += len(placeholders)
        continuing_potential += len(placeholders)
    continuing_new = max(
        0, reached_needed - reached_potential,
        continuing_needed - continuing_potential)

    gate_details = {
        "setup_all_within_30": {
            "status": gates["setup_all_within_30"],
            "shortfall": shortfall(
                not (bool(started)
                     and len(completed) == len(started)),
                over_30 > 0),
            "next_to_collect": {
                "setup_completions": max(
                    0, max(1, len(started)) - len(completed)),
            },
            "collect_from": setup_collect,
            "new_partners_needed": (
                0 if started or placeholders else 1),
            "setup_over_30": over_30,
        },
        "reactions_30": {
            "status": gates["reactions_30"],
            "shortfall": shortfall(
                total_reactions < REACTION_TARGET, False),
            "next_to_collect": {"reactions": reactions_needed},
            # 優先順であり1人あたりの割当ではない。
            "collect_from": reactions_collect,
            "new_partners_needed": (
                1 if reactions_needed and not reactions_collect
                else 0),
        },
        "continuing_3_of_5": {
            "status": gates["continuing_3_of_5"],
            # 実績不足が確定するのは day14 stopped が3人以上で
            # 5人中3人の継続に届かなくなったときだけ。未開始や
            # 到達不足で継続が少ない分は分母不足に寄せる。
            "shortfall": shortfall(
                len(day14_reached) < 5,
                sum(1 for p in day14_reached
                    if p["day14"] == "stopped") >= 3),
            "next_to_collect": {
                "day14_reached": reached_needed,
                "day14_continuing": continuing_needed,
            },
            "collect_from": continuing_collect,
            "new_partners_needed": continuing_new,
            "day14_stopped": sum(
                1 for p in day14_reached
                if p["day14"] == "stopped"),
        },
    }

    gates_all_met = all(v == "met" for v in gates.values())
    # 価格検証の声かけ。gates 全達成のときだけ、既存 partner
    # のうち stopped 済みでなく価格帯をまだ聞いていない
    # (price_band=not_asked) 相手へ slot つきで出す。聞き済み
    # へ重ねず、未開始 placeholder へも作らない。本文に
    # slot・開始日は入れない。下書きのみで送信はしない。
    price_validation_outreach = [{
        "slot": p["slot"],
        "days_since_start": days_since(p),
        "draft": _price_validation_draft(lang),
    } for p in sorted(started, key=lambda p: p["slot"])
        if gates_all_met
        and p["price_band"] == "not_asked"
        and p["day7"] != "stopped" and p["day14"] != "stopped"]

    # 価格検証の回答分布。開始者だけを数え、未開始
    # placeholder は入れない。stopped 済みの回答も実回答
    # として数える。not_asked は未回答で、まだ聞いていない
    # 分を含むため「聞いた人数」とは言わない。回答が無ければ
    # 分布を出さず未測定とし、払う帯の割合も出さない。
    price_bands = {band: sum(1 for p in started
                             if p["price_band"] == band)
                   for band in PRICE_ANSWER_BANDS}
    price_answered = sum(price_bands.values())
    price_paying = sum(price_bands[b] for b in PRICE_PAYING_BANDS)
    price_validation = {
        "status": "measured" if price_answered else "unmeasured",
        "started": len(started),
        "answered": price_answered,
        "not_asked": len(started) - price_answered,
        "bands": price_bands,
        "paying_partners": price_paying,
        "paying_share_of_answered": (
            price_paying / price_answered if price_answered
            else None),
        "sent": False,
    }
    # 回答があり払う帯が0件のときは、価格でなく詰まり・
    # 価値の聞き取り下書きを、払わない / まだ決められない
    # と答えた既存 partner (stopped 済みを除く) へ出す。
    # 回答0件 (未測定) と払う帯が1件でもあれば作らない。
    # 本文に slot・開始日は入れず、下書きのみで送信しない。
    price_followup_outreach = [{
        "slot": p["slot"],
        "price_band": p["price_band"],
        "draft": _price_followup_draft(lang),
    } for p in sorted(started, key=lambda p: p["slot"])
        if price_answered and not price_paying
        and p["price_band"] in ("none", "undecided")
        and p["day7"] != "stopped" and p["day14"] != "stopped"]
    # 聞き取り回答の記録後の確認。詰まり・価値の分類だけを
    # 記録しても price_band は動かないため、価格検証の分布
    # (回答人数・帯別件数・払う帯0人) と聞き取り下書きは
    # そのまま残るのが正常で、分布が変わらないことを記録
    # 漏れと読まない。分布が動くのは price_band 自体を書き
    # 換えたときだけで、その場合も回答人数は変わらず元の帯
    # が1人減って新しい帯が1人増える。払う帯へ移れば聞き
    # 取り下書きは消える。下書きが無いときは出さない。
    price_followup_verify = {
        "answered_before": price_answered,
        "bands_before": dict(price_bands),
        "paying_before": price_paying,
        "followup_partners_before": len(price_followup_outreach),
        "stuck_value_answer_only_means":
            "price_validation_unchanged",
        "unchanged_distribution_is_not": "recording_missing",
        "price_band_change_means": {
            "answered": "unchanged",
            "from_band": "-1",
            "to_band": "+1",
        },
        "paying_band_recorded_means":
            "followup_outreach_disappears",
    } if price_followup_outreach else None

    return {
        "as_of": as_of.isoformat(),
        "partners": len(doc["partners"]),
        "started": len(started),
        "placeholders": len(doc["partners"]) - len(started),
        "setup_completed": len(completed),
        "setup_within_30": sum(
            1 for m in setup if m <= SETUP_LIMIT_MINUTES),
        "setup_over_30": sum(
            1 for m in setup if m > SETUP_LIMIT_MINUTES),
        "setup_minutes_median": (
            statistics.median(setup) if setup else None),
        "setup_minutes_max": max(setup) if setup else None,
        "blocked_steps": sum(
            1 for p in started for s in p["checklist"]
            if s["status"] == "blocked"),
        "stuck_total": sum(stuck_by_step.values()),
        "stuck_by_step": stuck_by_step,
        "stuck_by_category": stuck_by_category,
        "stuck_unresolved": unresolved,
        "stuck_help_needed": help_needed,
        "setup_fix_priority": setup_fix_priority,
        "setup_fix_priority_count": len(setup_fix_priority),
        "setup_fix_priority_minutes_lost": sum(
            a["minutes_lost"] for a in setup_fix_priority),
        "setup_fix_priority_lang": lang,
        "next_partner_checklist_draft":
            next_partner_checklist_draft,
        "next_partner_checklist_items":
            next_partner_checklist_items,
        "next_partner_checklist_limit":
            NEXT_PARTNER_CHECKLIST_LIMIT,
        "next_partner_checklist_lang": lang,
        "next_partner_checklist_sent": False,
        "reactions": reactions,
        "fix_kinds": fix_kinds,
        "fix_kind_outreach": fix_kind_outreach,
        "fix_kind_outreach_partners": len(fix_kind_outreach),
        "fix_kind_outreach_fix_total": sum(
            o["fix"] for o in fix_kind_outreach),
        "fix_kind_outreach_lang": lang,
        "fix_kind_outreach_sent": False,
        "reactions_total": total_reactions,
        "false_positive_rate": (
            reactions["ok"] / total_reactions
            if total_reactions >= FALSE_POSITIVE_FLOOR else None),
        "zero_reaction": zero_reaction,
        "zero_reaction_partners": len(zero_reaction),
        "zero_reaction_longest_days": (
            zero_reaction[0]["days_since_start"]
            if zero_reaction else None),
        "zero_reaction_outreach": zero_reaction_outreach,
        "zero_reaction_outreach_partners": len(
            zero_reaction_outreach),
        "zero_reaction_outreach_threshold_days":
            ZERO_REACTION_OUTREACH_DAYS,
        "zero_reaction_outreach_lang": lang,
        "zero_reaction_outreach_setup_fix_top": setup_fix_top,
        "zero_reaction_outreach_sent": False,
        "milestone_due": milestone_due,
        "milestone_due_partners": len(milestone_due),
        "milestone_due_counts": {
            s: sum(1 for d in milestone_due if d["status"] == s)
            for s in ("overdue", "due", "upcoming")},
        "milestone_due_by_milestone": {
            key: sum(1 for d in milestone_due
                     if d["milestone"] == key)
            for _, key in REMINDER_MILESTONES},
        "milestone_due_within_days": MILESTONE_DUE_WITHIN_DAYS,
        "milestone_due_sent": False,
        "unresolved_stuck_actions": unresolved_stuck_actions,
        "unresolved_stuck_action_count": len(
            unresolved_stuck_actions),
        "unresolved_stuck_action_partners": len(
            {a["slot"] for a in unresolved_stuck_actions}),
        "unresolved_stuck_action_lang": lang,
        "unresolved_stuck_action_sent": False,
        "outreach_queue": outreach_queue,
        "outreach_queue_partners": len(outreach_queue),
        "outreach_queue_lang": lang,
        "outreach_queue_sent": False,
        "today_first_outreach": _today_first_outreach(
            outreach_queue, reactions_total=total_reactions,
            slot_reactions={
                p["slot"]: sum(p["reactions"].values())
                for p in started}),
        "today_first_outreach_lang": lang,
        "today_first_outreach_sent": False,
        "next_outreach_condition": _next_outreach_condition(
            doc, as_of, outreach_queue),
        "next_outreach_condition_lang": lang,
        "next_outreach_condition_sent": False,
        "day14_reached": len(day14_reached),
        "day14_continuing": continuing,
        "gates": gates,
        "gate_details": gate_details,
        # 全て達成したときだけ次の一手を出す。未達・未測定が
        # 1つでもあれば空で、新規声かけの停止も価格検証も
        # 言わない。既存 partner の支援・継続確認は止めない。
        "gates_all_met": gates_all_met,
        "gates_next_steps": (
            ["stop_new_partner_outreach",
             "price_validation_with_existing_partners"]
            if gates_all_met else []),
        "gates_next_steps_sent": False,
        "price_validation_outreach": price_validation_outreach,
        "price_validation_outreach_partners": len(
            price_validation_outreach),
        "price_validation_outreach_lang": lang,
        "price_validation_outreach_sent": False,
        "price_validation": price_validation,
        "price_followup_outreach": price_followup_outreach,
        "price_followup_outreach_partners": len(
            price_followup_outreach),
        "price_followup_outreach_lang": lang,
        "price_followup_outreach_sent": False,
        "price_followup_verify_after_recording":
            price_followup_verify,
        "price_followup_verify_after_recording_lang": lang,
        "price_followup_verify_after_recording_sent": False,
        "executed": False,
    }


def render_text(data, as_of=None, lang="ja", file_path=None) -> str:
    s = summarize(data, as_of=as_of, lang=lang)
    r = s["reactions"]
    lines = [
        f"design partner 導入記録: 開始 {s['started']} 人"
        f" (未開始の雛形 {s['placeholders']} 件) / "
        f"導入完了 {s['setup_completed']} 人"
        f" (30分以内 {s['setup_within_30']} / "
        f"超過 {s['setup_over_30']})",
        f"詰まり {s['stuck_total']} 件"
        f" (未解決 {s['stuck_unresolved']} / "
        f"支援が要った {s['stuck_help_needed']}) / "
        f"反応 {s['reactions_total']} 件"
        f" (ok {r['ok']} / fix {r['fix']} / stop {r['stop']})",
        "匿名スロット・分類・件数・分数だけを持ち、氏名・"
        "連絡先・生のIP・自由記述は持たない。",
    ]
    # 今日の一手は声かけ先一覧の先頭1件だけ。下書きは一覧の
    # 1番のものを指し、ここへ複写しない。残りは今日の一手に
    # 含めず、送信は本人の承認後。
    today = s["today_first_outreach"]
    if today:
        reason_label = {
            "unresolved_stuck": "未解決の詰まり",
            "milestone_due": "Day 7/14 期限",
            "zero_reaction": "反応ゼロ"}
        lines.append(
            f"今日の一手: {today['slot']} へ声かけ1件だけ"
            f" (開始{today['days_since_start']}日、理由: "
            + " / ".join(reason_label[r]
                         for r in today["reasons"])
            + f"。下書きは下の声かけ先一覧1番の下書きを使う。"
            f"残り{today['remaining_partners']}人は今日の"
            f"一手に含めない。送信は本人の承認後)")
        # 理由が複数あるときだけ、下書きで触れる順番を1つに
        # 絞って1行で出す (下書き本文の並びと一致)。
        order = today["draft_reason_order"]
        if order:
            lines.append(
                "下書きで触れる理由の順番: "
                + " → ".join(reason_label[r]
                             for r in order["order"])
                + f" の{order['reason_count']}理由をこの順番"
                  "だけで触れる (別の順番は使わず、下書き本文"
                  "もこの並び。送信は本人の承認後)")
            # 順番どおり送った後の記録確認も1行。理由ごとに
            # 消えた場合に残る理由を元の順番の位置つきで並べ、
            # 残りを詰め直さない。stopped だけは位置によらず
            # 声かけ先自体から外れる。
            removed_how = {
                "unresolved_stuck":
                    "resolved と記録して消せば",
                "milestone_due":
                    "continuing / undecided を記録して消せば",
                "zero_reaction": "反応を記録して消せば"}
            positions = order["verify_after_recording"][
                "positions"]
            lines.append(
                "順番どおり送った後の記録確認1行: "
                + "、".join(
                    f"{p['position']}番目 "
                    f"{reason_label[p['reason']]}を"
                    f"{removed_how[p['reason']]}残りは "
                    + "・".join(
                        f"{j}番目 {reason_label[r]}"
                        for j, r in zip(
                            p["remaining_positions_if_removed"],
                            p["remaining_reasons_if_removed"]))
                    for p in positions)
                + ("。stopped を記録すれば残りの位置によらず"
                   "声かけ先自体から外れる"
                   if order["verify_after_recording"][
                       "stopped_recorded_means"] else "")
                + "。残る理由は元の順番の位置のままで"
                  "詰め直さず、全部消えれば声かけ先から"
                  "外れる (送信は本人の承認後)")
        # 詰まり理由のときだけ、下書きに添えた条件を記録側
        # でも1行で出す (全て resolved で消えるのは詰まり
        # 理由だけ、一部だけ・help_needed では残る)。
        stuck_note = today["draft_stuck_note"]
        if stuck_note:
            lines.append(
                f"下書きに添える条件 (詰まり理由): 未解決"
                f"{stuck_note['unresolved_count']}件すべてを "
                f"resolved と記録すればこの詰まり理由は消える"
                + (" (他の理由が残れば声かけ先には残る)"
                   if stuck_note["other_reasons_may_keep_slot"]
                   else " (理由が全部消えれば声かけ先から"
                        "外れる)")
                + "、一部だけの resolved や help_needed の"
                  "記録では詰まり理由は残る。無返信では"
                  "外れない。下書き本文にも、全て解消して"
                  "いればこの詰まりの確認を繰り返さず、"
                  "一部だけ解消・まだ支援が要る場合は残る分"
                  "だけ確認を続ける旨を入れる"
                  " (送信は本人の承認後)")
        # 期限理由のときだけ、下書きに添えた条件を記録側
        # でも1行で出す (継続・未定で消えるのは期限理由
        # だけ、停止では声かけ先自体から外れる)。
        note = today["draft_milestone_note"]
        if note:
            lines.append(
                f"下書きに添える条件 (期限理由): continuing / "
                f"undecided を {note['milestone']} へ記録"
                f"すればこの期限理由は消える"
                + (" (他の理由が残れば声かけ先には残る)"
                   if note["other_reasons_may_keep_slot"]
                   else " (理由が全部消えれば声かけ先から"
                        "外れる)")
                + "、stopped を記録すれば理由によらず"
                  "声かけ先自体から外れる。無返信では"
                  "外れない。下書き本文にも、継続・未定なら"
                  "この期限の確認を繰り返さず、停止なら"
                  "以降の声かけをしない旨を入れる"
                  " (送信は本人の承認後)")
        # 反応ゼロ理由のときだけ、下書きに添えた条件を記録側
        # でも1行で出す (反応の記録で消えるのは反応ゼロ
        # 理由だけ、無返信では外れない)。
        zero_note = today["draft_zero_reaction_note"]
        if zero_note:
            lines.append(
                f"下書きに添える条件 (反応ゼロ理由): 反応ゼロ"
                f"{zero_note['zero_reaction_days']}日で、返信を"
                f"反応として1件記録すればこの反応ゼロ理由は"
                f"消える"
                + (" (他の理由が残れば声かけ先には残る)"
                   if zero_note["other_reasons_may_keep_slot"]
                   else " (理由が全部消えれば声かけ先から"
                        "外れる)")
                + "。無返信では外れず、声かけ自体は反応に"
                  "数えない。下書き本文にも、返信をもらえれば"
                  "反応として記録しこの反応ゼロの確認は"
                  "繰り返さない旨を入れる"
                  " (送信は本人の承認後)")
        rec = today["record_after_outreach"]
        field_label = {
            "reactions": "reactions (ok / fix / stop を1件)",
            "fix_kinds": "fix のとき fix_kinds "
                         "(judgment / wording / unspecified)",
            "stuck": "詰まりが動いたら stuck の resolved / "
                     "help_needed",
            "checklist": "段階が動いたら checklist の状態",
            "day7": "継続の回答を day7 "
                    "(continuing / stopped / undecided)",
            "day14": "継続の回答を day14 "
                     "(continuing / stopped / undecided)",
        }
        command = ["orina", "partner-kit-check", "--file",
                   file_path or "<記録JSON>"]
        if as_of is not None:
            command += ["--as-of", s["as_of"]]
        if lang != "ja":
            command += ["--lang", lang]
        lines.append(
            f"声かけ後の記録: 返信が来たら同じ記録の "
            f"{rec['record_to']} 行へ "
            + "、".join(field_label[f["field"]]
                        for f in rec["fields"])
            + " を分類だけで書く (自由記述なし)。"
              "無返信は反応に数えず何も記録しない。"
              "記録後は " + shlex.join(command)
            + " で確かめる")
        # 記録後の確認は1行。反応合計の増分で記録漏れを
        # 見分け、理由は消える条件つきで並べる (詰まりが
        # help_needed のまま残るのは正常)。
        verify = rec["verify_after_recording"]
        removed_label = {
            "zero_reaction": "反応ゼロ (反応を記録すれば消える)",
            "milestone_due": "Day 7/14 期限 (continuing / "
                             "undecided を記録すれば消え、"
                             "stopped なら声かけ先自体"
                             "から外れる)",
            "unresolved_stuck": "未解決の詰まり (resolved と"
                                "記録したときだけ消え、"
                                "help_needed のまま残るのは"
                                "正常)",
        }
        lines.append(
            f"記録後の確認1行: 反応合計 "
            f"{verify['reactions_total_before']}→"
            f"{verify['reactions_total_after_reply']} 件 "
            f"({today['slot']} 分 "
            f"{verify['slot_reactions_before']}→"
            f"{verify['slot_reactions_after_reply']} 件) に"
            f"なり、声かけ先一覧で {today['slot']} の理由は "
            + " / ".join(
                removed_label[c["reason"]]
                for c in verify["reason_checks"])
            + " の形になっていること (理由が全部消えれば"
              "声かけ先から外れたことになり、反応合計が"
              "増えていなければ記録漏れ)")
    else:
        lines.append(
            "今日の一手: なし (声かけ先一覧に対象なし)")
        # 次の候補ができる条件は1行だけ。最も早い日付の理由と、
        # 日付によらない詰まりの記録を並べ、候補ができても
        # 送信は本人の承認後と添える。
        cond = s["next_outreach_condition"]
        if cond["needs_new_partner_start"]:
            lines.append(
                "次の声かけ候補の条件1行: 既存の記録からは"
                "候補はできず、新しい partner の開始が記録"
                "されてから反応ゼロ7日・Day 7 期限の確認窓・"
                "未解決の詰まりの記録のいずれかで候補になる"
                " (stopped 済みへは作らず、送信は本人の承認後)")
        elif cond["earliest_on"]:
            trigger_label = {
                ("zero_reaction", None):
                    "反応ゼロが7日続く",
                ("milestone_due", "day7"):
                    "Day 7 期限の確認窓 (期限2日前) へ入る",
                ("milestone_due", "day14"):
                    "Day 14 期限の確認窓 (期限2日前) へ入る",
            }
            lines.append(
                f"次の声かけ候補の条件1行: "
                f"{cond['earliest_on']} ({cond['days_until']}"
                f"日後) に "
                + " / ".join(
                    trigger_label[(t["reason"],
                                   t.get("milestone"))]
                    + f"{t['partners']}人"
                    for t in cond["triggers"])
                + "、または未解決の詰まりが記録された時点で"
                  "候補になる (stopped 済みへは作らず、"
                  "送信は本人の承認後)")
        else:
            lines.append(
                "次の声かけ候補の条件1行: 日付で入る候補は"
                "なく、未解決の詰まりが記録された時点で"
                "候補になる (stopped 済みへは作らず、"
                "送信は本人の承認後)")
    # 声かけ先を1画面で。優先順の1行に、理由を1通にまとめた
    # 下書きを添える (詳細は下の各節にもある)。
    if s["outreach_queue"]:
        status_label = {"overdue": "期限切れ", "due": "当日",
                        "upcoming": "近日"}
        lines.append(
            f"声かけ先一覧 {s['outreach_queue_partners']} 人"
            f" (未解決の詰まり・Day 7/14 期限・反応ゼロ"
            f"{ZERO_REACTION_OUTREACH_DAYS}日以上を slot ごとに"
            f"統合、優先順。支援要の詰まり→期限切れ→当日期限/"
            f"詰まり→反応ゼロ→近日期限。各件に理由を1通に"
            f"まとめた下書きつきで、本文に slot・開始日は"
            f"入れない。送信は本人の承認後、stopped 済みへは"
            f"作らない):")
        for entry in s["outreach_queue"]:
            parts = []
            stuck = entry["unresolved_stuck"]
            if stuck:
                parts.append(
                    f"未解決の詰まり{stuck['count']}件"
                    f" ({', '.join(stuck['items'])}・失った"
                    f"{stuck['minutes_lost']}分"
                    + ("・支援要" if stuck["help_needed"]
                       else "") + ")")
            due = entry["milestone_due"]
            if due:
                parts.append(
                    f"{due['milestone']}期限 {due['due_on']}"
                    f" ({status_label[due['status']]})")
            if entry["zero_reaction_days"] is not None:
                parts.append(
                    f"反応ゼロ{entry['zero_reaction_days']}日")
            lines.append(
                f"- {entry['priority']}. {entry['slot']}"
                f" 開始{entry['days_since_start']}日: "
                + " / ".join(parts))
            lines.append(f"  下書き: {entry['draft']}")
    else:
        lines.append(
            "声かけ先一覧: なし (未解決の詰まり・Day 7/14 "
            f"期限・反応ゼロ{ZERO_REACTION_OUTREACH_DAYS}日以上"
            "のいずれも対象なし)")
    if s["stuck_by_category"]:
        lines.append("詰まりの分類: " + ", ".join(
            f"{k} {v}" for k, v in
            sorted(s["stuck_by_category"].items())))
    if s["unresolved_stuck_actions"]:
        lines.append(
            f"未解決の詰まりへの次の一手 "
            f"{s['unresolved_stuck_action_count']} 件"
            f" ({s['unresolved_stuck_action_partners']} 人分、"
            f"支援が要るもの・失った分数が多い順。slot つき"
            f"下書きのみで送信は本人の承認後、stopped 済みへは"
            f"作らない):")
        for a in s["unresolved_stuck_actions"]:
            lines.append(
                f"- {a['slot']} {a['step']}/{a['category']}"
                f" (未解決{a['count']}件・失った"
                f"{a['minutes_lost']}分"
                + ("・支援要" if a["help_needed"] else "")
                + f"・開始{a['days_since_start']}日): "
                f"{a['next_action']}")
    else:
        lines.append("未解決の詰まりへの次の一手: なし")
    if s["setup_fix_priority"]:
        lines.append(
            f"導入手順を直す順番 {s['setup_fix_priority_count']} 分類"
            f" (失った合計{s['setup_fix_priority_minutes_lost']}分、"
            f"段階・分類ごとに失った分数→件数→人数の順。"
            f"解決済み・stopped 済みも手順改善の材料として含み、"
            f"未解決の内訳を併記。声かけではなく手順・案内を"
            f"直す側の順番):")
        for a in s["setup_fix_priority"]:
            lines.append(
                f"- {a['priority']}. {a['step']}/{a['category']}"
                f" ({a['count']}件・{a['partners']}人・失った"
                f"{a['minutes_lost']}分・未解決"
                f"{a['unresolved_count']}件/"
                f"{a['unresolved_minutes_lost']}分・支援が要った"
                f"{a['help_needed_count']}件): "
                f"{a['next_action']}")
    else:
        lines.append("導入手順を直す順番: なし (詰まり記録なし)")
    if s["next_partner_checklist_draft"]:
        lines.append(
            f"次回 partner 導入チェックリスト案内下書き"
            f" (直す順番の上位"
            f"{len(s['next_partner_checklist_items'])}分類を"
            f"導入の段階順に並べ替え。件数・分数は案内文へ"
            f"入れない。下書きのみで送信は本人の承認後):")
        lines += ["  " + line for line in
                  s["next_partner_checklist_draft"].splitlines()]
    else:
        lines.append(
            "次回 partner 導入チェックリスト案内下書き: "
            "なし (詰まり記録なし)")
    if s["zero_reaction"]:
        lines.append(
            f"反応ゼロ継続 (記録上、{s['as_of']} 時点): "
            + " / ".join(
                f"{z['slot']} {z['days_since_start']}日"
                f" (開始 {z['started_on']}、"
                f"{'導入完了' if z['setup_completed'] else '導入未完了'}、"
                f"day7={z['day7']} / day14={z['day14']})"
                for z in s["zero_reaction"])
            + "。声かけと打ち切りの判断材料で、転記が済んで"
              "いない分は実際とずれる")
    else:
        lines.append(
            f"反応ゼロ継続 (記録上、{s['as_of']} 時点): なし")
    if s["zero_reaction_outreach"]:
        lines.append(
            f"反応ゼロ{ZERO_REACTION_OUTREACH_DAYS}日以上の"
            f"声かけ下書き {s['zero_reaction_outreach_partners']} 件"
            f" (slot と継続日数"
            + (f"と直す順番の上位1分類 "
               f"{s['zero_reaction_outreach_setup_fix_top']['step']}"
               f"/{s['zero_reaction_outreach_setup_fix_top']['category']}"
               f" の確認文だけ (件数・分数は本文へ入れない)"
               if s["zero_reaction_outreach_setup_fix_top"]
               else "だけ (詰まり記録が無いため確認文なし)")
            + f"。下書きのみで送信は本人の承認後、stopped "
              f"済みへは作らない):")
        for o in s["zero_reaction_outreach"]:
            lines.append(
                f"- {o['slot']} {o['days_since_start']}日: "
                f"{o['draft']}")
    else:
        lines.append(
            f"反応ゼロ{ZERO_REACTION_OUTREACH_DAYS}日以上の"
            f"声かけ下書き: なし")
    # Day 7 / 14 の期限が近い・過ぎた未記録の節目。件数だけ
    # でなく slot と期限も並べ、下書きを作る1コマンドへ案内
    # する。対象が無ければ案内は出さない。
    due_counts = s["milestone_due_counts"]
    due_by = s["milestone_due_by_milestone"]
    if s["milestone_due"]:
        status_label = {"overdue": "期限切れ", "due": "当日",
                        "upcoming": "近日"}
        command = ["orina", "partner-kit-reminders", "--file",
                   file_path or "<記録JSON>"]
        if as_of is not None:
            command += ["--as-of", s["as_of"]]
        if lang != "ja":
            command += ["--lang", lang]
        lines.append(
            f"Day 7/14 未記録の節目 {s['milestone_due_partners']} 件"
            f" (期限切れ {due_counts['overdue']} / "
            f"当日 {due_counts['due']} / "
            f"{s['milestone_due_within_days']}日以内 "
            f"{due_counts['upcoming']}、"
            f"day7 {due_by['day7']} / day14 {due_by['day14']}、"
            f"{s['as_of']} 時点): "
            + " / ".join(
                f"{d['slot']} {d['milestone']} 期限 {d['due_on']}"
                f" ({status_label[d['status']]})"
                for d in s["milestone_due"])
            + "。確認の下書きは "
            + shlex.join(command)
            + " で作る (下書きのみで送信は本人の承認後)")
    else:
        lines.append(
            f"Day 7/14 未記録の節目 (期限切れ・当日・"
            f"{s['milestone_due_within_days']}日以内、"
            f"{s['as_of']} 時点): なし")
    kinds = s["fix_kinds"]
    lines.append(
        f"fix の内訳: 判定 {kinds['judgment']} / "
        f"文面 {kinds['wording']} / 未分類 {kinds['unspecified']}")
    if s["fix_kind_outreach"]:
        lines.append(
            f"fix 内訳が未分類だけの partner への分類依頼下書き "
            f"{s['fix_kind_outreach_partners']} 件"
            f" (fix 合計 {s['fix_kind_outreach_fix_total']} 件、"
            f"fix が多い順。slot つき下書きのみで送信は本人の"
            f"承認後、stopped 済みと一部でも分類済みへは"
            f"作らない):")
        for o in s["fix_kind_outreach"]:
            lines.append(
                f"- {o['slot']} fix{o['fix']}件・全件未分類"
                f"・開始{o['days_since_start']}日: {o['draft']}")
    else:
        lines.append(
            "fix 内訳が未分類だけの partner への分類依頼下書き:"
            " なし")
    if s["false_positive_rate"] is None:
        lines.append(
            f"誤報率は反応{FALSE_POSITIVE_FLOOR}件未満のため非表示"
            f" (あと{FALSE_POSITIVE_FLOOR - s['reactions_total']}件)")
    else:
        lines.append(f"誤報率: {s['false_positive_rate']:.3f}")
    lines.append("通過条件: " + " / ".join(
        f"{k}={v}" for k, v in s["gates"].items())
        + " (unmeasured は分母がそろっていない)")
    # 未達理由の内訳。分母不足か実績不足かと、次に集める量。
    shortfall_label = {
        "denominator_short": "分母不足",
        "performance_short": "実績不足",
        "both": "分母不足と実績不足の両方",
        None: "達成",
    }
    d = s["gate_details"]

    def collect_text(detail, describe):
        parts = [describe(c) for c in detail["collect_from"]]
        if detail["new_partners_needed"]:
            parts.append(
                f"新規 partner あと{detail['new_partners_needed']}人")
        return (" 集める相手: " + " / ".join(parts)) if parts else ""

    setup_d = d["setup_all_within_30"]
    setup_next = setup_d["next_to_collect"]["setup_completions"]
    setup_line = (
        f"- 導入全員30分以内: {setup_d['status']}"
        f" ({shortfall_label[setup_d['shortfall']]})")
    if setup_next:
        setup_line += f" 次に集める: 導入完了あと{setup_next}人"
        setup_line += collect_text(setup_d, lambda c: (
            f"{c['slot']} (未開始)" if c["reason"] == "not_started"
            else f"{c['slot']} (導入未完了・開始"
                 f"{c['days_since_start']}日"
                 + (f"・blocked {','.join(c['blocked_steps'])}"
                    if c["blocked_steps"] else "")
                 + (f"・未解決の詰まり{c['unresolved_stuck']}件"
                    if c["unresolved_stuck"] else "") + ")"))
    if setup_d["setup_over_30"]:
        setup_line += (
            f" 30分超過が既に{setup_d['setup_over_30']}人いるため"
            f"この集団では達成できず、詰まりを直して次の"
            f"partner で測り直す")
    lines.append(setup_line)
    reactions_d = d["reactions_30"]
    reactions_next = reactions_d["next_to_collect"]["reactions"]
    reactions_line = (
        f"- 反応30件: {reactions_d['status']}"
        f" ({shortfall_label[reactions_d['shortfall']]})")
    if reactions_next:
        reactions_line += (
            f" 次に集める: 反応あと{reactions_next}件"
            f" (件数の不足で、判定の質の不足とは言わない)")
        reason_label = {
            "zero_reaction": "反応ゼロ", "few_reactions": "反応少なめ",
            "setup_incomplete": "導入未完了が先",
            "not_started": "未開始"}
        reactions_line += collect_text(reactions_d, lambda c: (
            f"{c['slot']} (未開始)"
            if c["reason"] == "not_started" else
            f"{c['slot']} ({reason_label[c['reason']]}・反応"
            f"{c['reactions']}件・開始{c['days_since_start']}日)"))
        if reactions_d["collect_from"]:
            reactions_line += " (優先順で1人あたりの割当ではない)"
    lines.append(reactions_line)
    cont_d = d["continuing_3_of_5"]
    cont_next = cont_d["next_to_collect"]
    cont_line = (
        f"- day14継続3/5: {cont_d['status']}"
        f" ({shortfall_label[cont_d['shortfall']]})")
    if cont_next["day14_reached"] or cont_next["day14_continuing"]:
        cont_line += (
            f" 次に集める: day14到達あと"
            f"{cont_next['day14_reached']}人・継続あと"
            f"{cont_next['day14_continuing']}人"
            f" (新規で満たすなら継続する partner が少なくとも"
            f"{max(cont_next.values())}人)")
        cont_line += collect_text(cont_d, lambda c: (
            f"{c['slot']} (未開始)"
            if c["reason"] == "not_started" else
            f"{c['slot']} (day14継続が未確定・開始"
            f"{c['days_since_start']}日)"
            if c["reason"] == "day14_undecided" else
            f"{c['slot']} (day14記録が期限超過・開始"
            f"{c['days_since_start']}日)"
            if c["reason"] == "day14_record_overdue" else
            f"{c['slot']} (day14まであと{c['days_until_day14']}日)"))
    if cont_d["day14_stopped"] >= 3:
        cont_line += (
            f" day14 stopped が既に{cont_d['day14_stopped']}人"
            f"いるためこの5人では継続3人に届かず、離脱理由を"
            f"直して次の partner で測り直す")
    lines.append(cont_line)
    pv = s["price_validation"]
    if pv["status"] == "unmeasured":
        lines.append(
            f"価格検証: 未測定 (回答0人 / 未回答{pv['not_asked']}人"
            f" (まだ聞いていない分を含む、開始{pv['started']}人中)。"
            f"回答が無いため価格帯の分布は出さない。価格を聞く"
            f"文面の送信は本人の承認後で、この表示では送信して"
            f"いない。)")
    else:
        band_label = {
            "none": "払わない", "under_500": "月500円未満",
            "500_1000": "月500〜1,000円",
            "1000_3000": "月1,000〜3,000円",
            "over_3000": "月3,000円超",
            "undecided": "まだ決められない"}
        distribution = " / ".join(
            f"{band_label[b]} {pv['bands'][b]}人"
            for b in PRICE_ANSWER_BANDS)
        lines.append(
            f"価格検証: 回答{pv['answered']}人 / "
            f"未回答{pv['not_asked']}人 (まだ聞いていない分を"
            f"含む、開始{pv['started']}人中) / {distribution}。"
            f"払う帯は回答{pv['answered']}人中"
            f"{pv['paying_partners']}人。価格を聞く文面の送信は"
            f"本人の承認後で、この表示では送信していない。")
    if pv["answered"] and not pv["paying_partners"]:
        if s["price_followup_outreach"]:
            lines.append(
                f"払う帯の回答が0件のため、価格でなく詰まり・"
                f"価値の聞き取り下書き "
                f"{s['price_followup_outreach_partners']} 件"
                f" (払わない・まだ決められないと答えた既存 "
                f"partner へ slot つき。本文に slot・開始日は"
                f"入れず、価格交渉ではなく、答えなくても継続"
                f"確認は止めない旨つき。下書きのみで送信は"
                f"本人の承認後、stopped 済みへは作らない):")
            for o in s["price_followup_outreach"]:
                lines.append(f"- {o['slot']}: {o['draft']}")
            verify = s["price_followup_verify_after_recording"]
            lines.append(
                f"記録後の確認1行: 詰まり・価値の分類だけを記録"
                f"しても価格検証の分布は変わらない (回答"
                f"{verify['answered_before']}人・払う帯"
                f"{verify['paying_before']}人のまま、聞き取り"
                f"下書きも残るのが正常で、記録漏れではない)。"
                f"price_band も書き換えたときだけ、回答人数は"
                f"同じで元の帯が1人減り新しい帯が1人増え、"
                f"払う帯へ移れば聞き取り下書きは消える。")
        else:
            lines.append(
                "払う帯の回答が0件だが、詰まり・価値の聞き取り"
                "下書き: なし (回答者は全員 stopped 済み)")
    if s["gates_all_met"]:
        lines.append(
            "通過条件は全て達成。次の一手: 新規 partner への"
            "声かけは止め、既存 partner で価格検証 (払うか・"
            "いくらか) へ進む。既存 partner の詰まり対応・"
            "継続確認は止めない。価格を聞く文面の送信は本人の"
            "承認後で、この表示では送信していない。")
        if s["price_validation_outreach"]:
            lines.append(
                f"価格検証の声かけ下書き "
                f"{s['price_validation_outreach_partners']} 件"
                f" (既存 partner のうち価格帯をまだ聞いて"
                f"いない相手へ slot つき。本文に slot・開始日は"
                f"入れず、断っても継続確認は止めない旨つき。"
                f"下書きのみで送信は本人の承認後、stopped 済みと"
                f"聞き済みへは作らない):")
            for o in s["price_validation_outreach"]:
                lines.append(
                    f"- {o['slot']} 開始{o['days_since_start']}日: "
                    f"{o['draft']}")
        else:
            lines.append(
                "価格検証の声かけ下書き: なし (既存 partner は"
                "全員、価格帯を聞き済みか stopped 済み)")
    return "\n".join(lines) + "\n"


REMINDER_LANGUAGES = DRAFT_LANGUAGES


def _reminder_draft(days, due_on, lang):
    due = due_on.isoformat()
    if lang == "en":
        if days == 7:
            return (f"Orina design partner Day 7 check-in "
                    f"(due {due}). Are you continuing or stopping, "
                    f"and why in one line? Please also send the "
                    f"output of `orina weekly-summary --days 7 "
                    f"--json`. Do not send raw logs or IPs.")
        return (f"Orina design partner Day 14 check-in "
                f"(due {due}). Will you keep using it, and if you "
                f"would pay, how much? Please also send the output "
                f"of `orina weekly-summary --days 14 --json`. "
                f"Do not send raw logs or IPs.")
    if days == 7:
        return (f"Orina design partner Day 7 の確認です"
                f"（期限: {due}）。続けるか、やめるか、理由を"
                f"一言ください。あわせて `orina weekly-summary "
                f"--days 7 --json` の出力を送ってください。"
                f"生ログやIPは送らないでください。")
    return (f"Orina design partner Day 14 の確認です"
            f"（期限: {due}）。継続利用するか、払うなら"
            f"いくらか教えてください。あわせて `orina "
            f"weekly-summary --days 14 --json` の出力を"
            f"送ってください。生ログやIPは送らないでください。")


def reminder_drafts(data, as_of=None, within_days=2, lang="ja"):
    """Day 7 / 14 の確認リマインド下書きを slot と期限だけで作る。

    期限は started_on + 7日 / +14日。まだ記録されていない
    最初の節目だけを1 partner につき1件出し (day7 未記録で
    day14 の下書きは作らない)、期限切れ・当日・within_days
    日以内のものだけを返す。day7 で stopped の partner へ
    day14 は出さない。下書きは作るだけで送信はしない。
    連絡先の対応付けは kit の外で、ここには slot と期限しか
    出ない。
    """
    if lang not in REMINDER_LANGUAGES:
        raise KitError("lang は ja / en で書く")
    if (not isinstance(within_days, int)
            or isinstance(within_days, bool)
            or not 0 <= within_days <= 14):
        raise KitError("within_days は0-14の整数で書く")
    as_of = _as_of_date(as_of)
    doc = validate(data, as_of=as_of)
    days_by_key = {key: days for days, key in REMINDER_MILESTONES}
    drafts = [{
        **d,
        "draft": _reminder_draft(
            days_by_key[d["milestone"]],
            datetime.date.fromisoformat(d["due_on"]), lang),
    } for d in _milestone_due(doc, as_of, within_days)]
    counts = {s: sum(1 for d in drafts if d["status"] == s)
              for s in ("overdue", "due", "upcoming")}
    return {"as_of": as_of.isoformat(), "within_days": within_days,
            "lang": lang, "drafts": drafts, "counts": counts,
            "sent": False, "executed": False}


def render_reminders(data, as_of=None, within_days=2, lang="ja"):
    result = reminder_drafts(data, as_of=as_of,
                             within_days=within_days, lang=lang)
    c = result["counts"]
    if lang == "en":
        lines = [f"design partner Day 7/14 reminder drafts: "
                 f"{len(result['drafts'])} "
                 f"(overdue {c['overdue']} / due {c['due']} / "
                 f"upcoming {c['upcoming']}, as of "
                 f"{result['as_of']})"]
        if not result["drafts"]:
            lines.append("No milestone is due within the window.")
        for d in result["drafts"]:
            lines.append(f"- {d['slot']} {d['milestone']} "
                         f"due {d['due_on']} ({d['status']})")
            lines.append(f"  {d['draft']}")
        lines.append("Drafts only, by slot and deadline. "
                     "Nothing was sent; sending waits for the "
                     "owner's approval.")
        return "\n".join(lines) + "\n"
    lines = [f"design partner Day 7/14 確認リマインド下書き: "
             f"{len(result['drafts'])} 件"
             f" (期限切れ {c['overdue']} / 当日 {c['due']} / "
             f"近日 {c['upcoming']}、{result['as_of']} 時点)"]
    if not result["drafts"]:
        lines.append("期限が近い節目はない。")
    for d in result["drafts"]:
        lines.append(f"- {d['slot']} {d['milestone']} "
                     f"期限 {d['due_on']} ({d['status']})")
        lines.append(f"  {d['draft']}")
    lines.append("下書きのみで、slot と期限だけを持つ。"
                 "送信はしていない。送信は本人の承認後。")
    return "\n".join(lines) + "\n"


# weekly-summary --json の出力キー。partner が送ってよいのは
# 分類・件数・日付だけのこの形で、転記では反応件数しか読まない。
WEEKLY_KEYS = ("lang", "changed", "summary", "days",
               "period_start", "period_end", "observations",
               "allow", "boundary", "deny", "unknown", "reactions",
               "false_positive", "new_rules", "pending", "pending_age",
               "pending_renotify",
               "delta",
               "undated_rows", "future_rows", "backup",
               "revocation", "effectiveness_delta",
               "incident_drill", "sent")


def _check_no_secret_like_deep(value) -> None:
    if isinstance(value, str):
        _check_no_secret_like(value)
    elif isinstance(value, dict):
        for item in value.values():
            _check_no_secret_like_deep(item)
    elif isinstance(value, list):
        for item in value:
            _check_no_secret_like_deep(item)


def _check_observation_counts(weekly) -> None:
    """weekly 見出しの内訳合計が観測数と合うか確かめる。

    unknown (判定不明) のある集計では allow / boundary / deny /
    unknown の合計が observations と一致しない集計を止める。
    unknown の無い旧集計は通す (判定不明が内訳から漏れる形の
    ため、合計では確かめられない)。
    """
    if "unknown" not in weekly:
        return
    values = {}
    for key in ("observations", "allow", "boundary", "deny",
                "unknown"):
        value = _int_or_none(weekly.get(key), key, 0, 10 ** 6)
        if value is None:
            raise KitError("weekly 集計の観測内訳が整数でない")
        values[key] = value
    if values["observations"] != (
            values["allow"] + values["boundary"]
            + values["deny"] + values["unknown"]):
        raise KitError("weekly 集計の観測内訳が観測数と食い違う")


def _check_pending_age(weekly) -> None:
    """weekly 集計の pending_age が分類と件数だけの形か確かめる。

    転記では読まないが、形の違う集計や pending 件数と食い違う
    集計は、取りこぼしの疑いとして止める。無い旧集計は通す。
    """
    pending_age = weekly.get("pending_age")
    if pending_age is None:
        return
    # unknown (判定不明) を含む現行形と、含まない旧集計の両方を通す
    if not isinstance(pending_age, dict) or set(pending_age) not in (
            {"boundary", "deny", "unknown_time", "oldest_age_days"},
            {"boundary", "deny", "unknown",
             "unknown_time", "oldest_age_days"}):
        raise KitError("weekly 集計の pending_age の形が違う")
    total = unknown_total = 0
    oldest = []
    for verdict in ("boundary", "deny", "unknown"):
        if verdict not in pending_age:
            continue
        part = pending_age[verdict]
        if not isinstance(part, dict) or set(part) != {
                "count", "oldest_age_days", "unknown_time"}:
            raise KitError("weekly 集計の pending_age の形が違う")
        count = _int_or_none(part["count"], "pending_age.count",
                             0, 10 ** 6)
        unknown = _int_or_none(
            part["unknown_time"], "pending_age.unknown_time",
            0, 10 ** 6)
        age = _int_or_none(part["oldest_age_days"],
                           "pending_age.oldest_age_days",
                           0, 10 ** 6)
        if count is None or unknown is None or unknown > count \
                or (age is None) != (unknown == count):
            raise KitError("weekly 集計の pending_age が食い違う")
        total += count
        unknown_total += unknown
        if age is not None:
            oldest.append(age)
    if _int_or_none(pending_age["unknown_time"],
                    "pending_age.unknown_time", 0, 10 ** 6) \
            != unknown_total \
            or _int_or_none(pending_age["oldest_age_days"],
                            "pending_age.oldest_age_days",
                            0, 10 ** 6) \
            != (max(oldest) if oldest else None):
        raise KitError("weekly 集計の pending_age が食い違う")
    pending = weekly.get("pending")
    if pending is not None and pending != total:
        raise KitError("weekly 集計の pending_age が食い違う")


def _check_pending_renotify(weekly) -> None:
    """weekly 集計の pending_renotify が分類と件数だけの形か確かめる。

    転記では読まないが、状態と回数が食い違う集計や pending
    件数と合わない集計は、取りこぼしの疑いとして止める。
    指紋のような値は受け付けない。無い旧集計は通す。
    """
    summary = weekly.get("pending_renotify")
    if summary is None:
        return
    if not isinstance(summary, dict) or set(summary) != {
            "state", "sent_count", "max_notifications",
            "interval_hours", "next_eligible_at", "exhausted",
            "eligible", "legacy_sends_without_fingerprint"}:
        raise KitError("weekly 集計の pending_renotify の形が違う")
    sent = _int_or_none(summary["sent_count"],
                        "pending_renotify.sent_count", 0, 10 ** 6)
    maximum = _int_or_none(summary["max_notifications"],
                           "pending_renotify.max_notifications",
                           1, 10 ** 6)
    interval = _int_or_none(summary["interval_hours"],
                            "pending_renotify.interval_hours",
                            1, 10 ** 6)
    legacy = _int_or_none(
        summary["legacy_sends_without_fingerprint"],
        "pending_renotify.legacy_sends_without_fingerprint",
        0, 10 ** 6)
    if None in (sent, maximum, interval, legacy) \
            or not isinstance(summary["exhausted"], bool) \
            or not isinstance(summary["eligible"], bool):
        raise KitError("weekly 集計の pending_renotify の形が違う")
    next_at = summary["next_eligible_at"]
    if next_at is not None:
        try:
            parsed = datetime.datetime.fromisoformat(
                next_at.replace("Z", "+00:00")) \
                if isinstance(next_at, str) else None
        except ValueError:
            parsed = None
        if parsed is None or parsed.tzinfo is None:
            raise KitError(
                "weekly 集計の pending_renotify の形が違う")
    state = summary["state"]
    exhausted = sent >= maximum
    expected_next = bool(sent) and not exhausted
    consistent = (
        summary["exhausted"] == exhausted
        and (next_at is not None) == expected_next
        and ((state == "no_pending" and not sent
              and not summary["eligible"])
             or (state == "not_notified" and not sent
                 and summary["eligible"])
             or (state == "waiting_interval" and 0 < sent < maximum
                 and not summary["eligible"]
                 and next_at is not None)
             or (state == "ready_to_renotify"
                 and 0 < sent < maximum and summary["eligible"])
             or (state == "exhausted" and exhausted
                 and not summary["eligible"])))
    if not consistent:
        raise KitError("weekly 集計の pending_renotify が食い違う")
    pending = weekly.get("pending")
    if isinstance(pending, int) and not isinstance(pending, bool):
        if (pending == 0) != (state == "no_pending"):
            raise KitError(
                "weekly 集計の pending_renotify が食い違う")


def _check_effectiveness_delta(weekly) -> None:
    """weekly 集計の effectiveness_delta が分類と件数だけの形か確かめる。

    転記では読まないが、未対処・反応の現在値や差分の算術、
    合成ドリルの明記と率が食い違う集計は止める。
    無い旧集計は通す。ドリル差分は前期間記録が無いため
    null でなければ止める (合成を実測の差分と偽らない)。
    """
    effect = weekly.get("effectiveness_delta")
    if effect is None:
        return
    bad = KitError("weekly 集計の effectiveness_delta が食い違う")
    if not isinstance(effect, dict) or set(effect) != {
            "pending", "reactions", "synthetic_drill"}:
        raise bad
    pending = effect["pending"]
    reactions = effect["reactions"]
    drill = effect["synthetic_drill"]
    if not isinstance(pending, dict) or set(pending) != {
            "current", "previous_period_end", "delta"} \
            or not isinstance(reactions, dict) \
            or set(reactions) != {
                "current", "previous_period", "delta"} \
            or not isinstance(drill, dict) or set(drill) != {
                "synthetic", "scenarios", "attacks", "detected",
                "benign", "false_alarms", "detection_rate",
                "false_positive_rate", "previous", "delta"}:
        raise bad
    def count(value, low=0):
        return _int_or_none(value, "effectiveness_delta", low,
                            10 ** 6)
    try:
        p_cur, p_prev = count(pending["current"]), count(
            pending["previous_period_end"])
        p_delta = _int_or_none(pending["delta"],
                               "effectiveness_delta",
                               -10 ** 6, 10 ** 6)
        r_cur, r_prev = count(reactions["current"]), count(
            reactions["previous_period"])
        r_delta = _int_or_none(reactions["delta"],
                               "effectiveness_delta",
                               -10 ** 6, 10 ** 6)
        scenarios = count(drill["scenarios"])
        attacks, detected = count(drill["attacks"]), count(
            drill["detected"])
        benign, alarms = count(drill["benign"]), count(
            drill["false_alarms"])
    except KitError:
        raise bad from None
    if p_cur is None or r_cur is None or r_prev is None \
            or r_delta != r_cur - r_prev \
            or (p_prev is None) != (p_delta is None) \
            or (p_prev is not None
                and p_delta != p_cur - p_prev):
        raise bad
    if isinstance(weekly.get("pending"), int) \
            and not isinstance(weekly.get("pending"), bool) \
            and weekly["pending"] != p_cur:
        raise bad
    fp = weekly.get("false_positive")
    if isinstance(fp, dict) and isinstance(
            fp.get("reacted"), int) \
            and fp["reacted"] != r_cur:
        raise bad
    if drill["synthetic"] is not True \
            or drill["previous"] is not None \
            or drill["delta"] is not None \
            or None in (scenarios, attacks, detected, benign,
                        alarms) \
            or detected > attacks or alarms > benign \
            or scenarios != attacks + benign:
        raise bad
    for rate, num, den in (
            (drill["detection_rate"], detected, attacks),
            (drill["false_positive_rate"], alarms, benign)):
        if den == 0:
            if rate is not None:
                raise bad
        elif not isinstance(rate, (int, float)) \
                or isinstance(rate, bool) \
                or abs(rate - num / den) > 1e-9:
            raise bad


def apply_weekly_reactions(data, slot, weekly, as_of=None) -> dict:
    """partner の weekly-summary 集計から反応件数を転記する。

    手で数え直すと二重計上と取りこぼしが起きるため、転記は
    「加算」ではなく期間集計への置換にする。同じ集計を何度
    転記しても件数は増えず、ok→stop のような訂正 (合計不変)
    は通る。合計が減る集計、開始日を覆わない期間、内訳と
    食い違う集計は、取りこぼしの疑いとして止める。
    """
    doc = validate(data, as_of=as_of)
    partner = next((p for p in doc["partners"]
                    if p["slot"] == slot), None)
    if partner is None:
        raise KitError("slot が記録にない")
    if partner["started_on"] is None:
        raise KitError("未開始の slot へは転記できない")
    if not isinstance(weekly, dict) or set(weekly) - set(WEEKLY_KEYS):
        raise KitError("weekly 集計の形が違う")
    _check_no_secret_like_deep(weekly)
    _check_observation_counts(weekly)
    _check_pending_age(weekly)
    _check_pending_renotify(weekly)
    _check_effectiveness_delta(weekly)
    if weekly.get("sent") not in (False, None):
        raise KitError("weekly 集計の sent が false でない")
    reactions = weekly.get("reactions")
    if (not isinstance(reactions, dict)
            or set(reactions) != set(REACTION_KEYS)):
        raise KitError("weekly 集計に反応の内訳がない")
    counts = {}
    for key in REACTION_KEYS:
        count = _int_or_none(reactions.get(key), key, 0, 10 ** 6)
        if count is None:
            raise KitError("weekly 集計の反応件数が整数でない")
        counts[key] = count
    total = sum(counts.values())
    fp = weekly.get("false_positive")
    if not isinstance(fp, dict):
        raise KitError("weekly 集計に false_positive がない")
    if (fp.get("reactions") != counts
            or fp.get("reacted") != total
            or fp.get("false_positives") != counts["ok"]):
        raise KitError("weekly 集計の反応内訳が食い違う")
    kinds = fp.get("fix_kinds")
    if kinds is None:
        # 内訳の無い旧集計は fix 全件を未分類として保存する。
        # ただし分類済みの記録へ重ねると内訳が消えるため、
        # その場合は新しい集計を出し直してもらう。
        if (partner["fix_kinds"]["judgment"]
                or partner["fix_kinds"]["wording"]):
            raise KitError(
                "weekly 集計に fix 内訳がない。分類済みの記録へは"
                "内訳のある集計を出し直す")
        kinds_out = {"judgment": 0, "wording": 0,
                     "unspecified": counts["fix"]}
    else:
        if (not isinstance(kinds, dict)
                or set(kinds) != set(FIX_KIND_KEYS)
                or any(not isinstance(v, int)
                       or isinstance(v, bool) or v < 0
                       or v > 10 ** 6
                       for v in kinds.values())
                or sum(kinds.values()) != counts["fix"]):
            raise KitError("weekly 集計の fix 内訳が食い違う")
        kinds_out = {key: kinds[key] for key in FIX_KIND_KEYS}
    rate = fp.get("rate")
    if total >= FALSE_POSITIVE_FLOOR:
        if (not isinstance(rate, (int, float))
                or isinstance(rate, bool)
                or abs(rate - counts["ok"] / total) > 1e-9):
            raise KitError("weekly 集計の誤報率が内訳と食い違う")
    elif rate is not None:
        raise KitError("反応10件以下で誤報率が出ている集計は使わない")
    try:
        period_start = datetime.date.fromisoformat(
            weekly["period_start"])
        period_end = datetime.date.fromisoformat(
            weekly["period_end"])
    except (KeyError, TypeError, ValueError):
        raise KitError("weekly 集計の期間が読めない") from None
    days = weekly.get("days")
    if (not isinstance(days, int) or isinstance(days, bool)
            or not 1 <= days <= 366
            or (period_end - period_start).days
            not in (days - 1, days)):
        raise KitError("weekly 集計の期間と days が食い違う")
    started = datetime.date.fromisoformat(partner["started_on"])
    effective_as_of = _as_of_date(as_of)
    # 開始日が現地当日でJST期間末日の翌日になる場合 (UTC+14等) は
    # 期間が開始直前までを覆っているものとして転記を許す。
    covers_start = period_start <= started <= period_end or (
        started == period_end + datetime.timedelta(days=1)
        and started <= effective_as_of)
    if not covers_start:
        raise KitError(
            "weekly 集計の期間が開始日を覆っていない。"
            "--days を増やして出し直す")
    if period_end > effective_as_of:
        raise KitError("weekly 集計の期間が未来になっている")
    if total < sum(partner["reactions"].values()):
        raise KitError(
            "反応の合計が記録より減っている。期間の取りこぼしを疑う")
    partner["reactions"] = counts
    partner["fix_kinds"] = kinds_out
    return validate(doc, as_of=as_of)


def _no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise KitError("重複したキーがある")
        out[key] = value
    return out


def _read_raw(path: str) -> bytes:
    """記録の生バイトを読む。通常ファイル以外は読まない。

    置き場が FIFO・デバイスへ差し替わっていると素の open は
    書き手待ちで止まる (合成で実測: 3秒で戻らない)。止まらない
    開き方で通常ファイルか確かめてから上限+1まで読む。
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("記録が通常ファイルでない")
        chunks, total = [], 0
        while total <= MAX_BYTES:
            chunk = os.read(fd, MAX_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load_json(path: str):
    try:
        raw = _read_raw(path)
    except OSError as exc:
        raise KitError(
            f"記録を読めない ({type(exc).__name__})") from None
    if len(raw) > MAX_BYTES:
        raise KitError("記録が大きすぎる (上限 64KiB)")
    try:
        return json.loads(raw.decode("utf-8"),
                          object_pairs_hook=_no_duplicate_keys)
    except KitError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise KitError("JSON として読めない") from None


def load(path: str, as_of=None) -> dict:
    """ファイルを読み取り専用で検証する。書き換えない。"""
    return validate(_load_json(path), as_of=as_of)


def load_weekly(path: str) -> dict:
    """partner の weekly 集計を読む。検証は転記側で行う。"""
    data = _load_json(path)
    if not isinstance(data, dict):
        raise KitError("weekly 集計の形が違う")
    return data


def write_kit(path: str, data) -> None:
    """検証済み記録を 0600・上書き禁止で書く。

    本体を fsync し、親ディレクトリも固定してから完了とする。
    固定に失敗したら成功にしない (書き出し先は例外文に出さない)。
    """
    text = json.dumps(validate(data), ensure_ascii=False,
                      indent=2) + "\n"
    parent = os.path.dirname(os.path.abspath(path))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    try:
        ledger.fsync_directory(parent)
    except OSError:
        raise OSError(
            "partner kit書き出し先を固定できない") from None


def write_template(path: str) -> None:
    """雛形を 0600・上書き禁止で書く。"""
    write_kit(path, template())
