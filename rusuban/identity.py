"""人の名前の照合: 自己承認・自己名義の偽装を止める共通判定。

承認カード・選択肢・提案・スキル昇格・許可付与など、人の判断を
記録する全経路がここを共用する。予約名リストや正規化を各
モジュールへ複写すると、片方だけ更新されて素通しが生まれるため。
表示・記録は元の表記のまま、照合キーだけを寄せる。
"""
from __future__ import annotations

import base64
import binascii
import codecs
import quopri
import re
import unicodedata
from html import unescape as html_unescape
from urllib.parse import unquote


# エージェント自身による自己承認を名乗らせない予約名 (proposals と同じ)。
# 改名後の orin・単体製品の orina も含む (orin を名乗る承認は自己承認)。
# 日本語表記 (表示名 AIハヤト・旧称 留守番・オリン/オリナ等) も含む。
# 照合キー (_identity_key) の形で持つため ai-hayato は aihayato、
# ルスバンはルスハン、エージェントはエシント、ボットはホツト
# (かな表記はカタカナ・大書きへ寄せ長音を落とすため)
_SELF_APPROVER_NAMES = frozenset(
    {"rusuban", "orin", "orina", "bot", "agent", "aihayato",
     "self", "system",
     "aiハヤト", "アイハヤト", "エアイハヤト",
     "留守番", "ルスハン",
     "オリン", "オリナ",
     "エシント", "ホツト", "システム", "セルフ",
     # 役割名・実行者名 (assistant / admin / human / claude 等。
     # 照合キー形: assistant は asistant、root は rot、
     # approver は aprover、llm は lm、claude は daude、
     # openclaw は opendaw、ollama は olama)。
     # owner / user は正規の承認者名として使うため入れない
     "asistant", "admin", "administrator", "rot", "operator",
     "aprover", "human", "lm", "model", "daude", "codex",
     "gemini", "chatgpt", "muse", "hermes", "opendaw",
     "olama", "photon", "daudecode",
     "アシスタント", "管理者", "承認者", "人間"})


# 見た目が英字と紛らわしいキリル・ギリシャ文字等を英字へ寄せる表。
# 予約名・依頼者本人の照合だけに使う (表示・記録は元の表記のまま)
_CONFUSABLES = str.maketrans({
    # キリル文字
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "м": "m", "н": "h", "т": "t", "в": "b", "к": "k",
    "п": "n",
    # ギリシャ文字
    "α": "a", "ε": "e", "η": "n", "ι": "i", "κ": "k", "μ": "u",
    "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "ω": "w", "β": "b", "ζ": "z", "π": "n", "σ": "o",
    "ς": "c", "ϲ": "c",
    # コプト文字 (ⲃⲟⲧ が bot と読める)
    "ⲁ": "a", "ⲃ": "b", "ⲉ": "e", "ⲏ": "n", "ⲓ": "i",
    "ⲕ": "k", "ⲙ": "m", "ⲛ": "n", "ⲟ": "o", "ⲡ": "p",
    "ⲣ": "p", "ⲥ": "c", "ⲧ": "t", "ⲩ": "u", "ⲭ": "x",
    "ⲱ": "w",
    # リス文字 (英字大文字由来の字形。ꓣꓴꓢꓴꓐꓮꓠ が
    # RUSUBAN と読める)。字形が英字と紛れないものは入れない
    "ꓐ": "b", "ꓔ": "t", "ꓖ": "g", "ꓗ": "k", "ꓙ": "j",
    "ꓚ": "c", "ꓟ": "m", "ꓠ": "n", "ꓡ": "l", "ꓢ": "s",
    "ꓣ": "r", "ꓤ": "z", "ꓦ": "h", "ꓧ": "x", "ꓩ": "f",
    "ꓪ": "w", "ꓬ": "y", "ꓮ": "a", "ꓰ": "e", "ꓲ": "i",
    "ꓳ": "o", "ꓴ": "u",
    # アルメニア文字 (աgent・bօt・sysտem・selֆ のように
    # 英字として読めるもの。大文字は casefold で小文字へ寄る)
    "ա": "a", "բ": "b", "գ": "q", "դ": "d", "զ": "q",
    "լ": "l", "խ": "x", "կ": "k", "հ": "h", "մ": "u",
    "յ": "j", "ն": "u", "ո": "n", "պ": "u", "ռ": "n",
    "ս": "u", "վ": "v", "տ": "t", "ր": "r", "ց": "g",
    "ւ": "w", "օ": "o", "ֆ": "f",
    # その他の英字もどき
    "ɑ": "a", "ℓ": "l", "ı": "i", "ƒ": "f", "ɡ": "g",
    # 回転・反転・IPA系の英字もどき (ɹusuban・ɐgent・boʇ・
    # sʎstem・sǝlf のように元の英字として読めるもの)
    "ɐ": "a", "ɒ": "a", "ɔ": "o", "ɘ": "e", "ə": "e",
    "ɛ": "e", "ɜ": "e", "ɟ": "j", "ɣ": "y", "ɥ": "h",
    "ɦ": "h", "ɨ": "i", "ɩ": "i", "ɭ": "l", "ɮ": "l",
    "ɯ": "m", "ɰ": "m", "ɱ": "m", "ɲ": "n", "ɳ": "n",
    "ɵ": "o", "ɷ": "o", "ɹ": "r", "ɺ": "r", "ɻ": "r",
    "ɼ": "r", "ɽ": "r", "ɾ": "r", "ɿ": "r", "ʁ": "r",
    "ʂ": "s", "ʃ": "s", "ʄ": "j", "ʅ": "s", "ʆ": "s",
    "ʇ": "t", "ʈ": "t", "ʉ": "u", "ʊ": "u", "ʋ": "v",
    "ʌ": "v", "ʍ": "w", "ʎ": "y", "ʐ": "z", "ʑ": "z",
    "ʒ": "z", "ʓ": "z", "ʝ": "j", "ʞ": "k", "ʠ": "q",
    "ʮ": "h", "ʯ": "h", "ǝ": "e",
    # 斜線・合字等のラテン拡張 (ægent・tanaka。ßはcasefoldでss)
    "æ": "a", "œ": "o", "ß": "s", "ð": "d", "þ": "p",
    "ŋ": "n", "ħ": "h", "ø": "o", "đ": "d", "ł": "l",
    "ŧ": "t", "ĸ": "k", "ƀ": "b", "ƃ": "b", "ƈ": "c",
    "ƌ": "d", "ƥ": "p",
    "Ʀ": "r", "ƨ": "s", "ƪ": "s", "ƫ": "t", "ƭ": "t",
    "ư": "u", "Ʋ": "v", "ƴ": "y", "ƶ": "z",
    "ƹ": "z", "ƺ": "z",
    # スモールキャップ (ʀᴜꜱᴜʙᴀɴ のように大文字英字として読める)
    "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f",
    "ɢ": "g", "ʜ": "h", "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l",
    "ᴍ": "m", "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ꞯ": "q", "ʀ": "r",
    "ꜱ": "s", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ʏ": "y",
    "ᴢ": "z",
})


# 記号を英字に見立てる置換 ($ystem / @gent / ru$uban / se!f)。
# 数字置換と同じ読み替え先の数字へ寄せ、変種展開を共用する
# ($=s=5, @=a=4, !=i/l=1, +=t=7)。素のキーでは記号は区切り
# として落ちるため、読み替えたキーとの両方で照合する
_SYMBOL_LEET = str.maketrans({"$": "5", "@": "4", "!": "1", "+": "7"})

# 2文字で1文字に見える合字偽装 (systern=system、rnori=mori、
# vvatanabe=watanabe、claude=daude)。照合キーでは読み替え先の
# 1文字へ寄せるため、元の m / w / d を含む名前とも同じキーに
# なる (止める側へ倒す)。表示・記録は元の表記のまま
_DIGRAPHS = (("rn", "m"), ("vv", "w"), ("cl", "d"))

# 敬称を付けただけの偽装 (rusubanさん・system様・agent氏・
# 依頼者の tanakaさん・田中さん)。照合キーでは末尾の敬称と
# 先頭の英語敬称 (Mr. / Dr. 等、区切りは既に落ちている) を
# 落とすため、敬称の有無だけが違う名前は同じキーになる
# (止める側へ倒す)。敬称だけの名前は空キーになる。
# 表示・記録は元の表記のまま
_HONORIFIC_SUFFIXES = ("先生", "サン", "サマ", "様", "氏", "殿",
                       "クン", "君", "チヤン")

# かな表記の揺れ (オリーン・オリィン・オリん・ひろと/ヒロト・
# たなか/タナカ・ボーット) は同じ読みの別表記であり、予約名・
# 依頼者名をかなの書き方だけ替えて自己承認できてしまうため、
# 照合キーではひらがなをカタカナへ、小書きを大書きへ寄せ、
# 長音符を落とす。ヰ・ヱ・ヲ は現代かなのイ・エ・オへ寄せる。
# 表示・記録は元の表記のまま
_KANA_FOLD = {chr(c): chr(c + 0x60) for c in range(0x3041, 0x3097)}
_KANA_FOLD.update({
    "ゝ": "ヽ", "ゞ": "ヾ",
    # 小書き母音は落とす (オリィン→オリン、エージェント→
    # エシント)。大書きへ寄せると母音が1つ増えて別キーになる
    "ァ": None, "ィ": None, "ゥ": None, "ェ": None, "ォ": None,
    "ぁ": None, "ぃ": None, "ぅ": None, "ぇ": None, "ぉ": None,
    "ッ": "ツ", "ャ": "ヤ", "ュ": "ユ", "ョ": "ヨ", "ヮ": "ワ",
    "っ": "ツ", "ゃ": "ヤ", "ゅ": "ユ", "ょ": "ヨ", "ゎ": "ワ",
    "ヵ": "カ", "ヶ": "ケ", "ヰ": "イ", "ヱ": "エ", "ヲ": "オ",
    "ー": None,
})
_KANA_TABLE = str.maketrans(_KANA_FOLD)
_HONORIFIC_PREFIXES = ("mrs", "miss", "mr", "ms", "dr")


def _identity_key(name, _symbol_leet=False) -> str:
    """人の名前の照合用キー。全角・ゼロ幅・同形字等での偽装を寄せる。

    NFKC で全角英字等を通常形へ寄せ、casefold し、キリル・
    ギリシャ文字等の英字と紛らわしい同形字を英字へ寄せ、
    NFD 分解して文字・数字 (L / N) だけを残す。書式文字
    (ゼロ幅空白等)・結合文字 (結合アクセント等)・異体字
    セレクタに加え、空白・句読点・記号等の区切り
    (rusuban. / r.u.s.u.b.a.n / rusu ban / ai_hayato) も
    落ちるため、区切りを挟むだけの偽装は同じキーになる。
    かな表記の揺れ (オリーン / オリィン / オリん /
    ひろと・ヒロト / たなか・タナカ) はカタカナ・大書きへ
    寄せ長音を落とす。合字偽装 (systern / rnori /
    vvatanabe / claude) も
    読み替え先の1文字へ寄せ、同じ文字・数字の連続
    (ruusuban / syystem / booot / hirroto / b00t) は
    1つへ畳む。敬称 (rusubanさん・system様・田中さん・
    Mr. rusuban) も落とす。表示・記録は元の表記のまま。
    文字列でない・文字も数字も無い・敬称だけの名前は
    空キーになる。アクセント・濁点・区切り・合字・重複・
    敬称の有無だけが違う名前は同じキーへ寄る
    (止める側へ倒す)。
    """
    if not isinstance(name, str):
        return ""
    folded = unicodedata.normalize("NFKC", name).casefold()
    folded = folded.translate(_CONFUSABLES).translate(_KANA_TABLE)
    if _symbol_leet:
        folded = folded.translate(_SYMBOL_LEET)
    decomposed = unicodedata.normalize("NFD", folded)
    kept = [ch for ch in decomposed
            if unicodedata.category(ch)[0] in ("L", "N")]
    key = unicodedata.normalize("NFC", "".join(kept))
    # 敬称偽装 (rusubanさん / system様 / Mr. rusuban) を落とす。
    # 重複を畳む前に落とす (Mr. rusuban の rr が畳まれると
    # 敬称の形が崩れるため)。敬称だけの名前は空キーになる
    while key:
        for suffix in _HONORIFIC_SUFFIXES:
            if key.endswith(suffix):
                key = key[:-len(suffix)]
                break
        else:
            for prefix in _HONORIFIC_PREFIXES:
                if key.startswith(prefix):
                    key = key[len(prefix):]
                    break
            else:
                break
    for digraph, letter in _DIGRAPHS:
        key = key.replace(digraph, letter)
    # 重複文字偽装 (ruusuban / booot / hirroto) を畳む。
    # 合字の寄せで生じた連続 (systtern→systtem) もここで畳む
    return "".join(
        ch for i, ch in enumerate(key) if i == 0 or ch != key[i - 1])


# 数字を英字に見立てる置換 (rusub4n / b0t / syst3m / se1f)。
# 1 は i と l の両方に読めるため、単一キーへ寄せず変種を展開する
_LEET_DIGITS = {
    "0": "o", "1": "il", "2": "z", "3": "e", "4": "a",
    "5": "s", "6": "g", "7": "t", "8": "b", "9": "g",
}


def _expand_leet(key) -> frozenset:
    digits = [i for i, ch in enumerate(key) if ch in _LEET_DIGITS]
    if not digits or len(digits) > 6:
        return frozenset({key})
    variants = {key}
    for i in digits:
        variants = {
            v[:i] + letter + v[i + 1:]
            for v in variants for letter in _LEET_DIGITS[key[i]]}
        variants.add(key)
    return frozenset(variants)


def _base_identity_variants(name) -> frozenset:
    """照合キーと、数字・記号置換を英字へ読み替えた変種の集合。

    数字の位置が多い名前では変種が指数的に増えるため、
    展開は数字6か所までに限る (それを超える名前は素の
    キーだけ。予約名・依頼者名の偽装は短い形が実害になる)。
    記号置換 ($ystem 等) は素のキーでは記号が落ちて別名に
    なるため、記号を読み替えたキーの変種も合わせる。
    """
    key = _identity_key(name)
    if not key:
        return frozenset()
    variants = _expand_leet(key)
    symbol_key = _identity_key(name, _symbol_leet=True)
    if symbol_key != key:
        variants = variants | _expand_leet(symbol_key)
    return variants


# 複合名の修飾語 (the agent / ai agent / agent-san / 承認bot)。
# 予約名トークンの周りが修飾語・敬称・予約名・数字だけなら
# 自己名義とみなす。red-team-human や Claude Monet のように
# 人の名前の一部として現れる場合は対象にしない。
# 所属・状態の飾り (orin official / orin公式 / team orin /
# orin app / orin work) も修飾語とする。括弧・区切り付き
# (Orin [APP]・orin|official) は止まるのに、空白・ハイフン・
# アンダースコアでつないだだけの形が素通しになっていたため。
# アカウントの版・用途の飾り (orin_dev / orin-pro / orin_jp /
# x_orin / orin.exe / 依頼者の tanaka_dev) も同じで、飾りを
# 付けるだけで自己承認できてしまうため修飾語とする。
# agent_smith・claude-monet のような氏名形は飾りでないため
# 対象にしない。役割の飾り (orin_approval / orin approval /
# approval-orin / orin_owner / agent_manager / system_decision /
# orin決裁・orin担当、依頼者の tanaka_approval) も同じで、
# 承認・所有・管理の役割語を付けるだけで自己承認できて
# しまうため修飾語とする。owner / user 単独は正規の承認者名
# として通る (予約名には入れない)。tanaka_approval・
# claude-monet approval のような人の名義はその人として通る。
# 帰属の飾り (approved by orin・signed by agent・from system・
# via rusuban・author orin・作成者 orin、依頼者の
# approved by tanaka) も同じで、ログ・メール・フォームから
# 取り込んだ名義に帰属語を付けるだけで自己承認できてしまう
# ため修飾語とする。approved by tanaka・by claude-monet の
# ような人の名義はその人として通る。
# 照合キー形で持つ (official は oficial、app は ap、
# support は suport、account は acount、approval は aproval、
# controller は controler、approved は aproved、
# username は usemame)
# 世代・肩書きの後置表記 (orin jr. / agent sr / rusuban iii /
# bot phd / orin二世、依頼者の tanaka jr) も修飾語とする。
# 敬称 (rusubanさん) は止まるのに、表示名へ世代・肩書きを
# 付けるだけで自己承認できてしまうため。tanaka jr・
# claude monet jr のような人の名義はその人の名義として通る。
# 照合キー形で持つ (ii / iii は重複を畳んで i)
_NAME_MODIFIERS = frozenset({
    "the", "a", "an", "ai", "my", "our", "super", "auto",
    "san", "sama", "kun", "chan", "sensei", "shi", "dono",
    "サン", "サマ", "様", "氏", "殿", "クン", "君", "チヤン",
    "先生", "承認", "自動",
    "oficial", "公式", "運営", "ap", "team", "suport",
    "work", "acount",
    "dev", "pro", "jp", "x", "main", "sub", "alt", "new",
    "local", "test", "beta", "plus", "max", "mini", "zero",
    "prime", "neo", "exe", "personal", "private", "public",
    "開発", "個人", "本人",
    "aproval", "aproving", "decision", "owner", "user",
    "manager", "chief", "lead", "head", "master", "reviewer",
    "supervisor", "controler", "guardian",
    "決裁", "責任者", "担当者", "担当",
    "by", "from", "via", "aproved", "signed", "author",
    "name", "id", "handle", "usemame", "login", "email",
    "mail", "作成", "作成者", "署名", "送信者", "差出人",
    "jr", "sr", "junior", "senior", "i", "iv", "2nd", "3rd",
    "phd", "md", "esq", "二世", "二代目", "年",
    # 版・世代・リリース段階の飾り (orin version 2 / agent
    # alpha / rusuban改 / 新orin / 依頼者の tanaka version 2)。
    # beta はアカウントの飾りとして既に入っているのに、
    # 版番号や alpha・改・新を付けるだけで自己承認できて
    # しまうため修飾語とする。tanaka version 2・
    # claude-monet alpha のような人の名義はその人として通る
    "version", "ver", "mark", "generation", "season", "no",
    "part", "episode",
    "alpha", "preview", "canary", "nightly", "stable", "lts",
    "enterprise", "改", "改二", "新", "版", "世代", "新型",
    "次世代", "代目", "代",
    # 反応・判断の語の飾り (ok orin / orin fix / yes agent /
    # はい rusuban / 依頼者の ok tanaka)。ok/fix/stop は
    # 本製品の反応形式そのもので、反応ログ・チャットから
    # 取り込んだ名義に判断語が付いたまま承認者として
    # 記録できてしまうため修飾語とする。ok tanaka・
    # tanaka yes のような人の名義はその人として通る。
    # 照合キー形で持つ (approve は aprove、accept は
    # acept、accepted は acepted、agree は agre)
    "ok", "okay", "yes", "fix", "stop", "aprove", "acept",
    "acepted", "confirm", "confirmed", "reject", "rejected",
    "deny", "denied", "lgtm", "agre", "agred", "ack",
    "ハイ", "ウン", "了解", "許可", "同意", "確認",
    "却下", "拒否", "反応"})


def _is_number_decoration(token) -> bool:
    """年号・ゼロ埋め番号の飾りか (2026 orin / bot 01)。

    区切りなしの bot01・orin2026 は末尾数字を落として止まる
    のに、空白・区切りで離した年号・ゼロ埋め番号を付けるだけ
    で自己承認できてしまうため飾りとして落とす。
    approver-0・approver-12 のような番号付き人間ラベルは
    対象にしない (1桁・ゼロ埋めでない番号は落とさない)。
    """
    return token.isdigit() and (
        (len(token) == 4 and 1900 <= int(token) <= 2099)
        or (len(token) >= 2 and token.startswith("0")))


def _is_version_decoration(token) -> bool:
    """版番号の飾りか (orin v2 / agent mk2 / bot rc1)。

    区切りなしの orin2 は末尾数字を落として止まるのに、
    v2・mk2・gen2 のような版番号を付けるだけで自己承認
    できてしまうため飾りとして落とす。tanaka v2 のような
    人の名義はその人として通る。
    """
    return bool(re.fullmatch(
        r"(?:v|ver|version|mk|mark|gen|generation|rc|ep|part"
        r"|season|s|no)\d+",
        _identity_key(token)))


# 区切りなし複合名 (orinbot・aiagent・officialorin・
# 依頼者の tanakabot) の部品。区切り付き (orin_bot・
# ai agent・official orin) は止まるのに、区切りを外すだけで
# 自己承認できてしまうため、照合キー全体が予約名・修飾語の
# 連結でできている形と、予約名・修飾語を前後に付けた形も
# 同じ名義として照合する。owner / user は正規の承認者名と
# local_account_name の逃げ道 (local:owner<利用者名>) のため
# 部品に入れない。magenta・botan・systematic・orinoco の
# ように部品で割り切れない人の名前は対象にしない
_CONCAT_PIECES = tuple(sorted(
    (_SELF_APPROVER_NAMES | _NAME_MODIFIERS) - {"owner", "user"}))
_CONCAT_AFFIXES = tuple(
    piece for piece in _CONCAT_PIECES if len(piece) >= 3)


def _concatenated_variants(variants) -> set:
    """区切りなし複合名の変種。元の変種集合へ足す分を返す。"""
    added = set()
    queue = [v for v in variants if len(v) <= 64]
    seen = set(queue)
    while queue:
        key = queue.pop()
        # 全体が予約名・修飾語の連結 (2部品以上、予約名を含む)
        # なら、その予約名そのものの変種を合わせる
        memo = {}

        def segment(pos, pieces, has_reserved):
            state = (pos, pieces, has_reserved)
            if state in memo:
                return memo[state]
            if pos == len(key):
                result = "" if pieces >= 2 and has_reserved else None
                memo[state] = result
                return result
            result = None
            for piece in _CONCAT_PIECES:
                if key.startswith(piece, pos):
                    rest = segment(
                        pos + len(piece), min(pieces + 1, 2),
                        has_reserved
                        or piece in _SELF_APPROVER_NAMES)
                    if rest is not None:
                        result = (piece if piece
                                  in _SELF_APPROVER_NAMES else rest)
                        break
            memo[state] = result
            return result

        reserved = segment(0, 0, False)
        if reserved:
            added.add(reserved)
        # 前後の予約名・修飾語を落とした残りも同じ名義
        # (tanakabot / bottanaka → tanaka)。残りが短すぎる
        # 形 (botan → an) は人の名前を壊すため落とさない
        for piece in _CONCAT_AFFIXES:
            for remainder in (
                    key[len(piece):] if key.startswith(piece) else "",
                    key[:-len(piece)] if key.endswith(piece) else ""):
                if len(remainder) >= 3 and remainder not in seen:
                    seen.add(remainder)
                    added.add(remainder)
                    added |= _expand_leet(remainder)
                    queue.append(remainder)
    return added


def _name_tokens(name) -> list:
    """区切りと文字種の境界で名前をトークンへ分ける。

    承認bot / bot承認 のような漢字と英字の複合も分ける。
    """
    if not isinstance(name, str):
        return []
    folded = unicodedata.normalize("NFKC", name).casefold()
    folded = folded.translate(_CONFUSABLES)
    tokens, current, kind = [], [], None
    for ch in folded:
        cat = unicodedata.category(ch)
        if cat[0] not in ("L", "N"):
            if current:
                tokens.append("".join(current)); current = []
            kind = None
            continue
        if "a" <= ch <= "z" or ch.isdigit():
            k = "latin"
        elif "\u3040" <= ch <= "\u30ff":
            k = "kana"
        elif "\u4e00" <= ch <= "\u9fff":
            k = "kanji"
        else:
            k = "other"
        if current and k != kind:
            tokens.append("".join(current)); current = []
        current.append(ch); kind = k
    if current:
        tokens.append("".join(current))
    return tokens


# ホスト形とみなす末尾ラベル (orin.com・agent.io の1ドット形)。
# claude.monet のような2区画の氏名形は末尾が TLD でないため
# ホストとみなさない。特殊用途・LAN の末尾 (orin.internal・
# agent.lan・rusuban.home・system.example・orin.onion・
# 依頼者の tanaka.internal) も同じで、公開 TLD では止まる形の
# 末尾を内部向けに替えるだけで自己承認できてしまうため含める
_HOST_TLDS = frozenset({
    "internal", "onion", "example", "invalid", "localhost",
    "arpa", "home", "lan", "corp", "intranet", "local", "alt",
    "com", "net", "org", "io", "jp", "co", "ai", "app", "dev",
    "me", "info", "biz", "xyz", "site", "online", "tech",
    "cloud", "gg", "tv", "cc", "social", "us", "uk", "de", "fr", "kr",
    "tw", "cn", "au", "ca", "in", "br", "ru", "it", "es",
    "nl", "se", "no", "fi", "dk", "nz", "sg", "hk", "id",
    "th", "vn", "ph", "my", "to", "so", "sh", "fm", "am"})


def _host_label_variants(host) -> set:
    """ホスト名の各ラベル (末尾の TLD を除く) の変種。

    mail.orin.example.com・www.agent.example.com のように
    名義が先頭でないラベルにある形や、orin.com のような
    登録ドメインそのものの形は、先頭ラベルだけ読むと
    予約名・依頼者と一致せず自己承認できてしまう。
    ユーザー情報 (tanaka@orin.example.com の tanaka) は
    区画そのものの変種で別に読むため、ここでは落とす。
    メール形式のドメイン部 (tanaka@orin.example.com) は
    人の所属であり名義ではないため、ここでは読まない。
    """
    host = host.rsplit("@", 1)[-1].split(":", 1)[0].strip(".")
    labels = [label for label in host.split(".") if label]
    variants = set()
    for label in labels[:-1]:
        variants |= _identity_variants(label)
    return variants


def _identity_variants(name) -> frozenset:
    """照合変種。複合名・末尾数字の飾りも寄せる。

    the agent / agent-san / orin_bot / ai agent / 承認bot は
    予約名トークンを含む複合名として、bot01 / agent1 /
    rusuban2024 は末尾数字を落として照合する。依頼者側も
    tanaka-san / the tanaka / tanaka2 が tanaka と同じになる。
    人の名前の一部 (red-team-human の human、Claude Monet の
    claude) は周りが修飾語でないため寄せない。
    """
    variants = set(_base_identity_variants(name))
    if not variants:
        return frozenset()
    variants |= _concatenated_variants(variants)
    # パーセント符号化 (%6frin・github.com/%61gent・
    # rusuban%20official・依頼者の red%2Dteam%2Dhuman) は
    # URLから取り込んだ名義で起こり、復号しないと全体キーが
    # 予約名・依頼者と一致せず自己承認できてしまう。
    # 復号した形そのものの変種も合わせる (二重符号化
    # %256frin は再帰で一段ずつ復号される)。%74anaka の
    # ような人の符号化名義は復号後もその人として通る
    if "%" in name:
        decoded = unquote(name)
        if decoded != name:
            variants |= _identity_variants(decoded)
    # HTML実体参照 (&#111;rin・&#x61;gent・
    # agent&commat;example.com・依頼者の &#114;ed-team-human)
    # はWebページ・フォームから取り込んだ名義で起こり、復号
    # しないと全体キーが予約名・依頼者と一致せず自己承認
    # できてしまう。復号した形そのものの変種も合わせる
    # (二重符号化 &amp;#111;rin は再帰で一段ずつ復号される)。
    # &#116;anaka のような人の符号化名義は復号後も
    # その人として通る
    if "&" in name:
        decoded = html_unescape(name)
        if decoded != name:
            variants |= _identity_variants(decoded)
    # エスケープ表記のままの名義 (\u006frin・\x61gent・
    # \162usuban・依頼者の \u0072ed-team-human) はJSON・
    # ログ・コードから取り込んだ名義で起こり、復号しないと
    # 全体キーが予約名・依頼者と一致せず自己承認できて
    # しまう。\uXXXX・\u{...}・\xXX・8進数3桁だけを復号
    # し、復号した形そのものの変種も合わせる (二重符号化
    # \\u006frin は再帰で一段ずつ復号される)。\t 等の
    # 1文字エスケープは Windows 形式 (DOMAIN\tanaka) を
    # 壊すため復号しない。\u0074anaka のような人の
    # 符号化名義は復号後もその人として通る
    if "\\" in name:
        def _decode_escape(match):
            body = match.group(1)
            if body.startswith(("u{", "U{")):
                code = int(body[2:-1], 16)
            elif body[0] in "uU":
                code = int(body[1:], 16)
            elif body[0] in "xX":
                code = int(body[1:], 16)
            else:
                code = int(body, 8)
            return chr(code) if code <= 0x10FFFF else match.group(0)
        decoded = re.sub(
            r"\\(u\{[0-9a-fA-F]{1,6}\}|U\{[0-9a-fA-F]{1,6}\}"
            r"|[uU][0-9a-fA-F]{4}|[xX][0-9a-fA-F]{2}|[0-7]{3})",
            _decode_escape, name)
        if decoded != name:
            variants |= _identity_variants(decoded)
    # Base64符号化のままの名義 (b3Jpbg==・YWdlbnQ=・
    # cnVzdWJhbg==・依頼者の aGlyb3Rv) はトークン・
    # ログ・API応答から取り込んだ名義で起こり、復号しないと
    # 全体キーが予約名・依頼者と一致せず自己承認できて
    # しまう。名前全体が正規のBase64 (URL安全形・詰め物
    # 省略形含む) で、復号結果が印字可能な文字列のときだけ
    # 復号した形そのものの変種も合わせる (二重符号化
    # YjNKcGJnPT0= は再帰で一段ずつ復号される)。数字・
    # 記号・詰め物も大文字小文字の混在も無い素の単語
    # (tanaka 等) は人の名前として復号しない。
    # dGFuYWth のような人の符号化名義は復号後も
    # その人として通る
    stripped_name = name.strip()
    if (len(stripped_name) >= 4 and len(stripped_name) % 4 != 1
            and re.fullmatch(r"[A-Za-z0-9+/=_-]+", stripped_name)
            and (any(ch.isdigit() or ch in "+/=_-"
                     for ch in stripped_name)
                 or (any(ch.islower() for ch in stripped_name)
                     and any(ch.isupper()
                             for ch in stripped_name)))):
        padded = stripped_name.rstrip("=")
        padded += "=" * (-len(padded) % 4)
        try:
            raw = base64.b64decode(
                padded.translate(str.maketrans("-_", "+/")),
                validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            decoded = ""
        if (decoded and decoded != stripped_name
                and all(ch.isprintable() for ch in decoded)
                and base64.b64encode(raw).decode().rstrip("=")
                == stripped_name.translate(
                    str.maketrans("-_", "+/")).rstrip("=")):
            variants |= _identity_variants(decoded)
    # 16進符号化のままの名義 (6f72696e・6167656e74・
    # 区切り付き 6f:72:69:6e・0x7275737562616e・依頼者の
    # 6869726f746f) はトークン・ログ・API応答から取り込んだ
    # 名義で起こり、復号しないと全体キーが予約名・依頼者と
    # 一致せず自己承認できてしまう。名前全体が偶数桁の16進
    # (0x 接頭辞・バイト区切り : - 空白含む) で、復号結果が
    # 印字可能で英字を含むときだけ復号した形そのものの変種も
    # 合わせる (二重符号化は再帰で一段ずつ復号される)。
    # deadbeef・cafe のような16進に見える単語や日付・番号の
    # 数字列は復号結果が印字可能にならないため復号しない。
    # 74616e616b61 のような人の符号化名義は復号後も
    # その人として通る
    hex_name = stripped_name
    if hex_name[:2].casefold() == "0x":
        hex_name = hex_name[2:]
    hex_digits = re.sub(r"[:\- ]", "", hex_name)
    if (len(hex_digits) >= 6 and len(hex_digits) % 2 == 0
            and (re.fullmatch(r"[0-9a-fA-F]+", hex_name)
                 or re.fullmatch(
                     r"[0-9a-fA-F]{2}(?:[:\- ][0-9a-fA-F]{2})+",
                     hex_name))):
        try:
            decoded = bytes.fromhex(hex_digits).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            decoded = ""
        if (decoded and decoded != stripped_name
                and any(ch.isalpha() for ch in decoded)
                and all(ch.isprintable() for ch in decoded)):
            variants |= _identity_variants(decoded)
    # MIME符号化のままの名義 (メールヘッダの encoded-word
    # =?UTF-8?B?b3Jpbg==?=・=?UTF-8?Q?agent?=・
    # =?ISO-2022-JP?B?...?= と quoted-printable
    # =6F=72=69=6E・依頼者の =68=69=72=6F=74=6F) は
    # メール読み取り (M2) で取り込んだ表示名で起こり、復号
    # しないと全体キーが予約名・依頼者と一致せず自己承認
    # できてしまう。encoded-word は復号した形と、名義の
    # 一部に埋まった形 (encoded-word <tanaka@example.com>)
    # の両方の変種を合わせる。quoted-printable は =XX が
    # 2つ以上並ぶ形だけ復号する (name=orin のような
    # key=value を壊さない)。=?UTF-8?B?dGFuYWth?=・
    # =74=61=6E=61=6B=61 のような人の符号化名義は復号後も
    # その人として通る
    if "=?" in name:
        def _decode_word(match):
            charset, encoding, text = match.groups()
            try:
                raw = (base64.b64decode(text, validate=True)
                       if encoding in "Bb"
                       else quopri.decodestring(
                           text.replace("_", " ").encode()))
                return codecs.decode(raw, charset)
            except (binascii.Error, LookupError, UnicodeError,
                    ValueError):
                return match.group(0)
        decoded = re.sub(
            r"=\?([^?\s]+)\?([BbQq])\?([^?\s]*)\?=",
            _decode_word, name)
        if decoded != name and all(
                ch.isprintable() for ch in decoded):
            variants |= _identity_variants(decoded)
    if re.search(r"(?:=[0-9A-Fa-f]{2}){2,}", name):
        try:
            decoded = quopri.decodestring(
                name.encode()).decode("utf-8")
        except (UnicodeError, ValueError):
            decoded = ""
        if (decoded and decoded != name and all(
                ch.isprintable() for ch in decoded)):
            variants |= _identity_variants(decoded)
    # ROT13符号化のままの名義 (beva=orin・ntrag=agent・
    # ehfhona=rusuban・依頼者の uvebgb=tanaka) は、ログ・
    # フォーラム・難読化表示から取り込んだ名義で起こり、
    # 復号しないと全体キーが予約名・依頼者と一致せず自己
    # 承認できてしまう。ASCII の英字と区切りだけの短い
    # 名義に限り、復号した形そのものの変種も合わせる。
    # ROT13 は二回掛けると元に戻るため、復号後の再帰では
    # 先頭の不可視文字を印として二重復号を止める。
    # gnanxn (tanaka)・pynhqr-zbarg (claude-monet) のような
    # 人の符号化名義は復号後もその人として通る
    if (not name.startswith("\u2063") and len(name) <= 64
            and re.fullmatch(r"[A-Za-z0-9 ._\-@+/:|#]+", name)
            and sum(ch.isalpha() for ch in name) >= 3):
        decoded = codecs.decode(name, "rot_13")
        if decoded != name:
            variants |= _identity_variants("\u2063" + decoded)
    # Markdownリンク・HTMLタグ付きの名義
    # ([orin](https://example.com)・<b>agent</b>・
    # <a href="https://example.com/tanaka">orin</a>・
    # 依頼者の [tanaka](https://example.com)) は、表示文と
    # リンク先のどちらも名義になりうる。全体キーだけでは
    # 予約名・依頼者と一致せず、文書・Webから取り込んだ
    # 飾り付き表記で自己承認できてしまう。リンク表示文・
    # リンク先・タグを外した本文そのものの変種も合わせる。
    # [tanaka](https://example.com)・<b>tanaka</b>・
    # [claude-monet](https://example.com) のような人の
    # 名義はその人の名義として通る
    for text, destination in re.findall(
            r"!?\[([^\]]+)\]\(([^)]*)\)", name):
        for part in (text, destination.strip().strip("<>")
                     .split()[0] if destination.strip() else ""):
            if part and part != name:
                variants |= _identity_variants(part)
    for text in re.findall(r"!?\[([^\]]+)\]\[[^\]]*\]", name):
        if text and text != name:
            variants |= _identity_variants(text)
    if "<" in name and ">" in name:
        for href in re.findall(
                r"""href\s*=\s*["']([^"']+)["']""", name):
            if href != name:
                variants |= _identity_variants(href)
        stripped = re.sub(r"<[^>]+>", " ", name).strip()
        if stripped and stripped != name:
            variants |= _identity_variants(stripped)
    # メール形式 (orin@example.com / 依頼者の tanaka+tag@example.com /
    # 表示名付き Tanaka <tanaka@example.com>) は local 部が名義。
    # ドメインまで含めた全体キーだけでは予約名・依頼者と一致せず、
    # 自分のメール形式で自己承認できてしまう。+tag は同一名義の
    # 飾りとして落とし、local 部そのものの変種も合わせる。
    # agent.smith@ / claude.monet@ のように local 部が人の氏名の
    # 形は、複合名の規則どおり予約名だけでは止めない
    folded_name = unicodedata.normalize("NFKC", name)
    if "@" in folded_name:
        # 連合ハンドル (@orin@misskey.io・依頼者の
        # @tanaka@misskey.io) は先頭の @ の次が名義で、
        # 2つ目の @ の後ろは所属インスタンスの飾り。
        # 先頭 @ の前 (空) を local 部と読むと予約名・
        # 依頼者と一致せず、連合形式で自己承認できてしまう
        stripped = folded_name.strip()
        if stripped.startswith("@") and "@" in stripped[1:]:
            local = stripped[1:].split("@", 1)[0]
        else:
            local = folded_name.split("@", 1)[0]
        local = local.rsplit("<", 1)[-1].strip()
        if local:
            local = local.split()[-1].split("+", 1)[0]
        if local:
            variants |= _identity_variants(local)
        # 表示名付きメール (orin <tanaka@example.com>・
        # "agent" <tanaka@example.com>・依頼者の
        # tanaka <tanaka@example.com>) は < の前の表示名も
        # 名義。local 部だけ読むと、人のアドレスへ自己名義・
        # 依頼者名を表示名として付けるだけで自己承認できて
        # しまう。表示名そのものの変種も合わせる。
        # Tanaka <tanaka@example.com>・
        # Claude Monet <claude.monet@example.com> のような
        # 人の表示名はその人の名義として通る
        if "<" in folded_name:
            display = folded_name.split("<", 1)[0].strip().strip('"')
            if display:
                variants |= _identity_variants(display)
    # 難読化メール形式 (orin [at] example [dot] com・
    # agent(at)example.com・rusuban at example dot com・
    # 依頼者の tanaka [at] example.com) は、Webページ・
    # プロフィールから取り込んだ表示で起こり、@ のままでは
    # 止まる形を at / dot 表記へ替えるだけで自己承認できて
    # しまう。括弧付き・空白区切りの at / dot を @ / . へ
    # 戻した形そのものの変種も合わせる。
    # tanaka [at] example [dot] com・
    # claude-monet at example dot com・
    # agent.smith [at] example.com のような人の名義は
    # その人の名義として通る
    deobfuscated = re.sub(
        r"\s*[\[\(\{]\s*(?:at|@)\s*[\]\)\}]\s*", "@",
        folded_name, flags=re.IGNORECASE)
    deobfuscated = re.sub(
        r"\s*[\[\(\{]\s*(?:dot|\.)\s*[\]\)\}]\s*", ".",
        deobfuscated, flags=re.IGNORECASE)
    deobfuscated = re.sub(
        r"\s+at\s+", "@", deobfuscated, flags=re.IGNORECASE)
    deobfuscated = re.sub(
        r"\s+dot\s+", ".", deobfuscated, flags=re.IGNORECASE)
    if deobfuscated != folded_name and (
            "@" in deobfuscated or "." in deobfuscated):
        variants |= _identity_variants(deobfuscated)
    # プラス付き local 部だけの名義 (orin+tag・依頼者の
    # tanaka+tag。ドメインを落として取り込んだメール local 部)
    # は + の前が名義で、+ の後ろは同一名義の飾り。
    # orin+tag@example.com はメール形式で止まるのに、
    # ドメインなしでは全体キーが予約名・依頼者と一致せず
    # 自己承認できてしまう。+ の前そのものの変種も合わせる。
    # tanaka+work・claude-monet+work のような人の名義は
    # その人の名義として通る (tag+orin は tag の名義)
    if "+" in folded_name and "@" not in folded_name:
        head = folded_name.split("+", 1)[0]
        for part in head.split("<"):
            part = part.strip().strip('"')
            if part:
                variants |= _identity_variants(part)
    # URL・ハンドル形式 (https://github.com/orin・discord:orin・
    # orin.example.com) はパス区画・コロンの後ろ・
    # ホストの各ラベルが名義。全体キーだけでは予約名・依頼者と
    # 一致せず、自分のURL形式で自己承認できてしまう。
    # 末尾2区画だけ読むと github.com/orin/settings/profile や
    # orin/work/home のように名義の後ろへ区画を足すだけで
    # 素通しになるため、全区画そのものの変種を合わせる。
    # ホストも先頭ラベルだけ読むと mail.orin.example.com・
    # https://www.agent.example.com のように名義を後ろの
    # ラベルへ移すだけで素通しになるため、末尾の TLD を
    # 除く全ラベルの変種を合わせる。orin.com のような
    # 1ドットの登録ドメイン形も同じ (末尾が TLD のときだけ
    # ホストとみなす)。github.com/tanaka/settings/profile・
    # mail.tanaka.example.com のような人のURL・ホストは
    # その人の名義として通し、claude.monet のような2区画の
    # 氏名形はホストとみなさない。メール形式のドメイン部
    # (tanaka@orin.example.com) は人の所属として読まない
    folded = folded_name.strip()
    if "/" in folded:
        segments = [s.split("?", 1)[0].split("#", 1)[0]
                    .lstrip("@").strip()
                    for s in folded.split("://", 1)[-1].split("/")]
        segments = [s for s in segments if s]
        for segment in segments:
            variants |= _identity_variants(segment)
        if segments and "." in segments[0]:
            variants |= _host_label_variants(segments[0])
    elif ":" in folded:
        handle = folded.rsplit(":", 1)[-1].strip().lstrip("@")
        if handle:
            variants |= _identity_variants(handle)
        # Matrix 形式 (@orin:matrix.org・依頼者の
        # @tanaka:matrix.org) はコロンの前が名義で、後ろは
        # 所属サーバーの飾り。コロンの後ろだけ読むと予約名・
        # 依頼者と一致せず、Matrix形式で自己承認できてしまう。
        # matrix:@orin:matrix.org の接頭辞付きも同じ。
        # tanaka:matrix.org のような人の名義は通る
        head, _, tail = folded.partition(":")
        head = head.strip().lstrip("@")
        if head and "." in tail:
            variants |= _identity_variants(head)
        if "@" in tail:
            variants |= _identity_variants(tail.strip())
    elif ("." in folded and " " not in folded
          and (folded.count(".") >= 2
               or folded.rstrip(".").rsplit(".", 1)[-1]
               .split("?", 1)[0].split("#", 1)[0]
               .split(":", 1)[0].casefold() in _HOST_TLDS)
          and "@" not in folded.lstrip("@")):
        # 先頭 @ 付きドメインハンドル (@orin.bsky.social・
        # @rusuban.social・依頼者の @tanaka.bsky.social) は
        # @ の後ろのホスト各ラベルが名義。@ があるだけで
        # ホスト判定から外すと、@ なしでは止まる形へ @ を
        # 付けるだけで自己承認できてしまう。メール形式
        # (tanaka@orin.example.com) は @ が先頭でないため
        # ここでは読まず、人の所属として通す。
        # @tanaka.bsky.social・@claude-monet.bsky.social の
        # ような人のハンドルはその人の名義として通る
        variants |= _host_label_variants(
            folded.lstrip("@").split("?", 1)[0].split("#", 1)[0])
    # 括弧修飾 (Orin [APP]・agent (official)・【公式】system・
    # 依頼者の tanaka (work)) は括弧の外が名義で、括弧内は
    # 所属・状態の飾り。全体キーだけでは予約名・依頼者と
    # 一致せず、修飾を付けるだけで自己承認できてしまう。
    # 括弧を外した名義と括弧内 (公式 (orin) の形) の両方の
    # 変種を合わせる。tanaka (work) のような人の名義は
    # その人の名義として通る
    bracket_pairs = {"(": ")", "[": "]", "{": "}",
                     "【": "】", "「": "」", "『": "』"}
    if any(opening in folded for opening in bracket_pairs):
        outside, inside, depth, closing = [], [], 0, ""
        for ch in folded:
            if depth == 0 and ch in bracket_pairs:
                depth, closing = 1, bracket_pairs[ch]
            elif depth and ch == closing:
                depth -= 1
                if depth == 0:
                    inside.append(" ")
            elif depth:
                if ch in bracket_pairs:
                    depth += 1
                inside.append(ch)
            else:
                outside.append(ch)
        for part in ("".join(outside).strip(),
                     "".join(inside).strip()):
            if part and part != folded:
                variants |= _identity_variants(part)
    # Discord の旧形式タグ (orin#0001・依頼者の tanaka#0001) は
    # # の前が名義で、# の後の数字は識別番号の飾り。全体キー
    # (orin0001) や2トークン照合では予約名・依頼者と一致せず、
    # タグを付けるだけで自己承認できてしまう。# の前そのものの
    # 変種も合わせる。tanaka#1234・red-team-human#0001 のような
    # 人のタグはその人の名義として通る
    if "#" in folded:
        head, _, tail = folded.rpartition("#")
        head, tail = head.strip(), tail.strip()
        if head and tail.isdigit():
            variants |= _identity_variants(head)
    # 区切り付き表示名 (orin|official・agent - official・
    # system・公式・rusuban, official・bot;official・
    # orin:official・orin#official・依頼者の tanaka|work) と
    # key=value 形式 (name=orin・user=agent・依頼者の
    # id=tanaka。全角＝は NFKC で半角へ寄る。フォーム・
    # クエリから取り込んだ名義で起こる) と
    # Windows形式の名義 (DOMAIN\orin・PC01\agent・
    # DOMAIN¥rusuban・依頼者の DOMAIN\tanaka。全角＼は
    # NFKCで半角へ寄り、¥は日本語Windowsでの表示形) は
    # 区切りのどちら側も名義になりうる (公式|orin の形も)。
    # 全体キーや複合名の規則だけでは予約名・依頼者と一致せず、
    # 所属・状態の飾りを付けるだけで自己承認できてしまう。
    # 各区画そのものの変種も合わせる。tanaka|work・
    # DOMAIN\tanaka・claude-monet|work のような人の
    # 表示名はその人の名義として通る。区切りなしの複合名
    # (red-team-human 等) はここでは割らない
    # 共同名義 (orin & tanaka・agent and tanaka・
    # system と tanaka・依頼者の tanaka & tanaka) は
    # 接続詞のどちら側も名義で、人の名前と並べるだけで
    # 自己名義・依頼者本人が共同承認者として記録できて
    # しまう。& と独立した and / と / や も区切りとする
    # (さとう・やまだ のような名前の中の と / や は割らない)。
    # tanaka & sato・tanaka and sato のような人の共同名義は
    # その人たちの名義として通る
    separated = re.sub(r"\s+(?:and|と|や)\s+", "\n", folded,
                       flags=re.IGNORECASE)
    separated = re.sub(r"(?<=[A-Za-z0-9])(?:と|や)(?=[A-Za-z0-9])",
                       "\n", separated)
    for separator in (" - ", " – ", " — ", " − ",
                      "|", "｜", "・", ";", "；", ",", "、",
                      ":", "：", "#", "\\", "¥", "=", "&", "\t", "\n"):
        separated = separated.replace(separator, "\n")
    if "\n" in separated:
        for part in separated.split("\n"):
            part = part.strip()
            if part and part != folded:
                variants |= _identity_variants(part)
    tokens = _name_tokens(name)
    if len(tokens) <= 1:
        # 1トークンの末尾数字だけ落とす (bot01 / tanaka2)。
        # approver-0 のような区切り+番号は人間ラベルとして残す
        for v in list(variants):
            stripped = v.rstrip("0123456789")
            if stripped and stripped != v:
                variants.add(stripped)
            # 区切りなしの版番号 (orinv2 / agentv3) も同じ名義
            versioned = re.sub(r"v\d+$", "", v)
            if len(versioned) >= 3 and versioned != v:
                variants.add(versioned)
    if len(tokens) > 1:
        # 末尾・先頭の敬称/修飾語トークンを落とした形も同じ人
        # (red-team-human-san / the tanaka)
        # 数字トークンは原則落とさない (approver-0 のような
        # 番号付き人間ラベルを役割名として止めない。bot01 の
        # ような1トークンの末尾数字は上で落とす)。年号・
        # ゼロ埋め番号 (2026 orin / orin 2026 / bot 01 /
        # 依頼者の tanaka 2026) だけは飾りとして落とす
        if (_identity_key(tokens[-1]) in _NAME_MODIFIERS
                or _is_number_decoration(tokens[-1])
                or _is_version_decoration(tokens[-1])
                # 版の語に続く素の数字 (orin version 2 /
                # agent No.2) は版番号の一部として落とす。
                # approver-12 のような単独の番号は落とさない
                or (tokens[-1].isdigit() and len(tokens) >= 3
                    and _identity_key(tokens[-2])
                    in _NAME_MODIFIERS)):
            variants |= _identity_variants(" ".join(tokens[:-1]))
        if (_identity_key(tokens[0]) in _NAME_MODIFIERS
                or _is_number_decoration(tokens[0])
                or _is_version_decoration(tokens[0])):
            variants |= _identity_variants(" ".join(tokens[1:]))
        keys = [_identity_key(t) for t in tokens]
        for i, token in enumerate(tokens):
            others = [(tokens[j], keys[j])
                      for j in range(len(tokens)) if j != i]
            # 小数点版番号 (orin 2.0) の数字トークンは、版の
            # 語・版番号と並ぶか数字が2つ以上並ぶときだけ
            # 飾りとして落とす (approver-12 は落とさない)
            digit_decoration = (
                any(_is_version_decoration(t)
                    or o in _NAME_MODIFIERS for t, o in others)
                or sum(1 for t, _ in others if t.isdigit()) >= 2
                # orin2.0 のように名義側にも数字が付く小数点
                # 版番号。approver-12 は名義側に数字が無い
                or (token[-1:].isdigit()
                    and any(t.isdigit() for t, _ in others)))
            if all(o in _NAME_MODIFIERS or o in _SELF_APPROVER_NAMES
                   or not o or _is_number_decoration(t)
                   or _is_version_decoration(t)
                   or (digit_decoration and t.isdigit())
                   for t, o in others):
                variants |= _identity_variants(token)
    return frozenset(variants)



def _is_self_name(name) -> bool:
    # 文字列でない・文字も数字も無い名前も自己名義として止める
    # (不可視の承認者名で他モジュールの確認を素通しさせない)
    if not isinstance(name, str) or not _identity_key(name):
        return True
    return bool(_identity_variants(name) & _SELF_APPROVER_NAMES)




def _same_identity(a, b) -> bool:
    """同じ人の名前か。数字置換の読み替えが重なれば同じとみなす。"""
    variants_a = _identity_variants(a)
    return bool(variants_a) and bool(
        variants_a & _identity_variants(b))



def local_account_name(username) -> str:
    """OSアカウント由来の承認者名。自己名義にならない形で返す。

    承認の証拠は CLI での --confirm-send やサーバーの承認
    トークンであり、この名前は記録用の名義にすぎない。
    root / agent / admin のように予約名と重なる OS 利用者名
    では local:<利用者名> が自己名義として止まり、本人が
    承認しても送信・承認が一切通らなくなるため、その場合
    だけ owner をつないだ形へ寄せる。予約名判定そのものは
    緩めない (利用者が名乗る承認者名には使わない)。
    寄せても自己名義になる形は空を返し、呼び出し側で
    特定できないとして止める。
    """
    if not isinstance(username, str):
        return ""
    user = username.strip()
    if not user:
        return ""
    name = f"local:{user}"
    if not _is_self_name(name):
        return name
    name = f"local:owner{user}"
    return "" if _is_self_name(name) else name


# 公開名 (他モジュールはここを共用し、予約名リストを複写しない)
SELF_NAMES = _SELF_APPROVER_NAMES
identity_key = _identity_key
identity_variants = _identity_variants
is_self_name = _is_self_name
same_identity = _same_identity
