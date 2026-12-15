import copy
import datetime
import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

from rusuban import (feedback, guardian, ledger, orina_cli,
                     orina_notify, orina_partner_kit as kit,
                     orina_patrol, orina_weekly, policy)

AS_OF = datetime.date(2026, 12, 11)


def started(slot="p1", setup=25, reactions=(0, 0, 0),
            day7="not_reached", day14="not_reached", stuck=(),
            fix_kinds=None, started_on="2026-12-01"):
    partner = copy.deepcopy(kit.template()["partners"][0])
    partner.update(slot=slot, started_on=started_on,
                   setup_minutes=setup, day7=day7, day14=day14,
                   reactions=dict(zip(("ok", "fix", "stop"),
                                      reactions)),
                   fix_kinds=(fix_kinds if fix_kinds is not None
                              else {"judgment": 0, "wording": 0,
                                    "unspecified": reactions[1]}),
                   stuck=list(stuck))
    for entry in partner["checklist"]:
        if entry["step"] in kit.REQUIRED_STEPS:
            entry.update(status="done", minutes=5)
    return partner


def doc(*partners):
    return {"schema_version": 1, "partners": list(partners)}


class PartnerKitTest(unittest.TestCase):
    def test_template_is_placeholder_only(self):
        s = kit.summarize(kit.template(), as_of=AS_OF)
        self.assertEqual((s["started"], s["placeholders"]), (0, 1))
        self.assertEqual(s["reactions_total"], 0)
        self.assertIsNone(s["false_positive_rate"])
        self.assertEqual(set(s["gates"].values()), {"unmeasured"})
        self.assertFalse(s["executed"])

    def test_summary_counts_setup_stuck_and_gates(self):
        stuck = [{"step": "init", "category": "baseline_empty",
                  "minutes_lost": 10, "resolved": True,
                  "help_needed": True}]
        partners = [started(f"p{i}", setup=m, reactions=(2, 1, 0),
                            day7="continuing",
                            day14="continuing" if i <= 3 else "stopped",
                            stuck=stuck if i == 1 else ())
                    for i, m in enumerate((20, 25, 30, 45, 15), 1)]
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual((s["setup_completed"], s["setup_within_30"],
                          s["setup_over_30"]), (5, 4, 1))
        self.assertEqual(s["setup_minutes_median"], 25)
        self.assertEqual(s["stuck_by_category"],
                         {"baseline_empty": 1})
        self.assertEqual(s["reactions_total"], 15)
        self.assertAlmostEqual(s["false_positive_rate"], 10 / 15)
        self.assertEqual(s["gates"], {
            "setup_all_within_30": "unmet",
            "reactions_30": "unmet",
            "continuing_3_of_5": "met"})

    def test_gate_details_split_denominator_and_performance(self):
        def details(*partners):
            return kit.summarize(doc(*partners),
                                 as_of=AS_OF)["gate_details"]

        # 未開始だけ: 全て分母不足。次に集める量が出る
        d = kit.summarize(kit.template(),
                          as_of=AS_OF)["gate_details"]
        self.assertEqual(d["setup_all_within_30"], {
            "status": "unmeasured",
            "shortfall": "denominator_short",
            "next_to_collect": {"setup_completions": 1},
            "collect_from": [{
                "slot": "p1", "reason": "not_started",
                "days_since_start": None, "blocked_steps": [],
                "unresolved_stuck": 0}],
            "new_partners_needed": 0,
            "setup_over_30": 0})
        self.assertEqual(d["reactions_30"]["shortfall"],
                         "denominator_short")
        self.assertEqual(d["reactions_30"]["next_to_collect"],
                         {"reactions": 30})
        self.assertEqual(d["continuing_3_of_5"]["shortfall"],
                         "denominator_short")
        self.assertEqual(
            d["continuing_3_of_5"]["next_to_collect"],
            {"day14_reached": 5, "day14_continuing": 3})

        # 導入未完了・超過なしは分母不足だけ。超過が既にあれば
        # 分母がそろう前でも実績不足を隠さず両方になる
        incomplete = started("p2", setup=None)
        for entry in incomplete["checklist"]:
            if entry["step"] == "first_check":
                entry.update(status="not_started", minutes=None)
        d = details(started("p1", setup=20), incomplete)
        self.assertEqual(d["setup_all_within_30"]["shortfall"],
                         "denominator_short")
        self.assertEqual(
            d["setup_all_within_30"]["next_to_collect"],
            {"setup_completions": 1})
        d = details(started("p1", setup=45), incomplete)
        self.assertEqual(d["setup_all_within_30"]["status"],
                         "unmeasured")
        self.assertEqual(d["setup_all_within_30"]["shortfall"],
                         "both")
        self.assertEqual(d["setup_all_within_30"]["setup_over_30"],
                         1)

        # 全員完了で超過ありは実績不足だけ。反応不足は件数の
        # 分母不足で、質の不足とは分ける
        partners = [started(f"p{i}", setup=m, reactions=(2, 1, 0),
                            day7="continuing", day14="continuing" if i <= 3
                            else "stopped")
                    for i, m in enumerate((20, 25, 30, 45, 15), 1)]
        d = details(*partners)
        self.assertEqual(d["setup_all_within_30"]["shortfall"],
                         "performance_short")
        self.assertEqual(d["reactions_30"]["status"], "unmet")
        self.assertEqual(d["reactions_30"]["shortfall"],
                         "denominator_short")
        self.assertEqual(d["reactions_30"]["next_to_collect"],
                         {"reactions": 15})
        # stopped 済み (p4/p5) へは寄せず、反応同数の継続中だけ
        self.assertEqual(
            [c["slot"] for c in d["reactions_30"]["collect_from"]],
            ["p1", "p2", "p3"])
        self.assertEqual(d["continuing_3_of_5"], {
            "status": "met", "shortfall": None,
            "next_to_collect": {"day14_reached": 0,
                                "day14_continuing": 0},
            "collect_from": [], "new_partners_needed": 0,
            "day14_stopped": 2})

        # 継続3人はそろっていて到達だけ足りなければ分母不足
        # だけ。到達5人で継続2人なら実績不足だけ
        d = details(*[started(f"p{i}", day7="continuing", day14="continuing")
                      for i in range(1, 4)])
        self.assertEqual(d["continuing_3_of_5"]["shortfall"],
                         "denominator_short")
        self.assertEqual(
            d["continuing_3_of_5"]["next_to_collect"],
            {"day14_reached": 2, "day14_continuing": 0})
        d = details(*[started(
            f"p{i}", day7="continuing",
            day14="continuing" if i <= 2 else "stopped")
            for i in range(1, 6)])
        self.assertEqual(d["continuing_3_of_5"]["shortfall"],
                         "performance_short")
        self.assertEqual(
            d["continuing_3_of_5"]["next_to_collect"],
            {"day14_reached": 0, "day14_continuing": 1})

        # 到達4人で stopped 3人は、分母がそろう前でも
        # 3/5 に届かない実績不足が確定し両方になる
        d = details(*[started(
            f"p{i}", day7="continuing",
            day14="continuing" if i == 1 else "stopped")
            for i in range(1, 5)])
        self.assertEqual(d["continuing_3_of_5"]["status"],
                         "unmeasured")
        self.assertEqual(d["continuing_3_of_5"]["shortfall"],
                         "both")
        self.assertEqual(d["continuing_3_of_5"]["day14_stopped"],
                         3)

        # 本文にも分類と次に集める量が出る
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn("導入全員30分以内: unmet (実績不足)", text)
        self.assertIn("この集団では達成できず", text)
        self.assertIn("反応30件: unmet (分母不足) "
                      "次に集める: 反応あと15件", text)
        self.assertIn("day14継続3/5: met (達成)", text)

    def test_gate_collect_from_assigns_partners(self):
        # AS_OF 12/11。p1 完了・反応ゼロ10日、p2 導入未完了
        # (blocked)、p3 反応2件・day14未確定、p4 stopped、
        # p5 未開始 placeholder
        p1 = started("p1", setup=20)
        p2 = started("p2", setup=None, stuck=[{
            "step": "init", "category": "config",
            "minutes_lost": 5, "resolved": False,
            "help_needed": True}])
        p2["started_on"] = "2026-12-08"
        for entry in p2["checklist"]:
            if entry["step"] == "init":
                entry.update(status="blocked", minutes=None)
            elif entry["step"] == "first_check":
                entry.update(status="not_started", minutes=None)
        p3 = started("p3", setup=25, reactions=(2, 0, 0),
                     day7="continuing", day14="undecided")
        p3["started_on"] = "2026-11-27"
        p4 = started("p4", setup=20, day7="stopped",
                     day14="stopped")
        p5 = kit.template()["partners"][0]
        p5["slot"] = "p5"
        partners = [p1, p2, p3, p4, p5]
        d = kit.summarize(doc(*partners), as_of=AS_OF)["gate_details"]
        # 導入は未完了の p2 本人からだけ。blocked と詰まり付き
        self.assertEqual(d["setup_all_within_30"]["collect_from"], [{
            "slot": "p2", "reason": "setup_incomplete",
            "days_since_start": 3, "blocked_steps": ["init"],
            "unresolved_stuck": 1}])
        self.assertEqual(
            d["setup_all_within_30"]["new_partners_needed"], 0)
        # 反応は優先順: 反応ゼロ p1 → 反応少なめ p3 →
        # 導入未完了 p2。stopped p4 と未開始 p5 は入らない
        self.assertEqual(
            [(c["slot"], c["reason"])
             for c in d["reactions_30"]["collect_from"]],
            [("p1", "zero_reaction"), ("p3", "few_reactions"),
             ("p2", "setup_incomplete")])
        self.assertEqual(d["reactions_30"]["next_to_collect"],
                         {"reactions": 28})
        # 継続は day14未確定 p3 が先、次に day14未到達の
        # p1・p2。到達済みは p3・p4 の2人で到達はあと3人、
        # 継続はあと3人。未到達2人+未開始 p5 で到達候補3人、
        # 未確定 p3 を加えた継続候補4人となり新規は要らない
        cont = d["continuing_3_of_5"]
        self.assertEqual(
            [(c["slot"], c["reason"]) for c in cont["collect_from"]],
            [("p3", "day14_undecided"),
             ("p1", "day14_not_yet_due"),
             ("p2", "day14_not_yet_due"),
             ("p5", "not_started")])
        self.assertEqual(cont["next_to_collect"],
                         {"day14_reached": 3,
                          "day14_continuing": 3})
        self.assertEqual(cont["new_partners_needed"], 0)
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn("集める相手: p2 (導入未完了・開始3日"
                      "・blocked init・未解決の詰まり1件)", text)
        self.assertIn("p1 (反応ゼロ・反応0件・開始10日)", text)
        self.assertIn("優先順で1人あたりの割当ではない", text)
        self.assertIn("p3 (day14継続が未確定・開始14日)", text)
        # 候補が誰もいなければ新規 partner の必要人数が出る
        d = kit.summarize(doc(p4), as_of=AS_OF)["gate_details"]
        self.assertEqual(d["reactions_30"]["collect_from"], [])
        self.assertEqual(d["reactions_30"]["new_partners_needed"], 1)
        self.assertEqual(
            d["continuing_3_of_5"]["new_partners_needed"], 4)
        text = kit.render_text(doc(p4), as_of=AS_OF)
        self.assertIn("新規 partner あと1人", text)
        self.assertIn("新規 partner あと4人", text)

    def test_gates_all_met_shows_next_steps_only_then(self):
        # 全達成: 導入全員30分以内・反応30件・day14継続3/5
        partners = [started(
            f"p{i}", setup=20, reactions=(6, 0, 0),
            day7="continuing",
            day14="continuing" if i <= 3 else "stopped")
            for i in range(1, 6)]
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(set(s["gates"].values()), {"met"})
        self.assertTrue(s["gates_all_met"])
        self.assertEqual(s["gates_next_steps"], [
            "stop_new_partner_outreach",
            "price_validation_with_existing_partners"])
        self.assertFalse(s["gates_next_steps_sent"])
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn("通過条件は全て達成。次の一手: 新規 partner "
                      "への声かけは止め、既存 partner で価格検証",
                      text)
        self.assertIn("既存 partner の詰まり対応・継続確認は"
                      "止めない", text)
        self.assertIn("送信は本人の承認後で、この表示では送信"
                      "していない", text)
        # CLI JSON にも同じ形で出る
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc(*partners), f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path, "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["gates_all_met"])
            self.assertEqual(payload["gates_next_steps"],
                             s["gates_next_steps"])
        # 1つでも未達・未測定なら次の一手は出さない
        # (反応29件で未達、day14到達不足で未測定の2形)
        for short in (
                [started(f"p{i}", setup=20,
                         reactions=(6, 0, 0) if i < 5 else (5, 0, 0),
                         day7="continuing",
                         day14="continuing" if i <= 3 else "stopped")
                 for i in range(1, 6)],
                [started(f"p{i}", setup=20, reactions=(10, 0, 0),
                         day7="continuing", day14="continuing")
                 for i in range(1, 4)]):
            s = kit.summarize(doc(*short), as_of=AS_OF)
            self.assertFalse(s["gates_all_met"])
            self.assertEqual(s["gates_next_steps"], [])
            text = kit.render_text(doc(*short), as_of=AS_OF)
            self.assertNotIn("通過条件は全て達成", text)
            self.assertNotIn("新規 partner への声かけは止め", text)
            self.assertNotIn("価格検証の声かけ下書き", text)
            self.assertIn("価格検証: 未測定", text)

    def test_price_validation_draft_only_when_gates_met(self):
        # 全達成。p1-p3 継続中・未質問、p4 聞き済み、p5 stopped、
        # p6 未開始 placeholder。下書きは p1-p3 だけ
        partners = [started(
            f"p{i}", setup=20, reactions=(6, 0, 0),
            day7="continuing",
            day14="continuing" if i <= 3 else "stopped")
            for i in range(1, 6)]
        partners[3]["day14"] = "continuing"
        partners[3]["price_band"] = "500_1000"
        placeholder = kit.template()["partners"][0]
        placeholder["slot"] = "p6"
        partners.append(placeholder)
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertTrue(s["gates_all_met"])
        self.assertEqual(
            [o["slot"] for o in s["price_validation_outreach"]],
            ["p1", "p2", "p3"])
        self.assertEqual(s["price_validation_outreach_partners"], 3)
        self.assertEqual(s["price_validation_outreach_lang"], "ja")
        self.assertFalse(s["price_validation_outreach_sent"])
        draft = s["price_validation_outreach"][0]["draft"]
        for band in ("払わない", "月500円未満", "月500〜1,000円",
                     "月1,000〜3,000円", "月3,000円超",
                     "まだ決められない"):
            self.assertIn(band, draft)
        self.assertIn("払わないと答えても、答えなくても、"
                      "継続確認や詰まったときの対応は止めません",
                      draft)
        self.assertIn("回答で課金や契約が始まることもありません",
                      draft)
        # 本文に slot・開始日は入れない (外側の対応付けだけ)
        self.assertNotIn("p1", draft)
        self.assertNotIn("2026-12-01", draft)
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn("価格検証の声かけ下書き 3 件", text)
        self.assertIn("- p1 開始10日: ", text)
        self.assertNotIn("- p4 開始", text)
        self.assertNotIn("- p5 開始", text)
        # 英語下書きも同じ対象・同じ約束
        s_en = kit.summarize(doc(*partners), as_of=AS_OF, lang="en")
        draft_en = s_en["price_validation_outreach"][0]["draft"]
        self.assertIn("under 500 yen a month", draft_en)
        self.assertIn("does not stop our continuation check-ins",
                      draft_en)
        self.assertNotIn("p1", draft_en)
        # 全員聞き済み・stopped なら下書きは無く、なしと出す
        for partner in partners[:3]:
            partner["price_band"] = "undecided"
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(s["price_validation_outreach"], [])
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn("価格検証の声かけ下書き: なし", text)
        # gates 未達では対象がいても作らない
        partners[0]["price_band"] = "not_asked"
        partners[0]["reactions"] = {"ok": 0, "fix": 0, "stop": 0}
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertFalse(s["gates_all_met"])
        self.assertEqual(s["price_validation_outreach"], [])
        self.assertNotIn("価格検証の声かけ下書き",
                         kit.render_text(doc(*partners),
                                         as_of=AS_OF))
        # CLI JSON にも同じ形で出る
        partners[0]["reactions"] = {"ok": 6, "fix": 0, "stop": 0}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc(*partners), f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path, "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                [o["slot"]
                 for o in payload["price_validation_outreach"]],
                ["p1"])
            self.assertFalse(
                payload["price_validation_outreach_sent"])

    def test_price_band_distribution_measured_and_unmeasured(self):
        # 回答なし (未開始 placeholder のみ・開始者全員
        # not_asked) は未測定で、分布の割合は出さない
        s = kit.summarize(kit.template(), as_of=AS_OF)
        self.assertEqual(s["price_validation"], {
            "status": "unmeasured", "started": 0, "answered": 0,
            "not_asked": 0,
            "bands": {b: 0 for b in kit.PRICE_ANSWER_BANDS},
            "paying_partners": 0,
            "paying_share_of_answered": None, "sent": False})
        partners = [started(f"p{i}") for i in range(1, 4)]
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(s["price_validation"]["status"],
                         "unmeasured")
        self.assertEqual(s["price_validation"]["not_asked"], 3)
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn("価格検証: 未測定 (回答0人 / 未回答3人", text)
        self.assertIn("まだ聞いていない分を含む", text)
        self.assertNotIn("払う帯は回答", text)
        # 回答あり: 帯別件数・未回答・払う帯。stopped 済みの
        # 回答も数え、未開始 placeholder は数えない。
        # gates 未達でも分布は出す
        bands = ["none", "under_500", "500_1000", "500_1000",
                 "over_3000", "undecided", "not_asked"]
        partners = [started(f"p{i}", day7="continuing",
                            day14="stopped" if i == 5
                            else "continuing")
                    for i in range(1, 8)]
        for partner, band in zip(partners, bands):
            partner["price_band"] = band
        placeholder = kit.template()["partners"][0]
        placeholder["slot"] = "p8"
        partners.append(placeholder)
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertFalse(s["gates_all_met"])
        pv = s["price_validation"]
        self.assertEqual(pv["status"], "measured")
        self.assertEqual((pv["started"], pv["answered"],
                          pv["not_asked"]), (7, 6, 1))
        self.assertEqual(pv["bands"], {
            "none": 1, "under_500": 1, "500_1000": 2,
            "1000_3000": 0, "over_3000": 1, "undecided": 1})
        self.assertEqual(pv["paying_partners"], 4)
        self.assertAlmostEqual(pv["paying_share_of_answered"],
                               4 / 6)
        self.assertFalse(pv["sent"])
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn("価格検証: 回答6人 / 未回答1人", text)
        self.assertIn("払わない 1人 / 月500円未満 1人 / "
                      "月500〜1,000円 2人 / 月1,000〜3,000円 0人 / "
                      "月3,000円超 1人 / まだ決められない 1人",
                      text)
        self.assertIn("払う帯は回答6人中4人", text)
        self.assertIn("送信は本人の承認後で、この表示では送信"
                      "していない", text)
        # CLI JSON にも同じ形で出る
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc(*partners), f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path, "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["price_validation"], pv)

    def test_price_followup_draft_when_no_paying_band(self):
        # 回答があり払う帯0件: none / undecided の継続中だけへ
        # 詰まり・価値の聞き取り下書き。stopped・未回答・未開始
        # へは作らず、本文に slot・開始日は入れない
        partners = [
            started("p1", day7="continuing", day14="continuing"),
            started("p2", day7="continuing", day14="continuing"),
            started("p3", day7="continuing", day14="stopped"),
            started("p4", day7="continuing", day14="continuing"),
        ]
        for partner, band in zip(
                partners, ("none", "undecided", "none", "not_asked")):
            partner["price_band"] = band
        placeholder = kit.template()["partners"][0]
        placeholder["slot"] = "p5"
        partners.append(placeholder)
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(
            [(o["slot"], o["price_band"])
             for o in s["price_followup_outreach"]],
            [("p1", "none"), ("p2", "undecided")])
        self.assertEqual(s["price_followup_outreach_partners"], 2)
        self.assertEqual(s["price_followup_outreach_lang"], "ja")
        self.assertFalse(s["price_followup_outreach_sent"])
        draft = s["price_followup_outreach"][0]["draft"]
        for phrase in ("価格交渉ではなく", "導入で詰まった",
                       "判定が合わない", "使い続ける理由が弱い",
                       "答えなくても継続確認", "課金や契約"):
            self.assertIn(phrase, draft)
        self.assertNotIn("p1", draft)
        self.assertNotIn("2026-12-01", draft)
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn("詰まり・価値の聞き取り下書き 2 件", text)
        self.assertIn("- p1: ", text)
        # 英語下書きも同じ条件で出る
        s_en = kit.summarize(doc(*partners), as_of=AS_OF, lang="en")
        self.assertIn("not a price negotiation",
                      s_en["price_followup_outreach"][0]["draft"])
        # 払う帯が1件でもあれば作らない。回答0件でも作らない
        partners[1]["price_band"] = "under_500"
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(s["price_followup_outreach"], [])
        self.assertNotIn("聞き取り下書き",
                         kit.render_text(doc(*partners), as_of=AS_OF))
        for partner in partners[:4]:
            partner["price_band"] = "not_asked"
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(s["price_followup_outreach"], [])
        # 回答者が全員 stopped 済みなら「なし」と分ける
        partners[0].update(price_band="none", day14="stopped")
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(s["price_followup_outreach"], [])
        self.assertIn("聞き取り下書き: なし",
                      kit.render_text(doc(*partners), as_of=AS_OF))
        # CLI JSON にも同じ形で出る (送信しない)
        partners[0]["day14"] = "continuing"
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc(*partners), f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path, "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                [o["slot"] for o in payload["price_followup_outreach"]],
                ["p1"])
            self.assertFalse(payload["price_followup_outreach_sent"])

    def test_price_followup_verify_after_recording(self):
        # 聞き取り回答 (詰まり・価値の分類) だけを記録しても
        # price_validation の分布は変わらず下書きも残るのが
        # 正常。price_band を書き換えたときだけ帯が1人ずつ
        # 動き、払う帯へ移れば下書きは消える
        partners = [
            started("p1", day7="continuing", day14="continuing"),
            started("p2", day7="continuing", day14="continuing"),
            started("p3", day7="continuing", day14="stopped"),
        ]
        for partner, band in zip(
                partners, ("none", "undecided", "none")):
            partner["price_band"] = band
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        verify = s["price_followup_verify_after_recording"]
        self.assertEqual(verify["answered_before"], 3)
        self.assertEqual(verify["bands_before"]["none"], 2)
        self.assertEqual(verify["bands_before"]["undecided"], 1)
        self.assertEqual(verify["paying_before"], 0)
        self.assertEqual(verify["followup_partners_before"], 2)
        self.assertEqual(
            verify["stuck_value_answer_only_means"],
            "price_validation_unchanged")
        self.assertEqual(
            verify["unchanged_distribution_is_not"],
            "recording_missing")
        self.assertEqual(verify["price_band_change_means"], {
            "answered": "unchanged",
            "from_band": "-1", "to_band": "+1"})
        self.assertEqual(
            verify["paying_band_recorded_means"],
            "followup_outreach_disappears")
        self.assertEqual(
            s["price_followup_verify_after_recording_lang"], "ja")
        self.assertFalse(
            s["price_followup_verify_after_recording_sent"])
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn(
            "記録後の確認1行: 詰まり・価値の分類だけを記録"
            "しても価格検証の分布は変わらない (回答3人・"
            "払う帯0人のまま", text)
        self.assertIn("記録漏れではない", text)
        self.assertIn("払う帯へ移れば聞き取り下書きは消える",
                      text)
        # 分類だけ記録した想定 (price_band 不変) では分布も
        # 下書きもそのまま
        s2 = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(s2["price_validation"],
                         s["price_validation"])
        self.assertEqual(
            [o["slot"] for o in s2["price_followup_outreach"]],
            ["p1", "p2"])
        # price_band を none → undecided へ書き換えると回答
        # 人数は同じで帯だけ1人ずつ動く
        partners[0]["price_band"] = "undecided"
        s3 = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(s3["price_validation"]["answered"], 3)
        self.assertEqual(s3["price_validation"]["bands"]["none"], 1)
        self.assertEqual(
            s3["price_validation"]["bands"]["undecided"], 2)
        # 払う帯へ移れば下書きと確認行は消える
        partners[0]["price_band"] = "500_1000"
        s4 = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(s4["price_validation"]["paying_partners"], 1)
        self.assertEqual(s4["price_followup_outreach"], [])
        self.assertIsNone(
            s4["price_followup_verify_after_recording"])
        self.assertNotIn(
            "詰まり・価値の分類だけを記録しても価格検証の分布",
            kit.render_text(doc(*partners), as_of=AS_OF))
        # CLI JSON にも同じ形で出る (送信しない)
        partners[0]["price_band"] = "none"
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc(*partners), f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path, "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["price_followup_verify_after_recording"],
                verify)
            self.assertFalse(
                payload[
                    "price_followup_verify_after_recording_sent"])

    def test_fix_kinds_summed_across_partners_beside_rate(self):
        partners = [
            started("p1", reactions=(6, 3, 1),
                    fix_kinds={"judgment": 2, "wording": 1,
                               "unspecified": 0}),
            started("p2", reactions=(4, 2, 0),
                    fix_kinds={"judgment": 0, "wording": 1,
                               "unspecified": 1}),
        ]
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(s["fix_kinds"], {"judgment": 2,
                                          "wording": 2,
                                          "unspecified": 1})
        self.assertEqual(sum(s["fix_kinds"].values()),
                         s["reactions"]["fix"])
        self.assertAlmostEqual(s["false_positive_rate"], 10 / 16)
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn("fix の内訳: 判定 2 / 文面 2 / 未分類 1", text)
        self.assertIn("誤報率: 0.625", text)
        # 内訳の無い旧記録は fix 全件を未分類として読む
        legacy = started(reactions=(0, 4, 0))
        del legacy["fix_kinds"]
        s = kit.summarize(doc(legacy), as_of=AS_OF)
        self.assertEqual(s["fix_kinds"], {"judgment": 0,
                                          "wording": 0,
                                          "unspecified": 4})
        # 合計が fix 件数と合わない内訳は止める
        bad = started(reactions=(0, 2, 0),
                      fix_kinds={"judgment": 2, "wording": 1,
                                 "unspecified": 0})
        with self.assertRaises(kit.KitError):
            kit.validate(doc(bad), as_of=AS_OF)

    def test_zero_reaction_days_sorted_with_state(self):
        # AS_OF 12/11。開始12/01は10日、12/11当日は0日
        old = started("p2")                       # 12/01、導入完了
        same_day = started("p1")
        same_day["started_on"] = "2026-12-11"
        stopped = started("p3", day7="stopped")
        stopped["started_on"] = "2026-11-27"      # 14日、打ち切り済み
        incomplete = started("p4", setup=None)
        incomplete["started_on"] = "2026-12-08"   # 3日、導入未完了
        for entry in incomplete["checklist"]:
            if entry["step"] == "first_check":
                entry.update(status="not_started", minutes=None)
        reacted = started("p5", reactions=(1, 0, 0))
        placeholder = kit.template()["partners"][0]
        placeholder["slot"] = "p6"
        partners = [old, same_day, stopped, incomplete, reacted,
                    placeholder]
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(s["as_of"], "2026-12-11")
        self.assertEqual(
            [(z["slot"], z["days_since_start"],
              z["setup_completed"], z["day7"])
             for z in s["zero_reaction"]],
            [("p3", 14, True, "stopped"),
             ("p2", 10, True, "not_reached"),
             ("p4", 3, False, "not_reached"),
             ("p1", 0, True, "not_reached")])
        self.assertEqual(s["zero_reaction_partners"], 4)
        self.assertEqual(s["zero_reaction_longest_days"], 14)
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn("反応ゼロ継続 (記録上、2026-12-11 時点): "
                      "p3 14日", text)
        self.assertIn("p4 3日 (開始 2026-12-08、導入未完了", text)
        self.assertIn("転記が済んでいない分は実際とずれる", text)
        self.assertNotIn("p5", text.split("反応ゼロ継続")[1]
                         .split("\n")[0])
        # 全員反応済みなら最長は未測定でなく「なし」
        s = kit.summarize(doc(reacted), as_of=AS_OF)
        self.assertEqual(s["zero_reaction"], [])
        self.assertIsNone(s["zero_reaction_longest_days"])
        self.assertIn("反応ゼロ継続 (記録上、2026-12-11 時点): なし",
                      kit.render_text(doc(reacted), as_of=AS_OF))
        # 基準日が開始日より前・形違いは止める
        with self.assertRaises(kit.KitError):
            kit.summarize(doc(old), as_of="2026-11-30")
        with self.assertRaises(kit.KitError):
            kit.summarize(doc(old), as_of="2026/12/11")

    def test_cli_check_as_of_zero_reaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc(started()), f)  # 開始 2026-12-01
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-08", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["as_of"], "2026-12-08")
            self.assertEqual(
                payload["zero_reaction"][0]["days_since_start"], 7)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-08"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            self.assertIn("p1 7日", out.getvalue())
            for bad in ("2026/12/08", "2026-11-30"):
                rc = orina_cli.main(
                    ["partner-kit-check", "--file", path,
                     "--as-of", bad, "--json"],
                    out=io.StringIO(), err=io.StringIO())
                self.assertEqual(rc, 1)

    def test_zero_reaction_outreach_drafts_from_7_days(self):
        # AS_OF 12/11。10日と境界の7日だけが対象で、6日・
        # stopped 済み14日・反応済み・未開始は作らない
        old = started("p2")                       # 12/01、10日
        boundary = started("p1")
        boundary["started_on"] = "2026-12-04"     # 7日
        recent = started("p3")
        recent["started_on"] = "2026-12-05"       # 6日
        stopped = started("p4", day7="stopped")
        stopped["started_on"] = "2026-11-27"      # 14日
        reacted = started("p5", reactions=(1, 0, 0))
        placeholder = kit.template()["partners"][0]
        placeholder["slot"] = "p6"
        partners = [boundary, recent, stopped, reacted,
                    placeholder, old]
        s = kit.summarize(doc(*partners), as_of=AS_OF)
        self.assertEqual(
            [(o["slot"], o["days_since_start"])
             for o in s["zero_reaction_outreach"]],
            [("p2", 10), ("p1", 7)])
        self.assertEqual(s["zero_reaction_outreach_partners"], 2)
        self.assertEqual(
            s["zero_reaction_outreach_threshold_days"], 7)
        self.assertFalse(s["zero_reaction_outreach_sent"])
        draft = s["zero_reaction_outreach"][0]["draft"]
        self.assertIn("開始から10日", draft)
        self.assertIn("転記前の分があれば行き違い", draft)
        self.assertIn("生ログやIPは送らない", draft)
        # 下書き本文は継続日数だけで作り、slot・開始日は入れない
        self.assertNotIn("p2", draft)
        self.assertNotIn("2026-12-01", draft)
        text = kit.render_text(doc(*partners), as_of=AS_OF)
        self.assertIn("反応ゼロ7日以上の声かけ下書き 2 件", text)
        self.assertIn("- p2 10日: ", text)
        self.assertIn("送信は本人の承認後", text)
        # 英語下書きと不正な言語
        s_en = kit.summarize(doc(old), as_of=AS_OF, lang="en")
        self.assertIn("10 days since you started",
                      s_en["zero_reaction_outreach"][0]["draft"])
        self.assertEqual(s_en["zero_reaction_outreach_lang"], "en")
        with self.assertRaises(kit.KitError):
            kit.summarize(doc(old), as_of=AS_OF, lang="fr")
        # 対象が無ければ「なし」と明示する
        self.assertIn("反応ゼロ7日以上の声かけ下書き: なし",
                      kit.render_text(doc(recent), as_of=AS_OF))
        # CLI: --lang en の JSON と本文
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc(old), f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--lang", "en",
                 "--json"], out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["zero_reaction_outreach"][0]["slot"], "p2")
            self.assertIn(
                "Do not send raw logs or IPs",
                payload["zero_reaction_outreach"][0]["draft"])
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            self.assertIn("声かけ下書き 1 件", out.getvalue())
            self.assertIn("検証のみ。送信はしていない",
                          out.getvalue())

    def test_zero_reaction_draft_carries_only_top_fix_category(self):
        def stuck(step, category, minutes, resolved=True):
            return {"step": step, "category": category,
                    "minutes_lost": minutes, "resolved": resolved,
                    "help_needed": False}
        # 直す順番: notify_draft/config 30分 > report/
        # docs_unclear 20分。反応ゼロの p1 へは上位1分類だけ
        # 添え、2分類目・件数・分数・slot は本文へ入れない
        p1 = started("p1")
        p2 = started("p2", setup=60, reactions=(1, 0, 0), stuck=[
            stuck("notify_draft", "config", 30),
            stuck("report", "docs_unclear", 20)])
        data = doc(p1, p2)
        s = kit.summarize(data, as_of=AS_OF)
        top = {"priority": 1, "step": "notify_draft",
               "category": "config"}
        self.assertEqual(
            s["zero_reaction_outreach_setup_fix_top"], top)
        outreach = s["zero_reaction_outreach"][0]
        self.assertEqual(outreach["setup_fix_top"], top)
        draft = outreach["draft"]
        self.assertIn("まず1つだけ確認してください", draft)
        self.assertIn("notify_draft: 設定後は `orina doctor`",
                      draft)
        self.assertNotIn("docs_unclear", draft)
        self.assertNotIn("30分", draft)
        self.assertNotIn("p1", draft)
        # 統合声かけ下書きにも同じ上位1分類だけが入る
        queue = {e["slot"]: e for e in s["outreach_queue"]}
        self.assertEqual(
            queue["p1"]["zero_reaction_setup_fix_top"], top)
        self.assertIn("まず1つだけ確認してください",
                      queue["p1"]["draft"])
        self.assertNotIn("docs_unclear", queue["p1"]["draft"])
        # 英語でも上位1分類だけ
        en = kit.summarize(data, as_of=AS_OF, lang="en")
        en_draft = en["zero_reaction_outreach"][0]["draft"]
        self.assertIn("one point past setups often got stuck",
                      en_draft)
        self.assertIn("notify_draft: After setup", en_draft)
        self.assertNotIn("docs_unclear", en_draft)
        # 詰まり記録が無ければ確認文は作らない
        empty = kit.summarize(doc(started("p1")), as_of=AS_OF)
        self.assertIsNone(
            empty["zero_reaction_outreach_setup_fix_top"])
        self.assertIsNone(
            empty["zero_reaction_outreach"][0]["setup_fix_top"])
        self.assertNotIn(
            "まず1つだけ",
            empty["zero_reaction_outreach"][0]["draft"])
        # 本人の未解決の詰まりがある相手へは、統合下書きに
        # 本人の次の一手があるため上位分類を重ねない
        p3 = started("p3", setup=None, stuck=[
            stuck("init", "baseline_empty", 20, resolved=False)])
        for entry in p3["checklist"]:
            if entry["step"] == "init":
                entry.update(status="blocked", minutes=None)
        s3 = kit.summarize(doc(p3, p2), as_of=AS_OF)
        queue3 = {e["slot"]: e for e in s3["outreach_queue"]}
        self.assertIsNone(
            queue3["p3"]["zero_reaction_setup_fix_top"])
        self.assertNotIn("まず1つだけ", queue3["p3"]["draft"])
        # 本文表示の見出しにも上位1分類が出る
        text = kit.render_text(data, as_of=AS_OF)
        self.assertIn("直す順番の上位1分類 notify_draft/config",
                      text)

    def test_false_positive_rate_hidden_below_floor(self):
        s = kit.summarize(doc(started(reactions=(9, 0, 0))),
                          as_of=AS_OF)
        self.assertIsNone(s["false_positive_rate"])
        self.assertIn("あと2件", kit.render_text(
            doc(started(reactions=(9, 0, 0))), as_of=AS_OF))

    def test_reaction_boundary_ten_hidden_eleven_shown(self):
        # 合成のみ。開始2人の ok/fix/stop 集計が、反応10件では
        # 誤報率非表示・11件で表示へつながる境界 (10件超)
        ten = kit.summarize(doc(started("p1", reactions=(6, 3, 1)),
                                started("p2", reactions=(0, 0, 0))),
                            as_of=AS_OF)
        self.assertEqual(ten["started"], 2)
        self.assertEqual(ten["reactions"],
                         {"ok": 6, "fix": 3, "stop": 1})
        self.assertEqual(ten["reactions_total"], 10)
        self.assertIsNone(ten["false_positive_rate"])
        eleven = kit.summarize(
            doc(started("p1", reactions=(6, 3, 1)),
                started("p2", reactions=(0, 0, 1))), as_of=AS_OF)
        self.assertEqual(eleven["started"], 2)
        self.assertEqual(eleven["reactions"],
                         {"ok": 6, "fix": 3, "stop": 2})
        self.assertEqual(eleven["reactions_total"], 11)
        self.assertAlmostEqual(eleven["false_positive_rate"], 6 / 11)

    def test_inconsistent_records_are_rejected(self):
        cases = []
        p = started(); p["name"] = "someone"; cases.append(p)
        p = started(); p["slot"] = "alice@example.com"; cases.append(p)
        p = started(setup=None); cases.append(p)  # 必須完了なのに分数なし
        p = started(); p["checklist"][0]["status"] = "blocked"
        cases.append(p)  # blocked に stuck なし
        p = started(stuck=[{"step": "init", "category": "config",
                            "minutes_lost": 3, "resolved": False,
                            "help_needed": False}])
        cases.append(p)  # 未解決なのに init done
        p = started(stuck=[{"step": "init", "category": "config",
                            "minutes_lost": 99, "resolved": True,
                            "help_needed": False}])
        cases.append(p)  # 詰まり分数が導入時間を超える
        p = started(day14="continuing"); cases.append(p)  # day7 未記録
        p = kit.template()["partners"][0]
        p["reactions"]["ok"] = 1; cases.append(p)  # placeholder に実績
        for partner in cases:
            with self.assertRaises(kit.KitError):
                kit.validate(doc(partner), as_of=AS_OF)
        with self.assertRaises(kit.KitError):  # slot 重複
            kit.validate(doc(started(), started()), as_of=AS_OF)

    def test_cli_template_and_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            out, err = io.StringIO(), io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-template", "--out", path],
                out=out, err=err)
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode),
                             0o600)
            rc = orina_cli.main(
                ["partner-kit-template", "--out", path],
                out=io.StringIO(), err=io.StringIO())
            self.assertEqual(rc, 2)  # 上書きしない
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc(started(reactions=(10, 2, 0))), f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path, "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["reactions_total"], 12)
            self.assertFalse(payload["executed"])

    def test_cli_template_prints_fill_order_and_check_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "partner kit.json")
            out, err = io.StringIO(), io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-template", "--out", path],
                out=out, err=err)
            self.assertEqual(rc, 0)
            text = out.getvalue()
            # 埋める順番が Day 0 → Day 7 / 14 の順で出る
            self.assertIn("埋める順番:", text)
            self.assertLess(text.index("started_on"),
                            text.index("Day 0"))
            self.assertLess(text.index("Day 0"),
                            text.index("Day 7 / 14"))
            self.assertIn("partner-kit-transcribe", text)
            # 空白入りパスでもそのまま打てる1コマンド
            self.assertIn(
                "orina partner-kit-check --file "
                f"'{path}'", text)
            # 生成ファイルは雛形のまま (案内は標準出力だけ)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f), kit.template())
            # --json の標準出力は JSON のまま案内で汚さない
            out = io.StringIO()
            rc = orina_cli.main(["partner-kit-template", "--json"],
                                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue()),
                             kit.template())

    def test_load_rejects_fifo_and_broken_link(self):
        # 合成のみ。置き場が FIFO へ差し替えられると素の open は
        # 書き手待ちで止まるため、即 KitError で止まること。
        # load_weekly も同じ読みを通る。
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "fifo.json")
            os.mkfifo(fifo)
            with self.assertRaises(kit.KitError):
                kit.load(fifo)
            with self.assertRaises(kit.KitError):
                kit.load_weekly(fifo)
            broken = os.path.join(tmp, "broken.json")
            os.symlink(os.path.join(tmp, "missing.json"), broken)
            with self.assertRaises(kit.KitError):
                kit.load(broken)
            path = os.path.join(tmp, "kit.json")
            kit.write_template(path)
            self.assertEqual(kit.load(path), kit.template())


def weekly(reactions=(6, 2, 1), start="2026-12-01",
           end="2026-12-08", days=7, fix_kinds="unspecified"):
    counts = dict(zip(("ok", "fix", "stop"), reactions))
    total = sum(counts.values())
    fp = {
        "reactions": dict(counts), "reacted": total,
        "false_positives": counts["ok"],
        "rate": (counts["ok"] / total
                 if total >= kit.FALSE_POSITIVE_FLOOR else None),
        "min_sample": kit.FALSE_POSITIVE_FLOOR,
        "needed_for_rate": max(
            0, kit.FALSE_POSITIVE_FLOOR - total)}
    if fix_kinds == "unspecified":
        fp["fix_kinds"] = {"judgment": 0, "wording": 0,
                           "unspecified": counts["fix"]}
    elif fix_kinds is not None:
        fp["fix_kinds"] = dict(zip(
            ("judgment", "wording", "unspecified"), fix_kinds))
    return {
        "days": days, "period_start": start, "period_end": end,
        "pending": 1,
        "pending_age": {
            "boundary": {"count": 1, "oldest_age_days": 3,
                         "unknown_time": 0},
            "deny": {"count": 0, "oldest_age_days": None,
                     "unknown_time": 0},
            "unknown_time": 0, "oldest_age_days": 3},
        "pending_renotify": {
            "state": "exhausted", "sent_count": 3,
            "max_notifications": 3, "interval_hours": 24,
            "next_eligible_at": None, "exhausted": True,
            "eligible": False,
            "legacy_sends_without_fingerprint": 0},
        "reactions": counts,
        "effectiveness_delta": {
            "pending": {"current": 1, "previous_period_end": 2,
                        "delta": -1},
            "reactions": {"current": total,
                          "previous_period": 1,
                          "delta": total - 1},
            "synthetic_drill": {
                "synthetic": True, "scenarios": 31,
                "attacks": 18, "detected": 18, "benign": 13,
                "false_alarms": 8, "detection_rate": 1.0,
                "false_positive_rate": 8 / 13,
                "previous": None, "delta": None}},
        "false_positive": fp,
        "sent": False,
    }


class TranscribeTest(unittest.TestCase):
    def test_transcribe_unknown_in_observation_counts(self):
        # 合成のみ。unknown を含む weekly は転記でき、内訳の
        # 合計が観測数と食い違う集計は止める。unknown の無い
        # 旧集計は従来どおり通す。
        base = doc(started(), started("p2"))
        w = weekly(reactions=(1, 0, 0))
        w.update(observations=4, allow=1, boundary=1, deny=1,
                 unknown=1)
        out = kit.apply_weekly_reactions(base, "p1", w, as_of=AS_OF)
        self.assertEqual(
            kit.summarize(out, as_of=AS_OF)["reactions_total"], 1)
        bad = weekly(reactions=(1, 0, 0))
        bad.update(observations=4, allow=1, boundary=1, deny=0,
                   unknown=1)
        with self.assertRaises(kit.KitError):
            kit.apply_weekly_reactions(base, "p1", bad, as_of=AS_OF)
        legacy = weekly(reactions=(1, 0, 0))
        out = kit.apply_weekly_reactions(
            base, "p1", legacy, as_of=AS_OF)
        self.assertEqual(
            kit.summarize(out, as_of=AS_OF)["reactions_total"], 1)

    def test_transcribe_at_rate_boundary_10_and_11(self):
        # 合成のみ。weekly転記が反応10件 (誤報率非表示) でも
        # 11件 (表示) でも拒否されず、開始人数とok/fix/stopへ
        # つながること。旧閾値で10件に率が出た集計は止める。
        base = doc(started(), started("p2"))
        w10 = weekly(reactions=(6, 3, 1))
        self.assertIsNone(w10["false_positive"]["rate"])
        self.assertEqual(
            w10["false_positive"]["needed_for_rate"], 1)
        out = kit.apply_weekly_reactions(
            base, "p1", w10, as_of=AS_OF)
        s = kit.summarize(out, as_of=AS_OF)
        self.assertEqual(s["started"], 2)
        self.assertEqual(s["reactions"],
                         {"ok": 6, "fix": 3, "stop": 1})
        self.assertEqual(s["reactions_total"], 10)
        self.assertIsNone(s["false_positive_rate"])
        stale = weekly(reactions=(6, 3, 1))
        stale["false_positive"]["rate"] = 0.6
        stale["false_positive"]["needed_for_rate"] = 0
        with self.assertRaises(kit.KitError):
            kit.apply_weekly_reactions(
                base, "p1", stale, as_of=AS_OF)
        w11 = weekly(reactions=(6, 3, 2))
        self.assertAlmostEqual(
            w11["false_positive"]["rate"], 6 / 11)
        self.assertEqual(
            w11["false_positive"]["needed_for_rate"], 0)
        out = kit.apply_weekly_reactions(
            out, "p1", w11, as_of=AS_OF)
        s = kit.summarize(out, as_of=AS_OF)
        self.assertEqual(s["started"], 2)
        self.assertEqual(s["reactions"],
                         {"ok": 6, "fix": 3, "stop": 2})
        self.assertEqual(s["reactions_total"], 11)
        self.assertAlmostEqual(s["false_positive_rate"], 6 / 11)

    def test_transcribe_started_on_device_today_ahead_of_jst(self):
        # 合成のみ。UTC+14では現地2026-12-12 01:00でもJSTは
        # 12-11 20:00で、weekly期間末日は12-11。現地当日に
        # 開始した partner の開始日を未来・期間外として拒否しない。
        plus14 = datetime.timezone(datetime.timedelta(hours=14))
        as_of = kit._today_date(datetime.datetime(
            2026, 12, 12, 1, 0, tzinfo=plus14))
        self.assertEqual(as_of, datetime.date(2026, 12, 12))
        base = doc(started(started_on="2026-12-12"))
        self.assertEqual(
            kit.validate(base, as_of=as_of)["partners"][0]
            ["started_on"], "2026-12-12")
        payload = weekly(reactions=(1, 0, 0),
                         start="2026-12-05", end="2026-12-11")
        out = kit.apply_weekly_reactions(
            base, "p1", payload, as_of=as_of)
        s = kit.summarize(out, as_of=as_of)
        self.assertEqual(s["started"], 1)
        self.assertEqual(s["reactions"], {"ok": 1, "fix": 0, "stop": 0})
        # 期間末日の2日後開始は従来どおり期間外として止める
        late = doc(started(started_on="2026-12-13"))
        with self.assertRaises(kit.KitError):
            kit.apply_weekly_reactions(
                late, "p1", payload,
                as_of=datetime.date(2026, 12, 13))

    def test_transcribe_generated_weekly_at_boundary_10_and_11(self):
        # 合成のみ。手で組んだ weekly 集計ではなく、合成台帳へ
        # boundary 観測と反応を実際に記録し、weekly-summary を
        # 生成した出力をそのまま partner-kit へ転記する。反応
        # 10件 (誤報率非表示) でも 11件 (表示) でも拒否されず、
        # 開始人数と ok/fix/stop へつながること。実反応には
        # 数えない。
        reactions = ["ok"] * 6 + ["fix"] * 3 + ["stop"] * 2
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")

            def record(index):
                task_id = f"synthetic-{index}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id,
                    reaction=reactions[index])

            def generated():
                rows = ledger.read_all(path)
                now = datetime.datetime.fromisoformat(
                    rows[-1]["ts"])
                return now, orina_weekly.summary_from_ledger(
                    path, days=14, now=now)

            for index in range(10):
                record(index)
            now, w10 = generated()
            self.assertEqual(w10["reactions"],
                             {"ok": 6, "fix": 3, "stop": 1})
            self.assertIsNone(w10["false_positive"]["rate"])
            self.assertEqual(
                w10["false_positive"]["needed_for_rate"], 1)
            self.assertFalse(w10["sent"])
            started_on = (now.date()
                          - datetime.timedelta(days=10)).isoformat()
            base = doc(started("p1", started_on=started_on),
                       started("p2", started_on=started_on))
            out = kit.apply_weekly_reactions(
                base, "p1", w10, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["started"], 2)
            self.assertEqual(s["reactions"],
                             {"ok": 6, "fix": 3, "stop": 1})
            self.assertEqual(s["reactions_total"], 10)
            self.assertIsNone(s["false_positive_rate"])

            record(10)
            now, w11 = generated()
            self.assertEqual(w11["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertAlmostEqual(
                w11["false_positive"]["rate"], 6 / 11)
            self.assertEqual(
                w11["false_positive"]["needed_for_rate"], 0)
            out = kit.apply_weekly_reactions(
                out, "p1", w11, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["started"], 2)
            self.assertEqual(s["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertEqual(s["reactions_total"], 11)
            self.assertAlmostEqual(s["false_positive_rate"], 6 / 11)

    def test_broken_ledger_over_11_reactions_shows_no_rate(self):
        # 合成のみ。反応12件 (10件超) でも台帳チェーンが
        # 切れていれば weekly は集計を作らず、partner-kit へ
        # 転記できる集計も生まれないため、どちらも誤報率を
        # 確定表示しないこと。合成を実反応に数えない。
        reactions = ["ok"] * 6 + ["fix"] * 3 + ["stop"] * 3
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            for index, reaction in enumerate(reactions):
                task_id = f"synthetic-{index}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction=reaction)
            self.assertTrue(ledger.verify(path)["ok"])
            rows = ledger.read_all(path)
            now = datetime.datetime.fromisoformat(rows[-1]["ts"])
            weekly = orina_weekly.summary_from_ledger(
                path, days=14, now=now)
            self.assertEqual(weekly["reactions"],
                             {"ok": 6, "fix": 3, "stop": 3})
            self.assertAlmostEqual(
                weekly["false_positive"]["rate"], 0.5)
            # 1行だけ書き換えてチェーンを切る。
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
            row = json.loads(lines[0])
            row["result"] = "tampered"
            lines[0] = json.dumps(row, ensure_ascii=False) + "\n"
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(lines)
            self.assertFalse(ledger.verify(path)["ok"])
            with self.assertRaises(
                    orina_weekly.WeeklySummaryError):
                orina_weekly.summary_from_ledger(
                    path, days=14, now=now)
            out, err = io.StringIO(), io.StringIO()
            rc = orina_cli.main(
                ["--ledger", path, "weekly-summary",
                 "--days", "14", "--json"], out=out, err=err)
            self.assertEqual(rc, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn("0.500", err.getvalue())
            self.assertNotIn("誤報率", err.getvalue())
            # 転記元が無いので kit 側の反応は0件のまま率なし。
            started_on = (now.date()
                          - datetime.timedelta(days=10)).isoformat()
            base = doc(started("p1", started_on=started_on))
            s = kit.summarize(base, as_of=now.date())
            self.assertEqual(s["reactions_total"], 0)
            self.assertIsNone(s["false_positive_rate"])

    def test_partner_kit_check_broken_ledger_verify_first(self):
        # 合成のみ。転記済み反応11件 (誤報率が出る件数) でも、
        # 台帳 verify が失敗する導入先では集計を確定として
        # 出さず verify を先に出す (表示・JSON・英語とも)。
        # 合成を実反応に数えない。
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "orina home")
            os.makedirs(home)
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-BURST",
                    "synthetic", "synthetic"),
                input_text="canonical0",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0,
                        "users": 1, "hosts": 1, "known": False,
                        "success_hour_mask": 1 << 3})
            kit_path = os.path.join(tmp, "kit.json")
            with open(kit_path, "w", encoding="utf-8") as f:
                json.dump(doc(started(
                    "p1", reactions=(6, 3, 2))), f)
            with mock.patch.dict(os.environ,
                                 {"ORINA_HOME": home}):
                out, err = io.StringIO(), io.StringIO()
                rc = orina_cli.main(
                    ["--ledger", ledger_path, "partner-kit-check",
                     "--file", kit_path, "--json"],
                    out=out, err=err)
                self.assertEqual(rc, 0, err.getvalue())
                payload = json.loads(out.getvalue())
                self.assertEqual(payload["reactions_total"], 11)
                self.assertAlmostEqual(
                    payload["false_positive_rate"], 6 / 11)
                with open(ledger_path, encoding="utf-8") as f:
                    lines = f.read().splitlines()
                row = json.loads(lines[-1])
                row["result"] = "tampered"
                lines[-1] = json.dumps(row, ensure_ascii=False)
                with open(ledger_path, "w", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
                self.assertFalse(ledger.verify(ledger_path)["ok"])
                with open(ledger_path, "rb") as f:
                    before = f.read()
                with open(kit_path, "rb") as f:
                    kit_before = f.read()
                for extra in ([], ["--json"], ["--lang", "en"]):
                    out, err = io.StringIO(), io.StringIO()
                    rc = orina_cli.main(
                        ["--ledger", ledger_path,
                         "partner-kit-check", "--file", kit_path]
                        + extra, out=out, err=err)
                    self.assertEqual(rc, 1, extra)
                    self.assertEqual(out.getvalue(), "", extra)
                    self.assertIn(
                        f"--ledger {ledger_path} verify",
                        err.getvalue(), extra)
                    for word in ("reactions_total",
                                 "false_positive_rate", "0.545",
                                 "誤報率"):
                        self.assertNotIn(word, err.getvalue(),
                                         extra)
                with open(ledger_path, "rb") as f:
                    self.assertEqual(f.read(), before)
                with open(kit_path, "rb") as f:
                    self.assertEqual(f.read(), kit_before)

    def test_partner_kit_check_config_ledger_broken_verify_first(
            self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも転記済みの反応集計を確定として出さず
        # 設定を引き継いだ verify を先に出す (相対指定・既定設定の
        # 形でも同じ)。合成を実反応に数えない。
        def append(path):
            ledger.append(
                path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-BURST",
                    "synthetic", "synthetic"),
                input_text="canonical0",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0,
                        "users": 1, "hosts": 1, "known": False,
                        "success_hour_mask": 1 << 3})

        def tamper(path):
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            row = json.loads(lines[-1])
            row["result"] = "tampered"
            lines[-1] = json.dumps(row, ensure_ascii=False)
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "orina home")
            os.makedirs(home)
            default_ledger = os.path.join(home, "ledger.jsonl")
            append(default_ledger)
            custom = os.path.join(tmp, "custom", "ledger.jsonl")
            os.makedirs(os.path.dirname(custom))
            append(custom)
            config = os.path.join(tmp, "config.json")
            with open(config, "w", encoding="utf-8") as f:
                json.dump({"ledger": custom}, f)
            kit_path = os.path.join(tmp, "kit.json")
            with open(kit_path, "w", encoding="utf-8") as f:
                json.dump(doc(started(
                    "p1", reactions=(6, 3, 2))), f)
            with mock.patch.dict(os.environ,
                                 {"ORINA_HOME": home}):
                # 指定先が正常なら集計が出る
                out, err = io.StringIO(), io.StringIO()
                rc = orina_cli.main(
                    ["--config", config, "partner-kit-check",
                     "--file", kit_path, "--json"],
                    out=out, err=err)
                self.assertEqual(rc, 0, err.getvalue())
                payload = json.loads(out.getvalue())
                self.assertEqual(payload["reactions_total"], 11)
                self.assertAlmostEqual(
                    payload["false_positive_rate"], 6 / 11)
                tamper(custom)
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(
                    ledger.verify(default_ledger)["ok"])
                watched = [config, custom, default_ledger,
                           kit_path]
                before = {}
                for path in watched:
                    with open(path, "rb") as f:
                        before[path] = f.read()
                for extra in ([], ["--json"], ["--lang", "en"]):
                    out, err = io.StringIO(), io.StringIO()
                    rc = orina_cli.main(
                        ["--config", config, "partner-kit-check",
                         "--file", kit_path] + extra,
                        out=out, err=err)
                    self.assertEqual(rc, 1, extra)
                    self.assertEqual(out.getvalue(), "", extra)
                    self.assertIn(
                        f"--config {config} verify",
                        err.getvalue(), extra)
                    for word in ("reactions_total",
                                 "false_positive_rate", "0.545",
                                 "誤報率"):
                        self.assertNotIn(word, err.getvalue(),
                                         extra)
                for path in watched:
                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), before[path])
                # 相対指定は設定ファイルの場所基準で同じく止まる
                sub = os.path.join(tmp, "sub")
                os.makedirs(sub)
                rel = os.path.join(sub, "led.jsonl")
                append(rel)
                tamper(rel)
                rel_config = os.path.join(sub, "config.json")
                with open(rel_config, "w", encoding="utf-8") as f:
                    json.dump({"ledger": "led.jsonl"}, f)
                out, err = io.StringIO(), io.StringIO()
                rc = orina_cli.main(
                    ["--config", rel_config, "partner-kit-check",
                     "--file", kit_path], out=out, err=err)
                self.assertEqual((rc, out.getvalue()), (1, ""))
                self.assertIn(
                    f"--config {rel_config} verify",
                    err.getvalue())
                # 既定設定 (ORINA_HOME/config.json) 経由でも、
                # 既定台帳の正常さで集計提示へ進まない
                with open(os.path.join(home, "config.json"), "w",
                          encoding="utf-8") as f:
                    json.dump({"ledger": custom}, f)
                out, err = io.StringIO(), io.StringIO()
                rc = orina_cli.main(
                    ["partner-kit-check", "--file", kit_path],
                    out=out, err=err)
                self.assertEqual((rc, out.getvalue()), (1, ""))
                self.assertIn("orina verify", err.getvalue())
                self.assertNotIn("誤報率", err.getvalue())

    def test_partner_kit_transcribe_broken_ledger_verify_first(self):
        # 合成のみ。台帳 verify が失敗する導入先では、weekly
        # 集計を転記ファイルへ書き出さず verify を先に出す。
        # 合成を実反応に数えない。
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "orina home")
            os.makedirs(home)
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            ledger.append(
                ledger_path, tier="light", source=guardian.SOURCE,
                actor=guardian.ACTOR, action=guardian.ACTION,
                decision=policy.Decision(
                    policy.BOUNDARY, "R-GUARDIAN-BURST",
                    "synthetic", "synthetic"),
                input_text="canonical0",
                target="0123456789abcdef", result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"attempts": 1, "successes": 0,
                        "failures": 1, "invalid_users": 0,
                        "users": 1, "hosts": 1, "known": False,
                        "success_hour_mask": 1 << 3})
            today = datetime.datetime.now(kit.JST).date()
            started_on = today - datetime.timedelta(days=10)
            kit_path = os.path.join(tmp, "kit.json")
            with open(kit_path, "w", encoding="utf-8") as f:
                json.dump(doc(started(
                    "p1", started_on=started_on.isoformat())), f)
            weekly_path = os.path.join(tmp, "weekly.json")
            with open(weekly_path, "w", encoding="utf-8") as f:
                json.dump({
                    "period_start": (
                        today - datetime.timedelta(days=13)
                    ).isoformat(),
                    "period_end": today.isoformat(),
                    "days": 14,
                    "reactions": {"ok": 6, "fix": 3, "stop": 2},
                    "false_positive": {
                        "reactions": {"ok": 6, "fix": 3,
                                      "stop": 2},
                        "reacted": 11, "false_positives": 6,
                        "rate": 6 / 11,
                        "fix_kinds": {"judgment": 0, "wording": 0,
                                      "unspecified": 3}},
                    "sent": False}, f)
            out_path = os.path.join(tmp, "kit2.json")
            with mock.patch.dict(os.environ,
                                 {"ORINA_HOME": home}):
                out, err = io.StringIO(), io.StringIO()
                rc = orina_cli.main(
                    ["--ledger", ledger_path,
                     "partner-kit-transcribe", "--file", kit_path,
                     "--slot", "p1", "--weekly", weekly_path,
                     "--out", out_path], out=out, err=err)
                self.assertEqual(rc, 0, err.getvalue())
                self.assertEqual(
                    kit.summarize(kit.load(out_path))
                    ["reactions_total"], 11)
                with open(ledger_path, encoding="utf-8") as f:
                    lines = f.read().splitlines()
                row = json.loads(lines[-1])
                row["result"] = "tampered"
                lines[-1] = json.dumps(row, ensure_ascii=False)
                with open(ledger_path, "w", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
                self.assertFalse(ledger.verify(ledger_path)["ok"])
                before = {}
                for path in (ledger_path, kit_path, weekly_path,
                             out_path):
                    with open(path, "rb") as f:
                        before[path] = f.read()
                blocked_path = os.path.join(tmp, "kit3.json")
                for dst in (blocked_path, out_path):
                    out, err = io.StringIO(), io.StringIO()
                    rc = orina_cli.main(
                        ["--ledger", ledger_path,
                         "partner-kit-transcribe",
                         "--file", kit_path, "--slot", "p1",
                         "--weekly", weekly_path, "--out", dst],
                        out=out, err=err)
                    self.assertEqual(rc, 1, dst)
                    self.assertEqual(out.getvalue(), "", dst)
                    self.assertIn(
                        f"--ledger {ledger_path} verify",
                        err.getvalue(), dst)
                    self.assertNotIn("partner-kit-check",
                                     err.getvalue(), dst)
                self.assertFalse(os.path.exists(blocked_path))
                for path, data in before.items():
                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), data, path)

    def test_transcribe_unknown_reaction_not_in_rate(self):
        # 合成のみ。判定不明 (unknown) 観測への ok 反応は
        # weekly 集計で未反応を消すが、誤報率の分母 (boundary
        # 反応) へは混ぜない。判定不明だけの集計も、boundary
        # 反応11件を足した集計も partner-kit 転記で拒否されず、
        # 率は boundary の ok 6/11 のままになること。合成を
        # 実反応に数えない。
        reactions = ["ok"] * 6 + ["fix"] * 3 + ["stop"] * 2
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            ledger.append(
                path, tier="light", source=orina_patrol.SOURCE,
                actor=orina_patrol.ACTOR,
                action=orina_patrol.ACTION,
                decision=policy.Decision(
                    "odd", "R-TEST", "synthetic", "synthetic"),
                result="observed", task_id="synthetic-unknown",
                policy_version=policy.POLICY_VERSION)
            feedback.record_reaction(
                path, task_id="synthetic-unknown", reaction="ok")

            def generated():
                rows = ledger.read_all(path)
                now = datetime.datetime.fromisoformat(
                    rows[-1]["ts"])
                return now, orina_weekly.summary_from_ledger(
                    path, days=14, now=now)

            now, only_unknown = generated()
            self.assertEqual(only_unknown["unknown"], 1)
            self.assertEqual(only_unknown["boundary"], 0)
            self.assertEqual(only_unknown["pending"], 0)
            self.assertEqual(only_unknown["reactions"],
                             {"ok": 0, "fix": 0, "stop": 0})
            self.assertEqual(
                only_unknown["false_positive"]["reacted"], 0)
            self.assertIsNone(
                only_unknown["false_positive"]["rate"])
            started_on = (now.date()
                          - datetime.timedelta(days=10)).isoformat()
            base = doc(started("p1", started_on=started_on),
                       started("p2", started_on=started_on))
            out = kit.apply_weekly_reactions(
                base, "p1", only_unknown, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions_total"], 0)
            self.assertIsNone(s["false_positive_rate"])

            for index, reaction in enumerate(reactions):
                task_id = f"synthetic-{index}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction=reaction)
            now, mixed = generated()
            self.assertEqual(mixed["unknown"], 1)
            self.assertEqual(mixed["boundary"], 11)
            self.assertEqual(mixed["pending"], 0)
            # 判定不明への ok は数えず、boundary の内訳のまま
            self.assertEqual(mixed["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertEqual(
                mixed["false_positive"]["reacted"], 11)
            self.assertAlmostEqual(
                mixed["false_positive"]["rate"], 6 / 11)
            out = kit.apply_weekly_reactions(
                out, "p1", mixed, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertEqual(s["reactions_total"], 11)
            self.assertAlmostEqual(s["false_positive_rate"], 6 / 11)

    def test_transcribe_unknown_fix_kinds_not_in_breakdown(self):
        # 合成のみ。判定不明 (unknown) 観測への fix 反応
        # (judgment / wording) は weekly の fix 内訳にも
        # partner-kit 転記の fix_kinds にも混ぜない。判定不明
        # だけの集計も、boundary の fix 内訳を足した集計も
        # 転記で拒否されず、内訳は boundary の分だけになる
        # こと。合成を実反応に数えない。
        boundary = ([("ok", None)] * 6
                    + [("fix", "judgment"), ("fix", "wording"),
                       ("fix", None)]
                    + [("stop", None)] * 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            for index, kind in enumerate(("judgment", "wording")):
                task_id = f"synthetic-unknown-{index}"
                ledger.append(
                    path, tier="light", source=orina_patrol.SOURCE,
                    actor=orina_patrol.ACTOR,
                    action=orina_patrol.ACTION,
                    decision=policy.Decision(
                        "odd", "R-TEST", "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction="fix",
                    fix_kind=kind)

            def generated():
                rows = ledger.read_all(path)
                now = datetime.datetime.fromisoformat(
                    rows[-1]["ts"])
                return now, orina_weekly.summary_from_ledger(
                    path, days=14, now=now)

            zero_kinds = {"judgment": 0, "wording": 0,
                          "unspecified": 0}
            now, only_unknown = generated()
            self.assertEqual(only_unknown["unknown"], 2)
            self.assertEqual(only_unknown["boundary"], 0)
            self.assertEqual(only_unknown["pending"], 0)
            self.assertEqual(only_unknown["reactions"],
                             {"ok": 0, "fix": 0, "stop": 0})
            self.assertEqual(
                only_unknown["false_positive"]["fix_kinds"],
                zero_kinds)
            started_on = (now.date()
                          - datetime.timedelta(days=10)).isoformat()
            base = doc(started("p1", started_on=started_on),
                       started("p2", started_on=started_on))
            out = kit.apply_weekly_reactions(
                base, "p1", only_unknown, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions_total"], 0)
            self.assertEqual(s["fix_kinds"], zero_kinds)

            for index, (reaction, kind) in enumerate(boundary):
                task_id = f"synthetic-{index}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction=reaction,
                    fix_kind=kind)
            now, mixed = generated()
            self.assertEqual(mixed["unknown"], 2)
            self.assertEqual(mixed["boundary"], 11)
            self.assertEqual(mixed["pending"], 0)
            self.assertEqual(mixed["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            # 判定不明への fix 2件は内訳へ数えず、boundary の
            # judgment / wording / 未分類が1件ずつのまま
            boundary_kinds = {"judgment": 1, "wording": 1,
                              "unspecified": 1}
            self.assertEqual(
                mixed["false_positive"]["fix_kinds"],
                boundary_kinds)
            self.assertEqual(
                sum(mixed["false_positive"]["fix_kinds"].values()),
                mixed["reactions"]["fix"])
            out = kit.apply_weekly_reactions(
                out, "p1", mixed, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertEqual(s["fix_kinds"], boundary_kinds)
            self.assertAlmostEqual(s["false_positive_rate"], 6 / 11)

    def test_transcribe_allow_fix_kinds_not_in_breakdown(self):
        # 合成のみ。allow 観測への fix 反応 (judgment / wording)
        # は weekly の fix 内訳にも partner-kit 転記の fix_kinds
        # にも混ぜない。allow だけの集計も、boundary の fix
        # 内訳を足した集計も転記で拒否されず、内訳は boundary
        # の分だけになること。合成を実反応に数えない。
        boundary = ([("ok", None)] * 6
                    + [("fix", "judgment"), ("fix", "wording"),
                       ("fix", None)]
                    + [("stop", None)] * 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            for index, kind in enumerate(("judgment", "wording")):
                task_id = f"synthetic-allow-{index}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.ALLOW, "R-TEST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction="fix",
                    fix_kind=kind)

            def generated():
                rows = ledger.read_all(path)
                now = datetime.datetime.fromisoformat(
                    rows[-1]["ts"])
                return now, orina_weekly.summary_from_ledger(
                    path, days=14, now=now)

            zero_kinds = {"judgment": 0, "wording": 0,
                          "unspecified": 0}
            now, only_allow = generated()
            self.assertEqual(only_allow["allow"], 2)
            self.assertEqual(only_allow["boundary"], 0)
            self.assertEqual(only_allow["pending"], 0)
            self.assertEqual(only_allow["reactions"],
                             {"ok": 0, "fix": 0, "stop": 0})
            self.assertEqual(
                only_allow["false_positive"]["fix_kinds"],
                zero_kinds)
            self.assertIsNone(
                only_allow["false_positive"]["rate"])
            started_on = (now.date()
                          - datetime.timedelta(days=10)).isoformat()
            base = doc(started("p1", started_on=started_on),
                       started("p2", started_on=started_on))
            out = kit.apply_weekly_reactions(
                base, "p1", only_allow, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions_total"], 0)
            self.assertEqual(s["fix_kinds"], zero_kinds)
            self.assertIsNone(s["false_positive_rate"])

            for index, (reaction, kind) in enumerate(boundary):
                task_id = f"synthetic-{index}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction=reaction,
                    fix_kind=kind)
            now, mixed = generated()
            self.assertEqual(mixed["allow"], 2)
            self.assertEqual(mixed["boundary"], 11)
            self.assertEqual(mixed["pending"], 0)
            self.assertEqual(mixed["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            # allow への fix 2件は内訳へ数えず、boundary の
            # judgment / wording / 未分類が1件ずつのまま
            boundary_kinds = {"judgment": 1, "wording": 1,
                              "unspecified": 1}
            self.assertEqual(
                mixed["false_positive"]["fix_kinds"],
                boundary_kinds)
            self.assertEqual(
                sum(mixed["false_positive"]["fix_kinds"].values()),
                mixed["reactions"]["fix"])
            out = kit.apply_weekly_reactions(
                out, "p1", mixed, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertEqual(s["fix_kinds"], boundary_kinds)
            self.assertAlmostEqual(s["false_positive_rate"], 6 / 11)

    def test_transcribe_deny_fix_kinds_not_in_breakdown(self):
        # 合成のみ。deny 観測への fix 反応 (judgment / wording)
        # は weekly の fix 内訳にも partner-kit 転記の fix_kinds
        # にも混ぜない。deny だけの集計も、boundary の fix
        # 内訳を足した集計も転記で拒否されず、内訳は boundary
        # の分だけになること。合成を実反応に数えない。
        boundary = ([("ok", None)] * 6
                    + [("fix", "judgment"), ("fix", "wording"),
                       ("fix", None)]
                    + [("stop", None)] * 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            for index, kind in enumerate(("judgment", "wording")):
                task_id = f"synthetic-deny-{index}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.DENY, "R-TEST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction="fix",
                    fix_kind=kind)

            def generated():
                rows = ledger.read_all(path)
                now = datetime.datetime.fromisoformat(
                    rows[-1]["ts"])
                return now, orina_weekly.summary_from_ledger(
                    path, days=14, now=now)

            zero_kinds = {"judgment": 0, "wording": 0,
                          "unspecified": 0}
            now, only_deny = generated()
            self.assertEqual(only_deny["deny"], 2)
            self.assertEqual(only_deny["boundary"], 0)
            self.assertEqual(only_deny["pending"], 0)
            self.assertEqual(only_deny["reactions"],
                             {"ok": 0, "fix": 0, "stop": 0})
            self.assertEqual(
                only_deny["false_positive"]["fix_kinds"],
                zero_kinds)
            self.assertIsNone(
                only_deny["false_positive"]["rate"])
            started_on = (now.date()
                          - datetime.timedelta(days=10)).isoformat()
            base = doc(started("p1", started_on=started_on),
                       started("p2", started_on=started_on))
            out = kit.apply_weekly_reactions(
                base, "p1", only_deny, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions_total"], 0)
            self.assertEqual(s["fix_kinds"], zero_kinds)
            self.assertIsNone(s["false_positive_rate"])

            for index, (reaction, kind) in enumerate(boundary):
                task_id = f"synthetic-{index}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction=reaction,
                    fix_kind=kind)
            now, mixed = generated()
            self.assertEqual(mixed["deny"], 2)
            self.assertEqual(mixed["boundary"], 11)
            self.assertEqual(mixed["pending"], 0)
            self.assertEqual(mixed["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            # deny への fix 2件は内訳へ数えず、boundary の
            # judgment / wording / 未分類が1件ずつのまま
            boundary_kinds = {"judgment": 1, "wording": 1,
                              "unspecified": 1}
            self.assertEqual(
                mixed["false_positive"]["fix_kinds"],
                boundary_kinds)
            self.assertEqual(
                sum(mixed["false_positive"]["fix_kinds"].values()),
                mixed["reactions"]["fix"])
            out = kit.apply_weekly_reactions(
                out, "p1", mixed, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertEqual(s["fix_kinds"], boundary_kinds)
            self.assertAlmostEqual(s["false_positive_rate"], 6 / 11)

    def test_transcribe_allow_deny_ok_stop_not_in_rate(self):
        # 合成のみ。allow / deny 観測への ok / stop 反応は
        # weekly の反応集計にも partner-kit 転記にも混ぜず、
        # 誤報率の分子 (ok) にも分母 (boundary) にも数えない。
        # allow・deny だけの集計も、boundary を足した集計も
        # 転記で拒否されないこと。合成を実反応に数えない。
        boundary = ([("ok", None)] * 6
                    + [("fix", "judgment"), ("fix", "wording"),
                       ("fix", None)]
                    + [("stop", None)] * 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            cases = [(policy.ALLOW, "ok"), (policy.ALLOW, "stop"),
                     (policy.DENY, "ok"), (policy.DENY, "stop")]
            for index, (decision, reaction) in enumerate(cases):
                task_id = f"synthetic-nonboundary-{index}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        decision, "R-TEST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction=reaction)

            def generated():
                rows = ledger.read_all(path)
                now = datetime.datetime.fromisoformat(
                    rows[-1]["ts"])
                return now, orina_weekly.summary_from_ledger(
                    path, days=14, now=now)

            now, only = generated()
            self.assertEqual(only["allow"], 2)
            self.assertEqual(only["deny"], 2)
            self.assertEqual(only["boundary"], 0)
            self.assertEqual(only["pending"], 0)
            self.assertEqual(only["reactions"],
                             {"ok": 0, "fix": 0, "stop": 0})
            self.assertIsNone(only["false_positive"]["rate"])
            started_on = (now.date()
                          - datetime.timedelta(days=10)).isoformat()
            base = doc(started("p1", started_on=started_on),
                       started("p2", started_on=started_on))
            out = kit.apply_weekly_reactions(
                base, "p1", only, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions_total"], 0)
            self.assertIsNone(s["false_positive_rate"])

            for index, (reaction, kind) in enumerate(boundary):
                task_id = f"synthetic-{index}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction=reaction,
                    fix_kind=kind)
            now, mixed = generated()
            self.assertEqual(mixed["allow"], 2)
            self.assertEqual(mixed["deny"], 2)
            self.assertEqual(mixed["boundary"], 11)
            self.assertEqual(mixed["pending"], 0)
            # allow・deny への ok 2件 / stop 2件は数えず、
            # boundary の ok6 / fix3 / stop2 のまま
            self.assertEqual(mixed["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertAlmostEqual(
                mixed["false_positive"]["rate"], 6 / 11)
            out = kit.apply_weekly_reactions(
                out, "p1", mixed, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertAlmostEqual(s["false_positive_rate"], 6 / 11)

    def test_transcribe_unknown_ok_stop_not_in_rate(self):
        # 合成のみ。判定不明 (unknown) 観測への ok / stop 反応は
        # weekly の反応集計にも partner-kit 転記にも混ぜず、
        # 誤報率の分子 (ok) にも分母 (boundary) にも数えない。
        # 判定不明だけの集計も、boundary を足した集計も転記で
        # 拒否されないこと。合成を実反応に数えない。
        boundary = ([("ok", None)] * 6
                    + [("fix", "judgment"), ("fix", "wording"),
                       ("fix", None)]
                    + [("stop", None)] * 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            for index, reaction in enumerate(["ok", "stop"]):
                task_id = f"synthetic-unknown-{index}"
                ledger.append(
                    path, tier="light", source=orina_patrol.SOURCE,
                    actor=orina_patrol.ACTOR,
                    action=orina_patrol.ACTION,
                    decision=policy.Decision(
                        "odd", "R-TEST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction=reaction)

            def generated():
                rows = ledger.read_all(path)
                now = datetime.datetime.fromisoformat(
                    rows[-1]["ts"])
                return now, orina_weekly.summary_from_ledger(
                    path, days=14, now=now)

            now, only = generated()
            self.assertEqual(only["unknown"], 2)
            self.assertEqual(only["boundary"], 0)
            self.assertEqual(only["pending"], 0)
            self.assertEqual(only["reactions"],
                             {"ok": 0, "fix": 0, "stop": 0})
            self.assertIsNone(only["false_positive"]["rate"])
            started_on = (now.date()
                          - datetime.timedelta(days=10)).isoformat()
            base = doc(started("p1", started_on=started_on),
                       started("p2", started_on=started_on))
            out = kit.apply_weekly_reactions(
                base, "p1", only, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions_total"], 0)
            self.assertIsNone(s["false_positive_rate"])

            for index, (reaction, kind) in enumerate(boundary):
                task_id = f"synthetic-{index}"
                ledger.append(
                    path, tier="light", source=guardian.SOURCE,
                    actor=guardian.ACTOR, action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    path, task_id=task_id, reaction=reaction,
                    fix_kind=kind)
            now, mixed = generated()
            self.assertEqual(mixed["unknown"], 2)
            self.assertEqual(mixed["boundary"], 11)
            self.assertEqual(mixed["pending"], 0)
            # 判定不明への ok / stop は数えず、
            # boundary の ok6 / fix3 / stop2 のまま
            self.assertEqual(mixed["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertAlmostEqual(
                mixed["false_positive"]["rate"], 6 / 11)
            out = kit.apply_weekly_reactions(
                out, "p1", mixed, as_of=now.date())
            s = kit.summarize(out, as_of=now.date())
            self.assertEqual(s["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertAlmostEqual(s["false_positive_rate"], 6 / 11)

    def test_cli_weekly_json_file_transcribe_at_boundary(self):
        # 合成のみ。partner が実際に踏む経路そのまま:
        # weekly-summary --json の出力をファイルへ保存し、
        # partner-kit-transcribe CLI で転記する。反応10件
        # (誤報率非表示) でも11件 (表示) でも拒否されず、
        # 開始人数と ok/fix/stop へつながること。実反応には
        # 数えない。
        reactions = ["ok"] * 6 + ["fix"] * 3 + ["stop"] * 2
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")

            def record(index):
                task_id = f"synthetic-{index}"
                ledger.append(
                    ledger_path, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    ledger_path, task_id=task_id,
                    reaction=reactions[index])

            def weekly_file(name):
                out = io.StringIO()
                rc = orina_cli.main(
                    ["--ledger", ledger_path, "weekly-summary",
                     "--days", "14", "--json"],
                    out=out, err=io.StringIO())
                self.assertEqual(rc, 0)
                path = os.path.join(tmp, name)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(out.getvalue())
                return path, json.loads(out.getvalue())

            def transcribe(src, weekly_path, dst):
                out = io.StringIO()
                rc = orina_cli.main(
                    ["partner-kit-transcribe", "--file", src,
                     "--slot", "p1", "--weekly", weekly_path,
                     "--out", dst],
                    out=out, err=io.StringIO())
                self.assertEqual(rc, 0)
                self.assertEqual(
                    stat.S_IMODE(os.stat(dst).st_mode), 0o600)
                return kit.summarize(kit.load(dst))

            for index in range(10):
                record(index)
            weekly10, w10 = weekly_file("weekly10.json")
            self.assertEqual(w10["reactions"],
                             {"ok": 6, "fix": 3, "stop": 1})
            self.assertIsNone(w10["false_positive"]["rate"])
            self.assertEqual(
                w10["false_positive"]["needed_for_rate"], 1)
            self.assertFalse(w10["sent"])
            started_on = (datetime.datetime.now(kit.JST).date()
                          - datetime.timedelta(days=10)).isoformat()
            src = os.path.join(tmp, "kit.json")
            with open(src, "w", encoding="utf-8") as f:
                json.dump(doc(started("p1", started_on=started_on),
                              started("p2", started_on=started_on)),
                          f)
            kit10 = os.path.join(tmp, "kit10.json")
            s = transcribe(src, weekly10, kit10)
            self.assertEqual(s["started"], 2)
            self.assertEqual(s["reactions"],
                             {"ok": 6, "fix": 3, "stop": 1})
            self.assertEqual(s["reactions_total"], 10)
            self.assertIsNone(s["false_positive_rate"])

            record(10)
            weekly11, w11 = weekly_file("weekly11.json")
            self.assertEqual(w11["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertAlmostEqual(
                w11["false_positive"]["rate"], 6 / 11)
            self.assertEqual(
                w11["false_positive"]["needed_for_rate"], 0)
            self.assertFalse(w11["sent"])
            kit11 = os.path.join(tmp, "kit11.json")
            s = transcribe(kit10, weekly11, kit11)
            self.assertEqual(s["started"], 2)
            self.assertEqual(s["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertEqual(s["reactions_total"], 11)
            self.assertAlmostEqual(s["false_positive_rate"], 6 / 11)

    def test_explicit_place_weekly_to_partner_kit_handoff(self):
        # 合成のみ。既定でない明示置き場 (空白入り) で
        # weekly-summary → partner-kit-template →
        # partner-kit-transcribe → partner-kit-check まで通し、
        # 案内コマンドが置き場を引き継ぐこと。送信はしない。
        reactions = ["ok"] * 6 + ["fix"] * 3 + ["stop"] * 2
        with tempfile.TemporaryDirectory() as tmp:
            place = os.path.join(tmp, "explicit place")
            os.makedirs(place)
            ledger_path = os.path.join(place, "ledger.jsonl")
            for index, reaction in enumerate(reactions):
                task_id = f"synthetic-{index}"
                ledger.append(
                    ledger_path, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-BURST",
                        "synthetic", "synthetic"),
                    result="observed", task_id=task_id,
                    policy_version=policy.POLICY_VERSION)
                feedback.record_reaction(
                    ledger_path, task_id=task_id,
                    reaction=reaction)
            out = io.StringIO()
            rc = orina_cli.main(
                ["--ledger", ledger_path, "weekly-summary",
                 "--days", "14", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            weekly_path = os.path.join(place, "weekly.json")
            with open(weekly_path, "w", encoding="utf-8") as f:
                f.write(out.getvalue())
            src = os.path.join(place, "kit.json")
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-template", "--out", src],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            self.assertIn(
                f"orina partner-kit-check --file '{src}'",
                out.getvalue())
            started_on = (
                datetime.datetime.now(kit.JST).date()
                - datetime.timedelta(days=10)).isoformat()
            with open(src, "w", encoding="utf-8") as f:
                json.dump(doc(started(
                    "p1", started_on=started_on)), f)
            dst = os.path.join(place, "kit out.json")
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-transcribe", "--file", src,
                 "--slot", "p1", "--weekly", weekly_path,
                 "--out", dst],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            self.assertIn(
                f"orina partner-kit-check --file '{dst}'",
                out.getvalue())
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", dst, "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            summary = json.loads(out.getvalue())
            self.assertEqual(summary["reactions"],
                             {"ok": 6, "fix": 3, "stop": 2})
            self.assertAlmostEqual(
                summary["false_positive_rate"], 6 / 11)
            self.assertFalse(summary["executed"])

    def test_transcribe_replaces_not_adds_and_allows_correction(self):
        base = doc(started(reactions=(1, 0, 0)))
        once = kit.apply_weekly_reactions(
            base, "p1", weekly(), as_of=AS_OF)
        twice = kit.apply_weekly_reactions(
            once, "p1", weekly(), as_of=AS_OF)
        self.assertEqual(twice["partners"][0]["reactions"],
                         {"ok": 6, "fix": 2, "stop": 1})
        # ok→stop の訂正は合計不変なので通る
        fixed = kit.apply_weekly_reactions(
            twice, "p1", weekly(reactions=(5, 2, 2)), as_of=AS_OF)
        self.assertEqual(fixed["partners"][0]["reactions"]["stop"], 2)

    def test_transcribe_stores_fix_kinds_and_corrections(self):
        base = doc(started())
        once = kit.apply_weekly_reactions(
            base, "p1", weekly(fix_kinds=(1, 1, 0)), as_of=AS_OF)
        self.assertEqual(once["partners"][0]["fix_kinds"],
                         {"judgment": 1, "wording": 1,
                          "unspecified": 0})
        twice = kit.apply_weekly_reactions(
            once, "p1", weekly(fix_kinds=(1, 1, 0)), as_of=AS_OF)
        self.assertEqual(twice["partners"][0]["fix_kinds"],
                         once["partners"][0]["fix_kinds"])
        # fix→ok の訂正では内訳も一緒に減る
        fixed = kit.apply_weekly_reactions(
            twice, "p1",
            weekly(reactions=(7, 1, 1), fix_kinds=(0, 1, 0)),
            as_of=AS_OF)
        self.assertEqual(fixed["partners"][0]["fix_kinds"],
                         {"judgment": 0, "wording": 1,
                          "unspecified": 0})
        # 内訳の無い旧集計を分類済みの記録へ重ねると内訳が
        # 消えるため止める。未分類だけの記録へは通る
        with self.assertRaises(kit.KitError):
            kit.apply_weekly_reactions(
                fixed, "p1",
                weekly(reactions=(7, 1, 1), fix_kinds=None),
                as_of=AS_OF)
        legacy = kit.apply_weekly_reactions(
            base, "p1", weekly(fix_kinds=None), as_of=AS_OF)
        self.assertEqual(legacy["partners"][0]["fix_kinds"],
                         {"judgment": 0, "wording": 0,
                          "unspecified": 2})

    def test_transcribe_rejects_shrink_gap_and_inconsistent(self):
        base = doc(started(reactions=(6, 2, 1)))
        cases = [
            weekly(reactions=(1, 0, 0)),          # 合計が減る
            weekly(start="2026-12-03", end="2026-12-10"),  # 開始日を覆わない
            weekly(days=3),                        # 期間と days 不一致
        ]
        bad = weekly(); bad["false_positive"]["reacted"] = 99
        cases.append(bad)
        bad = weekly(); bad["reactions"]["ok"] = 9  # 内訳と不一致
        cases.append(bad)
        bad = weekly(); bad["note"] = "free text"   # 未知キー
        cases.append(bad)
        bad = weekly()  # pending_age が pending 件数と不一致
        bad["pending"] = 2
        cases.append(bad)
        bad = weekly()  # 打ち切りなのに回数が上限未満
        bad["pending_renotify"]["sent_count"] = 1
        cases.append(bad)
        bad = weekly()  # 未反応があるのに no_pending
        bad["pending_renotify"].update(
            state="no_pending", sent_count=0, exhausted=False)
        cases.append(bad)
        bad = weekly()  # 指紋らしき余分なキー
        bad["pending_renotify"]["pending_fingerprint"] = "0" * 64
        cases.append(bad)
        bad = weekly()  # 効果指標の差分が算術と不一致
        bad["effectiveness_delta"]["pending"]["delta"] = 0
        cases.append(bad)
        bad = weekly()  # 合成ドリルに差分を偽る
        bad["effectiveness_delta"]["synthetic_drill"]["delta"] = 0
        cases.append(bad)
        bad = weekly()  # fix 内訳の合計が fix 件数と不一致
        bad["false_positive"]["fix_kinds"] = {
            "judgment": 2, "wording": 1, "unspecified": 0}
        cases.append(bad)
        for payload in cases:
            with self.assertRaises(kit.KitError):
                kit.apply_weekly_reactions(
                    base, "p1", payload, as_of=AS_OF)
        with self.assertRaises(kit.KitError):  # 未知 slot
            kit.apply_weekly_reactions(
                base, "p9", weekly(), as_of=AS_OF)
        with self.assertRaises(kit.KitError):  # 未開始 slot
            kit.apply_weekly_reactions(
                kit.template(), "p1", weekly(), as_of=AS_OF)

    def test_cli_transcribe_writes_new_file_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "kit.json")
            wk = os.path.join(tmp, "weekly.json")
            dst = os.path.join(tmp, "kit2.json")
            with open(src, "w", encoding="utf-8") as f:
                json.dump(doc(started()), f)
            with open(wk, "w", encoding="utf-8") as f:
                json.dump(weekly(reactions=(8, 3, 1),
                                 fix_kinds=(2, 1, 0)), f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-transcribe", "--file", src,
                 "--slot", "p1", "--weekly", wk, "--out", dst],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(os.stat(dst).st_mode),
                             0o600)
            self.assertEqual(
                kit.load(dst)["partners"][0]["reactions"],
                {"ok": 8, "fix": 3, "stop": 1})
            self.assertEqual(
                kit.load(dst)["partners"][0]["fix_kinds"],
                {"judgment": 2, "wording": 1, "unspecified": 0})
            self.assertIn("fix の内訳: 判定 2 / 文面 1 / 未分類 0",
                          out.getvalue())
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", dst, "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["fix_kinds"],
                             {"judgment": 2, "wording": 1,
                              "unspecified": 0})
            self.assertEqual(
                kit.load(src)["partners"][0]["reactions"],
                {"ok": 0, "fix": 0, "stop": 0})  # 元は不変
            rc = orina_cli.main(
                ["partner-kit-transcribe", "--file", src,
                 "--slot", "p1", "--weekly", wk, "--out", dst],
                out=io.StringIO(), err=io.StringIO())
            self.assertEqual(rc, 2)  # 上書きしない

    def test_cli_transcribe_success_points_check_at_output(self):
        # 成功表示の確認コマンドは元の記録ではなく転記先を指す。
        # 元を指すと転記前の件数を見て反映されていないと誤解する
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "kit.json")
            wk = os.path.join(tmp, "weekly.json")
            dst = os.path.join(tmp, "kit 2.json")  # 空白入り
            with open(src, "w", encoding="utf-8") as f:
                json.dump(doc(started()), f)
            with open(wk, "w", encoding="utf-8") as f:
                json.dump(weekly(), f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-transcribe", "--file", src,
                 "--slot", "p1", "--weekly", wk, "--out", dst],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn(
                "orina partner-kit-check --file "
                f"'{dst}'", text)
            self.assertNotIn(
                f"partner-kit-check --file {src}", text)
            self.assertIn("元の記録ではなく転記先を見る", text)
            self.assertIn("検証のみで送信していない", text)
            # 失敗 (上書き拒否) では確認コマンドを出さない
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-transcribe", "--file", src,
                 "--slot", "p1", "--weekly", wk, "--out", dst],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 2)
            self.assertNotIn("partner-kit-check", out.getvalue())


class ReminderTest(unittest.TestCase):
    def test_due_overdue_upcoming_and_window(self):
        # 開始 12/01 の day7 期限は 12/08、day14 は 12/15
        overdue = started("p1")
        due = started("p2", day7="continuing")
        due["started_on"] = "2026-11-27"  # day14 期限 12/11
        upcoming = started("p3")
        upcoming["started_on"] = "2026-12-06"  # day7 期限 12/13
        far = started("p4")
        far["started_on"] = "2026-12-11"  # day7 期限 12/18、窓の外
        result = kit.reminder_drafts(
            doc(overdue, due, upcoming, far), as_of=AS_OF)
        self.assertEqual(
            [(d["slot"], d["milestone"], d["due_on"], d["status"],
              d["days_until"]) for d in result["drafts"]],
            [("p1", "day7", "2026-12-08", "overdue", -3),
             ("p2", "day14", "2026-12-11", "due", 0),
             ("p3", "day7", "2026-12-13", "upcoming", 2)])
        self.assertEqual(result["counts"],
                         {"overdue": 1, "due": 1, "upcoming": 1})
        self.assertFalse(result["sent"])
        self.assertIn("weekly-summary --days 7", result["drafts"][0]["draft"])
        self.assertIn("weekly-summary --days 14", result["drafts"][1]["draft"])
        # 窓を0日にすると近日分は出ないが期限切れは残る
        narrow = kit.reminder_drafts(
            doc(overdue, upcoming), as_of=AS_OF, within_days=0)
        self.assertEqual([d["slot"] for d in narrow["drafts"]], ["p1"])

    def test_earliest_only_stopped_and_placeholder_skipped(self):
        # day7 未記録なら day14 期限を過ぎていても day7 だけ
        late = started("p1")
        late["started_on"] = "2026-11-20"
        stopped = started("p2", day7="stopped")
        done = started("p3", day7="continuing", day14="continuing")
        placeholder = kit.template()["partners"][0]
        placeholder["slot"] = "p4"
        result = kit.reminder_drafts(
            doc(late, stopped, done, placeholder), as_of=AS_OF)
        self.assertEqual(
            [(d["slot"], d["milestone"]) for d in result["drafts"]],
            [("p1", "day7")])
        for bad in ({"within_days": 15}, {"within_days": -1},
                    {"lang": "fr"}):
            with self.assertRaises(kit.KitError):
                kit.reminder_drafts(doc(late), as_of=AS_OF, **bad)
        with self.assertRaises(kit.KitError):
            kit.reminder_drafts(doc(late), as_of="2026/12/11")

    def test_check_counts_due_milestones_and_points_to_reminders(self):
        overdue = started("p1")  # day7 期限 12/08
        due = started("p2", day7="continuing")
        due["started_on"] = "2026-11-27"  # day14 期限 12/11
        upcoming = started("p3")
        upcoming["started_on"] = "2026-12-06"  # day7 期限 12/13
        far = started("p4")
        far["started_on"] = "2026-12-11"  # 窓の外
        stopped = started("p5", day7="stopped")
        placeholder = kit.template()["partners"][0]
        placeholder["slot"] = "p6"
        done = started("p7", day7="continuing", day14="continuing")
        data = doc(overdue, due, upcoming, far, stopped,
                   placeholder, done)
        s = kit.summarize(data, as_of=AS_OF)
        self.assertEqual(s["milestone_due_partners"], 3)
        self.assertEqual(s["milestone_due_counts"],
                         {"overdue": 1, "due": 1, "upcoming": 1})
        self.assertEqual(s["milestone_due_by_milestone"],
                         {"day7": 2, "day14": 1})
        self.assertEqual(s["milestone_due_within_days"], 2)
        self.assertFalse(s["milestone_due_sent"])
        # reminders の下書きと同じ判定・同じ件数になる
        reminders = kit.reminder_drafts(data, as_of=AS_OF)
        self.assertEqual(s["milestone_due_counts"],
                         reminders["counts"])
        self.assertEqual(
            [(d["slot"], d["milestone"]) for d in s["milestone_due"]],
            [(d["slot"], d["milestone"])
             for d in reminders["drafts"]])
        text = kit.render_text(data, as_of=AS_OF)
        self.assertIn("Day 7/14 未記録の節目 3 件", text)
        self.assertIn("期限切れ 1 / 当日 1 / 2日以内 1", text)
        self.assertIn("day7 2 / day14 1", text)
        self.assertIn("p1 day7 期限 2026-12-08 (期限切れ)", text)
        self.assertIn(
            "orina partner-kit-reminders --file '<記録JSON>' "
            "--as-of 2026-12-11", text)
        self.assertIn("送信は本人の承認後", text)
        # 対象が無ければ「なし」と出し、案内コマンドは出さない
        none_text = kit.render_text(doc(far, stopped, placeholder),
                                    as_of=AS_OF)
        self.assertIn("Day 7/14 未記録の節目", none_text)
        self.assertIn("時点): なし", none_text)
        self.assertNotIn("partner-kit-reminders", none_text)
        # CLI は実際の記録パス (空白入り) と基準日・言語を
        # そのまま打てる形で引き継ぐ
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "my kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--lang", "en"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            self.assertIn(
                f"orina partner-kit-reminders --file '{path}' "
                "--as-of 2026-12-11 --lang en", out.getvalue())
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["milestone_due_partners"], 3)
            self.assertEqual(payload["milestone_due_counts"],
                             {"overdue": 1, "due": 1, "upcoming": 1})

    def test_cli_reminders_json_and_english(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc(started()), f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-reminders", "--file", path,
                 "--as-of", "2026-12-08", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["drafts"][0]["status"], "due")
            self.assertFalse(payload["sent"])
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-reminders", "--file", path,
                 "--as-of", "2026-12-08", "--lang", "en"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            self.assertIn("Nothing was sent", out.getvalue())
            self.assertIn("Day 7 check-in", out.getvalue())
            err = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-reminders", "--file", path,
                 "--within-days", "99"],
                out=io.StringIO(), err=err)
            self.assertEqual(rc, 1)

    def test_cli_reminders_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも partner-kit-reminders が確認
        # リマインド下書きを作らず、設定を引き継いだ verify を
        # 先に出す
        saved = os.environ.pop("ORINA_HOME", None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "home")
                os.makedirs(home)
                os.environ["ORINA_HOME"] = home
                default_ledger = os.path.join(home, "ledger.jsonl")
                ledger.append(
                    default_ledger, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                        "synthetic", "attempts=1"),
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1})
                custom = os.path.join(tmp, "custom", "ledger.jsonl")
                os.makedirs(os.path.dirname(custom))
                with open(default_ledger, "rb") as f:
                    ledger_bytes = f.read()
                with open(custom, "wb") as f:
                    f.write(ledger_bytes)
                config_path = os.path.join(home, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"ledger": custom}, f)
                os.chmod(config_path, 0o600)
                path = os.path.join(tmp, "kit.json")
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(doc(started()), f)

                def run(argv):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(argv, out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                base = ["partner-kit-reminders", "--file", path,
                        "--as-of", "2026-12-08"]
                # 指定先が正常なら下書きを出せる
                code, out, err = run(base + ["--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertEqual(len(payload["drafts"]), 1)
                self.assertFalse(payload["sent"])

                with open(custom, encoding="utf-8") as f:
                    lines = f.readlines()
                row = json.loads(lines[-1])
                row["result"] = "tampered"
                lines[-1] = json.dumps(
                    row, ensure_ascii=False) + "\n"
                with open(custom, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(ledger.verify(default_ledger)["ok"])
                before = {}
                for pth in (config_path, custom, default_ledger,
                            path):
                    with open(pth, "rb") as f:
                        before[pth] = f.read()

                for argv, verify_tail in (
                        (base, "orina verify"),
                        (base + ["--json"], "orina verify"),
                        (base + ["--lang", "en"], "orina verify"),
                        (["--config", config_path] + base + ["--json"],
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom] + base,
                         f"orina --ledger {custom} verify")):
                    code, out, err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    self.assertNotIn("drafts", err, argv)
                for pth, data in before.items():
                    with open(pth, "rb") as f:
                        self.assertEqual(f.read(), data)

                # 相対指定は設定ファイルの場所基準で同じく止まる
                sub = os.path.join(tmp, "sub")
                os.makedirs(sub)
                with open(os.path.join(sub, "led.jsonl"), "wb") as f:
                    f.write(before[custom])
                rel_config = os.path.join(sub, "config.json")
                with open(rel_config, "w", encoding="utf-8") as f:
                    json.dump({"ledger": "led.jsonl"}, f)
                os.chmod(rel_config, 0o600)
                code, out, err = run(
                    ["--config", rel_config] + base)
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
                with open(os.path.join(sub, "led.jsonl"), "rb") as f:
                    self.assertEqual(f.read(), before[custom])
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved

    def test_cli_template_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも partner-kit-template が雛形を
        # 作らず、設定を引き継いだ verify を先に出す
        saved = os.environ.pop("ORINA_HOME", None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = os.path.join(tmp, "home")
                os.makedirs(home)
                os.environ["ORINA_HOME"] = home
                default_ledger = os.path.join(home, "ledger.jsonl")
                ledger.append(
                    default_ledger, tier="light",
                    source=guardian.SOURCE, actor=guardian.ACTOR,
                    action=guardian.ACTION,
                    decision=policy.Decision(
                        policy.BOUNDARY, "R-GUARDIAN-FIRST-SEEN",
                        "synthetic", "attempts=1"),
                    input_text="canonical",
                    target="0123456789abcdef", result="observed",
                    policy_version=policy.POLICY_VERSION,
                    detail={"attempts": 1})
                custom = os.path.join(tmp, "custom", "ledger.jsonl")
                os.makedirs(os.path.dirname(custom))
                with open(default_ledger, "rb") as f:
                    ledger_bytes = f.read()
                with open(custom, "wb") as f:
                    f.write(ledger_bytes)
                config_path = os.path.join(home, "config.json")
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump({"ledger": custom}, f)
                os.chmod(config_path, 0o600)

                def run(argv):
                    out, err = io.StringIO(), io.StringIO()
                    code = orina_cli.main(argv, out=out, err=err)
                    return code, out.getvalue(), err.getvalue()

                # 指定先が正常なら雛形を出せる
                code, out, err = run(
                    ["partner-kit-template", "--json"])
                self.assertEqual(code, 0, err)
                self.assertIn("partners", json.loads(out))

                with open(custom, encoding="utf-8") as f:
                    lines = f.readlines()
                row = json.loads(lines[-1])
                row["result"] = "tampered"
                lines[-1] = json.dumps(
                    row, ensure_ascii=False) + "\n"
                with open(custom, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                self.assertFalse(ledger.verify(custom)["ok"])
                self.assertTrue(ledger.verify(default_ledger)["ok"])
                before = {}
                for pth in (config_path, custom, default_ledger):
                    with open(pth, "rb") as f:
                        before[pth] = f.read()

                out_path = os.path.join(tmp, "kit.json")
                for argv, verify_tail in (
                        (["partner-kit-template"], "orina verify"),
                        (["partner-kit-template", "--json"],
                         "orina verify"),
                        (["partner-kit-template", "--out", out_path],
                         "orina verify"),
                        (["--config", config_path,
                          "partner-kit-template", "--json"],
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom, "partner-kit-template"],
                         f"orina --ledger {custom} verify")):
                    code, out, err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                self.assertFalse(os.path.exists(out_path))
                for pth, data in before.items():
                    with open(pth, "rb") as f:
                        self.assertEqual(f.read(), data)

                # 相対指定は設定ファイルの場所基準で同じく止まる
                sub = os.path.join(tmp, "sub")
                os.makedirs(sub)
                with open(os.path.join(sub, "led.jsonl"), "wb") as f:
                    f.write(before[custom])
                rel_config = os.path.join(sub, "config.json")
                with open(rel_config, "w", encoding="utf-8") as f:
                    json.dump({"ledger": "led.jsonl"}, f)
                os.chmod(rel_config, 0o600)
                code, out, err = run(
                    ["--config", rel_config, "partner-kit-template"])
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.rstrip().endswith(
                    f"orina --config {rel_config} verify"), err)
                with open(os.path.join(sub, "led.jsonl"), "rb") as f:
                    self.assertEqual(f.read(), before[custom])
        finally:
            if saved is None:
                os.environ.pop("ORINA_HOME", None)
            else:
                os.environ["ORINA_HOME"] = saved

    def test_unresolved_stuck_next_actions_by_category(self):
        def blocked(slot, step, category, minutes, help_needed,
                    day7="not_reached"):
            partner = started(slot, setup=None, day7=day7, stuck=[{
                "step": step, "category": category,
                "minutes_lost": minutes, "resolved": False,
                "help_needed": help_needed}])
            for entry in partner["checklist"]:
                if entry["step"] == step:
                    entry.update(status="blocked", minutes=None)
                elif entry["step"] in kit.REQUIRED_STEPS:
                    entry.update(status="done", minutes=5)
            return partner

        # 同じ partner・段階・分類の重なりは1件へまとめる
        dup = blocked("p1", "init", "baseline_empty", 10, False)
        dup["stuck"].append({
            "step": "init", "category": "baseline_empty",
            "minutes_lost": 5, "resolved": False,
            "help_needed": True})
        # 解決済みと stopped 済みの未解決は対象にしない
        resolved = started("p2", setup=25, stuck=[{
            "step": "init", "category": "config",
            "minutes_lost": 3, "resolved": True,
            "help_needed": False}])
        stopped = blocked("p3", "install", "permission", 20,
                          True, day7="stopped")
        notify = started("p4", setup=25, stuck=[{
            "step": "notify_draft",
            "category": "notification_setup",
            "minutes_lost": 4, "resolved": False,
            "help_needed": False}])
        for entry in notify["checklist"]:
            if entry["step"] == "notify_draft":
                entry.update(status="blocked", minutes=None)
        data = doc(dup, resolved, stopped, notify)
        s = kit.summarize(data, as_of=AS_OF)
        self.assertEqual(s["unresolved_stuck_action_count"], 2)
        self.assertEqual(s["unresolved_stuck_action_partners"], 2)
        self.assertEqual(s["unresolved_stuck_action_lang"], "ja")
        self.assertFalse(s["unresolved_stuck_action_sent"])
        first, second = s["unresolved_stuck_actions"]
        # 支援要 (重なりのどれか) が先、件数と分数は合計
        self.assertEqual(
            (first["slot"], first["step"], first["category"],
             first["count"], first["minutes_lost"],
             first["help_needed"], first["days_since_start"]),
            ("p1", "init", "baseline_empty", 2, 15, True, 10))
        self.assertIn("--authorized-keys", first["next_action"])
        self.assertIn("心当たりのないログイン",
                      first["next_action"])
        self.assertEqual(
            (second["slot"], second["category"]),
            ("p4", "notification_setup"))
        self.assertIn("orina notify-check", second["next_action"])
        self.assertIn("実送信はまだしない",
                      second["next_action"])
        # slot・開始日は下書き本文へ入れない
        for action in s["unresolved_stuck_actions"]:
            self.assertNotIn(action["slot"],
                             action["next_action"])
            self.assertNotIn("2026-12-01",
                             action["next_action"])
        text = kit.render_text(data, as_of=AS_OF)
        self.assertIn("未解決の詰まりへの次の一手 2 件", text)
        self.assertIn(
            "- p1 init/baseline_empty (未解決2件・失った15分"
            "・支援要・開始10日):", text)
        self.assertIn("送信は本人の承認後", text)
        self.assertNotIn("p3 install/permission", text)
        # 英語の下書きと、段階で意味が変わる分類の出し分け
        en = kit.summarize(data, as_of=AS_OF, lang="en")
        self.assertIn("nothing was",
                      en["unresolved_stuck_actions"][0]
                      ["next_action"])
        self.assertIn(
            "専用 venv", kit._stuck_next_action(
                "install", "permission", "ja"))
        self.assertIn(
            "--log", kit._stuck_next_action(
                "first_check", "permission", "ja"))
        self.assertIn(
            "orina init", kit._stuck_next_action(
                "first_check", "docs_unclear", "en"))
        # 全分類に日英の次の一手がある
        for category in kit.STUCK_CATEGORIES:
            for lang in ("ja", "en"):
                self.assertTrue(kit._stuck_next_action(
                    "init", category, lang))
        # 対象が無ければ「なし」
        none_text = kit.render_text(
            doc(resolved, stopped), as_of=AS_OF)
        self.assertIn("未解決の詰まりへの次の一手: なし",
                      none_text)
        # CLI JSON にも同じ形で出る
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["unresolved_stuck_action_count"], 2)
            self.assertFalse(
                payload["unresolved_stuck_action_sent"])


    def test_fix_kind_outreach_for_all_unspecified_only(self):
        # 全件未分類だけが対象。一部でも分類済み・fix なし・
        # stopped 済み・未開始へは作らない
        data = doc(
            started("p1", reactions=(1, 3, 0)),
            started("p2", reactions=(0, 2, 0), fix_kinds={
                "judgment": 1, "wording": 0, "unspecified": 1}),
            started("p3", reactions=(0, 1, 0), fix_kinds={
                "judgment": 0, "wording": 1, "unspecified": 0}),
            started("p4", reactions=(0, 5, 0), day7="stopped"),
            started("p5", reactions=(2, 0, 0)),
            started("p6", reactions=(0, 4, 0)),
            copy.deepcopy(kit.template()["partners"][0]))
        data["partners"][-1]["slot"] = "p7"
        s = kit.summarize(data, as_of=AS_OF)
        self.assertEqual(
            [(o["slot"], o["fix"], o["unspecified"],
              o["days_since_start"])
             for o in s["fix_kind_outreach"]],
            [("p6", 4, 4, 10), ("p1", 3, 3, 10)])
        self.assertEqual(s["fix_kind_outreach_partners"], 2)
        self.assertEqual(s["fix_kind_outreach_fix_total"], 7)
        self.assertEqual(s["fix_kind_outreach_lang"], "ja")
        self.assertFalse(s["fix_kind_outreach_sent"])
        draft = s["fix_kind_outreach"][0]["draft"]
        self.assertIn("fix の反応が4件", draft)
        self.assertIn("判定2・文面1", draft)
        self.assertIn("--fix-kind judgment", draft)
        self.assertIn("推測で分けなくて", draft)
        self.assertIn("生ログ・IP", draft)
        # slot・開始日は下書き本文へ入れない
        for o in s["fix_kind_outreach"]:
            self.assertNotIn(o["slot"], o["draft"])
            self.assertNotIn("2026-12-01", o["draft"])
        text = kit.render_text(data, as_of=AS_OF)
        self.assertIn(
            "fix 内訳が未分類だけの partner への分類依頼下書き"
            " 2 件", text)
        self.assertIn("- p6 fix4件・全件未分類・開始10日:", text)
        self.assertIn("送信は本人の承認後", text)
        self.assertNotIn("- p4 fix5件", text)
        # 英語の下書き
        en = kit.summarize(data, as_of=AS_OF, lang="en")
        self.assertIn("judgment 2, wording 1",
                      en["fix_kind_outreach"][0]["draft"])
        self.assertIn("do not guess",
                      en["fix_kind_outreach"][0]["draft"])
        # 対象が無ければ「なし」
        none_text = kit.render_text(
            doc(started("p1", reactions=(1, 0, 0))),
            as_of=AS_OF)
        self.assertIn(
            "fix 内訳が未分類だけの partner への分類依頼下書き:"
            " なし", none_text)
        # CLI JSON にも同じ形で出る
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["fix_kind_outreach_partners"], 2)
            self.assertFalse(payload["fix_kind_outreach_sent"])

    def test_outreach_queue_merges_reasons_by_slot(self):
        def with_stuck(partner, step, category, minutes,
                       help_needed):
            partner["stuck"].append({
                "step": step, "category": category,
                "minutes_lost": minutes, "resolved": False,
                "help_needed": help_needed})
            for entry in partner["checklist"]:
                if entry["step"] == step:
                    entry.update(status="blocked", minutes=None)
            return partner

        # p1 は詰まり (支援要)・day7 期限切れ・反応ゼロの3理由
        p1 = with_stuck(started("p1", setup=None),
                        "init", "baseline_empty", 20, True)
        with_stuck(p1, "notify_draft", "notification_setup",
                   10, False)
        # p2 は詰まりだけ、p3 は反応ゼロだけ、p4 は期限切れだけ
        p2 = with_stuck(
            started("p2", setup=None, reactions=(1, 0, 0),
                    day7="continuing"),
            "init", "config", 50, False)
        p3 = started("p3", day7="continuing")
        p4 = started("p4", reactions=(1, 0, 0))
        # p5 は近日期限だけ (開始12/6、day7 期限12/13)
        p5 = started("p5", reactions=(1, 0, 0))
        p5["started_on"] = "2026-12-06"
        # stopped 済みと対象なし・未開始は一覧に入らない
        p6 = with_stuck(started("p6", setup=None,
                                day7="stopped"),
                        "install", "permission", 30, True)
        p7 = started("p7", reactions=(1, 0, 0),
                     day7="continuing")
        placeholder = copy.deepcopy(
            kit.template()["partners"][0])
        placeholder["slot"] = "p8"
        data = doc(p5, p3, p7, p1, placeholder, p6, p4, p2)
        s = kit.summarize(data, as_of=AS_OF)
        queue = s["outreach_queue"]
        # 支援要の詰まり→期限切れ→詰まり→反応ゼロ→近日期限
        self.assertEqual(
            [(e["priority"], e["slot"]) for e in queue],
            [(1, "p1"), (2, "p4"), (3, "p2"), (4, "p3"),
             (5, "p5")])
        self.assertEqual(s["outreach_queue_partners"], 5)
        self.assertFalse(s["outreach_queue_sent"])
        first = queue[0]
        self.assertEqual(
            first["reasons"],
            ["unresolved_stuck", "milestone_due",
             "zero_reaction"])
        self.assertEqual(first["days_since_start"], 10)
        self.assertEqual(first["unresolved_stuck"], {
            "count": 2, "minutes_lost": 30,
            "help_needed": True,
            "items": ["init/baseline_empty",
                      "notify_draft/notification_setup"]})
        self.assertEqual(first["milestone_due"], {
            "milestone": "day7", "due_on": "2026-12-08",
            "status": "overdue", "days_until": -3})
        self.assertEqual(first["zero_reaction_days"], 10)
        self.assertEqual(queue[1]["reasons"], ["milestone_due"])
        self.assertIsNone(queue[1]["unresolved_stuck"])
        self.assertEqual(queue[4]["milestone_due"]["status"],
                         "upcoming")
        text = kit.render_text(data, as_of=AS_OF)
        self.assertIn("声かけ先一覧 5 人", text)
        self.assertIn(
            "- 1. p1 開始10日: 未解決の詰まり2件"
            " (init/baseline_empty, "
            "notify_draft/notification_setup・失った30分"
            "・支援要) / day7期限 2026-12-08 (期限切れ)"
            " / 反応ゼロ10日", text)
        self.assertIn("- 5. p5 開始5日:", text)
        self.assertNotIn("- 6.", text)
        # 対象が無ければ「なし」
        none_text = kit.render_text(doc(p7), as_of=AS_OF)
        self.assertIn("声かけ先一覧: なし", none_text)
        # CLI JSON にも同じ形で出る
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["outreach_queue_partners"], 5)
            self.assertEqual(
                payload["outreach_queue"][0]["slot"], "p1")
            self.assertFalse(payload["outreach_queue_sent"])

    def test_outreach_queue_draft_combines_reasons(self):
        # 3理由 (詰まり・day7期限切れ・反応ゼロ) が1通にまとまる
        p1 = started("p1", setup=None, stuck=[{
            "step": "init", "category": "baseline_empty",
            "minutes_lost": 20, "resolved": False,
            "help_needed": True}])
        for entry in p1["checklist"]:
            if entry["step"] == "init":
                entry.update(status="blocked", minutes=None)
        # day14 期限切れだけ (開始11/25、day14期限12/9)
        p2 = started("p2", reactions=(1, 0, 0),
                     day7="continuing")
        p2["started_on"] = "2026-11-25"
        # 近日期限だけ (開始12/6、day7期限12/13)
        p3 = started("p3", reactions=(1, 0, 0))
        p3["started_on"] = "2026-12-06"
        data = doc(p3, p2, p1)
        s = kit.summarize(data, as_of=AS_OF)
        self.assertEqual(s["outreach_queue_lang"], "ja")
        drafts = {e["slot"]: e["draft"]
                  for e in s["outreach_queue"]}
        draft = drafts["p1"]
        # 冒頭は1回だけ、3理由すべてが同じ本文に入る
        self.assertEqual(
            draft.count("Orina design partner の確認です"), 1)
        self.assertIn("導入で詰まっている点について", draft)
        self.assertIn("成功ログインも公開鍵も見つからず", draft)
        self.assertIn(
            "Day 7 の確認です（期限: 2026-12-08、"
            "期限を過ぎています）", draft)
        self.assertIn("weekly-summary --days 7 --json", draft)
        self.assertIn("開始から10日たちましたが", draft)
        self.assertIn("生ログやIPは送らないでください", draft)
        # 本文に slot・開始日は入れない
        for slot, body in drafts.items():
            self.assertNotIn(slot, body)
        self.assertNotIn("2026-12-01", draft)
        self.assertNotIn("2026-11-25", drafts["p2"])
        self.assertNotIn("2026-12-06", drafts["p3"])
        # day14 だけの相手には詰まり・反応ゼロの節を足さない
        self.assertIn(
            "Day 14 の確認です（期限: 2026-12-09、"
            "期限を過ぎています）", drafts["p2"])
        self.assertIn("weekly-summary --days 14 --json",
                      drafts["p2"])
        self.assertNotIn("詰まっている点", drafts["p2"])
        self.assertNotIn("反応がまだ見えていません",
                         drafts["p2"])
        self.assertIn("期限が近づいています", drafts["p3"])
        # 英語でも1通にまとまり slot・開始日は入らない
        en = kit.summarize(data, as_of=AS_OF, lang="en")
        self.assertEqual(en["outreach_queue_lang"], "en")
        en_draft = {e["slot"]: e["draft"]
                    for e in en["outreach_queue"]}["p1"]
        self.assertIn("combining everything into one message",
                      en_draft)
        self.assertIn("About where setup is stuck", en_draft)
        self.assertIn("Day 7 check-in (due 2026-12-08, "
                      "the deadline has passed)", en_draft)
        self.assertIn("10 days since you started", en_draft)
        self.assertNotIn("p1", en_draft)
        self.assertNotIn("2026-12-01", en_draft)
        # 本文表示と CLI JSON にも下書きが出る
        text = kit.render_text(data, as_of=AS_OF)
        self.assertIn(f"  下書き: {draft}", text)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["outreach_queue"][0]["draft"], draft)
            self.assertEqual(payload["outreach_queue_lang"], "ja")
            self.assertFalse(payload["outreach_queue_sent"])


    def test_today_first_outreach_points_at_queue_head(self):
        # 先頭は支援要の詰まり、2番目は反応ゼロだけ
        p1 = started("p1", setup=None, reactions=(1, 0, 0),
                     day7="continuing", stuck=[{
                         "step": "init",
                         "category": "baseline_empty",
                         "minutes_lost": 20, "resolved": False,
                         "help_needed": True}])
        for entry in p1["checklist"]:
            if entry["step"] == "init":
                entry.update(status="blocked", minutes=None)
        p2 = started("p2", day7="continuing")
        data = doc(p2, p1)
        s = kit.summarize(data, as_of=AS_OF)
        self.assertEqual(
            [e["slot"] for e in s["outreach_queue"]],
            ["p1", "p2"])
        today = s["today_first_outreach"]
        self.assertEqual(today["slot"], "p1")
        self.assertEqual(today["priority"], 1)
        self.assertEqual(today["days_since_start"], 10)
        self.assertEqual(today["reasons"], ["unresolved_stuck"])
        self.assertEqual(today["draft_ref"],
                         "outreach_queue[0].draft")
        self.assertEqual(today["remaining_partners"], 1)
        # 下書きは複写せず既存のものを指すだけ
        self.assertNotIn("draft", today)
        self.assertFalse(s["today_first_outreach_sent"])
        self.assertEqual(s["today_first_outreach_lang"], "ja")
        text = kit.render_text(data, as_of=AS_OF)
        self.assertIn(
            "今日の一手: p1 へ声かけ1件だけ"
            " (開始10日、理由: 未解決の詰まり。"
            "下書きは下の声かけ先一覧1番の下書きを使う。"
            "残り1人は今日の一手に含めない。"
            "送信は本人の承認後)", text)
        # 今日の一手は一覧より前に出て、下書きは一覧で1回だけ
        self.assertLess(text.index("今日の一手"),
                        text.index("声かけ先一覧"))
        self.assertEqual(
            text.count(s["outreach_queue"][0]["draft"]), 1)
        # 英語でも先頭だけを指し、言語が付く
        en = kit.summarize(data, as_of=AS_OF, lang="en")
        self.assertEqual(en["today_first_outreach_lang"], "en")
        self.assertEqual(
            en["today_first_outreach"]["slot"], "p1")
        self.assertNotIn("draft", en["today_first_outreach"])
        # 対象が無ければ今日の一手もなし
        p3 = started("p3", reactions=(1, 0, 0),
                     day7="continuing")
        none = kit.summarize(doc(p3), as_of=AS_OF)
        self.assertIsNone(none["today_first_outreach"])
        self.assertIn(
            "今日の一手: なし (声かけ先一覧に対象なし)",
            kit.render_text(doc(p3), as_of=AS_OF))
        # CLI JSON にも同じ形で出る
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["today_first_outreach"], today)
            self.assertFalse(
                payload["today_first_outreach_sent"])

    def test_today_first_record_after_outreach_guide(self):
        # 詰まりが理由なら reactions / fix_kinds に加え
        # stuck と checklist の欄を出し、記録先は slot 行
        p1 = started("p1", setup=None, reactions=(1, 0, 0),
                     day7="continuing", stuck=[{
                         "step": "init",
                         "category": "baseline_empty",
                         "minutes_lost": 20, "resolved": False,
                         "help_needed": True}])
        for entry in p1["checklist"]:
            if entry["step"] == "init":
                entry.update(status="blocked", minutes=None)
        data = doc(p1)
        rec = kit.summarize(data, as_of=AS_OF)[
            "today_first_outreach"]["record_after_outreach"]
        self.assertEqual(rec["record_to"], "partners[p1]")
        self.assertEqual(
            [f["field"] for f in rec["fields"]],
            ["reactions", "fix_kinds", "stuck", "checklist"])
        self.assertEqual(rec["fields"][0]["categories"],
                         ["ok", "fix", "stop"])
        self.assertEqual(rec["fields"][1]["categories"],
                         ["judgment", "wording", "unspecified"])
        self.assertEqual(rec["no_reply"], "record_nothing")
        self.assertFalse(rec["free_text"])
        # 本文には記録先・無返信の扱い・記録後の確認
        # 1コマンド (空白入りパスは引用、言語引き継ぎ)
        text = kit.render_text(
            data, as_of=AS_OF, lang="en",
            file_path="/tmp/my kit.json")
        self.assertIn("声かけ後の記録:", text)
        self.assertIn("partners[p1]", text)
        self.assertIn("無返信は反応に数えず", text)
        self.assertIn(
            "orina partner-kit-check --file '/tmp/my kit.json'"
            " --as-of 2026-12-11 --lang en", text)
        # Day 7 期限だけが理由なら day7 欄を出し、
        # stuck / checklist は出さない
        p2 = started("p2", reactions=(1, 0, 0))
        rec2 = kit.summarize(doc(p2), as_of=AS_OF)[
            "today_first_outreach"]["record_after_outreach"]
        self.assertEqual(
            [f["field"] for f in rec2["fields"]],
            ["reactions", "fix_kinds", "day7"])
        self.assertEqual(
            rec2["fields"][2]["categories"],
            ["continuing", "stopped", "undecided"])
        # 対象なしでは記録案内も出さない
        p3 = started("p3", reactions=(1, 0, 0),
                     day7="continuing")
        self.assertNotIn(
            "声かけ後の記録:",
            kit.render_text(doc(p3), as_of=AS_OF))

    def test_today_first_verify_after_recording_one_line(self):
        # 反応ゼロ+詰まり: 反応だけ記録しても詰まり理由で
        # 声かけ先に残るのが正常。確認1行はその条件つき
        p1 = started("p1", setup=None, reactions=(0, 0, 0),
                     day7="continuing", stuck=[{
                         "step": "init",
                         "category": "baseline_empty",
                         "minutes_lost": 20, "resolved": False,
                         "help_needed": True}])
        for entry in p1["checklist"]:
            if entry["step"] == "init":
                entry.update(status="blocked", minutes=None)
        other = started("p2", reactions=(2, 0, 0),
                        day7="continuing")
        data = doc(p1, other)
        verify = kit.summarize(data, as_of=AS_OF)[
            "today_first_outreach"]["record_after_outreach"][
                "verify_after_recording"]
        self.assertEqual(
            (verify["reactions_total_before"],
             verify["reactions_total_after_reply"],
             verify["slot_reactions_before"],
             verify["slot_reactions_after_reply"]),
            (2, 3, 0, 1))
        self.assertEqual(
            [(c["reason"], c["removed_when"])
             for c in verify["reason_checks"]],
            [("unresolved_stuck", "stuck_resolved_recorded"),
             ("zero_reaction", "reaction_recorded")])
        text = kit.render_text(data, as_of=AS_OF)
        line = [ln for ln in text.splitlines()
                if ln.startswith("記録後の確認1行:")]
        self.assertEqual(len(line), 1)
        self.assertIn("反応合計 2→3 件 (p1 分 0→1 件)", line[0])
        self.assertIn("help_needed のまま残るのは正常", line[0])
        self.assertIn("反応合計が増えていなければ記録漏れ",
                      line[0])
        # 案内どおり反応だけ記録すると合計は3件になり、
        # 反応ゼロ理由は消えて詰まり理由だけで残る
        p1["reactions"]["ok"] = 1
        after = kit.summarize(data, as_of=AS_OF)
        self.assertEqual(after["reactions_total"], 3)
        self.assertEqual(
            [(e["slot"], e["reasons"])
             for e in after["outreach_queue"]],
            [("p1", ["unresolved_stuck"])])
        # 詰まりも resolved と記録すれば声かけ先から外れる
        p1["stuck"][0]["resolved"] = True
        done = kit.summarize(data, as_of=AS_OF)
        self.assertEqual(done["outreach_queue"], [])
        self.assertIsNone(done["today_first_outreach"])
        # 期限理由は継続の記録で消え、stopped の条件も出す
        p3 = started("p3", reactions=(1, 0, 0))
        checks = kit.summarize(doc(p3), as_of=AS_OF)[
            "today_first_outreach"]["record_after_outreach"][
                "verify_after_recording"]["reason_checks"]
        self.assertEqual(checks, [{
            "reason": "milestone_due",
            "removed_when": "continuation_recorded",
            "slot_removed_when": "stopped_recorded"}])

    def test_today_first_deadline_draft_condition(self):
        # 期限理由だけが今日の一手: 下書き本文と記録側の
        # 条件の両方に、継続・未定で期限理由が消え停止で
        # 声かけ先自体から外れることを添える
        p1 = started("p1", reactions=(1, 0, 0))
        data = doc(p1)
        s = kit.summarize(data, as_of=AS_OF)
        today = s["today_first_outreach"]
        self.assertEqual(today["reasons"], ["milestone_due"])
        self.assertEqual(today["draft_milestone_note"], {
            "milestone": "day7",
            "continuing_or_undecided_recorded":
                "this_deadline_reason_removed",
            "other_reasons_may_keep_slot": False,
            "stopped_recorded":
                "slot_removed_from_outreach_queue",
            "no_reply": "stays_on_outreach_queue",
            "draft_states_condition": True})
        draft = s["outreach_queue"][0]["draft"]
        self.assertIn("この期限の確認は繰り返しません", draft)
        self.assertIn("以降の声かけはしません", draft)
        en = kit.summarize(data, as_of=AS_OF, lang="en")
        en_draft = en["outreach_queue"][0]["draft"]
        self.assertIn("not repeat this deadline check",
                      en_draft)
        self.assertIn("will not check in again", en_draft)
        text = kit.render_text(data, as_of=AS_OF)
        line = [ln for ln in text.splitlines()
                if ln.startswith("下書きに添える条件")]
        self.assertEqual(len(line), 1)
        self.assertIn("continuing / undecided を day7 へ記録",
                      line[0])
        self.assertIn("理由が全部消えれば声かけ先から外れる",
                      line[0])
        self.assertIn("無返信では外れない", line[0])
        # 条件どおり記録すると実際に外れる (継続・未定・停止)
        for value in ("continuing", "undecided", "stopped"):
            p = started("p1", reactions=(1, 0, 0), day7=value)
            after = kit.summarize(doc(p), as_of=AS_OF)
            self.assertEqual(after["outreach_queue"], [], value)
        # 他の理由も残る場合は継続・未定では期限理由だけ
        # 消えて残り、停止では理由によらず外れる
        stuck = [{"step": "init",
                  "category": "baseline_empty",
                  "minutes_lost": 20, "resolved": False,
                  "help_needed": True}]
        p2 = started("p2", setup=None, reactions=(1, 0, 0),
                     stuck=stuck)
        for entry in p2["checklist"]:
            if entry["step"] == "init":
                entry.update(status="blocked", minutes=None)
        mixed = kit.summarize(doc(p2), as_of=AS_OF)
        note = mixed["today_first_outreach"][
            "draft_milestone_note"]
        self.assertTrue(note["other_reasons_may_keep_slot"])
        self.assertIn(
            "他の理由が残れば声かけ先には残る",
            kit.render_text(doc(p2), as_of=AS_OF))
        p2["day7"] = "continuing"
        after = kit.summarize(doc(p2), as_of=AS_OF)
        self.assertEqual(
            [(e["slot"], e["reasons"])
             for e in after["outreach_queue"]],
            [("p2", ["unresolved_stuck"])])
        p2["day7"] = "stopped"
        after = kit.summarize(doc(p2), as_of=AS_OF)
        self.assertEqual(after["outreach_queue"], [])
        # 期限理由が無い今日の一手では条件を出さない
        p3 = started("p3", setup=None, reactions=(1, 0, 0),
                     day7="continuing", stuck=stuck)
        for entry in p3["checklist"]:
            if entry["step"] == "init":
                entry.update(status="blocked", minutes=None)
        s3 = kit.summarize(doc(p3), as_of=AS_OF)
        self.assertIsNone(
            s3["today_first_outreach"]["draft_milestone_note"])
        self.assertNotIn(
            "下書きに添える条件 (期限理由)",
            kit.render_text(doc(p3), as_of=AS_OF))

    def test_today_first_stuck_draft_condition(self):
        # 詰まり理由だけが今日の一手: 下書き本文と記録側の
        # 条件の両方に、全て resolved の記録で詰まり理由が
        # 消え、一部だけ・help_needed では残ることを添える
        stuck = [
            {"step": "init", "category": "baseline_empty",
             "minutes_lost": 20, "resolved": False,
             "help_needed": True},
            {"step": "install", "category": "python_version",
             "minutes_lost": 10, "resolved": False,
             "help_needed": False}]

        def partner(day7="continuing"):
            p = started("p1", setup=None, reactions=(1, 0, 0),
                        day7=day7,
                        stuck=[dict(s) for s in stuck])
            for entry in p["checklist"]:
                if entry["step"] in ("init", "install"):
                    entry.update(status="blocked", minutes=None)
            return p

        p1 = partner()
        data = doc(p1)
        s = kit.summarize(data, as_of=AS_OF)
        today = s["today_first_outreach"]
        self.assertEqual(today["reasons"], ["unresolved_stuck"])
        self.assertEqual(today["draft_stuck_note"], {
            "unresolved_count": 2,
            "all_resolved_recorded":
                "this_stuck_reason_removed",
            "partially_resolved_or_help_needed_recorded":
                "stuck_reason_stays",
            "other_reasons_may_keep_slot": False,
            "no_reply": "stays_on_outreach_queue",
            "draft_states_condition": True})
        draft = s["outreach_queue"][0]["draft"]
        self.assertIn("この詰まりの確認は繰り返しません", draft)
        self.assertIn("残る分だけ確認を続けます", draft)
        en = kit.summarize(data, as_of=AS_OF, lang="en")
        en_draft = en["outreach_queue"][0]["draft"]
        self.assertIn("not repeat this stuck check", en_draft)
        self.assertIn("only what remains", en_draft)
        text = kit.render_text(data, as_of=AS_OF)
        line = [ln for ln in text.splitlines()
                if ln.startswith("下書きに添える条件 (詰まり理由)")]
        self.assertEqual(len(line), 1)
        self.assertIn("未解決2件すべてを resolved と記録", line[0])
        self.assertIn("一部だけの resolved や help_needed",
                      line[0])
        self.assertIn("無返信では外れない", line[0])
        # 一部だけ resolved では詰まり理由が残り、未解決は1件
        p1["stuck"][0]["resolved"] = True
        after = kit.summarize(data, as_of=AS_OF)
        self.assertEqual(
            [(e["slot"], e["reasons"])
             for e in after["outreach_queue"]],
            [("p1", ["unresolved_stuck"])])
        self.assertEqual(
            after["today_first_outreach"]["draft_stuck_note"]
            ["unresolved_count"], 1)
        # 全て resolved と記録すれば声かけ先から外れる
        p1["stuck"][1]["resolved"] = True
        done = kit.summarize(data, as_of=AS_OF)
        self.assertEqual(done["outreach_queue"], [])
        self.assertIsNone(done["today_first_outreach"])
        # 他の理由も残る場合は全て resolved でもその理由で残る
        p2 = partner(day7="not_reached")
        mixed = kit.summarize(doc(p2), as_of=AS_OF)
        note = mixed["today_first_outreach"]["draft_stuck_note"]
        self.assertTrue(note["other_reasons_may_keep_slot"])
        self.assertIn(
            "他の理由が残れば声かけ先には残る",
            kit.render_text(doc(p2), as_of=AS_OF))
        for entry in p2["stuck"]:
            entry["resolved"] = True
        after = kit.summarize(doc(p2), as_of=AS_OF)
        self.assertEqual(
            [(e["slot"], e["reasons"])
             for e in after["outreach_queue"]],
            [("p1", ["milestone_due"])])
        # 詰まり理由が無い今日の一手では条件を出さない
        p3 = started("p3", reactions=(1, 0, 0))
        s3 = kit.summarize(doc(p3), as_of=AS_OF)
        self.assertIsNone(
            s3["today_first_outreach"]["draft_stuck_note"])
        self.assertNotIn(
            "下書きに添える条件 (詰まり理由)",
            kit.render_text(doc(p3), as_of=AS_OF))
        self.assertNotIn(
            "この詰まりの確認は繰り返しません",
            s3["outreach_queue"][0]["draft"])

    def test_today_first_zero_reaction_draft_condition(self):
        # 反応ゼロ理由だけが今日の一手: 下書き本文と記録側の
        # 条件の両方に、返信を反応として記録すれば反応ゼロ
        # 理由が消え、無返信では外れないことを添える
        p1 = started("p1", day7="continuing")
        data = doc(p1)
        s = kit.summarize(data, as_of=AS_OF)
        today = s["today_first_outreach"]
        self.assertEqual(today["reasons"], ["zero_reaction"])
        self.assertEqual(today["draft_zero_reaction_note"], {
            "zero_reaction_days": 10,
            "reaction_recorded":
                "this_zero_reaction_reason_removed",
            "other_reasons_may_keep_slot": False,
            "no_reply": "stays_on_outreach_queue",
            "draft_states_condition": True})
        draft = s["outreach_queue"][0]["draft"]
        self.assertIn("この反応ゼロの確認は繰り返しません", draft)
        # 反応ゼロ単独の下書きにも同じ条件を入れる
        self.assertIn(
            "この反応ゼロの確認は繰り返しません",
            s["zero_reaction_outreach"][0]["draft"])
        en = kit.summarize(data, as_of=AS_OF, lang="en")
        self.assertIn("not repeat this no-reaction check",
                      en["outreach_queue"][0]["draft"])
        self.assertIn("not repeat this no-reaction check",
                      en["zero_reaction_outreach"][0]["draft"])
        text = kit.render_text(data, as_of=AS_OF)
        line = [ln for ln in text.splitlines()
                if ln.startswith("下書きに添える条件 (反応ゼロ理由)")]
        self.assertEqual(len(line), 1)
        self.assertIn("反応ゼロ10日で、返信を反応として1件記録",
                      line[0])
        self.assertIn("理由が全部消えれば声かけ先から外れる",
                      line[0])
        self.assertIn("無返信では外れず", line[0])
        # 条件どおり反応を1件記録すれば実際に外れる
        p1["reactions"]["ok"] = 1
        done = kit.summarize(data, as_of=AS_OF)
        self.assertEqual(done["outreach_queue"], [])
        self.assertIsNone(done["today_first_outreach"])
        # 他の理由も残る場合は反応の記録でゼロ理由だけ消える
        p2 = started("p2")  # Day 7 期限も併存
        mixed = kit.summarize(doc(p2), as_of=AS_OF)
        note = mixed["today_first_outreach"][
            "draft_zero_reaction_note"]
        self.assertTrue(note["other_reasons_may_keep_slot"])
        self.assertIn(
            "他の理由が残れば声かけ先には残る",
            kit.render_text(doc(p2), as_of=AS_OF))
        p2["reactions"]["fix"] = 1
        p2["fix_kinds"]["unspecified"] = 1
        after = kit.summarize(doc(p2), as_of=AS_OF)
        self.assertEqual(
            [(e["slot"], e["reasons"])
             for e in after["outreach_queue"]],
            [("p2", ["milestone_due"])])
        # 反応ゼロ理由が無い今日の一手では条件を出さない
        p3 = started("p3", reactions=(1, 0, 0))
        s3 = kit.summarize(doc(p3), as_of=AS_OF)
        self.assertIsNone(
            s3["today_first_outreach"]["draft_zero_reaction_note"])
        self.assertNotIn(
            "下書きに添える条件 (反応ゼロ理由)",
            kit.render_text(doc(p3), as_of=AS_OF))
        self.assertNotIn(
            "この反応ゼロの確認は繰り返しません",
            s3["outreach_queue"][0]["draft"])

    def test_today_first_draft_reason_order_when_multiple(self):
        # 理由が複数併存するとき、下書きで触れる順番は
        # 詰まり→期限→反応ゼロの1つだけを提示し、下書き
        # 本文 (日英) の並びと一致させる。理由1つでは出さない
        stuck = [{"step": "init", "category": "baseline_empty",
                  "minutes_lost": 10, "resolved": False,
                  "help_needed": True}]
        p1 = started("p1", setup=None, stuck=stuck)
        for entry in p1["checklist"]:
            if entry["step"] == "init":
                entry.update(status="blocked", minutes=None)
        data = doc(p1)
        s = kit.summarize(data, as_of=AS_OF)
        today = s["today_first_outreach"]
        self.assertEqual(today["reasons"], [
            "unresolved_stuck", "milestone_due",
            "zero_reaction"])
        order = today["draft_reason_order"]
        self.assertEqual(order["order"], [
            "unresolved_stuck", "milestone_due",
            "zero_reaction"])
        self.assertEqual(
            (order["reason_count"], order["single_order"],
             order["draft_follows_order"],
             order["other_orders_included"], order["sent"]),
            (3, True, True, False, False))
        draft = s["outreach_queue"][0]["draft"]
        self.assertLess(draft.index("導入で詰まっている点"),
                        draft.index("Day 7 の確認"))
        self.assertLess(draft.index("Day 7 の確認"),
                        draft.index("反応がまだ見えていません"))
        en = kit.summarize(data, as_of=AS_OF, lang="en")
        en_draft = en["outreach_queue"][0]["draft"]
        self.assertLess(en_draft.index("where setup is stuck"),
                        en_draft.index("Day 7 check-in"))
        self.assertLess(en_draft.index("Day 7 check-in"),
                        en_draft.index("no reaction is on record"))
        text = kit.render_text(data, as_of=AS_OF)
        line = [ln for ln in text.splitlines()
                if ln.startswith("下書きで触れる理由の順番")]
        self.assertEqual(len(line), 1)
        self.assertIn(
            "未解決の詰まり → Day 7/14 期限 → 反応ゼロ"
            " の3理由をこの順番だけで触れる", line[0])
        self.assertIn("別の順番は使わず", line[0])
        # 2理由でも同じ順番の部分列だけを出す
        p2 = started("p2")
        mixed = kit.summarize(doc(p2), as_of=AS_OF)
        self.assertEqual(
            mixed["today_first_outreach"]["draft_reason_order"]
            ["order"], ["milestone_due", "zero_reaction"])
        # 理由が1つだけなら順番の提示は出さない
        p3 = started("p3", day7="continuing")
        single = kit.summarize(doc(p3), as_of=AS_OF)
        self.assertIsNone(
            single["today_first_outreach"]["draft_reason_order"])
        self.assertNotIn("下書きで触れる理由の順番",
                         kit.render_text(doc(p3), as_of=AS_OF))

    def test_today_first_reason_order_verify_after_recording(self):
        # 複数理由の下書きを順番どおり送った後は、理由ごとの
        # 記録で残る理由が元の順番のどこかを1行で確かめる
        # (残りを詰め直さない)。stopped は位置によらず外れる
        def partner(**kw):
            stuck = [{"step": "init",
                      "category": "baseline_empty",
                      "minutes_lost": 10,
                      "resolved": kw.pop("resolved", False),
                      "help_needed": True}]
            p = started(
                "p1",
                setup=25 if stuck[0]["resolved"] else None,
                stuck=stuck, **kw)
            if not stuck[0]["resolved"]:
                for entry in p["checklist"]:
                    if entry["step"] == "init":
                        entry.update(status="blocked",
                                     minutes=None)
            return p

        s = kit.summarize(doc(partner()), as_of=AS_OF)
        verify = s["today_first_outreach"][
            "draft_reason_order"]["verify_after_recording"]
        self.assertEqual(verify, {
            "positions": [
                {"position": 1, "reason": "unresolved_stuck",
                 "removed_when": "stuck_resolved_recorded",
                 "remaining_positions_if_removed": [2, 3],
                 "remaining_reasons_if_removed": [
                     "milestone_due", "zero_reaction"]},
                {"position": 2, "reason": "milestone_due",
                 "removed_when": "continuation_recorded",
                 "remaining_positions_if_removed": [1, 3],
                 "remaining_reasons_if_removed": [
                     "unresolved_stuck", "zero_reaction"]},
                {"position": 3, "reason": "zero_reaction",
                 "removed_when": "reaction_recorded",
                 "remaining_positions_if_removed": [1, 2],
                 "remaining_reasons_if_removed": [
                     "unresolved_stuck", "milestone_due"]}],
            "remaining_reasons_keep_original_positions": True,
            "all_removed_means": "off_outreach_queue",
            "stopped_recorded_means":
                "off_outreach_queue_regardless_of_"
                "remaining_positions"})
        text = kit.render_text(doc(partner()), as_of=AS_OF)
        line = [ln for ln in text.splitlines() if ln.startswith(
            "順番どおり送った後の記録確認1行:")]
        self.assertEqual(len(line), 1)
        self.assertIn(
            "1番目 未解決の詰まりをresolved と記録して消せば"
            "残りは 2番目 Day 7/14 期限・3番目 反応ゼロ",
            line[0])
        self.assertIn(
            "2番目 Day 7/14 期限をcontinuing / undecided を"
            "記録して消せば残りは 1番目 未解決の詰まり・"
            "3番目 反応ゼロ", line[0])
        self.assertIn(
            "3番目 反応ゼロを反応を記録して消せば残りは "
            "1番目 未解決の詰まり・2番目 Day 7/14 期限",
            line[0])
        self.assertIn("stopped を記録すれば残りの位置に"
                      "よらず声かけ先自体から外れる", line[0])
        self.assertIn("元の順番の位置のままで詰め直さず",
                      line[0])
        # 理由ごとに1つだけ記録すると、残りは提示どおりになる
        cases = [
            (partner(resolved=True),
             ["milestone_due", "zero_reaction"]),
            (partner(day7="continuing"),
             ["unresolved_stuck", "zero_reaction"]),
            (partner(reactions=(1, 0, 0)),
             ["unresolved_stuck", "milestone_due"])]
        for p, remaining in cases:
            after = kit.summarize(doc(p), as_of=AS_OF)
            self.assertEqual(
                after["today_first_outreach"]["reasons"],
                remaining)
        # stopped・全部記録では声かけ先自体から外れる
        for p in (partner(day7="stopped"),
                  partner(resolved=True, day7="continuing",
                          reactions=(1, 0, 0))):
            after = kit.summarize(doc(p), as_of=AS_OF)
            self.assertIsNone(after["today_first_outreach"])
        # 2理由では残りは元の位置の1理由だけ、1理由では出ない
        two = kit.summarize(doc(started("p2")), as_of=AS_OF)
        two_verify = two["today_first_outreach"][
            "draft_reason_order"]["verify_after_recording"]
        self.assertEqual(
            [(p["position"],
              p["remaining_positions_if_removed"])
             for p in two_verify["positions"]],
            [(1, [2]), (2, [1])])
        single = kit.summarize(
            doc(started("p3", day7="continuing")), as_of=AS_OF)
        self.assertIsNone(
            single["today_first_outreach"]["draft_reason_order"])
        self.assertNotIn(
            "順番どおり送った後の記録確認1行:",
            kit.render_text(doc(started(
                "p3", day7="continuing")), as_of=AS_OF))

    def test_next_outreach_condition_when_no_today_first(self):
        # Day 7 済み・反応あり: 次は Day 14 確認窓 (期限2日前)
        p1 = started("p1", reactions=(1, 0, 0),
                     day7="continuing")
        s = kit.summarize(doc(p1), as_of=AS_OF)
        self.assertIsNone(s["today_first_outreach"])
        self.assertEqual(s["next_outreach_condition"], {
            "earliest_on": "2026-12-13",
            "days_until": 2,
            "triggers": [{
                "reason": "milestone_due",
                "milestone": "day14", "partners": 1}],
            "immediate_trigger": "unresolved_stuck_recorded",
            "needs_new_partner_start": False})
        self.assertFalse(s["next_outreach_condition_sent"])
        text = kit.render_text(doc(p1), as_of=AS_OF)
        line = [ln for ln in text.splitlines()
                if ln.startswith("次の声かけ候補の条件1行:")]
        self.assertEqual(len(line), 1)
        self.assertIn("2026-12-13 (2日後)", line[0])
        self.assertIn("Day 14 期限の確認窓", line[0])
        self.assertIn("未解決の詰まりが記録された時点", line[0])
        self.assertIn("送信は本人の承認後", line[0])
        # 同じ日に反応ゼロ7日と期限窓が重なれば両方を1行へ
        p2 = started("p2", reactions=(0, 0, 0),
                     day7="continuing", day14="continuing")
        p2["started_on"] = "2026-12-06"
        both = kit.summarize(doc(p1, p2), as_of=AS_OF)
        self.assertEqual(
            both["next_outreach_condition"]["triggers"],
            [{"reason": "milestone_due", "milestone": "day14",
              "partners": 1},
             {"reason": "zero_reaction", "partners": 1}])
        # 日付で入る候補が無ければ詰まりの記録だけが条件
        p3 = started("p3", reactions=(1, 0, 0),
                     day7="continuing", day14="continuing")
        none_dated = kit.summarize(doc(p3), as_of=AS_OF)
        self.assertIsNone(
            none_dated["next_outreach_condition"]["earliest_on"])
        self.assertIn(
            "日付で入る候補はなく、未解決の詰まりが記録された時点",
            kit.render_text(doc(p3), as_of=AS_OF))
        # stopped 済み・未開始だけでは既存記録から候補はできない
        p4 = started("p4", reactions=(1, 0, 0),
                     day7="stopped", day14="stopped")
        stopped = kit.summarize(doc(p4), as_of=AS_OF)
        self.assertTrue(stopped["next_outreach_condition"][
            "needs_new_partner_start"])
        self.assertIn(
            "新しい partner の開始が記録されてから",
            kit.render_text(doc(p4), as_of=AS_OF))
        self.assertTrue(kit.summarize(
            kit.template(), as_of=AS_OF)[
                "next_outreach_condition"][
                    "needs_new_partner_start"])
        # 今日の一手があるときは条件を出さない。CLI JSON も同じ
        p5 = started("p5", reactions=(0, 0, 0),
                     day7="continuing")
        has_today = kit.summarize(doc(p5), as_of=AS_OF)
        self.assertIsNotNone(has_today["today_first_outreach"])
        self.assertIsNone(has_today["next_outreach_condition"])
        self.assertNotIn(
            "次の声かけ候補の条件1行:",
            kit.render_text(doc(p5), as_of=AS_OF))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc(p1), f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["next_outreach_condition"],
                s["next_outreach_condition"])
            self.assertFalse(
                payload["next_outreach_condition_sent"])

    def test_setup_fix_priority_ranks_by_minutes_count_partners(self):
        def stuck(step, category, minutes, resolved=False,
                  help_needed=False):
            return {"step": step, "category": category,
                    "minutes_lost": minutes, "resolved": resolved,
                    "help_needed": help_needed}
        # config: 2件・2人・合計30分 (うち未解決1件/10分)
        # docs_unclear: 1件・30分。分数同点では件数が多い方が先
        # permission: 解決済み・stopped 済みでも手順改善の
        # 材料として数える (声かけ対象とは分ける)
        p1 = started("p1", setup=60, stuck=[
            stuck("notify_draft", "config", 20, resolved=True,
                  help_needed=True),
            stuck("report", "docs_unclear", 30)])
        p2 = started("p2", stuck=[
            stuck("notify_draft", "config", 10)])
        p3 = started("p3", day7="stopped", day14="stopped",
                     stuck=[stuck("install", "permission", 5,
                                  resolved=True)])
        data = doc(p3, p2, p1)
        s = kit.summarize(data, as_of=AS_OF)
        self.assertEqual(s["setup_fix_priority_count"], 3)
        self.assertEqual(s["setup_fix_priority_minutes_lost"], 65)
        self.assertEqual(
            [(a["priority"], a["step"], a["category"],
              a["count"], a["partners"], a["minutes_lost"],
              a["unresolved_count"],
              a["unresolved_minutes_lost"],
              a["help_needed_count"])
             for a in s["setup_fix_priority"]],
            [(1, "notify_draft", "config", 2, 2, 30, 1, 10, 1),
             (2, "report", "docs_unclear", 1, 1, 30, 1,
              30, 0),
             (3, "install", "permission", 1, 1, 5, 0, 0, 0)])
        # slot は集計へ残さない。次の一手は分類の案内
        for a in s["setup_fix_priority"]:
            self.assertNotIn("slot", a)
            self.assertNotIn("slots", a)
            self.assertTrue(a["next_action"])
        text = kit.render_text(data, as_of=AS_OF)
        self.assertIn("導入手順を直す順番 3 分類 (失った合計65分",
                      text)
        self.assertIn(
            "- 1. notify_draft/config (2件・2人・失った30分・"
            "未解決1件/10分・支援が要った1件)", text)
        # 英語では次の一手だけ英語になる
        en = kit.summarize(data, as_of=AS_OF, lang="en")
        self.assertEqual(en["setup_fix_priority_lang"], "en")
        self.assertNotEqual(
            en["setup_fix_priority"][0]["next_action"],
            s["setup_fix_priority"][0]["next_action"])
        # 詰まりが無ければ空で「なし」と出す
        empty = kit.summarize(doc(started("p1")), as_of=AS_OF)
        self.assertEqual(empty["setup_fix_priority"], [])
        self.assertIn("導入手順を直す順番: なし (詰まり記録なし)",
                      kit.render_text(doc(started("p1")),
                                      as_of=AS_OF))
        # CLI JSON にも同じ順番が出る
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                [a["category"]
                 for a in payload["setup_fix_priority"]],
                ["config", "docs_unclear", "permission"])

    def test_next_partner_checklist_from_top_fix_categories(self):
        def stuck(step, category, minutes):
            return {"step": step, "category": category,
                    "minutes_lost": minutes, "resolved": True,
                    "help_needed": False}
        # 直す順番: notify_draft/config 30分 > report/
        # docs_unclear 20分 > install/permission 10分 >
        # init/log_source_missing 1分 (上位3件に入らない)
        data = doc(
            started("p1", setup=60, stuck=[
                stuck("notify_draft", "config", 30),
                stuck("report", "docs_unclear", 20)]),
            started("p2", setup=60, stuck=[
                stuck("install", "permission", 10),
                stuck("init", "log_source_missing", 1)]))
        s = kit.summarize(data, as_of=AS_OF)
        items = s["next_partner_checklist_items"]
        # 選ぶのは上位3分類、並びは導入の段階順
        self.assertEqual(
            [(i["priority"], i["step"], i["category"])
             for i in items],
            [(3, "install", "permission"),
             (2, "report", "docs_unclear"),
             (1, "notify_draft", "config")])
        self.assertEqual(s["next_partner_checklist_limit"], 3)
        self.assertFalse(s["next_partner_checklist_sent"])
        draft = s["next_partner_checklist_draft"]
        self.assertEqual(draft.count("- [ ] "), 3)
        self.assertLess(draft.index("install:"),
                        draft.index("report:"))
        self.assertLess(draft.index("report:"),
                        draft.index("notify_draft:"))
        self.assertIn("専用 venv", draft)
        self.assertIn("生ログ・IP・トークンや設定の値は"
                      "送らないでください", draft)
        # 件数・分数・slot は案内文へ入れない
        for leaked in ("30分", "p1", "p2", "log_source_missing"):
            self.assertNotIn(leaked, draft)
        text = kit.render_text(data, as_of=AS_OF)
        self.assertIn("次回 partner 導入チェックリスト案内"
                      "下書き (直す順番の上位3分類", text)
        self.assertIn("  - [ ] install:", text)
        # 英語でも段階順・上位3件
        en = kit.summarize(data, as_of=AS_OF, lang="en")
        self.assertEqual(en["next_partner_checklist_lang"], "en")
        self.assertIn("Before you start Orina",
                      en["next_partner_checklist_draft"])
        self.assertIn("dedicated venv",
                      en["next_partner_checklist_draft"])
        # 詰まりが無ければ下書きは作らない
        empty = kit.summarize(doc(started("p1")), as_of=AS_OF)
        self.assertIsNone(empty["next_partner_checklist_draft"])
        self.assertEqual(empty["next_partner_checklist_items"], [])
        self.assertIn("次回 partner 導入チェックリスト案内"
                      "下書き: なし (詰まり記録なし)",
                      kit.render_text(doc(started("p1")),
                                      as_of=AS_OF))
        # CLI JSON にも出る
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kit.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["next_partner_checklist_draft"], draft)
            self.assertFalse(
                payload["next_partner_checklist_sent"])


class ConsentRecordingOnCopyTest(unittest.TestCase):
    def test_started_on_only_moves_to_one_started_zero_reactions(self):
        # 同意後に p1 へ started_on だけを書く記録を、実ファイルと
        # 同じ雛形のコピーで合成検証する。実反応は作らない。
        original = kit.template()
        copied = copy.deepcopy(original)
        copied["partners"][0]["started_on"] = "2026-12-11"
        changed = [key for key in copied["partners"][0]
                   if copied["partners"][0][key]
                   != original["partners"][0][key]]
        self.assertEqual(changed, ["started_on"])
        self.assertIsNone(original["partners"][0]["started_on"])

        before = kit.summarize(original, as_of=AS_OF)
        self.assertEqual((before["started"], before["placeholders"]),
                         (0, 1))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "partner-kit-copy.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(copied, f)
            out = io.StringIO()
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--json"],
                out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            s = json.loads(out.getvalue())
            # 開始1人へ進むが、反応・導入完了はまだ0のまま
            self.assertEqual((s["started"], s["placeholders"]), (1, 0))
            self.assertEqual(s["reactions_total"], 0)
            self.assertEqual(s["reactions"],
                             {"ok": 0, "fix": 0, "stop": 0})
            self.assertIsNone(s["false_positive_rate"])
            self.assertEqual(s["setup_completed"], 0)
            self.assertEqual(
                s["gate_details"]["setup_all_within_30"]
                ["collect_from"][0]["reason"], "setup_incomplete")
            # 次の候補は Day 7 確認窓 (開始+5日) として出る
            self.assertEqual(
                s["next_outreach_condition"]["earliest_on"],
                "2026-12-16")
            self.assertFalse(
                s["next_outreach_condition"]["needs_new_partner_start"])
            # 未来日付の開始は記録できない
            copied["partners"][0]["started_on"] = "2026-12-12"
            with open(path, "w", encoding="utf-8") as f:
                json.dump(copied, f)
            rc = orina_cli.main(
                ["partner-kit-check", "--file", path,
                 "--as-of", "2026-12-11", "--json"],
                out=io.StringIO(), err=io.StringIO())
            self.assertEqual(rc, 1)


class FirstCandidateReadinessDocTest(unittest.TestCase):
    def test_first_candidate_ready_owner_only_steps_remain(self):
        # design partner 文書は内部文書。公開ツリーには無いため、
        # ある場合だけ候補1件目の声かけ前確認を確かめる。
        root = os.path.abspath(os.path.join(
            os.path.dirname(__file__), ".."))
        path = os.path.join(root, "docs", "orina-design-partner.md")
        if not os.path.exists(path):
            self.skipTest("design partner 文書なし")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        section = text.split("## 候補1件目の声かけ前確認", 1)[1]
        section = section.split("\n## ", 1)[0]
        # 渡すものと反応記録の置き場が実測としてそろっている
        self.assertIn("orina-0.1.0-py3-none-any.whl", section)
        self.assertIn("354,673 バイト", section)
        self.assertIn("04edcdd490c8a865b170f8740101549f5e01043e8d7c88a7ddb3e19b75382050", section)
        # 記載が実ファイルとずれたら落ちる。wheel が無い環境
        # (公開ツリー未配置) では記載の確認だけに留める。
        wheel = os.path.join(
            root, "..", "orina-public", "dist",
            "orina-0.1.0-py3-none-any.whl")
        if os.path.exists(wheel):
            with open(wheel, "rb") as f:
                blob = f.read()
            self.assertIn(f"{len(blob):,} バイト", section)
            self.assertIn(hashlib.sha256(blob).hexdigest(), section)
        self.assertIn("data/partner-kit.json", section)
        self.assertIn("開始0人・反応0件", section)
        self.assertIn("未送信", section)
        # 相手の特定と送信は本人承認後で、実反応を捏造しない
        self.assertIn("相手の特定と送信は本人の承認後", section)
        self.assertIn("反応があったことにしない", section)
        self.assertIn("p1 を割り当て", section)
        # 同意後の記録はコピーで合成検証済みで、実ファイルは不変
        self.assertIn("実ファイルのコピーで合成検証済み", section)
        self.assertIn("開始0人→1人", section)
        self.assertIn("反応は0件のまま", section)
        self.assertIn("実ファイル自体は変えて", section)


class WriteKitFsyncTest(unittest.TestCase):
    def test_write_kit_fsyncs_file_then_parent_dir(self):
        # 本体 fsync だけでは新規ファイルのディレクトリ登録が
        # クラッシュで消えうる。親固定の失敗は成功にしない
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "kit.json")
            events, real = [], os.fsync
            def recording(fd):
                kind = ("dir" if stat.S_ISDIR(os.fstat(fd).st_mode)
                        else "file")
                events.append(f"fsync:{kind}")
                return real(fd)
            with mock.patch.object(os, "fsync", recording):
                kit.write_template(path)
            self.assertEqual(events, ["fsync:file", "fsync:dir"])
            self.assertEqual(
                stat.S_IMODE(os.stat(path).st_mode), 0o600)
            path2 = os.path.join(d, "kit2.json")
            calls = [0]
            def failing_dir(fd):
                calls[0] += 1
                if calls[0] == 2:
                    raise OSError("boom " + path2)
                return real(fd)
            with mock.patch.object(os, "fsync", failing_dir):
                with self.assertRaises(OSError) as ctx:
                    kit.write_template(path2)
            self.assertNotIn(path2, str(ctx.exception))
            self.assertTrue(os.path.exists(path2))

    def test_one_ready_channel_not_required_in_weekly_or_kit(self):
        # 片方だけ ready な導入先でも、weekly 表示と
        # partner-kit の通知案内がもう一方の設定を必須として
        # 提示しない (1経路で足りる設計と同じ物差し)
        url = ("https://discord.com/api/webhooks/"
               + "1" * 18 + "/" + "synthetic-token-" + "x" * 20)
        configs = [
            ({"discord_webhook_url": url}, ["discord"]),
            ({"line_channel_access_token": "synthetic-line-token",
              "line_to": "U" + "0123456789abcdef" * 2}, ["line"]),
        ]
        for config, ready in configs:
            diag = orina_notify.diagnose_delivery(config, {})
            self.assertEqual(diag["ready_channels"], ready)
            self.assertFalse(diag["both_channels_ready"])
            self.assertFalse(any(
                a.startswith("set_or_fix:")
                for a in diag["next_actions"]))
        now = datetime.datetime(
            2026, 12, 11, 2, 33,
            tzinfo=datetime.timezone(datetime.timedelta(hours=9)))
        rows = [{"action": orina_patrol.ACTION,
                 "decision": "boundary",
                 "rule_id": "R-ORINA-SECRET-PERMS",
                 "task_id": "p1",
                 "ts": (now - datetime.timedelta(days=1)).isoformat(
                     timespec="seconds"),
                 "detail": {}}]
        for lang in ("ja", "en"):
            weekly = orina_weekly.build_summary(
                rows, now=now, lang=lang)
            self.assertTrue(weekly["changed"])
            for word in ("Discord", "LINE", "set_or_fix"):
                self.assertNotIn(word, weekly["summary"])
        partner = started("p1", stuck=[{
            "step": "notify_draft",
            "category": "notification_setup",
            "minutes_lost": 4, "resolved": False,
            "help_needed": False}])
        for entry in partner["checklist"]:
            if entry["step"] == "notify_draft":
                entry.update(status="blocked", minutes=None)
        ja = kit.summarize(doc(partner), as_of=AS_OF, lang="ja")
        action = ja["unresolved_stuck_actions"][0]["next_action"]
        self.assertIn("どちらか1経路", action)
        self.assertIn("もう一方の設定は必須ではありません", action)
        self.assertIn("どちらか1経路",
                      ja["next_partner_checklist_draft"])
        self.assertIn("もう一方は必須ではありません",
                      ja["next_partner_checklist_draft"])
        en = kit.summarize(doc(partner), as_of=AS_OF, lang="en")
        action = en["unresolved_stuck_actions"][0]["next_action"]
        self.assertIn("One ready channel", action)
        self.assertIn("other channel is not required", action)
        self.assertIn("one ready channel",
                      en["next_partner_checklist_draft"])
        self.assertIn("other is not required",
                      en["next_partner_checklist_draft"])
        self.assertFalse(ja["executed"])
        self.assertFalse(en["executed"])


if __name__ == "__main__":
    unittest.main()
