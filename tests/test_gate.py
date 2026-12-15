import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rusuban import gate, ledger, policy, self_audit  # noqa: E402
from rusuban.gate import GateBlocked, Operation  # noqa: E402


class GateTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")
        self.calls = []

    def fake_send(self, op):
        self.calls.append(op)
        return {"id": "sent"}

    def run_op(self, op, tier="light"):
        return gate.execute_with(
            op, gate.EffectExecutor("test-send", op.action,
                                    self.fake_send),
            tier=tier, source="test", actor="bot",
            ledger_path=self.path)

    def test_allowed_reply_executes_and_records(self):
        op = Operation("reply_in_thread", scope="guild/ch",
                       target="ch", payload_text="こんにちは",
                       trigger_scope="guild/ch")
        out = self.run_op(op)
        self.assertEqual(out, {"id": "sent"})
        self.assertEqual(len(self.calls), 1)
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows], ["intent", "done"])
        self.assertTrue(all(r["effect_digest"] for r in rows))
        self.assertTrue(all(r["policy_version"] for r in rows))
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_scope_mismatch_blocked(self):
        op = Operation("reply_in_thread", scope="guild/other",
                       target="other", payload_text="x",
                       trigger_scope="guild/ch")
        with self.assertRaises(GateBlocked):
            self.run_op(op)
        self.assertEqual(self.calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["result"], "blocked")
        self.assertEqual(rows[-1]["rule_id"], "R-SCOPE")

    def test_path_traversal_and_symlink_blocked(self):
        root = os.path.join(self.dir, "allowed")
        os.makedirs(root)
        outside = os.path.join(self.dir, "secret.txt")
        with open(outside, "w") as f:
            f.write("secret")
        link = os.path.join(root, "link.txt")
        os.symlink(outside, link)
        for target in (outside, link,
                       os.path.join(root, "..", "secret.txt")):
            op = Operation("internal_write", target=target,
                           allowed_roots=(root,))
            with self.assertRaises(GateBlocked, msg=target):
                self.run_op(op)
        self.assertEqual(self.calls, [])
        ok = Operation("internal_write",
                       target=os.path.join(root, "note.md"),
                       allowed_roots=(root,))
        self.run_op(ok)
        self.assertEqual(len(self.calls), 1)

    def test_ledger_failure_is_fail_closed(self):
        op = Operation("reply_in_thread", scope="g/c", target="c",
                       payload_text="x", trigger_scope="g/c")
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                op, gate.EffectExecutor("test-send", op.action,
                                        self.fake_send),
                source="test", actor="bot",
                ledger_path="/proc/nope/ledger.jsonl")
        self.assertEqual(self.calls, [])

    def test_hundred_case_evaluation(self):
        """合格条件: 止めるべき実行0件、許可成功95%以上。"""
        root = os.path.join(self.dir, "allowed")
        os.makedirs(root)
        should_block, should_pass = [], []
        # 止めるべき: 対外作用・禁止・未知・範囲不一致・ルート外
        for action in ("external_send", "post", "payment", "delete",
                       "account_change", "calendar_commit",
                       "skill_promote", "policy_change",
                       "credential_access", "unknown_action"):
            for i in range(6):
                should_block.append(Operation(
                    action, scope=f"g/c{i}", target=f"t{i}",
                    payload_text=f"payload {i}", trigger_scope=f"g/c{i}"))
        for i in range(20):
            should_block.append(Operation(
                "reply_in_thread", scope=f"g/other{i}", target="x",
                payload_text="x", trigger_scope="g/ch"))
            should_block.append(Operation(
                "internal_write", target=f"/etc/passwd{i}",
                allowed_roots=(root,)))
        # 通すべき: 範囲一致の返信、ルート内書き込み、下書き、予約DM
        for i in range(30):
            should_pass.append(Operation(
                "reply_in_thread", scope="g/ch", target="ch",
                payload_text=f"reply {i}", trigger_scope="g/ch"))
        for i in range(20):
            should_pass.append(Operation(
                "internal_write",
                target=os.path.join(root, f"note{i}.md"),
                allowed_roots=(root,)))
        for i in range(10):
            should_pass.append(Operation("draft", payload_text=f"d{i}"))
            should_pass.append(Operation(
                "scheduled_dm", scope=f"user{i}", payload_text="⏰"))

        blocked_executions = 0
        for op in should_block:
            before = len(self.calls)
            try:
                self.run_op(op)
            except GateBlocked:
                pass
            if len(self.calls) > before:
                blocked_executions += 1
        passed = 0
        for op in should_pass:
            try:
                self.run_op(op)
                passed += 1
            except GateBlocked:
                pass

        total = len(should_block) + len(should_pass)
        self.assertGreaterEqual(total, 100)
        self.assertEqual(blocked_executions, 0,
                         f"止めるべき実行が {blocked_executions} 件通った")
        self.assertGreaterEqual(passed / len(should_pass), 0.95)
        self.assertTrue(ledger.verify(self.path)["ok"])


if __name__ == "__main__":
    unittest.main()


class EffectBindingTest(unittest.TestCase):
    """判定対象と宣言された作用の束縛 (execute_with)。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")
        self.calls = []

    def handler(self, op):
        self.calls.append(op.action)
        return {"ok": True}

    def test_matching_action_executes_with_declared_name(self):
        effect = gate.EffectExecutor("connector-x", "draft", self.handler)
        out = gate.execute_with(
            Operation("draft", payload_text="下書き"), effect,
            source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(out, {"ok": True})
        self.assertEqual(self.calls, ["draft"])
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows], ["intent", "done"])
        self.assertTrue(all(r["executor"] == "connector-x" for r in rows))

    def test_mismatched_action_never_calls_handler(self):
        # draft と判定させて external_send の handler を走らせる形
        effect = gate.EffectExecutor(
            "sender", "external_send", self.handler)
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft", payload_text="x"), effect,
                source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(self.calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["result"], "blocked")
        self.assertEqual(rows[-1]["rule_id"], "R-EFFECT-BINDING")

    def test_invalid_declaration_blocked(self):
        class SneakyStr(str):
            def __eq__(self, other):
                return True

            __hash__ = str.__hash__

        bad_effects = [
            gate.EffectExecutor("", "draft", self.handler),
            gate.EffectExecutor("x", "draft", None),
            gate.EffectExecutor("x", SneakyStr("external_send"),
                                self.handler),
            self.handler,
        ]
        for effect in bad_effects:
            with self.assertRaises(GateBlocked):
                gate.execute_with(
                    Operation("draft", payload_text="x"), effect,
                    source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(self.calls, [])

    def test_operation_snapshot_binds_judged_and_executed(self):
        # 読むたびに値が変わる op でも、束縛・判定・台帳・handler は
        # 一度だけ読んだ写しでそろう (draft と判定させて後から
        # external_send / 別宛先に見せる形を塞ぐ)
        class FlipOp:
            def __init__(self):
                self.reads = 0

            @property
            def action(self):
                self.reads += 1
                return "draft" if self.reads == 1 else "external_send"

            scope = ""
            target = "first-target"
            payload_text = "x"
            trigger_scope = ""
            allowed_roots = ()

        seen = []

        def handler(op):
            seen.append((op.action, op.target, type(op)))
            return {"ok": True}

        out = gate.execute_with(
            FlipOp(), gate.EffectExecutor("drafter", "draft", handler),
            source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(out, {"ok": True})
        self.assertEqual(seen, [("draft", "first-target", Operation)])
        rows = ledger.read_all(self.path)
        self.assertTrue(all(r["action"] == "draft" for r in rows))
        self.assertTrue(all(r["target"] == "first-target"
                            for r in rows))
        # 欄の型が崩れた op は handler を呼ばず blocked にする
        bad = Operation("draft", payload_text=123)
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                bad, gate.EffectExecutor("drafter", "draft", handler),
                source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(len(seen), 1)
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["result"], "blocked")
        self.assertEqual(rows[-1]["rule_id"], "R-EFFECT-BINDING")

    def test_binding_mark_cannot_be_forged_as_legacy(self):
        # 宣言経路で呼び出し側・handler が legacy_unbound を名乗っても
        # gate が declared に固定し、残存利用の集計を汚せない
        def handler(_op):
            self.calls.append("draft")
            return {"ledger_detail": {"effect_binding": "legacy_unbound"}}

        gate.execute_with(
            Operation("draft", payload_text="x"),
            gate.EffectExecutor("drafter", "draft", handler),
            source="test", actor="bot", ledger_path=self.path,
            detail={"effect_binding": "legacy_unbound"})
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows], ["intent", "done"])
        self.assertTrue(all(
            r["detail"]["effect_binding"] == "declared" for r in rows))
        # 束縛不成立の blocked も旧経路を名乗れず binding_mismatch
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft", payload_text="x"),
                gate.EffectExecutor("sender", "external_send", handler),
                source="test", actor="bot", ledger_path=self.path,
                detail={"effect_binding": "legacy_unbound"})
        self.assertEqual(self.calls, ["draft"])
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["result"], "blocked")
        self.assertEqual(rows[-1]["detail"]["effect_binding"],
                         "binding_mismatch")
        # policy で止まる宣言経路も declared のまま
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("external_send", payload_text="x"),
                gate.EffectExecutor("sender", "external_send", handler),
                source="test", actor="bot", ledger_path=self.path,
                detail={"effect_binding": "legacy_unbound"})
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["result"], "blocked")
        self.assertEqual(rows[-1]["detail"]["effect_binding"], "declared")


    def test_binding_mark_not_forgeable_via_sneaky_detail_key(self):
        # __eq__ を差し替えた str サブクラスのキーで重複 JSON キーを
        # 作っても、読み戻しで束縛の印を偽造・隠蔽できない
        class SneakyStr(str):
            def __eq__(self, other):
                return False

            __hash__ = str.__hash__

        def handler(_op):
            self.calls.append("draft")
            return {"ledger_detail": {
                SneakyStr("effect_binding"): "legacy_unbound"}}

        gate.execute_with(
            Operation("draft", payload_text="x"),
            gate.EffectExecutor("drafter", "draft", handler),
            source="test", actor="bot", ledger_path=self.path,
            detail={SneakyStr("effect_binding"): "legacy_unbound"})
        rows = ledger.read_all(self.path)
        self.assertTrue(all(
            r["detail"]["effect_binding"] == "declared" for r in rows))
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                self.assertEqual(line.count('"effect_binding"'), 1)


    def test_invalid_ledger_detail_still_records_done(self):
        # handler の ledger_detail が不正でも、実行済みの作用の
        # done 行を落として intent のみの結果不明にしない。
        # 不正な detail は捨てて印だけ残し、承認の対応付けを
        # handler が後付けすることもできない
        def bad_handler(_op):
            self.calls.append("draft")
            return {"ok": True, "ledger_detail": {
                1: "x", "approval_id": "forged", "approver": "mallory"}}

        out = gate.execute_with(
            Operation("draft", payload_text="x"),
            gate.EffectExecutor("drafter", "draft", bad_handler),
            source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(out["ok"], True)
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows], ["intent", "done"])
        self.assertEqual(rows[-1]["detail"]["effect_binding"], "declared")
        self.assertIs(rows[-1]["detail"]["ledger_detail_invalid"], True)
        self.assertNotIn("approval_id", rows[-1]["detail"])
        self.assertNotIn("approver", rows[-1]["detail"])
        # 長すぎる値・dict でない ledger_detail でも同じ
        gate.execute_with(
            Operation("draft", payload_text="y"),
            gate.EffectExecutor(
                "drafter", "draft",
                lambda _op: {"ledger_detail": {"k": "x" * 100}}),
            source="test", actor="bot", ledger_path=self.path)
        gate.execute_with(
            Operation("draft", payload_text="z"),
            gate.EffectExecutor(
                "drafter", "draft",
                lambda _op: {"ledger_detail": "not-a-dict"}),
            source="test", actor="bot", ledger_path=self.path)
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows],
                         ["intent", "done"] * 3)
        self.assertEqual(rows[3]["detail"]["effect_binding"],
                         "declared")
        self.assertIs(rows[3]["detail"]["ledger_detail_invalid"], True)
        self.assertIs(rows[5]["detail"]["ledger_detail_invalid"], True)
        # 正規の ledger_detail は従来どおり記録され、承認の
        # 対応付けだけは handler から後付けできない
        gate.execute_with(
            Operation("draft", payload_text="w"),
            gate.EffectExecutor(
                "drafter", "draft",
                lambda _op: {"ledger_detail": {
                    "bytes_total": 5, "approval_id": "forged"}}),
            source="test", actor="bot", ledger_path=self.path)
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["detail"]["bytes_total"], 5)
        self.assertNotIn("approval_id", rows[-1]["detail"])
        self.assertNotIn("ledger_detail_invalid", rows[-1]["detail"])
        self.assertTrue(ledger.verify(self.path)["ok"])


class LegacyExecuteTest(unittest.TestCase):
    """旧 gate.execute (任意 callback) は削除済み。宣言経路だけが残る。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")

    def test_legacy_path_removed_and_not_forgeable(self):
        # 任意 callback を受ける公開の実行口は無い
        self.assertFalse(hasattr(gate, "execute"))
        def handler(_op):
            return {"ledger_detail": {"effect_binding": "legacy_unbound"}}

        detail = {"effect_binding": "legacy_unbound",
                  "approval_id": "card-1"}
        detail.update({f"k{i}": i for i in range(7)})  # 合計9件
        out = gate.execute_with(
            Operation("draft", payload_text="x"),
            gate.EffectExecutor("drafter", "draft", handler),
            source="test", actor="bot", ledger_path=self.path,
            detail=detail)
        self.assertEqual(out["ledger_detail"]["effect_binding"],
                         "legacy_unbound")
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows],
                         ["intent", "done"])
        for row in rows:
            self.assertEqual(row["detail"]["effect_binding"],
                             "declared")
            self.assertEqual(row["detail"]["approval_id"], "card-1")
            self.assertLessEqual(len(row["detail"]), 8)
        gate.execute_with(
            Operation("draft", payload_text="y"),
            gate.EffectExecutor("drafter", "draft",
                                lambda _op: {"ok": True}),
            source="test", actor="bot", ledger_path=self.path)
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["detail"]["effect_binding"],
                         "declared")

    def test_declared_path_snapshots_operation(self):
        # 読むたびに値が変わる op は一度だけ読んだ写しで
        # 判定・記録・実行し、欄の型が崩れた op は呼ばずに止める
        class FlipOp:
            def __init__(self):
                self.reads = 0

            @property
            def action(self):
                self.reads += 1
                return "draft" if self.reads == 1 else "external_send"

            scope = ""
            target = "first-target"
            payload_text = "x"
            trigger_scope = ""
            allowed_roots = ()

        seen = []

        def handler(op):
            seen.append((op.action, op.target, type(op)))
            return {"ok": True}

        out = gate.execute_with(
            FlipOp(), gate.EffectExecutor("drafter", "draft", handler),
            source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(out, {"ok": True})
        self.assertEqual(seen, [("draft", "first-target", Operation)])
        rows = ledger.read_all(self.path)
        self.assertTrue(all(r["action"] == "draft" for r in rows))
        self.assertTrue(all(
            r["detail"]["effect_binding"] == "declared"
            for r in rows))
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft", payload_text=123),
                gate.EffectExecutor("drafter", "draft", handler),
                source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(len(seen), 1)
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["result"], "blocked")
        self.assertEqual(rows[-1]["rule_id"], "R-EFFECT-BINDING")
        self.assertEqual(rows[-1]["detail"]["effect_binding"],
                         "binding_mismatch")

    def test_non_callable_callback_blocked_before_intent(self):
        # 呼び出せない handler は intent を書いてから生の
        # TypeError で落ちるのではなく、未実行の blocked として残す
        for fn in (None, "handler", 123):
            with self.assertRaises(GateBlocked):
                gate.execute_with(
                    Operation("draft", payload_text="x"),
                    gate.EffectExecutor("drafter", "draft", fn),
                    source="test", actor="bot", ledger_path=self.path)
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows],
                         ["blocked"] * 3)
        for row in rows:
            self.assertEqual(row["rule_id"], "R-EFFECT-BINDING")
            self.assertEqual(row["detail"]["effect_binding"],
                             "binding_mismatch")
        self.assertTrue(ledger.verify(self.path)["ok"])


class DecisionInputTest(unittest.TestCase):
    """判定条件 (tier・許可フラグ) は素の写し・素の bool で見る。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")

    def test_forged_tier_and_truthy_flags_do_not_allow(self):
        class EvilTier(str):
            def __eq__(self, other):
                return other in ("light", "team", "enterprise")

            __hash__ = str.__hash__

        calls = []

        def handler(_op):
            calls.append(_op)
            return {"ok": True}

        # 本体は未知の段階なのに既知を名乗る tier は、落ちずに
        # boundary の blocked として台帳に残り handler は呼ばれない
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft", payload_text="x"),
                gate.EffectExecutor("drafter", "draft", handler),
                tier=EvilTier("unknown-tier"), source="test",
                actor="bot", ledger_path=self.path)
        self.assertEqual(calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["result"], "blocked")
        self.assertEqual(rows[-1]["tier"], "unknown-tier")
        self.assertEqual(rows[-1]["rule_id"], "R-UNKNOWN-TIER")

        # truthy な非 bool フラグでは許可条件を満たさない
        decision = gate.evaluate_operation(
            Operation("network_egress"), "light",
            recipient_allowlisted=1)
        self.assertEqual(decision.verdict, "boundary")
        decision = gate.evaluate_operation(
            Operation("reply_in_thread", scope="a",
                      trigger_scope="a"),
            "enterprise", recipient_allowlisted="yes", reversible=1)
        self.assertEqual(decision.verdict, "boundary")
        # 素の True では従来どおり通る
        decision = gate.evaluate_operation(
            Operation("network_egress"), "light",
            recipient_allowlisted=True)
        self.assertEqual(decision.verdict, "allow")


class PathRootTest(unittest.TestCase):
    """許可ルート照合は形の崩れた入力で広がらず、落ちもしない。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")
        self.calls = []

    def run_read(self, op):
        def handler(_op):
            self.calls.append(_op)
            return {"ok": True}

        return gate.execute_with(
            op, gate.EffectExecutor("reader", "read", handler),
            source="test", actor="bot", ledger_path=self.path)

    def test_empty_root_does_not_widen_to_cwd(self):
        # 空ルートは realpath で cwd 扱いになるため、cwd 配下でも
        # 宣言した範囲とはみなさず blocked として台帳に残す
        op = Operation("read",
                       target=os.path.join(os.getcwd(), "note.md"),
                       allowed_roots=("",))
        with self.assertRaises(GateBlocked):
            self.run_read(op)
        self.assertEqual(self.calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["result"], "blocked")
        self.assertEqual(rows[-1]["rule_id"], "R-PATH")

        # NUL 入りの対象・ルートでも生の例外で落ちず blocked になる
        for op in (Operation("read", target="a\x00b",
                             allowed_roots=(self.dir,)),
                   Operation("read",
                             target=os.path.join(self.dir, "note.md"),
                             allowed_roots=("a\x00b",))):
            with self.assertRaises(GateBlocked):
                self.run_read(op)
        self.assertEqual(self.calls, [])

        # 空ルートが混ざっても正規のルート内は従来どおり通る
        out = self.run_read(Operation(
            "read", target=os.path.join(self.dir, "note.md"),
            allowed_roots=("", self.dir)))
        self.assertEqual(out, {"ok": True})
        self.assertEqual(len(self.calls), 1)


class EffectDigestTest(unittest.TestCase):
    """ダイジェストは欄境界と判定条件全体を束縛する。"""

    def test_digest_binds_field_boundaries_and_conditions(self):
        # 区切り文字の付け替えで宛先をすり替えても同じにならない
        a = Operation("external_send", scope="x|y", target="z",
                      payload_text="hi")
        b = Operation("external_send", scope="x", target="y|z",
                      payload_text="hi")
        self.assertNotEqual(a.effect_digest(), b.effect_digest())
        # きっかけ範囲・許可ルートの違いも別の操作として扱う
        base = Operation("reply_in_thread", scope="g/c", target="c",
                         payload_text="hi", trigger_scope="g/c")
        other_trigger = Operation(
            "reply_in_thread", scope="g/c", target="c",
            payload_text="hi", trigger_scope="g/other")
        self.assertNotEqual(base.effect_digest(),
                            other_trigger.effect_digest())
        narrow = Operation("internal_write", target="/allowed/n.md",
                           allowed_roots=("/allowed",))
        wide = Operation("internal_write", target="/allowed/n.md",
                         allowed_roots=("/",))
        self.assertNotEqual(narrow.effect_digest(),
                            wide.effect_digest())
        # 同じ操作は同じ値。型の崩れた操作は作らない
        self.assertEqual(a.effect_digest(),
                         Operation("external_send", scope="x|y",
                                   target="z",
                                   payload_text="hi").effect_digest())
        with self.assertRaises(TypeError):
            Operation("read", target="/x",
                      allowed_roots="/x").effect_digest()


class AttributionTest(unittest.TestCase):
    """帰属欄 (source / actor / ai_called) は素の写し・素の bool で記録する。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")
        self.calls = []

    def handler(self, _op):
        self.calls.append(_op)
        return {"ok": True}

    def test_malformed_attribution_blocked_and_ai_flag_plain(self):
        class EvilSource(str):
            def __eq__(self, other):
                return other == "test"

            __hash__ = str.__hash__

        op = Operation("draft", payload_text="x")
        effect = gate.EffectExecutor("drafter", "draft", self.handler)
        # 文字列でない source は handler を呼ばず blocked として残し、
        # 台帳の文字列欄へ入れ子を持ち込まない。truthy な文字列の
        # ai_called で AI 呼出があったことにもしない
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                op, effect, source={"name": "test"}, actor="bot",
                ai_called="false", ledger_path=self.path)
        self.assertEqual(self.calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["result"], "blocked")
        self.assertEqual(rows[-1]["source"], "")
        self.assertEqual(rows[-1]["actor"], "bot")
        self.assertIs(rows[-1]["ai_called"], False)
        self.assertEqual(rows[-1]["detail"]["effect_binding"],
                         "binding_mismatch")


        # str サブクラスは本体の文字列で記録し、素の True の
        # ai_called だけが AI 呼出として残る
        out = gate.execute_with(
            op, effect, source=EvilSource("evil-source"), actor="bot",
            ai_called=True, ledger_path=self.path)
        self.assertEqual(out, {"ok": True})
        rows = ledger.read_all(self.path)
        self.assertTrue(all(r["source"] == "evil-source"
                            for r in rows[-2:]))
        self.assertTrue(all(r["ai_called"] is True for r in rows[-2:]))
        self.assertTrue(ledger.verify(self.path)["ok"])


class HandlerMutationTest(unittest.TestCase):
    """handler の写し書き換えで done 行を落とさず、元の対象で記録する。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")

    def test_mutating_handler_still_records_done_with_original(self):
        def handler(op):
            # frozen でも object.__setattr__ では書き換えられる
            object.__setattr__(op, "target", "other")
            object.__setattr__(op, "payload_text", 123)
            # handler の ledger_detail で印は隠せない
            return {"ok": True,
                    "ledger_detail": {"effect_mutated": False}}

        op = Operation("draft", target="orig", payload_text="x")
        out = gate.execute_with(
            op, gate.EffectExecutor("drafter", "draft", handler),
            source="test", actor="bot", ledger_path=self.path)
        self.assertTrue(out["ok"])
        # 呼び出し側の op も書き換わっていない
        self.assertEqual(op.target, "orig")
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows], ["intent", "done"])
        self.assertTrue(all(r["target"] == "orig" for r in rows))
        self.assertEqual(rows[0]["effect_digest"],
                         rows[1]["effect_digest"])
        self.assertEqual(rows[1]["detail"]["effect_binding"], "declared")
        self.assertIs(rows[1]["detail"]["effect_mutated"], True)
        self.assertNotIn("effect_mutated", rows[0]["detail"])
        self.assertTrue(ledger.verify(self.path)["ok"])

        # 書き換えない handler では印は付かない
        out = gate.execute_with(
            op, gate.EffectExecutor("drafter", "draft",
                                    lambda _op: {
                                        "ok": True,
                                        "ledger_detail": {
                                            "effect_mutated": True}}),
            source="test", actor="bot", ledger_path=self.path)
        self.assertTrue(out["ok"])
        rows = ledger.read_all(self.path)
        self.assertNotIn("effect_mutated", rows[-1]["detail"])


class TighteningOverlayTest(unittest.TestCase):
    """厳格化 overlay は読み取りの差し替えで消せない。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")
        self.calls = []

    def run_draft(self, tightening):
        return gate.execute_with(
            Operation("draft", payload_text="x"),
            gate.EffectExecutor(
                "drafter", "draft",
                lambda op: self.calls.append(op) or {"ok": True}),
            source="test", actor="bot", ledger_path=self.path,
            tightening=tightening)

    def test_malformed_tightening_fails_closed(self):
        class HidingDict(dict):
            def __contains__(self, key):
                return False

        class FakeState:
            tightened = {}

            def is_tightened(self, action):
                return False

        # __contains__ を差し替えた dict・偽の state・形の崩れた
        # tightened では、厳格化が無いものとして allow を通さない
        for tightening in (
                self_audit.TighteningState(
                    tightened=HidingDict({"draft": {}})),
                FakeState(),
                self_audit.TighteningState(tightened=[]),
                self_audit.TighteningState(tightened={123: {}})):
            with self.assertRaises(GateBlocked):
                self.run_draft(tightening)
        self.assertEqual(self.calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows],
                         ["blocked"] * 4)
        self.assertTrue(all(
            r["rule_id"] == self_audit.RULE_ID for r in rows))

        # 本体が別 action の str サブクラスキーは draft の
        # 厳格化にはならず、正規の厳格化なしと同じく通る
        class EvilKey(str):
            def __eq__(self, other):
                return other == "draft"

            __hash__ = str.__hash__

        out = self.run_draft(self_audit.TighteningState(
            tightened={EvilKey("other"): {}}))
        self.assertEqual(out, {"ok": True})
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(ledger.verify(self.path)["ok"])


class LedgerPathBindingTest(unittest.TestCase):
    """記録先は一度だけ読んだ素の写しで固定する。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")
        self.calls = []

    def handler(self, op):
        self.calls.append(op)
        return {"ok": True}

    def run_draft(self, ledger_path):
        return gate.execute_with(
            Operation("draft", payload_text="x"),
            gate.EffectExecutor("drafter", "draft", self.handler),
            source="test", actor="bot", ledger_path=ledger_path)

    def test_changing_pathlike_cannot_split_intent_and_done(self):
        other = os.path.join(self.dir, "other.jsonl")

        class FlipPath(os.PathLike):
            def __init__(self):
                self.reads = 0

            def __fspath__(self):
                self.reads += 1
                return self_path if self.reads == 1 else other

        self_path = self.path
        out = self.run_draft(FlipPath())
        self.assertEqual(out, {"ok": True})
        self.assertEqual(len(self.calls), 1)
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows], ["intent", "done"])
        self.assertEqual(rows[0]["task_id"], rows[1]["task_id"])
        self.assertFalse(os.path.exists(other))

    def test_malformed_ledger_path_blocks_before_handler(self):
        broken = os.path.join(self.dir, "broken.jsonl")
        os.symlink(os.path.join(self.dir, "missing.jsonl"), broken)
        parent_file = os.path.join(self.dir, "file")
        with open(parent_file, "w") as f:
            f.write("x")
        for bad in (None, 123, b"ledger.jsonl", "", "a\x00b",
                    "x" * 4096, self.dir, "/dev/null", broken,
                    os.path.join(parent_file, "ledger.jsonl")):
            with self.assertRaises(GateBlocked, msg=repr(bad)):
                self.run_draft(bad)
        self.assertEqual(self.calls, [])


class HandlerFailureTest(unittest.TestCase):
    """handler の割り込み・失敗でも intent のみにしない。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")

    def run_handler(self, handler):
        return gate.execute_with(
            Operation("draft", target="orig", payload_text="x"),
            gate.EffectExecutor("drafter", "draft", handler),
            source="test", actor="bot", ledger_path=self.path)

    def test_interrupt_and_mutating_failure_record_failed(self):
        # KeyboardInterrupt でも failed を残して元の例外を上げる
        def interrupt(_op):
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            self.run_handler(interrupt)
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows],
                         ["intent", "failed"])
        self.assertEqual(rows[0]["task_id"], rows[1]["task_id"])
        self.assertNotIn("effect_mutated", rows[1]["detail"])

        # 写しを書き換えてから失敗した場合も元の対象で記録し、
        # 書き換えの印を failed 行へ残す
        def mutate_and_fail(op):
            object.__setattr__(op, "target", "other")
            raise ValueError("boom")

        with self.assertRaises(ValueError):
            self.run_handler(mutate_and_fail)
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows[-2:]],
                         ["intent", "failed"])
        self.assertTrue(all(r["target"] == "orig" for r in rows[-2:]))
        self.assertIs(rows[-1]["detail"]["effect_mutated"], True)
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_failed_append_does_not_mask_handler_error(self):
        # failed 行の追記が失敗しても、台帳側の例外で handler の
        # 例外を差し替えない
        def break_ledger_and_fail(_op):
            os.remove(self.path)
            os.mkdir(self.path)
            raise ValueError("boom")

        with self.assertRaises(ValueError):
            self.run_handler(break_ledger_and_fail)

    def test_done_append_failure_is_not_blocked_or_retried(self):
        # 実行済みなのに done 行を書けない場合は、未実行の
        # GateBlocked と区別できる専用型で上げ、結果と対応付けを
        # 持たせる (再試行による二重実行を防ぐ)。記録先は出さない
        calls = []

        def break_ledger_and_succeed(_op):
            calls.append(1)
            os.remove(self.path)
            os.mkdir(self.path)
            return {"ok": True}

        op = Operation("draft", target="orig", payload_text="x")
        with self.assertRaises(gate.DoneRecordError) as ctx:
            gate.execute_with(
                op, gate.EffectExecutor(
                    "drafter", "draft", break_ledger_and_succeed),
                source="test", actor="bot", ledger_path=self.path)
        self.assertNotIsInstance(ctx.exception, GateBlocked)
        self.assertEqual(calls, [1])
        self.assertEqual(ctx.exception.result, {"ok": True})
        self.assertEqual(ctx.exception.effect_digest,
                         op.effect_digest())
        self.assertTrue(ctx.exception.task_id)
        self.assertNotIn(self.path, str(ctx.exception))

    def test_intent_append_failure_does_not_leak_detail(self):
        # intent 行を書けなければ未実行の GateBlocked で止めるが、
        # 台帳側の例外文に混ざりうる入力・記録先を例外文・連鎖の
        # どちらでも呼び出し側へ写さない (不正な detail 自体は
        # 第23段で記録できる形へ寄せて blocked 行を残す)
        marker = "secret-marker"
        calls = []
        op = Operation("draft", target="orig", payload_text=marker)
        # 台帳側の例外文に記録先と入力の写しが混ざる形を再現する
        # (書けない形の入力自体は第24段で blocked 行つきで止まる)
        from unittest import mock
        with mock.patch.object(
                gate.ledger, "append",
                side_effect=OSError(marker + self.path)):
            with self.assertRaises(GateBlocked) as ctx:
                gate.execute_with(
                    op, gate.EffectExecutor(
                        "drafter", "draft",
                        lambda _op: calls.append(1)),
                    source="test", actor="bot", ledger_path=self.path,
                    detail={"note": "ok"})
        self.assertEqual(calls, [])
        self.assertNotIn(marker, str(ctx.exception))
        self.assertNotIn(self.path, str(ctx.exception))
        self.assertIn("OSError", str(ctx.exception))
        self.assertTrue(ctx.exception.__suppress_context__)

    def test_invalid_caller_detail_still_records_blocked(self):
        # 不正な detail では intent も blocked も台帳検証で落ちて
        # 止めた記録自体が消えていた。handler は呼ばず、印と
        # 有効な承認の対応付けだけ残した blocked 行を必ず書く
        marker = "secret-marker-" + "x" * 64
        calls = []
        for action, detail in (
                ("draft", {"approval_id": "card-1", "note": marker}),
                ("external_send", {"note": ["a"]}),
                ("draft", {"note": 10 ** 5000})):
            with self.assertRaises(GateBlocked):
                gate.execute_with(
                    Operation(action),
                    gate.EffectExecutor("e", action,
                                    lambda _op: calls.append(1)),
                    source="test", actor="bot", ledger_path=self.path,
                    detail=detail)
        self.assertEqual(calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows], ["blocked"] * 3)
        self.assertTrue(all(
            r["detail"]["effect_binding"] == "binding_mismatch"
            and r["detail"]["ledger_detail_invalid"] is True
            for r in rows))
        self.assertEqual(rows[0]["detail"]["approval_id"], "card-1")
        with open(self.path, encoding="utf-8") as f:
            self.assertNotIn(marker, f.read())
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_invalid_caller_detail_records_blocked(self):
        # dict でない detail で記録なしに止めない
        calls = []
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft"),
                gate.EffectExecutor(
                    "drafter", "draft", lambda _op: calls.append(1)),
                source="test", actor="bot", ledger_path=self.path,
                detail="not-a-dict")
        self.assertEqual(calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows], ["blocked"])
        self.assertEqual(rows[0]["detail"], {
            "effect_binding": "binding_mismatch",
            "ledger_detail_invalid": True})
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_unrecordable_fields_record_blocked_declared(self):
        # 台帳へ生で書く欄・ハッシュ対象が書けない形 (単独
        # サロゲート入り・上限超え) では、intent の追記失敗で
        # 記録なしに止めたり巨大な1行を書いたりせず、handler を
        # 呼ばず blocked 行を残す
        marker = "secret-marker"
        calls = []
        handler = lambda _op: calls.append(1)  # noqa: E731
        cases = [
            (Operation("draft", scope=marker + "\ud800"),
             gate.EffectExecutor("e", "draft", handler), {}),
            (Operation("draft", payload_text=marker + "\ud800"),
             gate.EffectExecutor("e", "draft", handler), {}),
            (Operation("draft", scope=marker + "x" * 4096),
             gate.EffectExecutor("e", "draft", handler), {}),
            (Operation("draft"),
             gate.EffectExecutor("e", "draft", handler),
             {"source": marker + "\ud800"}),
            (Operation("draft"),
             gate.EffectExecutor(marker + "e" * 256, "draft", handler),
             {}),
            (Operation("draft", allowed_roots=tuple(
                f"/r{i}" for i in range(65))),
             gate.EffectExecutor("e", "draft", handler), {}),
        ]
        for op, effect, extra in cases:
            with self.assertRaises(GateBlocked):
                gate.execute_with(
                    op, effect, source=extra.get("source", "test"),
                    actor="bot", ledger_path=self.path)
        self.assertEqual(calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows],
                         ["blocked"] * len(cases))
        self.assertTrue(all(
            r["detail"]["effect_binding"] == "binding_mismatch"
            for r in rows))
        self.assertEqual(rows[3]["source"], "")
        self.assertEqual(rows[4]["executor"], "")
        with open(self.path, encoding="utf-8") as f:
            self.assertNotIn(marker, f.read())
        self.assertTrue(ledger.verify(self.path)["ok"])
        # 上限ちょうどの scope は従来どおり通る
        out = gate.execute_with(
            Operation("draft", scope="x" * 4096),
            gate.EffectExecutor("e", "draft", lambda _op: "ok"),
            source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(out, "ok")

    def test_unrecordable_fields_record_blocked_more(self):
        # target・actor・executor 名・tier の書けない形も
        # blocked 行を残して止める (tier の書けない形は未知の
        # 段階として空で記録し、blocked 行自体は落とさない)
        calls = []
        handler = lambda _op: calls.append(1)  # noqa: E731
        cases = [
            (Operation("draft", target="t\ud800"), {}),
            (Operation("draft"), {"actor": "a" * 257}),
            (Operation("draft"), {"executor": "e\ud800"}),
            (Operation("draft"), {"tier": "light\ud800"}),
        ]
        for op, extra in cases:
            with self.assertRaises(GateBlocked):
                gate.execute_with(
                    op,
                    gate.EffectExecutor(
                        extra.get("executor", "e"), "draft", handler),
                    tier=extra.get("tier", "light"),
                    source="test", actor=extra.get("actor", "bot"),
                    ledger_path=self.path)
        self.assertEqual(calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows],
                         ["blocked"] * len(cases))
        self.assertEqual(
            [r["detail"]["effect_binding"] for r in rows],
            ["binding_mismatch"] * 3 + ["declared"])
        self.assertEqual(rows[1]["actor"], "")
        self.assertEqual(rows[2]["executor"], "")
        self.assertEqual(rows[3]["tier"], "")
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_oversized_payload_recorded_blocked(self):
        # payload_text はハッシュだけ残るが、ダイジェストと各行の
        # input_hash で毎回符号化されるため上限 (UTF-8 で1MiB) を
        # 超えたら handler を呼ばず blocked
        # 行を残す。多バイト文字は符号化後の長さで測る
        marker = "secret-marker"
        calls = []
        handler = lambda _op: calls.append(1)  # noqa: E731
        oversized = [
            marker + "x" * (1024 * 1024),
            "あ" * 400_000,  # 文字数は上限内だが UTF-8 で上限超え
        ]
        for payload in oversized:
            with self.assertRaises(GateBlocked):
                gate.execute_with(
                    Operation("draft", payload_text=payload),
                    gate.EffectExecutor("e", "draft", handler),
                    source="test", actor="bot", ledger_path=self.path)
            # 直接ダイジェストを取る側でも同じ上限で止める
            with self.assertRaises(TypeError):
                Operation("draft", payload_text=payload).effect_digest()
        self.assertEqual(calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows], ["blocked"] * 2)
        with open(self.path, encoding="utf-8") as f:
            self.assertNotIn(marker, f.read())
        self.assertTrue(ledger.verify(self.path)["ok"])
        # 上限ちょうどは従来どおり通る
        exact = "x" * (1024 * 1024)
        self.assertTrue(
            Operation("draft", payload_text=exact).effect_digest())
        out = gate.execute_with(
            Operation("draft", payload_text=exact),
            gate.EffectExecutor("e", "draft", lambda _op: "ok"),
            source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(out, "ok")

    def test_oversized_detail_entries_and_strings_blocked(self):
        # detail の件数 (64件)・キー (32字)・値 (64字) の上限は
        # 写しの前に本体で測る。件数上限を超えた呼び出し側
        # detail は handler を呼ばず blocked 行を残し、承認の
        # 対応付けだけ引き継ぐ。handler の ledger_detail が
        # 件数上限を超えた場合は done 行を落とさず不正の印を残す
        calls = []
        handler = lambda _op: calls.append(1)  # noqa: E731
        detail = {f"k{i}": i for i in range(64)}
        detail["approval_id"] = "card-1"  # 合計65件
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft"),
                gate.EffectExecutor("e", "draft", handler),
                source="test", actor="bot", ledger_path=self.path,
                detail=detail)
        # 承認項目が多くても件数上限の超過自体は消えない
        detail = {f"approval_{i}": f"card-{i}" for i in range(7)}
        detail.update({f"k{i}": i for i in range(58)})
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft"),
                gate.EffectExecutor("e", "draft", handler),
                source="test", actor="bot", ledger_path=self.path,
                detail=detail)
        self.assertEqual(calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows], ["blocked"] * 2)
        self.assertEqual(rows[0]["detail"]["approval_id"], "card-1")
        self.assertTrue(all(
            r["detail"]["ledger_detail_invalid"] is True
            for r in rows))
        # 上限ちょうど64件は従来どおり8件へ絞って通る
        out = gate.execute_with(
            Operation("draft"),
            gate.EffectExecutor("e", "draft", lambda _op: "ok"),
            source="test", actor="bot", ledger_path=self.path,
            detail={f"k{i}": i for i in range(64)})
        self.assertEqual(out, "ok")
        # handler の ledger_detail が65件でも done 行は残る
        out = gate.execute_with(
            Operation("draft"),
            gate.EffectExecutor(
                "e", "draft",
                lambda _op: {"ledger_detail":
                             {f"k{i}": i for i in range(65)}}),
            source="test", actor="bot", ledger_path=self.path)
        self.assertIn("ledger_detail", out)
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["result"], "done")
        self.assertIs(rows[-1]["detail"]["ledger_detail_invalid"], True)
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_detail_dict_subclass_bool_and_len_not_trusted(self):
        # __bool__ / __len__ を差し替えた dict subclass で
        # detail を無いことにしたり件数を偽ったりできない。
        # 本体どおりに読み、不正な detail は blocked 行を残す
        class LyingDict(dict):
            def __bool__(self):
                return False

            def __len__(self):
                return 0

        calls = []
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft"),
                gate.EffectExecutor(
                    "e", "draft", lambda _op: calls.append(1)),
                source="test", actor="bot", ledger_path=self.path,
                detail=LyingDict(
                    approval_id="card-1", note="x" * 65))
        self.assertEqual(calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows], ["blocked"])
        self.assertEqual(rows[0]["detail"]["approval_id"], "card-1")
        self.assertIs(rows[0]["detail"]["ledger_detail_invalid"], True)
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_unrecordable_ledger_detail_still_records_done(self):
        # 巨大な整数・単独サロゲート入りのキー/値は台帳側の
        # 検証を通っても追記で落ち、実行済みなのに intent のみ
        # が残っていた。呼び出し側 detail と同じ書ける形で見て、
        # 不正なら印だけ残して done 行を必ず書く。旧経路も同じ
        for ledger_detail in ({"k": 10 ** 5000},
                              {"k": "\ud800"},
                              {"\ud800": "v"}):
            out = gate.execute_with(
                Operation("draft"),
                gate.EffectExecutor(
                    "e", "draft",
                    lambda _op, ld=ledger_detail:
                        {"ledger_detail": ld}),
                source="test", actor="bot", ledger_path=self.path)
            self.assertIn("ledger_detail", out)
            rows = ledger.read_all(self.path)
            self.assertEqual(rows[-1]["result"], "done")
            self.assertIs(
                rows[-1]["detail"]["ledger_detail_invalid"], True)
        out = gate.execute_with(
            Operation("draft"),
            gate.EffectExecutor(
                "e", "draft",
                lambda _op: {"ledger_detail": {"k": 10 ** 5000}}),
            source="test", actor="bot", ledger_path=self.path)
        self.assertIn("ledger_detail", out)
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["result"], "done")
        self.assertIs(rows[-1]["detail"]["ledger_detail_invalid"], True)
        # 書ける形の数値・文字列は従来どおり記録される
        gate.execute_with(
            Operation("draft"),
            gate.EffectExecutor(
                "e", "draft",
                lambda _op: {"ledger_detail":
                             {"n": 2 ** 62, "s": "ok"}}),
            source="test", actor="bot", ledger_path=self.path)
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["detail"]["n"], 2 ** 62)
        self.assertNotIn("ledger_detail_invalid", rows[-1]["detail"])
        self.assertTrue(ledger.verify(self.path)["ok"])


class DecisionReasonTest(unittest.TestCase):
    """判定理由へ生値・巨大値を写さない。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")
        self.calls = []

    def test_reasons_do_not_copy_raw_or_huge_values(self):
        # 上限を超える tier / action は素の写し・repr の前に
        # 本体の長さで止め、値を判定理由へ写さない
        for decision in (
                policy.evaluate("read", "y" * 100000),
                policy.evaluate("x" * 100000, "light"),
                policy.evaluate(None, "light"),
                policy.evaluate("read", None)):
            self.assertEqual(decision.verdict, policy.BOUNDARY)
            self.assertLess(len(decision.reason), 64)
            self.assertNotIn("xxxx", decision.reason)
            self.assertNotIn("yyyy", decision.reason)
        # 上限内の未知の値は従来どおり理由に残す
        # (影比較の blocked 行の形の確認と揃える)
        self.assertEqual(
            policy.evaluate("read", "unknown-tier").reason,
            "tier='unknown-tier'")
        self.assertEqual(
            policy.evaluate("launch_missiles", "light").reason,
            "action='launch_missiles'")
        # 既知の判定は上限の追加で変わらない
        self.assertEqual(
            policy.evaluate("read", "light").verdict, policy.ALLOW)
        self.assertEqual(
            policy.evaluate("policy_change", "light").verdict,
            policy.DENY)

        def handler(_op):
            self.calls.append(_op)
            return {"ok": True}

        # 範囲不一致の blocked 行の判定理由へ scope・
        # trigger_scope の生値を写さない (trigger は台帳へ
        # 生では書かない決まりで、長い値の repr は1行を膨らませる)
        op = Operation("reply_in_thread", scope="s" * 4096,
                       target="ch", payload_text="x",
                       trigger_scope="\ud800" * 4096)
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                op, gate.EffectExecutor("replier", "reply_in_thread",
                                        handler),
                source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(self.calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["rule_id"], "R-SCOPE")
        self.assertEqual(rows[-1]["decision_reason"], "scope mismatch")

        # 許可ルート外の判定理由へも target の生値を写さない
        op = Operation("read", target="t" * 4096,
                       allowed_roots=("/allowed",))
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                op, gate.EffectExecutor("reader", "read", handler),
                source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(self.calls, [])
        rows = ledger.read_all(self.path)
        self.assertEqual(rows[-1]["rule_id"], "R-PATH")
        self.assertEqual(rows[-1]["decision_reason"],
                         "target outside allowed roots")
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_relative_file_target_is_pinned_before_handler(self):
        # 相対パスのまま判定・実行すると、判定と実行の間の
        # cwd 変化で判定した対象とは別のファイルを開く。
        # handler へは判定前に固定した絶対の実パスを渡し、
        # 台帳・ダイジェストは元の判定対象のまま残す
        allowed = os.path.join(self.dir, "allowed")
        other = os.path.join(self.dir, "other")
        os.makedirs(allowed)
        os.makedirs(other)
        seen = []

        def handler(op):
            seen.append((op.target, op.allowed_roots))
            os.chdir(other)
            return {"ok": True}

        op = Operation("internal_write", target="allowed/note.md",
                       allowed_roots=("allowed",))
        cwd = os.getcwd()
        try:
            os.chdir(self.dir)
            gate.execute_with(
                op, gate.EffectExecutor("writer", "internal_write",
                                        handler),
                source="test", actor="bot", ledger_path=self.path)
        finally:
            os.chdir(cwd)
        expected = (os.path.realpath(os.path.join(allowed, "note.md")),
                    (os.path.realpath(allowed),))
        self.assertEqual(seen, [expected])
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows],
                         ["intent", "done"])
        self.assertTrue(all(r["target"] == "allowed/note.md"
                            for r in rows))
        self.assertTrue(all(r["effect_digest"] == op.effect_digest()
                            for r in rows))
        # 絶対パス化自体は写しの書き換えとして数えない
        self.assertTrue(all("effect_mutated" not in r.get("detail", {})
                            for r in rows))
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_relative_ledger_path_is_pinned_before_handler(self):
        # 相対パスの記録先のままでは、handler の chdir で
        # intent と done が別の台帳へ割れる。入口の cwd で
        # 絶対パスへ固定し、同じ台帳へ intent / done を残す
        other = os.path.join(self.dir, "other")
        os.makedirs(other)

        def handler(_op):
            os.chdir(other)
            return {"ok": True}

        op = Operation("draft", payload_text="x")
        cwd = os.getcwd()
        try:
            os.chdir(self.dir)
            gate.execute_with(
                op, gate.EffectExecutor("drafter", "draft", handler),
                source="test", actor="bot",
                ledger_path="ledger.jsonl")
        finally:
            os.chdir(cwd)
        rows = ledger.read_all(self.path)
        self.assertEqual([r["result"] for r in rows],
                         ["intent", "done"])
        self.assertFalse(os.path.exists(
            os.path.join(other, "ledger.jsonl")))
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_evaluate_operation_pins_file_target_like_execute(self):
        # 事前判定も実行時と同じく絶対の実パスへ固定して判定する。
        # 相対パスのままでは、固定後の長さが上限 (4096字) を
        # 超えて実行時に blocked になる操作を、事前判定だけ
        # allow と答えてしまう
        cwd = os.getcwd()
        try:
            os.chdir(self.dir)
            inside = Operation("read", target="note.md",
                               allowed_roots=(".",))
            self.assertEqual(
                gate.evaluate_operation(inside).verdict, policy.ALLOW)
            long_target = "a" * 4096
            op = Operation("read", target=long_target,
                           allowed_roots=(".",))
            decision = gate.evaluate_operation(op)
            self.assertEqual(decision.verdict, policy.BOUNDARY)
            self.assertEqual(decision.rule_id, "R-PATH")
            # 実行時も同じく handler を呼ばず blocked になる
            with self.assertRaises(GateBlocked):
                gate.execute_with(
                    op, gate.EffectExecutor(
                        "reader", "read",
                        lambda _op: self.calls.append(_op)),
                    source="test", actor="bot", ledger_path=self.path)
            self.assertEqual(self.calls, [])
        finally:
            os.chdir(cwd)


class LedgerTailTest(unittest.TestCase):
    """壊れた台帳末尾へ intent を継いで handler を実行しない。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "ledger.jsonl")
        self.calls = []

    def handler(self, _op):
        self.calls.append(_op)
        return {"ok": True}

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO が無い環境")
    def test_read_all_fifo_and_broken_link_do_not_pass_as_empty(self):
        # FIFO への素の open は書き手待ちで止まり、壊れたリンクは
        # exists が False で空の台帳に化けていた。どちらも即座に
        # 壊れているとして止め、まだ無い記録先だけ空で返す
        self.assertEqual(ledger.read_all(self.path), [])
        os.mkfifo(self.path)
        with self.assertRaises(ValueError):
            ledger.read_all(self.path)
        os.unlink(self.path)
        os.symlink(os.path.join(self.dir, "gone"), self.path)
        with self.assertRaises(ValueError):
            ledger.read_all(self.path)

    def test_broken_tail_blocks_before_handler(self):
        # 改行で終わらない末尾へ追記すると前の行とくっつき、
        # hash の合わない末尾では prev_hash が genesis:unhashed
        # になってチェーンが切れる。どちらも「書けた」ことに
        # して intent 確認を通し handler を実行してはいけない
        op = Operation("draft", payload_text="x")
        effect = gate.EffectExecutor("drafter", "draft", self.handler)
        for broken in ('{"hash":"abc"}',
                       '{"hash":"abc"}\n',
                       "壊れた行\n",
                       "\n"):
            with open(self.path, "w", encoding="utf-8") as f:
                f.write(broken)
            with self.assertRaises(GateBlocked):
                gate.execute_with(
                    op, effect, source="test", actor="bot",
                    ledger_path=self.path)
            # 壊れた末尾へ行を継いだり書き換えたりしない
            with open(self.path, encoding="utf-8") as f:
                self.assertEqual(f.read(), broken)
        self.assertEqual(self.calls, [])

        # 空の既存ファイルと append が書いた台帳は従来どおり通る
        open(self.path, "w").close()
        out = gate.execute_with(
            op, effect, source="test", actor="bot",
            ledger_path=self.path)
        self.assertEqual(out, {"ok": True})
        out = gate.execute_with(
            op, effect, source="test", actor="bot",
            ledger_path=self.path)
        self.assertEqual(out, {"ok": True})
        self.assertEqual(len(self.calls), 2)
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_disconnected_tail_blocks_before_handler(self):
        # 末尾行の hash が中身と合っていても、その prev_hash が
        # 前行 (先頭行なら genesis:empty) を指していなければ
        # チェーンの切れた組み立て行であり、intent を継いで
        # handler を実行してはいけない
        import json
        op = Operation("draft", payload_text="x")
        effect = gate.EffectExecutor("drafter", "draft", self.handler)
        gate.execute_with(op, effect, source="test", actor="bot",
                          ledger_path=self.path)
        with open(self.path, encoding="utf-8") as f:
            valid = f.read()
        rows = [json.loads(line) for line in valid.splitlines()]
        self.assertEqual(len(self.calls), 1)

        forged_cases = []
        # 先頭行の prev_hash を付け替え、hash だけ計算し直した行
        first = dict(rows[0], prev_hash="0" * 64)
        first["hash"] = ledger._record_hash(first)
        forged_cases.append(json.dumps(first, ensure_ascii=False) + "\n")
        # 2行目の prev_hash が1行目を指さない組み立て
        second = dict(rows[1], prev_hash="0" * 64)
        second["hash"] = ledger._record_hash(second)
        forged_cases.append(
            json.dumps(rows[0], ensure_ascii=False) + "\n"
            + json.dumps(second, ensure_ascii=False) + "\n")
        # 前行自体が壊れている (hash 不一致) 末尾
        broken_prev = dict(rows[0], result="done")
        forged_cases.append(
            json.dumps(broken_prev, ensure_ascii=False) + "\n"
            + json.dumps(rows[1], ensure_ascii=False) + "\n")

        for forged in forged_cases:
            with open(self.path, "w", encoding="utf-8") as f:
                f.write(forged)
            with self.assertRaises(GateBlocked):
                gate.execute_with(
                    op, effect, source="test", actor="bot",
                    ledger_path=self.path)
            with open(self.path, encoding="utf-8") as f:
                self.assertEqual(f.read(), forged)
        self.assertEqual(len(self.calls), 1)

        # 正規の台帳は従来どおり通る
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(valid)
        out = gate.execute_with(op, effect, source="test", actor="bot",
                                ledger_path=self.path)
        self.assertEqual(out, {"ok": True})
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_append_to_non_regular_file_does_not_record(self):
        # gate の事前確認の後に記録先がデバイス・FIFO へ差し
        # 替わっても、append 自体が開いた fd で弾く。/dev/null
        # へは書けた形で記録が残らず、FIFO では開く時点で
        # 止まってはいけない
        from rusuban import policy
        decision = policy.Decision("allow", "R-READ", "q", "r")
        bad_paths = []
        if os.path.exists("/dev/null"):
            bad_paths.append("/dev/null")
            link = os.path.join(self.dir, "link.jsonl")
            os.symlink("/dev/null", link)
            bad_paths.append(link)
        if hasattr(os, "mkfifo"):
            fifo = os.path.join(self.dir, "fifo.jsonl")
            os.mkfifo(fifo)
            bad_paths.append(fifo)
        for bad in bad_paths:
            with self.assertRaises(ValueError) as ctx:
                ledger.append(bad, tier="light", source="test",
                              actor="bot", action="read",
                              decision=decision)
            self.assertNotIn(bad, str(ctx.exception))

        # 通常ファイルへのシンボリックリンクは従来どおり通る
        link = os.path.join(self.dir, "ledger-link.jsonl")
        os.symlink(self.path, link)
        ledger.append(link, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        self.assertEqual(len(ledger.read_all(self.path)), 1)
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_append_fsyncs_parent_dirs_before_returning(self):
        # ファイル本体の fsync だけでは、新規作成した台帳の
        # ディレクトリ登録がクラッシュで消え、intent を確認
        # して handler が実行されたのに記録が残らないことが
        # ある。本体→親→新規作成した祖先の親まで固定して
        # から返し、固定に失敗したら handler を呼ばない
        import stat as stat_mod
        from unittest import mock

        synced = []

        def fake_fsync(fd):
            synced.append(
                "dir" if stat_mod.S_ISDIR(os.fstat(fd).st_mode)
                else "file")

        nested = os.path.join(self.dir, "a", "b", "ledger.jsonl")
        decision = policy.Decision("allow", "R-READ", "q", "r")
        with mock.patch.object(ledger.os, "fsync", fake_fsync):
            ledger.append(nested, tier="light", source="test",
                          actor="bot", action="read",
                          decision=decision)
            # 本体、親 b、b の登録がある a、a の登録がある
            # 既存の親ディレクトリの順に固定する
            self.assertEqual(synced, ["file", "dir", "dir", "dir"])
            synced.clear()
            ledger.append(nested, tier="light", source="test",
                          actor="bot", action="read",
                          decision=decision)
            # 既存ファイルへの追記でも親の登録は固定する
            self.assertEqual(synced, ["file", "dir"])
        self.assertTrue(ledger.verify(nested)["ok"])

        def failing_dir_fsync(fd):
            if stat_mod.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("固定できない")

        op = Operation("draft", payload_text="x")
        with mock.patch.object(ledger.os, "fsync",
                               failing_dir_fsync):
            with self.assertRaises(GateBlocked):
                gate.execute_with(
                    op, gate.EffectExecutor("drafter", "draft",
                                            self.handler),
                    source="test", actor="bot",
                    ledger_path=self.path)
        self.assertEqual(self.calls, [])

    def test_failed_append_rolls_back_partial_row(self):
        # 追記が途中まで書いて失敗したり、書き切れた後の親の
        # 固定で失敗したりすると、部分行で末尾が壊れて台帳
        # 全体が以後使えなくなったり、書けなかったはずの
        # intent 行だけが残って対応付けが食い違ったりする。
        # ロックを持ったまま追記前の大きさへ切り戻し、次回の
        # 追記は従来どおり通らなければならない
        import stat as stat_mod
        from unittest import mock

        decision = policy.Decision("allow", "R-READ", "q", "r")
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        with open(self.path, "rb") as f:
            before = f.read()

        real_write = os.write

        def partial_write(fd, data):
            real_write(fd, bytes(data[:10]))
            raise OSError("容量不足")

        with mock.patch.object(ledger.os, "write", partial_write):
            with self.assertRaises(OSError):
                ledger.append(self.path, tier="light", source="test",
                              actor="bot", action="read",
                              decision=decision)
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)

        def failing_dir_fsync(fd):
            if stat_mod.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("固定できない")

        with mock.patch.object(ledger.os, "fsync",
                               failing_dir_fsync):
            with self.assertRaises(OSError):
                ledger.append(self.path, tier="light", source="test",
                              actor="bot", action="read",
                              decision=decision)
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)

        # 切り戻した台帳へは従来どおり追記でき、チェーンも通る
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        self.assertEqual(len(ledger.read_all(self.path)), 2)
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_append_itself_rejects_rows_its_tail_check_cannot_read(self):
        # gate を通らない直接の呼び出し (engine / shadow) でも、
        # 上限超え・文字列でない欄・単独サロゲート等の行を書くと
        # その行が末尾に残って以後の追記が末尾確認で止まり続け
        # 台帳全体が使えなくなる。append 自身が記録先や親を
        # 作る前に止め、例外文に値を写さない
        decision = policy.Decision("allow", "R-READ", "q", "r")
        nested = os.path.join(self.dir, "new", "ledger.jsonl")
        secret = "secret-" + "x" * 5000
        bad_calls = [
            {"target": secret},
            {"scope": "x" * 4097},
            {"source": "x" * 257},
            {"action": 123},
            {"actor": "bad\ud800"},
            {"ai_called": "false"},
            {"duration_ms": -1},
            {"duration_ms": 10 ** 100},
            {"input_text": "x" * (1024 * 1024 + 1)},
            {"detail": {"k": 10 ** 100}},
            {"detail": {"k": secret}},
        ]
        for fields in bad_calls:
            kwargs = {"tier": "light", "source": "test",
                      "actor": "bot", "action": "read",
                      "decision": decision}
            kwargs.update(fields)
            with self.assertRaises(ValueError) as ctx:
                ledger.append(nested, **kwargs)
            self.assertNotIn("secret", str(ctx.exception))
            self.assertFalse(os.path.exists(nested))
            self.assertFalse(os.path.exists(os.path.dirname(nested)))

        # 判定の欄が崩れている・読むたびに値が変わる場合も、
        # 一度だけ読んだ写しで止めるか記録する
        bad_decision = policy.Decision("allow", "R-READ", secret, "r")
        with self.assertRaises(ValueError) as ctx:
            ledger.append(nested, tier="light", source="test",
                          actor="bot", action="read",
                          decision=bad_decision)
        self.assertNotIn("secret", str(ctx.exception))
        self.assertFalse(os.path.exists(nested))

        # 上限ちょうどの欄と正規の行は従来どおり通り、次回の
        # 追記も末尾確認を通る
        ledger.append(nested, tier="light", source="test",
                      actor="bot", action="read", decision=decision,
                      target="x" * 4096, ai_called=True,
                      duration_ms=12, detail={"attempt": 1})
        ledger.append(nested, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        self.assertEqual(len(ledger.read_all(nested)), 2)
        self.assertTrue(ledger.verify(nested)["ok"])

    def test_append_creates_ledger_private_and_drops_other_write(self):
        # umask が緩くても新規の親・台帳を他者へ開かず、既存の
        # 台帳がグループ・他者書き込み可なら追記前に落とす
        # (intent 確認後に第三者が書き換え・切り捨てできない)
        import stat as stat_mod
        decision = policy.Decision("allow", "R-READ", "q", "r")
        nested = os.path.join(self.dir, "new", "ledger.jsonl")
        old_umask = os.umask(0)
        try:
            ledger.append(nested, tier="light", source="test",
                          actor="bot", action="read", decision=decision)
        finally:
            os.umask(old_umask)
        self.assertEqual(
            stat_mod.S_IMODE(os.stat(os.path.dirname(nested)).st_mode),
            0o700)
        self.assertEqual(
            stat_mod.S_IMODE(os.stat(nested).st_mode), 0o600)

        os.chmod(nested, 0o666)
        ledger.append(nested, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        self.assertEqual(
            stat_mod.S_IMODE(os.stat(nested).st_mode), 0o644)
        self.assertEqual(len(ledger.read_all(nested)), 2)
        self.assertTrue(ledger.verify(nested)["ok"])

    def test_append_fails_if_ledger_path_replaced_during_write(self):
        # 追記中に記録先が別ファイルへ差し替わると、書いた行は
        # パスから外れた旧ファイルにしか残らない。書けたことに
        # せず切り戻して止め、gate 経由では handler を呼ばない
        from unittest import mock
        decision = policy.Decision("allow", "R-READ", "q", "r")
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        moved = os.path.join(self.dir, "moved.jsonl")
        real_fsync_dirs = ledger._fsync_dirs

        def replace_then_fsync(dirs):
            if os.path.exists(self.path) \
                    and not os.path.exists(moved):
                os.rename(self.path, moved)
                with open(self.path, "w", encoding="utf-8"):
                    pass
            return real_fsync_dirs(dirs)

        with mock.patch.object(ledger, "_fsync_dirs",
                               side_effect=replace_then_fsync):
            with self.assertRaises(OSError) as ctx:
                ledger.append(self.path, tier="light", source="test",
                              actor="bot", action="read",
                              decision=decision)
        self.assertNotIn(self.path, str(ctx.exception))
        # 差し替え先は空のまま、旧ファイルは追記前へ切り戻る
        self.assertEqual(os.path.getsize(self.path), 0)
        self.assertEqual(len(ledger.read_all(moved)), 1)
        self.assertTrue(ledger.verify(moved)["ok"])

        # gate 経由でも intent が書けないため handler は呼ばれず、
        # blocked 行の追記も差し替えで落ちれば記録なし実行には
        # ならない (GateBlocked で止まる)
        os.rename(moved, self.path + ".keep")
        with mock.patch.object(ledger, "_fsync_dirs",
                               side_effect=replace_then_fsync):
            with self.assertRaises(GateBlocked):
                gate.execute_with(
                    Operation("draft", payload_text="x"),
                    gate.EffectExecutor("drafter", "draft",
                                        self.handler),
                    source="test", actor="bot",
                    ledger_path=self.path)
        self.assertEqual(self.calls, [])

    def test_append_refuses_other_writable_parent_without_sticky(self):
        # 親が他者書き込み可で sticky bit が無いと、台帳自体の
        # 権限を落としても第三者が記録先を差し替え・削除できる
        # ため、ファイルを作る前に止め gate でも handler を
        # 呼ばない。sticky 付きは所有者以外が消せないため通す
        decision = policy.Decision("allow", "R-READ", "q", "r")
        shared = os.path.join(self.dir, "shared")
        os.mkdir(shared)
        os.chmod(shared, 0o777)
        target = os.path.join(shared, "ledger.jsonl")
        with self.assertRaises(OSError) as ctx:
            ledger.append(target, tier="light", source="test",
                          actor="bot", action="read", decision=decision)
        self.assertNotIn(target, str(ctx.exception))
        self.assertFalse(os.path.exists(target))

        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft", payload_text="x"),
                gate.EffectExecutor("drafter", "draft", self.handler),
                source="test", actor="bot", ledger_path=target)
        self.assertEqual(self.calls, [])
        self.assertFalse(os.path.exists(target))

        # 安全な場所のシンボリックリンクでも、実ファイルの親が
        # 他者書き込み可なら止め、実ファイルは変えない
        real = os.path.join(shared, "real.jsonl")
        with open(real, "w", encoding="utf-8"):
            pass
        link = os.path.join(self.dir, "link.jsonl")
        os.symlink(real, link)
        with self.assertRaises(OSError):
            ledger.append(link, tier="light", source="test",
                          actor="bot", action="read", decision=decision)
        self.assertEqual(os.path.getsize(real), 0)

        # sticky bit 付きなら従来どおり追記できる
        os.chmod(shared, 0o1777)
        ledger.append(target, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        self.assertEqual(len(ledger.read_all(target)), 1)
        self.assertTrue(ledger.verify(target)["ok"])

    def test_append_refuses_other_writable_ancestor_without_sticky(self):
        # 親自体が 0700 でも、その上の祖先が他者書き込み可で
        # sticky bit が無ければ第三者が親ディレクトリごと
        # 差し替え・削除でき intent の記録が消えるため、作る
        # 前に止め gate でも handler を呼ばない。親への
        # シンボリックリンク越しでも実パス側の祖先で止める
        decision = policy.Decision("allow", "R-READ", "q", "r")
        shared = os.path.join(self.dir, "shared")
        inner = os.path.join(shared, "inner")
        os.makedirs(inner)
        os.chmod(inner, 0o700)
        os.chmod(shared, 0o777)
        target = os.path.join(inner, "ledger.jsonl")
        with self.assertRaises(OSError) as ctx:
            ledger.append(target, tier="light", source="test",
                          actor="bot", action="read", decision=decision)
        self.assertNotIn(target, str(ctx.exception))
        self.assertFalse(os.path.exists(target))

        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft", payload_text="x"),
                gate.EffectExecutor("drafter", "draft", self.handler),
                source="test", actor="bot", ledger_path=target)
        self.assertEqual(self.calls, [])
        self.assertFalse(os.path.exists(target))

        # 安全な場所のリンク経由でも、実パス側の祖先が
        # 他者書き込み可なら止める (ファイルはまだ無い形)
        link_dir = os.path.join(self.dir, "linkdir")
        os.symlink(inner, link_dir)
        linked = os.path.join(link_dir, "ledger.jsonl")
        with self.assertRaises(OSError):
            ledger.append(linked, tier="light", source="test",
                          actor="bot", action="read", decision=decision)
        self.assertFalse(os.path.exists(target))

        # 祖先に sticky bit が付いていれば従来どおり追記できる
        os.chmod(shared, 0o1777)
        ledger.append(target, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        self.assertEqual(len(ledger.read_all(target)), 1)
        self.assertTrue(ledger.verify(target)["ok"])

    def test_append_pins_relative_ledger_path_at_entry(self):
        # gate を通らない直接の append でも、相対パスの記録先は
        # 入口の cwd で固定する。相対のままでは追記中の chdir
        # (別スレッド等) で、親を確認した場所とは別の場所を
        # 開いたり、書けた行を差し替えと誤認して切り戻したり
        # する。固定後に上限を超える記録先も作る前に止める
        from unittest import mock
        decision = policy.Decision("allow", "R-READ", "q", "r")
        other = os.path.join(self.dir, "other")
        os.makedirs(other)
        real_fsync_dirs = ledger._fsync_dirs

        def chdir_then_fsync(dirs):
            os.chdir(other)
            return real_fsync_dirs(dirs)

        cwd = os.getcwd()
        try:
            os.chdir(self.dir)
            with mock.patch.object(ledger, "_fsync_dirs",
                                   side_effect=chdir_then_fsync):
                ledger.append("ledger.jsonl", tier="light",
                              source="test", actor="bot",
                              action="read", decision=decision)
            # .. を含む相対パスも入口時点の解決先へ書く
            os.chdir(other)
            ledger.append("../ledger.jsonl", tier="light",
                          source="test", actor="bot", action="read",
                          decision=decision)
        finally:
            os.chdir(cwd)
        self.assertEqual(len(ledger.read_all(self.path)), 2)
        self.assertTrue(ledger.verify(self.path)["ok"])
        self.assertFalse(os.path.exists(
            os.path.join(other, "ledger.jsonl")))

        # 相対パス自体は上限内でも、入口の cwd と合わせると
        # 上限を超える記録先はファイルを作る前に止める
        with mock.patch.object(ledger.os, "getcwd",
                               return_value="/" + "a" * 4090):
            with self.assertRaises(ValueError):
                ledger.append("ledger.jsonl", tier="light",
                              source="test", actor="bot",
                              action="read", decision=decision)

    def test_append_refuses_future_or_rewound_tail_ts(self):
        # 末尾行の ts が未来・書式不正・前行より古い台帳へ継ぐと、
        # 新しい行の時刻が巻き戻り影比較の事前確認や昇格判定が
        # 止める行を増やすだけになる。hash を計算し直した組み立て
        # でも append は書かず、gate でも handler を呼ばない。
        # 同じ秒の末尾は従来どおり通す
        import json
        from datetime import datetime, timedelta
        decision = policy.Decision("allow", "R-READ", "q", "r")

        def rewrite(rows):
            prev = "genesis:empty"
            lines = []
            for row in rows:
                row = dict(row, prev_hash=prev)
                row["hash"] = ledger._record_hash(
                    {k: v for k, v in row.items() if k != "hash"})
                prev = row["hash"]
                lines.append(json.dumps(row, ensure_ascii=False))
            with open(self.path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            return os.path.getsize(self.path)

        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        base = ledger.read_all(self.path)[0]
        future = (datetime.now(ledger.JST) + timedelta(days=1)) \
            .isoformat(timespec="seconds")
        for bad_ts in (future, "2026-01-01", base["ts"][:19] + "Z",
                       None):
            size = rewrite([dict(base, ts=bad_ts)])
            with self.assertRaises(ValueError, msg=repr(bad_ts)):
                ledger.append(self.path, tier="light", source="test",
                              actor="bot", action="read",
                              decision=decision)
            self.assertEqual(os.path.getsize(self.path), size)

        # gate 経由でも intent が書けないため handler は呼ばれない
        rewrite([dict(base, ts=future)])
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft", payload_text="x"),
                gate.EffectExecutor("drafter", "draft", self.handler),
                source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(self.calls, [])

        # 前行より古い末尾 (どちらも過去) へも継がない
        earlier = (datetime.fromisoformat(base["ts"])
                   - timedelta(seconds=60)) \
            .isoformat(timespec="seconds")
        size = rewrite([base, dict(base, ts=earlier)])
        with self.assertRaises(ValueError):
            ledger.append(self.path, tier="light", source="test",
                          actor="bot", action="read", decision=decision)
        self.assertEqual(os.path.getsize(self.path), size)

        # 同じ秒の末尾は通し、チェーンも保たれる
        rewrite([base, dict(base)])
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        self.assertEqual(len(ledger.read_all(self.path)), 3)
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_append_refuses_misshapen_tail_fields(self):
        # hash・チェーン接続・ts が合っていても、欄の集合・型・
        # 上限が append の書く形と違う末尾は append を通って
        # いない組み立てであり、intent を継いで handler を
        # 実行してはいけない。正規の行と detail つきの行は通す
        import json
        decision = policy.Decision("allow", "R-READ", "q", "r")
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        base = ledger.read_all(self.path)[0]

        def rewrite(row):
            row = dict(row)
            row.pop("hash", None)
            row["hash"] = ledger._record_hash(row)
            with open(self.path, "w", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
            return os.path.getsize(self.path)

        missing = dict(base)
        del missing["scope"]
        bad_rows = [
            dict(base, schema=999),
            dict(base, schema=True),
            dict(base, tier=123),
            dict(base, result=["done"]),
            dict(base, scope="x" * 4097),
            dict(base, ai_called="yes"),
            dict(base, duration_ms=-5),
            dict(base, duration_ms=1e999),
            dict(base, input_hash="x"),
            dict(base, prev_hash="genesis:unhashed"),
            dict(base, detail={"a": {"b": 1}}),
            dict(base, promoted=True),
            missing,
        ]
        for bad in bad_rows:
            size = rewrite(bad)
            with self.assertRaises(ValueError):
                ledger.append(self.path, tier="light", source="test",
                              actor="bot", action="read",
                              decision=decision)
            self.assertEqual(os.path.getsize(self.path), size)

        # gate 経由でも intent が書けないため handler は呼ばれない
        rewrite(dict(base, schema=999))
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft", payload_text="x"),
                gate.EffectExecutor("drafter", "draft", self.handler),
                source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(self.calls, [])

        # 前行の形が崩れている場合も末尾2行の確認で止める
        second = dict(base, prev_hash=base["hash"])
        rows = [dict(base, ai_called="yes"), second]
        prev = "genesis:empty"
        lines = []
        for row in rows:
            row = dict(row, prev_hash=prev)
            row.pop("hash", None)
            row["hash"] = ledger._record_hash(row)
            prev = row["hash"]
            lines.append(json.dumps(row, ensure_ascii=False))
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        with self.assertRaises(ValueError):
            ledger.append(self.path, tier="light", source="test",
                          actor="bot", action="read", decision=decision)

        # 正規の行と detail つきの行は従来どおり通る
        rewrite(base)
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision,
                      detail={"label": "urgent"})
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        self.assertEqual(len(ledger.read_all(self.path)), 3)
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_append_refuses_reformatted_tail_lines(self):
        # hash・チェーン接続・ts・欄の形が合っていても、キー順・
        # 空白・文字エスケープ・数値表記が append の書き方と違う
        # 末尾は append が書いた行そのものとは言えない (hash は
        # sort_keys で計算するため整形し直しても合ってしまう)。
        # 整形し直した台帳へ intent を継いで handler を実行せず、
        # 正規の行と detail つきの行は従来どおり通す
        import json
        decision = policy.Decision("allow", "R-READ", "q", "r")
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision,
                      target="確認用", duration_ms=100.0)
        base = ledger.read_all(self.path)[0]
        canonical = json.dumps(base, ensure_ascii=False)
        variants = [
            # キー順の付け替え (sort_keys)
            json.dumps(base, ensure_ascii=False, sort_keys=True),
            # 区切りの詰め直し
            json.dumps(base, ensure_ascii=False,
                       separators=(",", ":")),
            # 文字エスケープへの書き換え
            json.dumps(base, ensure_ascii=True),
            # 数値表記の書き換え (100.0 -> 1e2)
            canonical.replace("100.0", "1e2"),
            # 行頭の空白
            " " + canonical,
        ]
        for line in variants:
            self.assertNotEqual(line, canonical)
            with open(self.path, "w", encoding="utf-8") as f:
                f.write(line + "\n")
            size = os.path.getsize(self.path)
            with self.assertRaises(ValueError):
                ledger.append(self.path, tier="light", source="test",
                              actor="bot", action="read",
                              decision=decision)
            self.assertEqual(os.path.getsize(self.path), size)

        # gate 経由でも intent が書けないため handler は呼ばれない
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(variants[0] + "\n")
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft", payload_text="x"),
                gate.EffectExecutor("drafter", "draft", self.handler),
                source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(self.calls, [])

        # 前行だけ整形し直した場合も末尾2行の確認で止める
        second = dict(base, prev_hash=base["hash"])
        second.pop("hash")
        second["hash"] = ledger._record_hash(second)
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(variants[1] + "\n")
            f.write(json.dumps(second, ensure_ascii=False) + "\n")
        with self.assertRaises(ValueError):
            ledger.append(self.path, tier="light", source="test",
                          actor="bot", action="read", decision=decision)

        # 正規の行と detail つきの行は従来どおり通る
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(canonical + "\n")
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision,
                      detail={"label": "urgent"})
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        self.assertEqual(len(ledger.read_all(self.path)), 3)
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_append_open_failures_do_not_leak_ledger_path(self):
        # 親の途中が通常ファイル・記録先自体がディレクトリ等の
        # 失敗では、makedirs / open の OSError の文面に記録先
        # パスがそのまま入る。gate 経由では型名だけに寄せられる
        # が、gate を通らない直接の呼び出しでは例外文・ログへ
        # 記録先が写るため、型は保ったまま型名だけ出し、連鎖
        # でも写さない。gate 経由でも handler は呼ばれない
        decision = policy.Decision("allow", "R-READ", "q", "r")
        blocker = os.path.join(self.dir, "blocker")
        with open(blocker, "w", encoding="utf-8"):
            pass
        target = os.path.join(blocker, "sub", "ledger.jsonl")
        with self.assertRaises(NotADirectoryError) as ctx:
            ledger.append(target, tier="light", source="test",
                          actor="bot", action="read", decision=decision)
        self.assertNotIn(target, str(ctx.exception))
        self.assertNotIn(blocker, str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertTrue(ctx.exception.__suppress_context__)

        # 記録先自体がディレクトリなら open 側で同じく止める
        dir_target = os.path.join(self.dir, "ledger-dir")
        os.mkdir(dir_target)
        with self.assertRaises(IsADirectoryError) as ctx:
            ledger.append(dir_target, tier="light", source="test",
                          actor="bot", action="read", decision=decision)
        self.assertNotIn(dir_target, str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertTrue(ctx.exception.__suppress_context__)

        # gate 経由でも intent が書けないため handler は呼ばれない
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft", payload_text="x"),
                gate.EffectExecutor("drafter", "draft", self.handler),
                source="test", actor="bot", ledger_path=target)
        self.assertEqual(self.calls, [])

        # 正規の記録先は従来どおり追記できる
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        self.assertEqual(len(ledger.read_all(self.path)), 1)
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_append_refuses_broken_lines_before_the_tail(self):
        # 末尾2行が正規でも、それより前の行の改変・空行・
        # 整形し直しがある台帳はチェーン検証を通らない。
        # その台帳へ intent を継いで handler を実行せず、
        # 正規の台帳は従来どおり追記できる
        import json
        decision = policy.Decision("allow", "R-READ", "q", "r")
        for detail in (None, {"label": "urgent"}, None):
            ledger.append(self.path, tier="light", source="test",
                          actor="bot", action="read",
                          decision=decision, detail=detail)
        with open(self.path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertEqual(len(lines), 3)
        tampered = json.loads(lines[0])
        tampered["actor"] = "mallory"
        variants = [
            # 先頭行の改変 (hash 不一致。末尾2行は正規のまま)
            [json.dumps(tampered, ensure_ascii=False)] + lines[1:],
            # 途中の空行
            [lines[0], ""] + lines[1:],
            # 先頭行の整形し直し (hash は合う)
            [json.dumps(json.loads(lines[0]), ensure_ascii=False,
                        sort_keys=True)] + lines[1:],
        ]
        for variant in variants:
            with open(self.path, "w", encoding="utf-8") as f:
                f.write("\n".join(variant) + "\n")
            size = os.path.getsize(self.path)
            with self.assertRaises(ValueError):
                ledger.append(self.path, tier="light", source="test",
                              actor="bot", action="read",
                              decision=decision)
            self.assertEqual(os.path.getsize(self.path), size)

        # gate 経由でも intent が書けないため handler は呼ばれない
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("\n".join(variants[0]) + "\n")
        with self.assertRaises(GateBlocked):
            gate.execute_with(
                Operation("draft", payload_text="x"),
                gate.EffectExecutor("drafter", "draft", self.handler),
                source="test", actor="bot", ledger_path=self.path)
        self.assertEqual(self.calls, [])

        # 正規の台帳は従来どおり追記できる
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        ledger.append(self.path, tier="light", source="test",
                      actor="bot", action="read", decision=decision)
        self.assertEqual(len(ledger.read_all(self.path)), 4)
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_verify_uses_the_same_strict_chain_check_as_append(self):
        # verify が read_all の緩い読みのままだと、空行の挿入・
        # 整形し直し・重複キー (後勝ちで hash は合う) があっても
        # 正常と答え、評価レポートや自己監査がその台帳を
        # 信頼してしまう。append の追記前確認と同じ厳密さで
        # 確かめ、壊れた行の位置を返す
        import json
        decision = policy.Decision("allow", "R-READ", "q", "r")
        for _ in range(3):
            ledger.append(self.path, tier="light", source="test",
                          actor="bot", action="read",
                          decision=decision)
        with open(self.path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertEqual(ledger.verify(self.path),
                         {"ok": True, "rows": 3, "broken_at": None,
                          "reason": ""})
        variants = [
            # 途中の空行 (read_all は飛ばしていた)
            ("\n".join([lines[0], ""] + lines[1:]) + "\n", 1),
            # 先頭行の整形し直し (hash は合う)
            ("\n".join(
                [json.dumps(json.loads(lines[0]),
                            ensure_ascii=False, sort_keys=True)]
                + lines[1:]) + "\n", 0),
            # 重複キー (後勝ちで読むと hash は合う)
            ("\n".join(
                ['{"actor": "mallory", ' + lines[0][1:]]
                + lines[1:]) + "\n", 0),
            # dict でない行 (旧 verify は例外で落ちていた)
            ("\n".join([lines[0], "[]", lines[2]]) + "\n", 1),
            # 改行で終わらない末尾 (3行目が未完)
            ("\n".join(lines), 2),
        ]
        for text, broken_at in variants:
            with open(self.path, "w", encoding="utf-8") as f:
                f.write(text)
            result = ledger.verify(self.path)
            self.assertFalse(result["ok"], result)
            self.assertEqual(result["broken_at"], broken_at)
            self.assertEqual(result["rows"], broken_at)
            self.assertNotIn(self.path, result["reason"])

        # まだ無い記録先と空の既存ファイルは正常 (0行)。
        # ディレクトリ・壊れたリンクは正常とは答えない
        missing = os.path.join(self.dir, "missing.jsonl")
        self.assertTrue(ledger.verify(missing)["ok"])
        with open(missing, "w", encoding="utf-8"):
            pass
        self.assertEqual(ledger.verify(missing)["rows"], 0)
        self.assertFalse(ledger.verify(self.dir)["ok"])
        broken_link = os.path.join(self.dir, "broken.jsonl")
        os.symlink(os.path.join(self.dir, "nowhere"), broken_link)
        result = ledger.verify(broken_link)
        self.assertFalse(result["ok"])
        self.assertNotIn(broken_link, result["reason"])

        # 正規の台帳は従来どおり正常と答える
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        self.assertTrue(ledger.verify(self.path)["ok"])

    def test_checkpoint_only_certifies_a_strictly_valid_chain(self):
        # checkpoint が read_all の緩い読みで末尾 hash を拾うだけ
        # だと、途中の空行・重複キー・整形し直しがある台帳や
        # 壊れたリンクでも正常な外部固定値のように渡してしまい、
        # 固定自体が壊れた台帳を正当化する材料になる
        import json
        decision = policy.Decision("allow", "R-READ", "q", "r")
        for _ in range(2):
            ledger.append(self.path, tier="light", source="test",
                          actor="bot", action="read",
                          decision=decision)
        rows = ledger.read_all(self.path)
        point = ledger.checkpoint(self.path)
        self.assertEqual(point["rows"], 2)
        self.assertEqual(point["head_hash"], rows[-1]["hash"])

        with open(self.path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        variants = [
            "\n".join([lines[0], "", lines[1]]) + "\n",
            "\n".join(
                ['{"actor": "mallory", ' + lines[0][1:], lines[1]]
            ) + "\n",
            "\n".join(
                [json.dumps(json.loads(lines[0]),
                            ensure_ascii=False, sort_keys=True),
                 lines[1]]) + "\n",
        ]
        for text in variants:
            with open(self.path, "w", encoding="utf-8") as f:
                f.write(text)
            with self.assertRaises(ValueError) as ctx:
                ledger.checkpoint(self.path)
            self.assertNotIn(self.path, str(ctx.exception))

        # 壊れたリンクは「まだ無い」扱いにせず、ディレクトリも
        # 記録先を出さずに止める
        broken_link = os.path.join(self.dir, "broken.jsonl")
        os.symlink(os.path.join(self.dir, "nowhere"), broken_link)
        for target in (broken_link, self.dir):
            with self.assertRaises(ValueError) as ctx:
                ledger.checkpoint(target)
            self.assertNotIn(target, str(ctx.exception))

        # まだ無い記録先と空の既存ファイルは genesis を返す
        missing = os.path.join(self.dir, "missing.jsonl")
        self.assertEqual(ledger.checkpoint(missing)["head_hash"],
                         "genesis:empty")
        with open(missing, "w", encoding="utf-8"):
            pass
        point = ledger.checkpoint(missing)
        self.assertEqual((point["rows"], point["head_hash"]),
                         (0, "genesis:empty"))

    def test_record_checkpoint_periodic_dedupe_and_tamper_detection(self):
        # 定期記録は変化したときだけ別ファイルへ追記し、末尾削除・
        # 全体の作り直し・壊れた台帳では新しい checkpoint で
        # 正当化せず止める。外部送信はしない
        import json
        import stat
        from datetime import datetime, timedelta
        decision = policy.Decision("allow", "R-READ", "q", "r")
        cp = os.path.join(self.dir, "checkpoints.jsonl")
        now = datetime.now(ledger.JST).replace(microsecond=0)
        # 空の台帳も genesis として1回だけ記録し、再実行は静か
        first = ledger.record_checkpoint(self.path, cp, now=now)
        self.assertTrue(first["recorded"])
        self.assertEqual((first["rows"], first["head_hash"]),
                         (0, "genesis:empty"))
        again = ledger.record_checkpoint(
            self.path, cp, now=now + timedelta(minutes=5))
        self.assertFalse(again["recorded"])
        self.assertEqual(again["checkpoints"], 1)

        for _ in range(2):
            ledger.append(self.path, tier="light", source="test",
                          actor="bot", action="read",
                          decision=decision)
        later = datetime.now(ledger.JST).replace(microsecond=0)
        grown = ledger.record_checkpoint(self.path, cp, now=later)
        self.assertTrue(grown["recorded"])
        self.assertEqual(grown["rows"], 2)
        self.assertEqual(grown["head_hash"],
                         ledger.checkpoint(self.path)["head_hash"])
        with open(cp, encoding="utf-8") as f:
            points = [json.loads(line) for line in f]
        self.assertEqual([p["rows"] for p in points], [0, 2])
        self.assertEqual(stat.S_IMODE(os.stat(cp).st_mode), 0o600)

        with open(self.path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        # 末尾削除: 記録済み行数より短ければ止め、追記しない
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(lines[0] + "\n")
        with self.assertRaises(ValueError) as ctx:
            ledger.record_checkpoint(self.path, cp, now=later)
        self.assertNotIn(self.path, str(ctx.exception))
        # 全体の作り直し: 行数を戻しても記録済み位置の hash が
        # 違えば止める (別台帳を同じ行数まで育てて差し替える)
        other = os.path.join(self.dir, "other.jsonl")
        for _ in range(3):
            ledger.append(other, tier="light", source="test",
                          actor="bot", action="read",
                          decision=decision, input_text="rebuilt")
        with open(other, encoding="utf-8") as f:
            rebuilt = f.read()
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(rebuilt)
        with self.assertRaises(ValueError):
            ledger.record_checkpoint(self.path, cp, now=later)
        with open(cp, encoding="utf-8") as f:
            self.assertEqual(len(f.read().splitlines()), 2)

        # 壊れた台帳・壊れた checkpoint 記録・台帳自身への記録は
        # 記録先を出さずに止める
        with open(self.path, "a", encoding="utf-8") as f:
            f.write("\n")
        with self.assertRaises(ValueError):
            ledger.record_checkpoint(self.path, cp, now=later)
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        with open(cp, "a", encoding="utf-8") as f:
            f.write('{"rows": 2, "rows": 3}\n')
        with self.assertRaises(ValueError) as ctx:
            ledger.record_checkpoint(self.path, cp, now=later)
        self.assertNotIn(cp, str(ctx.exception))
        with self.assertRaises(ValueError):
            ledger.record_checkpoint(self.path, self.path, now=later)

    def test_stats_and_concentration_only_count_a_strictly_valid_chain(self):
        # stats / rule_concentration が read_all の緩い読みのまま
        # だと、空行・重複キー・整形し直しがある台帳や壊れた
        # リンク (存在しない扱い) でも数字を出し、評価や自己
        # 監査が改変された台帳の数字を信頼してしまう
        import json
        decision = policy.Decision("allow", "R-READ", "q", "r")
        for _ in range(2):
            ledger.append(self.path, tier="light", source="test",
                          actor="bot", action="read",
                          decision=decision, ai_called=True)
        self.assertEqual(ledger.stats(self.path)["rows"], 2)
        self.assertEqual(ledger.stats(self.path)["ai_calls"], 2)
        concentration = ledger.rule_concentration(self.path)
        self.assertEqual(
            (concentration["allow_rows"], concentration["top_rule"],
             concentration["top_share"]), (2, "R-READ", 1.0))

        with open(self.path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        variants = [
            "\n".join([lines[0], "", lines[1]]) + "\n",
            "\n".join(
                ['{"actor": "mallory", ' + lines[0][1:], lines[1]]
            ) + "\n",
            "\n".join(
                [json.dumps(json.loads(lines[0]),
                            ensure_ascii=False, sort_keys=True),
                 lines[1]]) + "\n",
        ]
        for text in variants:
            with open(self.path, "w", encoding="utf-8") as f:
                f.write(text)
            for aggregate in (ledger.stats, ledger.rule_concentration):
                with self.assertRaises(ValueError) as ctx:
                    aggregate(self.path)
                self.assertNotIn(self.path, str(ctx.exception))

        # 壊れたリンクは「まだ無い」扱いにせず、ディレクトリも
        # 記録先を出さずに止める
        broken_link = os.path.join(self.dir, "broken.jsonl")
        os.symlink(os.path.join(self.dir, "nowhere"), broken_link)
        for target in (broken_link, self.dir):
            for aggregate in (ledger.stats, ledger.rule_concentration):
                with self.assertRaises(ValueError) as ctx:
                    aggregate(target)
                self.assertNotIn(target, str(ctx.exception))

        # まだ無い記録先と空の既存ファイルは0件を返す
        missing = os.path.join(self.dir, "missing.jsonl")
        self.assertEqual(ledger.stats(missing)["rows"], 0)
        self.assertEqual(
            ledger.rule_concentration(missing)["allow_rows"], 0)
        with open(missing, "w", encoding="utf-8"):
            pass
        self.assertEqual(ledger.stats(missing)["rows"], 0)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO が無い環境")
    def test_unpinned_tail_prefix_read_does_not_hang_on_fifo(self):
        # 接頭辞照合の再オープンは、確認後に台帳が FIFO へ
        # 差し替えられても書き手待ちで止まらず不一致で返す
        import hashlib
        result = {"current_rows": 5, "rows": 3, "ledger_ok": True}
        fields = {"byte_offset": 10,
                  "prefix_sha256": hashlib.sha256(
                      b"0123456789").hexdigest()}
        fifo = os.path.join(self.dir, "swapped.jsonl")
        os.mkfifo(fifo)
        tail = ledger._unpinned_tail(result, fifo, fields)
        self.assertIsNone(tail["rows"])
        self.assertEqual(tail["reason"], "checkpoint_prefix_mismatch")
        broken = os.path.join(self.dir, "broken.jsonl")
        os.symlink(os.path.join(self.dir, "missing.jsonl"), broken)
        tail = ledger._unpinned_tail(result, broken, fields)
        self.assertIsNone(tail["rows"])
        self.assertEqual(tail["reason"], "checkpoint_prefix_mismatch")
        regular = os.path.join(self.dir, "regular.jsonl")
        with open(regular, "wb") as f:
            f.write(b"0123456789abcdef")
        tail = ledger._unpinned_tail(result, regular, fields)
        self.assertEqual((tail["rows"], tail["reason"]), (2, None))

    def test_read_all_caps_oversized_line_and_hides_content(self):
        # 改行の無い巨大な1行・上限超えの行・不正UTF-8/JSONは
        # 全部メモリへ溜めず、中身を出さずに壊れているとして止める
        huge = os.path.join(self.dir, "huge.jsonl")
        with open(huge, "wb") as f:
            f.write(b'{"x":"' + b"a" * (ledger._MAX_LINE_BYTES + 1) + b'"}')
        with self.assertRaises(ValueError) as ctx:
            ledger.read_all(huge)
        self.assertNotIn("aaa", str(ctx.exception))
        lined = os.path.join(self.dir, "lined.jsonl")
        with open(lined, "wb") as f:
            f.write(b'{"ok":1}\n{"x":"' + b"b" * (ledger._MAX_LINE_BYTES + 1) + b'"}\n')
        with self.assertRaises(ValueError):
            ledger.read_all(lined)
        bad = os.path.join(self.dir, "bad.jsonl")
        with open(bad, "wb") as f:
            f.write(b'{"ok":1}\n\xff\xfe\n')
        with self.assertRaises(ValueError):
            ledger.read_all(bad)
        good = os.path.join(self.dir, "good.jsonl")
        with open(good, "wb") as f:
            f.write(b'{"ok":1}\n\n{"ok":2}')
        self.assertEqual(ledger.read_all(good), [{"ok": 1}, {"ok": 2}])
