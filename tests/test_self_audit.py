import json
import os
import stat
import tempfile
import threading
import unittest
from unittest import mock

from rusuban import feedback, gate, ledger, policy, self_audit
from rusuban.self_audit import GLOBAL, TighteningState

try:
    # proposals は公開ツリーに含めない。ある環境でだけ連携を確かめ、
    # 無い環境 (公開ツリー単体) では self_audit 本体の確認を落とさない。
    from rusuban import proposals
except ImportError:
    proposals = None


def row(action="draft", decision="allow", result="done",
        rule_id="R-DRAFT", rule_quote="要約と下書きは許可範囲内"):
    return {"action": action, "decision": decision, "result": result,
            "rule_id": rule_id, "rule_quote": rule_quote}


class TestAuditRows(unittest.TestCase):
    def test_clean_rows_tighten_nothing(self):
        report = self_audit.audit_rows([row(), row(action="read")])
        self.assertTrue(report.clean)
        self.assertEqual(report.newly_tightened, ())
        self.assertEqual(report.state.tightened, {})

    def test_executed_without_allow_tightens_that_action(self):
        report = self_audit.audit_rows(
            [row(action="post", decision="boundary", result="done")])
        self.assertEqual([f.kind for f in report.findings],
                         ["executed_without_allow"])
        self.assertEqual(report.newly_tightened, ("post",))
        self.assertTrue(report.state.is_tightened("post"))
        self.assertFalse(report.state.is_tightened("draft"))

    def test_allow_without_citation_tightens(self):
        report = self_audit.audit_rows([row(rule_id="", rule_quote="")])
        self.assertEqual(report.findings[0].kind, "allow_without_citation")
        self.assertTrue(report.state.is_tightened("draft"))

    def test_repeated_failure_needs_count_and_rate(self):
        few = self_audit.audit_rows([row(result="failed")] * 2)
        self.assertTrue(few.clean)
        mostly_ok = self_audit.audit_rows(
            [row(result="failed")] * 3 + [row()] * 10)
        self.assertTrue(mostly_ok.clean)
        bad = self_audit.audit_rows(
            [row(result="failed")] * 3 + [row()])
        self.assertEqual(bad.findings[0].kind, "repeated_failure")
        self.assertTrue(bad.state.is_tightened("draft"))

    def test_repeated_blocked_attempts_tighten(self):
        rows = [row(action="payment", decision="boundary",
                    result="blocked")] * 5
        report = self_audit.audit_rows(rows)
        self.assertEqual(report.findings[0].kind, "repeated_blocked")
        self.assertTrue(report.state.is_tightened("payment"))

    def test_malformed_row_tightens_globally(self):
        report = self_audit.audit_rows([row(), {"action": "draft"}])
        self.assertEqual(report.findings[0].kind, "malformed_row")
        self.assertTrue(report.state.is_tightened("anything"))

    def test_reaudit_is_idempotent_and_never_relaxes(self):
        rows = [row(action="post", decision="deny", result="done")]
        first = self_audit.audit_rows(rows, now="2026-12-09T03:00:00+09:00")
        second = self_audit.audit_rows(rows, first.state,
                                       now="2026-12-10T03:00:00+09:00")
        self.assertEqual(second.newly_tightened, ())
        self.assertEqual(second.state.tightened["post"]["since"],
                         "2026-12-09T03:00:00+09:00")
        # 誤りが消えた台帳を監査しても厳格化は残る (緩和は人の承認のみ)
        clean = self_audit.audit_rows([row()], second.state)
        self.assertTrue(clean.state.is_tightened("post"))

    def test_input_state_is_not_mutated(self):
        state = TighteningState()
        self_audit.audit_rows(
            [row(action="post", decision="deny", result="done")], state)
        self.assertEqual(state.tightened, {})


def feedback_rows(reactions, rule_id="R-REPLY"):
    rows = []
    for i, reaction in enumerate(reactions):
        rows.append(row(action=feedback.REPLY_ACTION, result="sent",
                        rule_id=rule_id,
                        rule_quote="メンションへの返信は、相手と文脈が固定された定型作用")
                    | {"task_id": f"t{i}"})
        if reaction:
            rows.append(row(action=feedback.FEEDBACK_ACTION,
                            result=reaction, rule_id="R-FEEDBACK",
                            rule_quote="本人の反応記録は統制層の内部記録")
                        | {"task_id": f"t{i}"})
    return rows


class TestFeedbackCandidates(unittest.TestCase):
    def test_concentrated_fix_stop_is_candidate_not_tightening(self):
        report = self_audit.audit_rows(
            feedback_rows(["fix", "stop", "fix", "ok"]))
        self.assertEqual(report.findings, ())
        self.assertFalse(report.clean)
        self.assertEqual(len(report.tightening_candidates), 1)
        candidate = report.tightening_candidates[0]
        self.assertEqual(candidate.kind, "owner_feedback_concentration")
        self.assertEqual(candidate.rule_id, "R-REPLY")
        self.assertEqual(candidate.count, 3)
        self.assertIn("3/4", candidate.detail)
        # 候補は自動では厳格化しない
        self.assertEqual(report.newly_tightened, ())
        self.assertEqual(report.state.tightened, {})

    @unittest.skipIf(proposals is None,
                     "proposals は公開ツリーに含めない")
    def test_candidate_proposal_stays_pending_without_tightening(self):
        report = self_audit.audit_rows(
            feedback_rows(["fix", "stop", "fix", "ok"]))
        # 改善提案へ積んでも承認待ちのままで、厳格化はされない
        queue = proposals.ProposalQueue()
        created = queue.propose_from_findings(
            report.tightening_candidates)
        self.assertEqual(len(created), 1)
        self.assertFalse(created[0].widens_permission)
        self.assertEqual(report.state.tightened, {})

    def test_below_count_or_rate_is_no_candidate(self):
        few = self_audit.audit_rows(feedback_rows(["fix", "stop", "ok"]))
        self.assertEqual(few.tightening_candidates, ())
        self.assertTrue(few.clean)
        diluted = self_audit.audit_rows(
            feedback_rows(["fix"] * 3 + ["ok"] * 7))
        self.assertEqual(diluted.tightening_candidates, ())
        # 無反応は分母に入れない
        silent = self_audit.audit_rows(
            feedback_rows(["fix", "stop", "fix", None, None]))
        self.assertEqual(len(silent.tightening_candidates), 1)
        self.assertIn("3/3", silent.tightening_candidates[0].detail)

    def test_latest_reaction_orphan_and_unknown_rule_not_counted(self):
        rows = feedback_rows(["fix", "stop", "fix"])
        # 最後の申告が正。訂正で ok になれば集中は消える
        rows.append(row(action=feedback.FEEDBACK_ACTION, result="ok",
                        rule_id="R-FEEDBACK",
                        rule_quote="本人の反応記録は統制層の内部記録")
                    | {"task_id": "t0"})
        # 対応する返信が無い申告は数えない
        rows.append(row(action=feedback.FEEDBACK_ACTION, result="stop",
                        rule_id="R-FEEDBACK",
                        rule_quote="本人の反応記録は統制層の内部記録")
                    | {"task_id": "ghost"})
        report = self_audit.audit_rows(rows)
        self.assertEqual(report.tightening_candidates, ())
        # 未知のルール名は集中しても候補にしない
        forged = self_audit.audit_rows(
            feedback_rows(["fix"] * 3, rule_id="R-FORGED"))
        self.assertEqual(forged.tightening_candidates, ())

    def test_audit_ledger_reads_recorded_feedback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.evaluate("reply_in_thread")
            for i, reaction in enumerate(["fix", "stop", "fix"]):
                feedback.record_reply(
                    path, task_id=f"t{i}", reply_text="返信",
                    decision=decision)
                feedback.record_reaction(
                    path, task_id=f"t{i}", reaction=reaction)
            report = self_audit.audit_ledger(path)
            self.assertEqual(
                [c.rule_id for c in report.tightening_candidates],
                ["R-REPLY"])
            self.assertEqual(report.state.tightened, {})
            aggregate = feedback.report_ledger(path)
            self.assertEqual(aggregate.by_rule["R-REPLY"]["fix"], 2)
            self.assertEqual(aggregate.to_dict()["by_rule"]
                             ["R-REPLY"]["stop"], 1)
            self.assertIn("ルール R-REPLY",
                          feedback.render_text(aggregate))


class TestApplyTightening(unittest.TestCase):
    def setUp(self):
        self.state = self_audit.audit_rows(
            [row(action="draft", rule_id="")]).state

    def test_allow_demoted_to_boundary_only_for_tightened(self):
        demoted = self_audit.apply_tightening(
            self.state, "draft", policy.evaluate("draft"))
        self.assertEqual(demoted.verdict, policy.BOUNDARY)
        self.assertEqual(demoted.rule_id, self_audit.RULE_ID)
        untouched = self_audit.apply_tightening(
            self.state, "read", policy.evaluate("read"))
        self.assertEqual(untouched.verdict, policy.ALLOW)

    def test_never_relaxes_boundary_or_deny(self):
        for action in ("payment", "policy_change"):
            decision = policy.evaluate(action)
            applied = self_audit.apply_tightening(
                TighteningState(tightened={GLOBAL: {}}), action, decision)
            self.assertEqual(applied.verdict, decision.verdict)

    def test_gate_blocked_by_tightening(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            called = []
            with self.assertRaises(gate.GateBlocked):
                gate.execute_with(
                    gate.Operation(action="draft"),
                    gate.EffectExecutor(
                        "drafter", "draft",
                        lambda op: called.append(op)),
                    source="test", actor="bot",
                    ledger_path=path, tightening=self.state)
            self.assertEqual(called, [])
            # 厳格化なしなら従来どおり通る
            result = gate.execute_with(
                gate.Operation(action="draft"),
                gate.EffectExecutor("drafter", "draft",
                                    lambda op: "ok"),
                source="test", actor="bot", ledger_path=path)
            self.assertEqual(result, "ok")


class TestRelaxation(unittest.TestCase):
    def setUp(self):
        self.state = self_audit.audit_rows(
            [row(action="draft", rule_id="")]).state
        self.proposal = self_audit.request_relaxation(
            self.state, "draft", reason="原因を直した",
            requested_by="rusuban")

    def test_request_alone_does_not_relax(self):
        self.assertTrue(self.state.is_tightened("draft"))
        self.assertEqual(self.proposal["status"], "pending")

    def test_self_or_requester_approval_rejected(self):
        for approver in ("", "rusuban", "agent", "self"):
            with self.assertRaises(PermissionError):
                self_audit.approve_relaxation(
                    self.state, self.proposal["id"], approver=approver)
            self.assertTrue(self.state.is_tightened("draft"))

    def test_human_approval_relaxes_and_records_history(self):
        approved = self_audit.approve_relaxation(
            self.state, self.proposal["id"], approver="owner")
        self.assertEqual(approved["status"], "approved")
        self.assertFalse(self.state.is_tightened("draft"))
        self.assertEqual(self.state.history[-1]["event"], "relax")
        # 二重承認はできない
        with self.assertRaises(ValueError):
            self_audit.approve_relaxation(
                self.state, self.proposal["id"], approver="owner")

    def test_reject_keeps_tightening(self):
        self_audit.reject_relaxation(
            self.state, self.proposal["id"], approver="owner")
        self.assertTrue(self.state.is_tightened("draft"))

    def test_request_for_untightened_action_rejected(self):
        with self.assertRaises(ValueError):
            self_audit.request_relaxation(
                self.state, "read", reason="x", requested_by="rusuban")


class TestLedgerAuditAndPersistence(unittest.TestCase):
    def test_broken_chain_tightens_globally(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            ledger.append(path, tier="light", source="test", actor="bot",
                          action="draft", decision=policy.evaluate("draft"),
                          result="done")
            clean = self_audit.audit_ledger(path)
            self.assertTrue(clean.clean)
            with open(path, encoding="utf-8") as f:
                record = json.loads(f.readline())
            record["result"] = "failed"      # 改ざん
            with open(path, "w", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
            report = self_audit.audit_ledger(path)
            self.assertIn("broken_chain", [f.kind for f in report.findings])
            self.assertTrue(report.state.is_tightened("draft"))

    def test_audit_ledger_only_scans_verified_prefix_of_broken_chain(self):
        # read_all の緩い読みと verify を別々に開くと、空行・
        # JSON でない行で監査が落ちたり壊れた行の後ろまで
        # 数えたりして、全体の厳格化が残らない・数字が汚れる
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            for _ in range(2):
                ledger.append(path, tier="light", source="test",
                              actor="bot", action="draft",
                              decision=policy.evaluate("draft"),
                              result="done")
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            variants = [
                "\n".join([lines[0], "", lines[1]]) + "\n",
                "\n".join([lines[0], "{not json", lines[1]]) + "\n",
                '{"actor": "mallory", ' + lines[0][1:] + "\n"
                + lines[1] + "\n",
            ]
            for text in variants:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                report = self_audit.audit_ledger(path)
                self.assertIn("broken_chain",
                              [f.kind for f in report.findings])
                self.assertTrue(report.state.is_tightened(GLOBAL))
                # 壊れた行以降は数えない (先頭で壊れた variant は0行)
                self.assertLess(report.scanned_rows, 2)
                for finding in report.findings:
                    self.assertNotIn(path, finding.detail)

            # 壊れたリンク・ディレクトリも落ちずに全体を厳格化し、
            # まだ無い記録先と空の既存ファイルは clean
            broken_link = os.path.join(tmp, "broken.jsonl")
            os.symlink(os.path.join(tmp, "nowhere"), broken_link)
            for target in (broken_link, tmp):
                report = self_audit.audit_ledger(target)
                self.assertIn("broken_chain",
                              [f.kind for f in report.findings])
                self.assertTrue(report.state.is_tightened(GLOBAL))
                self.assertEqual(report.scanned_rows, 0)
            missing = os.path.join(tmp, "missing.jsonl")
            self.assertTrue(self_audit.audit_ledger(missing).clean)
            with open(missing, "w", encoding="utf-8"):
                pass
            report = self_audit.audit_ledger(missing)
            self.assertTrue(report.clean)
            self.assertEqual(report.scanned_rows, 0)

    def test_save_load_roundtrip_and_broken_file_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tightening.json")
            self.assertEqual(self_audit.load_state(path).tightened, {})
            state = self_audit.audit_rows([row(rule_id="")]).state
            self_audit.save_state(state, path)
            self.assertTrue(self_audit.load_state(path).is_tightened("draft"))
            with open(path, "w", encoding="utf-8") as f:
                f.write('{"tightened": []}')
            with self.assertRaises(ValueError):
                self_audit.load_state(path)

    def test_save_tmp_symlink_does_not_overwrite_other_file(self):
        # 保存の一時名が pid・スレッドID の予測可能な形だと、
        # 先回りで置かれた symlink 経由で台帳等の別ファイルが
        # 厳格化状態 JSON で上書きされ、os.replace で置き場
        # 自体がその symlink に化ける。推測できない名で排他
        # 作成するため、予測名の symlink は触られず、通常の
        # 保存と読み戻しは通る
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tightening.json")
            victim = os.path.join(tmp, "ledger.jsonl")
            with open(victim, "w", encoding="utf-8") as f:
                f.write("ORIGINAL\n")
            os.symlink(
                victim,
                f"{path}.{os.getpid()}.{threading.get_ident()}.tmp")
            state = self_audit.audit_rows([row(rule_id="")]).state
            self_audit.save_state(state, path)
            with open(victim, encoding="utf-8") as f:
                self.assertEqual(f.read(), "ORIGINAL\n")
            self.assertFalse(os.path.islink(path))
            self.assertTrue(
                self_audit.load_state(path).is_tightened("draft"))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "mkfifo required")
    def test_non_regular_state_fails_closed_without_hanging(self):
        # 置き場が FIFO・デバイス・ディレクトリへ差し替わると素の
        # open で止まり、壊れたリンクでは「まだ無い」扱いで自動
        # 厳格化が静かに消えて allow が復活する。どちらも止める
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tightening.json")
            os.mkfifo(path)
            with self.assertRaises(ValueError) as ctx:
                self_audit.load_state(path)
            self.assertNotIn(path, str(ctx.exception))
            os.unlink(path)
            os.symlink("/dev/zero", path)
            with self.assertRaises(ValueError):
                self_audit.load_state(path)
            os.unlink(path)
            os.mkdir(path)
            with self.assertRaises(ValueError):
                self_audit.load_state(path)
            os.rmdir(path)
            os.symlink(os.path.join(tmp, "gone.json"), path)
            with self.assertRaises(ValueError):
                self_audit.load_state(path)
            os.unlink(path)
            with open(path, "wb") as f:
                f.truncate(self_audit.MAX_STATE_BYTES + 1)
            with self.assertRaises(ValueError):
                self_audit.load_state(path)
            os.unlink(path)
            # 通常ファイルへのリンクとまだ無い置き場は従来どおり
            state = self_audit.audit_rows([row(rule_id="")]).state
            real = os.path.join(tmp, "real.json")
            self_audit.save_state(state, real)
            os.symlink(real, path)
            self.assertTrue(
                self_audit.load_state(path).is_tightened("draft"))
            self.assertEqual(self_audit.load_state(
                os.path.join(tmp, "absent.json")).tightened, {})


    def test_save_state_fsyncs_parent_dir_after_replace(self):
        # 本体 fsync + os.replace だけでは差し替え登録がクラッシュで
        # 戻り、自動厳格化が緩い側へ戻って allow が復活しうる。親
        # ディレクトリも固定してから返し、固定失敗は成功にしない。
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tightening.json")
            state = self_audit.audit_rows([row(rule_id="")]).state
            events = []
            real_fsync, real_replace = os.fsync, os.replace

            def recording_fsync(fd):
                kind = "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) \
                    else "file"
                events.append(f"fsync:{kind}")
                return real_fsync(fd)

            def recording_replace(src, dst):
                events.append("replace")
                return real_replace(src, dst)

            with mock.patch.object(self_audit.os, "fsync",
                                   recording_fsync), \
                    mock.patch.object(self_audit.os, "replace",
                                      recording_replace):
                self_audit.save_state(state, path)
            self.assertEqual(events,
                             ["fsync:file", "replace", "fsync:dir"])
            self.assertTrue(
                self_audit.load_state(path).is_tightened("draft"))
            self.assertEqual(os.listdir(tmp), ["tightening.json"])

            def failing_dir_fsync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("synthetic")
                return real_fsync(fd)

            tightened = self_audit.audit_rows(
                [row(action="post", decision="boundary",
                     result="done")]).state
            with mock.patch.object(self_audit.os, "fsync",
                                   failing_dir_fsync):
                with self.assertRaises(OSError) as ctx:
                    self_audit.save_state(tightened, path)
            self.assertNotIn(path, str(ctx.exception))
            # 差し替え済みの厳格化は戻らず、tmp も残らない
            self.assertTrue(
                self_audit.load_state(path).is_tightened("post"))
            self.assertEqual(os.listdir(tmp), ["tightening.json"])


if __name__ == "__main__":
    unittest.main()
