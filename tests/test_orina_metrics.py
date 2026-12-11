"""Orina 効果指標の定点観測スナップショットのテスト。

未対処件数と滞留日数、巡回カバー範囲、合成ドリルの検知率と
誤報率、実反応件数が区画を分けて出ること、測っていない区画は
未測定 (None) で0件・0%・100%と書かないこと、外部ツールの
不正な実測値を弾くことを確かめる。
"""
import io
import json
import os
import stat
import tempfile
import unittest
from unittest import mock
from datetime import datetime, timedelta, timezone

from rusuban import feedback, guardian, ledger, orina_cli
from rusuban import orina_drill, orina_metrics, orina_patrol, policy

JST = timezone(timedelta(hours=9))
NOW = datetime(2026, 12, 11, 17, 23, tzinfo=JST)


def _patrol_row(task_id, subject, days_ago, verdict=policy.BOUNDARY):
    return {
        "action": orina_patrol.ACTION, "decision": verdict,
        "rule_id": "R-ORINA-TEST", "task_id": task_id,
        "detail": {"subject": subject},
        "ts": (NOW - timedelta(days=days_ago)).isoformat(),
    }


def _boundary_row(task_id):
    return {
        "action": guardian.ACTION, "decision": policy.BOUNDARY,
        "rule_id": "R-TEST", "task_id": task_id, "detail": {},
        "ts": NOW.isoformat(),
    }


def _reaction(task_id, result):
    return {"action": feedback.FEEDBACK_ACTION, "result": result,
            "task_id": task_id, "ts": NOW.isoformat()}


class TestOrinaMetrics(unittest.TestCase):
    def test_pending_count_and_oldest_age(self):
        rows = [
            _patrol_row("a" * 16, "ssh-password", 3),
            # 同じ所見の繰り返しは1件にまとまり、最古から数える
            _patrol_row("b" * 16, "ssh-password", 1),
            _patrol_row("c" * 16, "apt-unknown", 0,
                        verdict=policy.DENY),
        ]
        snap = orina_metrics.build_snapshot(rows, now=NOW)
        self.assertEqual(snap["real"]["pending_findings"], 2)
        self.assertEqual(
            snap["real"]["pending_by_verdict"],
            {policy.BOUNDARY: 1, policy.DENY: 1})
        self.assertEqual(snap["real"]["oldest_pending_age_days"], 3)
        self.assertIn("未対処の所見: 2件",
                      orina_metrics.render_text(snap))

    def test_pending_reconciliation_explains_discrepancy(self):
        unknown = _patrol_row("d" * 16, "mystery", 0)
        unknown["rule_id"] = "not a rule!"
        rows = [
            _patrol_row("a" * 16, "ssh-password", 3),
            # 同じ巡回所見の繰り返しは集約され記録回数と食い違う
            _patrol_row("b" * 16, "ssh-password", 1),
            unknown,
            # guardian 観測は未対処に含むが巡回所見の分類には無い
            _boundary_row("e" * 16),
        ]
        snap = orina_metrics.build_snapshot(rows, now=NOW)
        recon = snap["real"]["pending_reconciliation"]
        self.assertEqual(recon["total"], 3)
        self.assertEqual(recon["patrol"], 2)
        self.assertEqual(recon["non_patrol"], 1)
        self.assertEqual(
            recon["patrol_by_rule"],
            {"R-ORINA-TEST": 1, "R-UNKNOWN": 1})
        self.assertEqual(recon["patrol_classified"], 1)
        self.assertEqual(recon["patrol_unknown_rule"], 1)
        self.assertEqual(recon["repeats_total"], 4)
        self.assertEqual(
            recon["discrepancy_reasons"],
            ["non_patrol_included", "unknown_rule",
             "repeats_grouped"])
        ja = [line for line in
              orina_metrics.render_text(snap).splitlines()
              if line.startswith("照合:")]
        self.assertEqual(len(ja), 1)
        self.assertIn("未対処3件 = 巡回2件", ja[0])
        self.assertIn("巡回以外1件", ja[0])
        self.assertIn("食い違いの理由:", ja[0])
        self.assertIn("巡回以外 (SSH接続元) を含む", ja[0])
        self.assertIn("ルール分類不明を含む", ja[0])
        self.assertIn("繰り返しを集約している", ja[0])
        # subject・task_id は照合行へ写さない
        self.assertNotIn("ssh-password", ja[0])
        self.assertNotIn("a" * 16, ja[0])
        en = [line for line in
              orina_metrics.render_text(snap, lang="en").splitlines()
              if line.startswith("Reconciliation:")]
        self.assertEqual(len(en), 1)
        self.assertIn("discrepancy reason:", en[0])
        # 食い違いが無ければ理由を付けず一致と出す
        clean = orina_metrics.build_snapshot(
            [_patrol_row("a" * 16, "ssh-password", 0)], now=NOW)
        self.assertEqual(
            clean["real"]["pending_reconciliation"]
            ["discrepancy_reasons"], [])
        self.assertIn("分類合計と一致",
                      orina_metrics.render_text(clean))
        empty = orina_metrics.build_snapshot([], now=NOW)
        self.assertIn("照合: 未対処0件 = 巡回0件 (分類なし)",
                      orina_metrics.render_text(empty))

    def test_pending_triage_buckets_and_next_single_approval(self):
        def row(task_id, rule, subject):
            item = _patrol_row(task_id, subject, 0)
            item["rule_id"] = rule
            return item

        rows = [
            row("a" * 16, "R-ORINA-SSH-PASSWORD", "windows:sshd"),
            row("b" * 16, "R-ORINA-SECRET-PERMS", "secret:aws-dir"),
            row("c" * 16, "R-ORINA-UPDATES-PENDING", "windows:update"),
            row("d" * 16, "R-ORINA-UPDATE-UNKNOWN", "local:apt"),
            row("e" * 16, "R-ORINA-RESTORE-DUE-SOON", "restore:x"),
            row("f" * 16, "R-ORINA-NEW-RULE", "mystery"),
            _boundary_row("g" * 16),
        ]
        snap = orina_metrics.build_snapshot(rows, now=NOW)
        triage = snap["real"]["pending_triage"]
        self.assertEqual(triage["total"], 7)
        buckets = triage["buckets"]
        self.assertEqual(buckets["remediation_ready"]["count"], 3)
        self.assertEqual(buckets["owner_decision"]["count"], 3)
        self.assertEqual(buckets["acceptance_candidate"]["count"], 1)
        self.assertEqual(
            sum(b["count"] for b in buckets.values()), triage["total"])
        # 未知ルールと巡回以外は安全側で本人判断待ち
        self.assertIn("R-ORINA-NEW-RULE",
                      buckets["owner_decision"]["by_rule"])
        self.assertIn("R-TEST", buckets["owner_decision"]["by_rule"])
        # 次に提示するのは対処準備済みの先頭1分類だけ
        self.assertEqual(triage["next_approval"], {
            "rule_id": "R-ORINA-SECRET-PERMS", "count": 1,
            "reread_patrol_before_presenting": True,
            "freshness": {
                "max_age_hours": 2, "patrol_measured_at": None,
                "patrol_age_seconds": None, "status": "unknown",
                "presentable": False, "presentable_until": None,
                "do_not_present_if_stale": True},
            "reread_next_step": {
                "command": "orina patrol",
                "only_next_command": True,
                "do_not_present_before_reread": True,
                "remediation_included": False, "executed": False},
            "approval_draft": None,
            "requires_owner_approval": True,
            "others_included": False, "executed": False})
        ja = orina_metrics.render_text(snap)
        self.assertIn("仕分け: 対処準備済み 3件", ja)
        self.assertIn("本人判断待ち 3件", ja)
        self.assertIn("受け入れ候補 (受け入れ済みではない) 1件", ja)
        self.assertIn(
            "次に承認提示する1件: R-ORINA-SECRET-PERMS (1件、"
            "直近巡回時刻が未測定のためまだ提示せず、"
            "先に巡回で読み直す、実行は承認後、残りは含めない)", ja)
        self.assertNotIn("secret:aws-dir", ja)
        self.assertNotIn("b" * 16, ja)
        en = orina_metrics.render_text(snap, lang="en")
        self.assertIn("Triage: remediation ready 3", en)
        self.assertIn("acceptance candidate (not yet accepted) 1", en)
        self.assertIn(
            "Next single approval to present: R-ORINA-SECRET-PERMS",
            en)
        # 対処準備済みが無ければ提示せず、判断が先と出す
        waiting = orina_metrics.build_snapshot(
            [row("d" * 16, "R-ORINA-UPDATE-UNKNOWN", "local:apt"),
             row("e" * 16, "R-ORINA-RESTORE-DUE-SOON", "restore:x")],
            now=NOW)
        self.assertIsNone(
            waiting["real"]["pending_triage"]["next_approval"])
        self.assertIn("次に承認提示する1件: なし (対処準備済みが無く",
                      orina_metrics.render_text(waiting))
        empty = orina_metrics.build_snapshot([], now=NOW)
        self.assertIsNone(
            empty["real"]["pending_triage"]["next_approval"])
        self.assertIn("次に承認提示する1件: なし\n",
                      orina_metrics.render_text(empty))

    def test_next_approval_freshness_gate(self):
        row = _patrol_row("b" * 16, "secret:aws-dir", 0)
        row["rule_id"] = "R-ORINA-SECRET-PERMS"
        steps = [{"step": "listening", "acquisition_failures": 0,
                  "error": ""}]

        def snap_at(measured):
            return orina_metrics.build_snapshot(
                [row], now=NOW,
                patrol_steps={"measured_at": measured.isoformat(),
                              "steps": steps})

        # 2時間ちょうどまでは提示可、超えたら提示しない
        fresh = snap_at(NOW - timedelta(hours=2))
        gate = fresh["real"]["pending_triage"]["next_approval"]
        self.assertEqual(gate["freshness"]["status"], "fresh")
        self.assertEqual(gate["freshness"]["patrol_age_seconds"], 7200)
        self.assertTrue(gate["freshness"]["presentable"])
        self.assertIn("直近巡回は2時間以内で提示可",
                      orina_metrics.render_text(fresh))
        stale = snap_at(NOW - timedelta(hours=2, seconds=1))
        gate = stale["real"]["pending_triage"]["next_approval"]
        self.assertEqual(gate["freshness"]["status"], "stale")
        self.assertFalse(gate["freshness"]["presentable"])
        self.assertTrue(gate["freshness"]["do_not_present_if_stale"])
        self.assertFalse(gate["executed"])
        ja = orina_metrics.render_text(stale)
        self.assertIn("直近巡回が2時間超古いためまだ提示せず", ja)
        self.assertNotIn("secret:aws-dir", ja)
        en = orina_metrics.render_text(stale, lang="en")
        self.assertIn("over 2 hours old, so do not present", en)
        # 未来の巡回時刻も提示可にしない
        future = snap_at(NOW + timedelta(minutes=5))
        gate = future["real"]["pending_triage"]["next_approval"]
        self.assertEqual(gate["freshness"]["status"], "future")
        self.assertFalse(gate["freshness"]["presentable"])
        self.assertIn("not measured, so do not present",
                      orina_metrics.render_text(future, lang="en"))

    def test_stale_approval_only_next_step_is_reread_patrol(self):
        row = _patrol_row("b" * 16, "secret:aws-dir", 0)
        row["rule_id"] = "R-ORINA-SECRET-PERMS"
        steps = [{"step": "listening", "acquisition_failures": 0,
                  "error": ""}]
        cmd = "orina --ledger '/tmp/a b/ledger.jsonl' patrol"
        stale = orina_metrics.build_snapshot(
            [row], now=NOW, reread_command=cmd,
            patrol_steps={
                "measured_at": (NOW - timedelta(hours=3)).isoformat(),
                "steps": steps})
        step = stale["real"]["pending_triage"]["next_approval"][
            "reread_next_step"]
        self.assertEqual(step["command"], cmd)
        self.assertTrue(step["only_next_command"])
        self.assertTrue(step["do_not_present_before_reread"])
        self.assertFalse(step["remediation_included"])
        self.assertFalse(step["executed"])
        ja = orina_metrics.render_text(stale)
        self.assertEqual(ja.count(cmd), 1)
        self.assertIn("次の手は読み直す巡回1コマンドだけ", ja)
        self.assertNotIn("secret:aws-dir", ja)
        en = orina_metrics.render_text(stale, lang="en")
        self.assertEqual(en.count(cmd), 1)
        self.assertIn("Only next step: re-read with this one patrol",
                      en)
        # 鮮度内では読み直し案内を出さない
        fresh = orina_metrics.build_snapshot(
            [row], now=NOW, reread_command=cmd,
            patrol_steps={
                "measured_at": (NOW - timedelta(hours=1)).isoformat(),
                "steps": steps})
        self.assertIsNone(fresh["real"]["pending_triage"][
            "next_approval"]["reread_next_step"])
        self.assertNotIn(cmd, orina_metrics.render_text(fresh))
        # CLI: 明示した置き場 (空白入り) を引き継ぐ1コマンドだけ
        with tempfile.TemporaryDirectory() as tmp:
            spaced = os.path.join(tmp, "a b")
            os.makedirs(spaced)
            ledger_path = os.path.join(spaced, "ledger.jsonl")
            ledger.append(
                ledger_path, tier="light",
                source=orina_patrol.SOURCE, actor="orina",
                action=orina_patrol.ACTION,
                decision=policy.Decision(
                    policy.BOUNDARY, "R-ORINA-SECRET-PERMS",
                    "所見", ""),
                input_text="hash-only", task_id="b" * 16,
                policy_version=policy.POLICY_VERSION,
                detail={"subject": "secret:aws-dir"})
            out = io.StringIO()
            rc = orina_cli.main(
                ["--ledger", ledger_path, "metrics",
                 "--no-drill", "--json"], out=out)
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            step = payload["real"]["pending_triage"][
                "next_approval"]["reread_next_step"]
            self.assertIn(f"--ledger '{ledger_path}' patrol",
                          step["command"])
            self.assertNotIn("secret:aws-dir", out.getvalue())

    def test_fresh_approval_draft_covers_only_one_classification(self):
        def row(task_id, rule, subject):
            item = _patrol_row(task_id, subject, 0)
            item["rule_id"] = rule
            return item

        rows = [
            row("b" * 16, "R-ORINA-SECRET-PERMS", "secret:aws-dir"),
            row("a" * 16, "R-ORINA-SSH-PASSWORD", "windows:sshd"),
            row("c" * 16, "R-ORINA-UPDATES-PENDING", "windows:update"),
        ]
        steps = [{"step": "listening", "acquisition_failures": 0,
                  "error": ""}]

        def snap_at(measured):
            return orina_metrics.build_snapshot(
                rows, now=NOW,
                patrol_steps={"measured_at": measured.isoformat(),
                              "steps": steps})

        fresh = snap_at(NOW - timedelta(hours=1))
        nxt = fresh["real"]["pending_triage"]["next_approval"]
        draft = nxt["approval_draft"]
        self.assertEqual(draft["rule_id"], "R-ORINA-SECRET-PERMS")
        self.assertEqual(draft["count"], 1)
        self.assertTrue(draft["only_this_classification"])
        self.assertFalse(draft["others_included"])
        self.assertTrue(draft["requires_owner_approval"])
        self.assertFalse(draft["sent"])
        self.assertFalse(draft["executed"])
        # 承認文に残りの分類名・対象を含めない
        for text in (draft["text_ja"], draft["text_en"]):
            self.assertIn("R-ORINA-SECRET-PERMS", text)
            self.assertNotIn("R-ORINA-SSH-PASSWORD", text)
            self.assertNotIn("R-ORINA-UPDATES-PENDING", text)
            self.assertNotIn("secret:aws-dir", text)
        ja = orina_metrics.render_text(fresh)
        self.assertIn(
            f"承認文 (この1分類だけ): {draft['text_ja']}", ja)
        en = orina_metrics.render_text(fresh, lang="en")
        self.assertIn(
            "Approval text (this classification only): "
            f"{draft['text_en']}", en)
        # 鮮度切れ・未測定では承認文を出さない
        for snap in (snap_at(NOW - timedelta(hours=3)),
                     orina_metrics.build_snapshot(rows, now=NOW)):
            nxt = snap["real"]["pending_triage"]["next_approval"]
            self.assertIsNone(nxt["approval_draft"])
            self.assertNotIn(
                "承認文", orina_metrics.render_text(snap))
            self.assertNotIn(
                "Approval text",
                orina_metrics.render_text(snap, lang="en"))

    def test_approval_draft_carries_presentable_until(self):
        row = _patrol_row("b" * 16, "secret:aws-dir", 0)
        row["rule_id"] = "R-ORINA-SECRET-PERMS"
        steps = [{"step": "listening", "acquisition_failures": 0,
                  "error": ""}]

        def snap_at(measured):
            return orina_metrics.build_snapshot(
                [row], now=NOW,
                patrol_steps={"measured_at": measured.isoformat(),
                              "steps": steps})

        # 巡回から1時間: 期限は巡回+2時間、残り1時間
        measured = NOW - timedelta(hours=1)
        until = (measured + timedelta(hours=2)).isoformat()
        fresh = snap_at(measured)
        nxt = fresh["real"]["pending_triage"]["next_approval"]
        self.assertEqual(nxt["freshness"]["presentable_until"], until)
        draft = nxt["approval_draft"]
        self.assertEqual(draft["presentable_until"], until)
        self.assertEqual(draft["presentable_remaining_seconds"], 3600)
        self.assertTrue(draft["do_not_use_after_expiry"])
        self.assertTrue(draft["re_present_after_expiry"])
        self.assertIn(f"使えるのは {until} まで", draft["text_ja"])
        self.assertIn("過ぎたらこの文面を使わず巡回で読み直して"
                      "提示し直します", draft["text_ja"])
        self.assertIn(f"usable until {until}", draft["text_en"])
        self.assertIn("re-read with a patrol and present it again",
                      draft["text_en"])
        self.assertIn(until, orina_metrics.render_text(fresh))
        self.assertIn(until,
                      orina_metrics.render_text(fresh, lang="en"))
        self.assertNotIn("secret:aws-dir",
                         orina_metrics.render_text(fresh))
        # 2時間ちょうど: 期限は今で残り0秒、それでも提示可
        edge = snap_at(NOW - timedelta(hours=2))
        draft = edge["real"]["pending_triage"][
            "next_approval"]["approval_draft"]
        self.assertEqual(draft["presentable_until"], NOW.isoformat())
        self.assertEqual(draft["presentable_remaining_seconds"], 0)
        # 期限を過ぎたら承認文自体を出さず、期限は過去として残る
        stale = snap_at(NOW - timedelta(hours=2, seconds=1))
        nxt = stale["real"]["pending_triage"]["next_approval"]
        self.assertIsNone(nxt["approval_draft"])
        self.assertEqual(
            nxt["freshness"]["presentable_until"],
            (NOW - timedelta(seconds=1)).isoformat())
        self.assertNotIn("承認文", orina_metrics.render_text(stale))
        # 未来・未測定では期限を出さない
        future = snap_at(NOW + timedelta(minutes=5))
        self.assertIsNone(future["real"]["pending_triage"][
            "next_approval"]["freshness"]["presentable_until"])
        unknown = orina_metrics.build_snapshot([row], now=NOW)
        self.assertIsNone(unknown["real"]["pending_triage"][
            "next_approval"]["freshness"]["presentable_until"])

    def test_unmeasured_sections_are_none_not_zero(self):
        snap = orina_metrics.build_snapshot([], now=NOW)
        self.assertIsNone(snap["real"]["patrol_coverage"])
        self.assertIsNone(snap["synthetic_drill"])
        self.assertIsNone(snap["external"]["lynis"])
        self.assertIsNone(snap["external"]["atomic_red_team"])
        self.assertIsNone(
            snap["real"]["reactions"]["false_positive_rate"])
        text = orina_metrics.render_text(snap)
        self.assertIn("巡回カバー範囲: 未測定", text)
        self.assertIn("検知ドリル (合成): 未測定", text)
        self.assertIn("Lynis: 未測定", text)
        self.assertIn("Atomic Red Team: 未測定", text)
        self.assertNotIn("100%", text)

    def test_coverage_counts_degraded_steps(self):
        steps = [
            {"step": "listening", "acquisition_failures": 0,
             "error": ""},
            {"step": "apt-updates", "acquisition_failures": 1,
             "error": ""},
            {"step": "tailnet", "acquisition_failures": 0,
             "error": "TimeoutExpired"},
        ]
        snap = orina_metrics.build_snapshot(
            [], now=NOW, patrol_steps={"timing": {"steps": steps}})
        coverage = snap["real"]["patrol_coverage"]
        self.assertEqual(coverage["steps_total"], 3)
        self.assertEqual(coverage["steps_ok"], 1)
        self.assertEqual(coverage["steps_degraded"],
                         ["apt-updates", "tailnet"])
        self.assertAlmostEqual(coverage["coverage_rate"], 1 / 3)
        # ステップ0件は未測定で、カバー率100%とは書かない
        empty = orina_metrics.build_snapshot(
            [], now=NOW, patrol_steps=[])
        self.assertIsNone(empty["real"]["patrol_coverage"])

    def test_drill_is_synthetic_and_separate_from_real(self):
        drill = orina_drill.run_drill()
        snap = orina_metrics.build_snapshot([], now=NOW, drill=drill)
        got = snap["synthetic_drill"]
        self.assertTrue(got["synthetic"])
        self.assertEqual(got["scenarios"], drill["scenarios"])
        self.assertAlmostEqual(
            got["detection_rate"], drill["detection_rate"])
        self.assertAlmostEqual(
            got["false_positive_rate"],
            drill["false_positive_rate"])
        # 合成の誤報率を実誤報率へ混ぜない
        self.assertIsNone(
            snap["real"]["reactions"]["false_positive_rate"])
        with self.assertRaises(ValueError):
            orina_metrics.build_snapshot(
                [], now=NOW,
                drill={"scenarios": 1, "attacks": 1, "detected": 2,
                       "missed": 0, "benign": 0, "false_alarms": 0})

    def test_reactions_latest_only_and_rate_needs_sample(self):
        rows = []
        for i in range(10):
            rows.append(_boundary_row(f"{i:016d}"))
            rows.append(_reaction(f"{i:016d}",
                                  "ok" if i < 2 else "fix"))
        # 訂正は最新申告だけ数える。対応する boundary が無い反応と
        # allow への反応は数えない
        rows.append(_reaction(f"{0:016d}", "stop"))
        rows.append(_reaction("f" * 16, "ok"))
        snap = orina_metrics.build_snapshot(rows, now=NOW)
        reactions = snap["real"]["reactions"]
        self.assertEqual(reactions["reacted"], 10)
        self.assertEqual(reactions["by_result"],
                         {"ok": 1, "fix": 8, "stop": 1})
        self.assertAlmostEqual(
            reactions["false_positive_rate"], 0.1)
        few = orina_metrics.build_snapshot(rows[:4], now=NOW)
        self.assertIsNone(
            few["real"]["reactions"]["false_positive_rate"])
        self.assertEqual(
            few["real"]["reactions"]["needed_for_rate"], 8)

    def test_external_measurements_validated(self):
        snap = orina_metrics.build_snapshot(
            [], now=NOW,
            lynis={"hardening_index": 62, "tests": 242,
                   "warnings": 3, "suggestions": 40},
            atomic_red_team={"techniques_tested": 4,
                             "detected": 3})
        self.assertEqual(
            snap["external"]["lynis"]["hardening_index"], 62)
        self.assertAlmostEqual(
            snap["external"]["atomic_red_team"]["detection_rate"],
            0.75)
        text = orina_metrics.render_text(snap)
        self.assertIn("hardening index 62/100", text)
        with self.assertRaises(ValueError):
            orina_metrics.build_snapshot(
                [], now=NOW,
                lynis={"hardening_index": 101, "tests": 1,
                       "warnings": 0, "suggestions": 0})
        with self.assertRaises(ValueError):
            orina_metrics.build_snapshot(
                [], now=NOW,
                atomic_red_team={"techniques_tested": 1,
                                 "detected": 2})

    def test_cli_metrics_read_only_and_broken_ledger_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            ledger.append(
                path, tier="light", source=orina_patrol.SOURCE,
                actor="orina", action=orina_patrol.ACTION,
                decision=policy.Decision(
                    policy.BOUNDARY, "R-ORINA-TEST", "所見", ""),
                input_text="hash-only", task_id="a" * 16,
                policy_version=policy.POLICY_VERSION,
                detail={"subject": "ssh-password"})
            with open(path, "rb") as f:
                before = f.read()
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "metrics", "--json"],
                out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["real"]["pending_findings"], 1)
            self.assertIsNone(payload["real"]["patrol_coverage"])
            self.assertTrue(payload["synthetic_drill"]["synthetic"])
            self.assertFalse(payload["sent"])
            self.assertTrue(payload["read_only"])
            # 台帳は読み取りのみで変わらない
            with open(path, "rb") as f:
                self.assertEqual(f.read(), before)
            # 英語表示と --no-drill (合成も未測定)
            out = io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "metrics", "--lang", "en",
                 "--no-drill"], out=out, err=io.StringIO())
            self.assertEqual(code, 0)
            self.assertIn("Patrol coverage: not measured",
                          out.getvalue())
            self.assertIn("Detection drill (synthetic):"
                          " not measured", out.getvalue())
            self.assertIn("nothing was sent", out.getvalue())
            # 台帳が無くても作らない
            missing = os.path.join(tmp, "sub", "ledger.jsonl")
            out = io.StringIO()
            code = orina_cli.main(
                ["--ledger", missing, "metrics", "--no-drill"],
                out=out, err=io.StringIO())
            self.assertEqual(code, 0)
            self.assertFalse(os.path.exists(missing))
            self.assertFalse(os.path.exists(os.path.dirname(missing)))
            # 壊れた台帳では数字を出さず止まる
            with open(path, "a", encoding="utf-8") as f:
                f.write("{broken\n")
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "metrics"], out=out, err=err)
            self.assertEqual(code, 1)
            self.assertNotIn("未対処", out.getvalue())

    def test_patrol_timing_recorded_and_read_as_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            timing = {"steps": [
                {"step": "listening", "duration_ms": 1.0,
                 "acquisition_failures": 0, "error": "",
                 "substeps": [{"part": "x", "outcome": "secret-ish"}]},
                {"step": "apt-updates", "duration_ms": 2.0,
                 "acquisition_failures": 2, "error": ""},
                {"step": "windows:lenovo", "duration_ms": 3.0,
                 "acquisition_failures": 0,
                 "error": "TimeoutExpired"},
            ], "total_ms": 6.0}
            saved = orina_metrics.record_patrol_timing(
                path, timing, now=NOW)
            self.assertEqual(
                saved, os.path.join(tmp, "patrol-last.json"))
            self.assertEqual(
                os.stat(saved).st_mode & 0o777, 0o600)
            with open(saved, encoding="utf-8") as f:
                blob = f.read()
            # 分類と件数だけ。所要時間・substeps の中身は残さない
            self.assertNotIn("duration_ms", blob)
            self.assertNotIn("secret-ish", blob)
            snap = orina_metrics.snapshot_from_ledger(
                path, now=NOW)
            coverage = snap["real"]["patrol_coverage"]
            self.assertEqual(coverage["steps_total"], 3)
            self.assertEqual(coverage["steps_ok"], 1)
            self.assertEqual(coverage["steps_degraded"],
                             ["apt-updates", "windows:lenovo"])
            self.assertEqual(coverage["acquisition_failures"], 2)
            self.assertEqual(coverage["measured_at"],
                             NOW.isoformat(timespec="seconds"))
            text = orina_metrics.render_text(snap)
            self.assertIn("巡回カバー範囲: 1/3 ステップ", text)
            self.assertIn("取得失敗 2件", text)
            self.assertIn("巡回時刻", text)
            self.assertIn(
                "Patrol coverage: 1/3 steps",
                orina_metrics.render_text(snap, lang="en"))
            # 形が崩れた記録は未測定と偽らず止まる
            with open(saved, "w", encoding="utf-8") as f:
                f.write('{"measured_at": "x", "steps": []}')
            with self.assertRaises(orina_metrics.MetricsError):
                orina_metrics.snapshot_from_ledger(path, now=NOW)
            out, err = io.StringIO(), io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "metrics", "--no-drill"],
                out=out, err=err)
            self.assertEqual(code, 1)
            self.assertNotIn("未対処", out.getvalue())

    def test_patrol_timing_save_fsyncs_parent_dir_after_replace(self):
        # 本体 fsync + os.replace だけでは差し替え登録が
        # クラッシュで戻り、巡回時刻が巻き戻りうる。親も
        # 固定してから返し、固定失敗は成功にしない
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            timing = {"steps": [
                {"step": "listening", "acquisition_failures": 0,
                 "error": ""}]}
            events = []
            real_fsync, real_replace = os.fsync, os.replace

            def recording_fsync(fd):
                kind = "dir" if stat.S_ISDIR(
                    os.fstat(fd).st_mode) else "file"
                events.append(f"fsync:{kind}")
                return real_fsync(fd)

            def recording_replace(src, dst):
                events.append("replace")
                return real_replace(src, dst)

            with mock.patch.object(
                    orina_metrics.os, "fsync", recording_fsync), \
                    mock.patch.object(
                        orina_metrics.os, "replace",
                        recording_replace):
                saved = orina_metrics.record_patrol_timing(
                    path, timing, now=NOW)
            self.assertEqual(
                events, ["fsync:file", "replace", "fsync:dir"])
            self.assertEqual(
                os.stat(saved).st_mode & 0o777, 0o600)
            self.assertEqual(os.listdir(tmp), ["patrol-last.json"])

            def failing_dir_fsync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("synthetic")
                return real_fsync(fd)

            later = NOW + timedelta(hours=1)
            with mock.patch.object(
                    orina_metrics.os, "fsync", failing_dir_fsync):
                with self.assertRaises(OSError) as ctx:
                    orina_metrics.record_patrol_timing(
                        path, timing, now=later)
            self.assertNotIn(saved, str(ctx.exception))
            # 差し替え済みの新時刻は戻らず、tmp も残らない
            self.assertEqual(
                orina_metrics.load_patrol_timing(path)
                ["measured_at"],
                later.isoformat(timespec="seconds"))
            self.assertEqual(os.listdir(tmp), ["patrol-last.json"])

    def test_cli_patrol_saves_timing_for_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            payload = {
                "boundary": 0, "deny": 0, "allow": 1,
                "findings": [],
                "timing": {
                    "steps": [
                        {"step": "listening",
                         "acquisition_failures": 0, "error": ""},
                        {"step": "apt-updates",
                         "acquisition_failures": 1, "error": ""},
                    ],
                    "total_ms": 1.0, "checks_ms": 1.0,
                    "record_ms": 0.0, "slowest_step": "listening",
                    "acquisition_failures": 1,
                    "failures_by_step": {"apt-updates": 1},
                    "unknown_by_cause": {},
                },
            }
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(
                    orina_cli.orina_patrol, "patrol",
                    return_value=payload):
                code = orina_cli.main(
                    ["--ledger", path, "patrol"],
                    out=out, err=err)
            self.assertEqual(code, 0, err.getvalue())
            self.assertTrue(os.path.exists(
                os.path.join(tmp, "patrol-last.json")))
            out = io.StringIO()
            code = orina_cli.main(
                ["--ledger", path, "metrics", "--no-drill",
                 "--json"], out=out, err=io.StringIO())
            self.assertEqual(code, 0)
            coverage = json.loads(
                out.getvalue())["real"]["patrol_coverage"]
            self.assertEqual(coverage["steps_ok"], 1)
            self.assertEqual(coverage["steps_degraded"],
                             ["apt-updates"])


if __name__ == "__main__":
    unittest.main()
