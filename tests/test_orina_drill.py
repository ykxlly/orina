"""Orina 検知演習ハーネスのテスト。

合成シナリオだけで検知率・誤報率・見逃しの形を固定する。
実ログ・台帳・ネットワークには触れない。
"""
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from rusuban import guardian, ledger, orina_cli, orina_drill, policy


class TestOrinaDrill(unittest.TestCase):
    def test_default_drill_measures_detection_and_false_alarms(self):
        result = orina_drill.run_drill()
        self.assertEqual(result["scenarios"], 31)
        self.assertEqual(result["attacks"], 18)
        self.assertEqual(result["benign"], 13)
        # 認証プロファイル不一致の追加前は検知14/18・誤報5/10。
        # 追加後は見逃し4件を全て拾い、代償は既知鍵の新IPという
        # 通常利用1件が誤報へ移ること (誤報6/10)。その後、同じ
        # 信号の未測定だった誤報コストとして既知接続元の
        # パスワード通常利用1件と入力ミス打ち切り2件 (2回・3回)
        # を通常側へ足し、うち2件が誤報になる (誤報8/13)。
        # 未登録鍵の成功も拾うようになり、鍵ローテーションの
        # 通常利用1件が誤報へ移る (誤報9/13)
        self.assertEqual(result["detected"], 18)
        self.assertEqual(result["missed"], 0)
        self.assertAlmostEqual(result["detection_rate"], 1.0)
        self.assertEqual(result["false_alarms"], 9)
        self.assertAlmostEqual(result["false_positive_rate"], 9 / 13)
        self.assertAlmostEqual(result["precision"], 18 / 27)
        # 件数の整合: 検知+見逃し=攻撃、誤報+正しいallow=通常
        self.assertEqual(
            result["detected"] + result["missed"], result["attacks"])
        self.assertEqual(
            result["false_alarms"] + result["correct_allow"],
            result["benign"])
        self.assertEqual(sum(result["by_rule"].values()), 31)

    def test_profile_signal_catches_known_trust_abuse(self):
        result = orina_drill.run_drill()
        # 正面攻撃も既知の信頼の悪用 (盗用鍵・既知接続元の侵害・
        # 低速試行) も全て検知する
        for kind in ("brute_force", "password_spray", "enumeration",
                     "unknown_success", "stolen_key",
                     "known_ip_compromised", "low_and_slow"):
            row = result["by_kind"][kind]
            self.assertEqual(row["detected"], row["attack"], kind)
        self.assertEqual(result["missed_names"], [])
        # 代償: 盗まれた鍵と同形の通常利用 (既知鍵の新IP) は
        # 区別できず誤報になる。ここが信号の限界として固定される
        self.assertIn("known-key-new-ip",
                      result["false_alarm_names"])
        # 既知接続元のパスワード通常利用は既知接続元侵害と同形で
        # 区別できず誤報。入力ミスの打ち切りは2回なら allow、
        # 3回 (UNRESOLVED_FAILURES) で低速試行と同形になり誤報
        self.assertIn("known-password-login",
                      result["false_alarm_names"])
        # 鍵ローテーション直後 (ベースライン未更新) の通常利用は
        # 未登録鍵の成功と同形で区別できず誤報になる
        self.assertIn("known-ip-key-rotation",
                      result["false_alarm_names"])
        self.assertIn("known-typo-aborted-3",
                      result["false_alarm_names"])
        self.assertNotIn("known-typo-aborted-2",
                         result["false_alarm_names"])
        self.assertEqual(result["by_kind"]["password_normal"],
                         {"attack": 0, "detected": 0,
                          "benign": 1, "false_alarms": 1})
        self.assertEqual(result["by_kind"]["typo_aborted"],
                         {"attack": 0, "detected": 0,
                          "benign": 2, "false_alarms": 1})
        # プロファイル不一致で拾った分はルール別集計に出る
        # (盗用鍵2・既知接続元侵害2・低速2・誤報4:
        #  既知鍵新IP・パスワード通常利用・打ち切り3回・
        #  鍵ローテーション)
        self.assertEqual(result["by_rule"]["R-GUARDIAN-PROFILE"], 10)

    def test_threshold_sweep_shows_tradeoff(self):
        result = orina_drill.run_drill()
        sweep = {row["failure_burst"]: row
                 for row in result["sweep"]}
        self.assertEqual(sorted(sweep), [3, 5, 10, 20])
        # プロファイル不一致が低速試行を拾うため、このシナリオ集
        # では失敗急増のしきい値は検知率を動かさず、誤報率だけを
        # 動かす (下げるほど誤報が増える)
        for row in sweep.values():
            self.assertEqual(row["detection_rate"], 1.0)
        self.assertAlmostEqual(sweep[3]["false_positive_rate"], 10 / 13)
        self.assertAlmostEqual(sweep[10]["false_positive_rate"], 9 / 13)
        self.assertAlmostEqual(sweep[20]["false_positive_rate"], 7 / 13)

    def test_unresolved_threshold_sweep_tradeoff(self):
        result = orina_drill.run_drill()
        sweep = {row["unresolved_failures"]: row
                 for row in result["unresolved_sweep"]}
        self.assertEqual(sorted(sweep), [2, 3, 4, 5])
        # 2件: 検知は増えず打ち切り2件とも誤報になるだけ
        self.assertEqual(
            (sweep[2]["detected"], sweep[2]["false_alarms"]),
            (18, 10))
        self.assertEqual(
            (sweep[2]["low_and_slow_detected"],
             sweep[2]["typo_aborted_false_alarms"]), (3, 2))
        # 3件 (現行): 低速3/3、打ち切り誤報1/2
        self.assertEqual(
            (sweep[3]["detected"], sweep[3]["false_alarms"]),
            (18, 9))
        self.assertEqual(
            (sweep[3]["low_and_slow_detected"],
             sweep[3]["typo_aborted_false_alarms"]), (3, 1))
        # 4・5件: 打ち切り誤報は消えるが低速3件の試行を見逃す。
        # 残存失敗4件のシナリオが無いため4と5はこの集では同一
        for threshold in (4, 5):
            row = sweep[threshold]
            self.assertEqual(
                (row["detected"], row["false_alarms"]), (17, 8))
            self.assertEqual(
                (row["low_and_slow_detected"],
                 row["typo_aborted_false_alarms"]), (2, 0))
            self.assertEqual(row["missed_names"],
                             ["low-slow-known-ip-3-failures"])
            self.assertAlmostEqual(row["detection_rate"], 17 / 18)
            self.assertAlmostEqual(
                row["false_positive_rate"], 8 / 13)

    def test_unresolved_shape_probe_cannot_separate(self):
        # 低速試行と入力ミス打ち切りは同一イベント列。残存失敗
        # 1〜6件の等重みプローブでは、どのしきい値でも検知率と
        # 誤報率が一致し、開始件数はしきい値そのものになる
        probe = orina_drill.unresolved_shape_probe()
        self.assertEqual(
            [row["unresolved_failures"] for row in probe],
            [2, 3, 4, 5])
        for row in probe:
            self.assertEqual(row["attack_detected"],
                             row["benign_false_alarms"])
            self.assertAlmostEqual(row["detection_rate"],
                                   row["false_positive_rate"])
            self.assertEqual(row["flag_onset_failures"],
                             row["unresolved_failures"])
        self.assertEqual(
            [row["attack_detected"] for row in probe], [5, 4, 3, 2])
        for bad in ((0,), (-1,), (True,), ("3",), (3, 3), ()):
            with self.assertRaises(ValueError):
                orina_drill.unresolved_shape_probe(thresholds=bad)
        with self.assertRaises(ValueError):
            orina_drill.run_drill(unresolved_failures=0)
        with self.assertRaises(ValueError):
            orina_drill.run_drill(unresolved_sweep=(2, 0))

    def test_off_hours_window_sweep_tradeoff(self):
        result = orina_drill.run_drill()
        sweep = result["off_hours_sweep"]
        self.assertEqual([row["off_hours_width"] for row in sweep],
                         [0, 1, 4, 6, 8])
        # 既知接続元侵害はパスワード成功でプロファイル不一致が
        # 先に拾うため、幅を変えても検知は増えない。3時を含む
        # 幅では深夜通常利用1件が誤報へ移るだけ
        for row in sweep:
            self.assertEqual((row["detected"], row["detection_rate"]),
                             (18, 1.0))
            self.assertEqual(
                (row["known_ip_compromised_detected"],
                 row["known_ip_compromised_total"]), (2, 2))
        self.assertEqual(
            [(row["false_alarms"],
              row["off_hours_benign_false_alarms"]) for row in sweep],
            [(8, 0), (9, 1), (9, 1), (9, 1), (9, 1)])
        self.assertAlmostEqual(sweep[0]["false_positive_rate"], 8 / 13)
        self.assertAlmostEqual(sweep[2]["false_positive_rate"], 9 / 13)
        # 実分布重みでは3時を含むだけで0.073→0.523へ跳ね、
        # それ以上広げてもこのシナリオ集では動かない
        weighted = orina_drill.run_drill(
            orina_drill.realistic_scenarios(alpha=1.0))
        rates = [row["weighted_false_positive_rate"]
                 for row in weighted["off_hours_sweep"]]
        self.assertAlmostEqual(rates[0], 0.0727, places=4)
        for rate in rates[1:]:
            self.assertAlmostEqual(rate, 0.5227, places=4)

    def test_off_hours_shape_probe_cannot_separate(self):
        # 既知接続元・既知鍵の成功は深夜通常利用と既知信頼悪用で
        # 同一イベント列。24時刻の等重みでは幅の分だけ検知と
        # 誤報が同量増える
        probe = orina_drill.off_hours_shape_probe()
        self.assertEqual([row["width"] for row in probe],
                         [0, 1, 4, 6, 8])
        self.assertEqual([row["attack_detected"] for row in probe],
                         [0, 1, 4, 6, 8])
        for row in probe:
            self.assertEqual(row["attack_detected"],
                             row["benign_false_alarms"])
            self.assertAlmostEqual(row["detection_rate"],
                                   row["width"] / 24)
            self.assertAlmostEqual(row["detection_rate"],
                                   row["false_positive_rate"])
        for bad in (((24,),), ((-1,),), ((True,),), (("3",),),
                    ((3, 3),), ((3,), (3,))):
            with self.assertRaises(ValueError):
                orina_drill.off_hours_shape_probe(windows=bad)
        with self.assertRaises(ValueError):
            orina_drill.run_drill(off_hours_sweep=((24,),))

    def test_realistic_weights_follow_real_log_profile(self):
        # 実ログ集計: 8集計すべて既知・成功のみ、攻撃0件。
        # 形が合う通常シナリオは通常ログインと時間外ログイン
        profile = orina_drill.REAL_LOG_PROFILE
        self.assertEqual(profile["aggregates"], 8)
        self.assertEqual(profile["success_only"], 8)
        self.assertEqual(profile["attack_aggregates"], 0)
        scenarios = orina_drill.realistic_scenarios(alpha=1.0)
        benign = [s for s in scenarios if s.label == "benign"]
        self.assertAlmostEqual(sum(s.weight for s in benign), 1.0)
        heavy = {s.name for s in benign if s.weight > 0.05}
        self.assertEqual(
            heavy, {"known-normal-login", "known-off-hours-login"})
        # 攻撃側は実ログに観測が無いので等重みのまま
        self.assertTrue(all(
            s.weight == 1.0 for s in scenarios
            if s.label == "attack"))

    def test_realistic_remeasurement_vs_unweighted(self):
        # 等重み: 検知率1.000・誤報率9/13=0.692 (通常シナリオ
        # 2種追加前は6/10=0.600)
        scenarios = orina_drill.realistic_scenarios(alpha=1.0)
        result = orina_drill.run_drill(scenarios)
        self.assertAlmostEqual(
            result["false_positive_rate"], 9 / 13)
        # 実分布へ寄せると誤報率0.523。追加した
        # 2種は実ログ未観測の形で重みが平滑化頼みのため、
        # 重み付きではほぼ動かない。残る大半は、実ログでも
        # 通常の深夜成功を演習の時間外設定が拾う分 (重み0.45)
        self.assertAlmostEqual(
            result["weighted_false_positive_rate"], 0.5227,
            places=4)
        self.assertAlmostEqual(
            result["weighted_detection_rate"], 1.0)
        # 実ベースライン (時間外指定なし) では0.073まで下がる。
        # 平滑化 alpha を振っても結論は変わらない
        for alpha, expected in ((0.5, 0.0404), (1.0, 0.0727),
                                (2.0, 0.1212)):
            weighted = orina_drill.run_drill(
                orina_drill.realistic_scenarios(alpha=alpha),
                off_hours=orina_drill.REAL_LOG_PROFILE[
                    "baseline_off_hours"])
            self.assertAlmostEqual(
                weighted["weighted_false_positive_rate"],
                expected, places=4)

    def test_invalid_weights_and_alpha_are_rejected(self):
        event = guardian.SshEvent(
            result="success", user="synthetic-user",
            source_ip="203.0.113.9")
        for bad in (0, -1, float("nan"), float("inf"), True, "1"):
            with self.assertRaises(ValueError):
                orina_drill.run_drill([orina_drill.Scenario(
                    "w", "attack", "k", (event,), weight=bad)],
                    sweep=())
            with self.assertRaises(ValueError):
                orina_drill.realistic_scenarios(alpha=bad)

    def test_invalid_scenarios_are_rejected(self):
        event = guardian.SshEvent(
            result="success", user="synthetic-user",
            source_ip="203.0.113.9")
        good = orina_drill.Scenario("a", "attack", "k", (event,))
        with self.assertRaises(ValueError):
            orina_drill.run_drill([good, good])  # 名前重複
        with self.assertRaises(ValueError):
            orina_drill.run_drill(
                [orina_drill.Scenario("b", "unknown", "k", (event,))])
        with self.assertRaises(ValueError):
            orina_drill.run_drill(
                [orina_drill.Scenario("c", "attack", "k", ())])
        # 分母0では率を出さない (0% と言わない)
        only_attack = orina_drill.run_drill([good], sweep=())
        self.assertIsNone(only_attack["false_positive_rate"])
        self.assertEqual(only_attack["detection_rate"], 1.0)

    def test_cli_drill_touches_no_files(self):
        with tempfile.TemporaryDirectory() as home:
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code = orina_cli.main(["drill"], out=out)
            self.assertEqual(code, 0)
            self.assertIn("検知率 1.000", out.getvalue())
            self.assertIn("実環境の検知率ではない", out.getvalue())
            # 設定・台帳・置き場を作らない
            self.assertEqual(os.listdir(home), [])
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"ORINA_HOME": home}):
                code = orina_cli.main(["drill", "--json"], out=out)
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["detected"], 18)
            self.assertEqual(os.listdir(home), [])

    def test_cli_drill_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも drill が演習結果を確定として出さず、
        # 設定を引き継いだ verify を先に出す (相対指定も同じ)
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

                # 指定先が正常なら演習結果が出る
                code, out, err = run(["drill", "--json"])
                self.assertEqual(code, 0, err)
                self.assertEqual(json.loads(out)["detected"], 18)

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
                for path in (config_path, custom, default_ledger):
                    with open(path, "rb") as f:
                        before[path] = f.read()

                for argv, verify_tail in (
                        (["drill"], "orina verify"),
                        (["drill", "--json"], "orina verify"),
                        (["--config", config_path, "drill"],
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom, "drill", "--json"],
                         f"orina --ledger {custom} verify")):
                    code, out, err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    for word in ("検知率", "detection_rate", "1.000"):
                        self.assertNotIn(word, err, argv)
                for path, data in before.items():
                    with open(path, "rb") as f:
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
                    ["--config", rel_config, "drill", "--json"])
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


if __name__ == "__main__":
    unittest.main()
