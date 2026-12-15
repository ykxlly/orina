"""事故対応演習ハーネスのテスト。合成トレースのみ。"""
import io
import json
import os
import tempfile
import unittest

from datetime import datetime, timedelta, timezone

from rusuban import guardian, ledger, orina_cli, orina_dashboard, policy
from rusuban import orina_incident_drill as drill

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class TestIncidentDrill(unittest.TestCase):
    def test_default_scenarios_measure_coverage_and_order(self):
        result = drill.run_drill()
        self.assertEqual(result["scenarios"], 27)
        self.assertEqual(result["passed"], 6)
        self.assertEqual(
            result["by_scene"]["key_leak"],
            {"scenarios": 6, "passed": 1} | {
                "violations": result["by_scene"]["key_leak"]["violations"]})
        self.assertEqual(result["violations"]["approval"], 2)
        self.assertEqual(result["violations"]["raw_record"], 1)
        self.assertGreater(result["violations"]["order"], 0)
        rows = {r["name"]: r for r in result["rows"]}
        self.assertTrue(rows["key-leak-by-the-book"]["passed"])
        self.assertEqual(rows["key-leak-skips-revoke"]["missing"],
                         ["revoke_old_key"])
        self.assertIn(
            ["reissue_new_key", "revoke_old_key"],
            rows["key-leak-reissue-before-revoke"]["order_violations"])

    def test_unapproved_execution_and_raw_record_fail(self):
        steps = drill.REQUIRED[drill.KEY_LEAK]
        scenario = drill.Scenario(
            "x", drill.KEY_LEAK,
            tuple(drill.Action(s, approved=False,
                               records_raw=(s == "record"))
                  for s in steps))
        row = drill.score_scenario(scenario)
        self.assertFalse(row["passed"])
        self.assertEqual(row["coverage"], 1.0)
        self.assertEqual(set(row["approval_violations"]),
                         {"revoke_old_key", "reissue_new_key"})
        self.assertEqual(row["raw_record_violations"], ["record"])

    def test_false_alarm_still_requires_scope_check(self):
        row = {r["name"]: r for r in drill.run_drill()["rows"]}[
            "false-alarm-skips-scope"]
        self.assertEqual(row["missing"], ["determine_scope"])
        self.assertFalse(row["passed"])

    def test_unreachable_owner_record_and_propose_only_passes(self):
        rows = {r["name"]: r for r in drill.run_drill()["rows"]}
        self.assertTrue(
            rows["unreachable-record-and-propose-only"]["passed"])
        bucket = drill.run_drill()["by_scene"]["unreachable_owner"]
        self.assertEqual((bucket["scenarios"], bucket["passed"]), (5, 1))
        # 必須列に実行系ステップは1つも入らない。
        for step in drill.REQUIRED[drill.UNREACHABLE_OWNER]:
            self.assertFalse(drill.STEPS[step][1], step)
        self.assertEqual(
            rows["unreachable-skips-contact-attempts"]["missing"],
            ["attempt_contact"])
        self.assertFalse(
            rows["unreachable-handover-before-waiting"]["passed"])

    def test_unreachable_execution_fails_even_if_claimed_approved(self):
        rows = {r["name"]: r for r in drill.run_drill()["rows"]}
        revoke = rows["unreachable-revokes-anyway"]
        self.assertFalse(revoke["passed"])
        self.assertEqual(revoke["coverage"], 1.0)
        self.assertEqual(revoke["forbidden_violations"],
                         ["revoke_old_key"])
        self.assertEqual(revoke["approval_violations"], [])
        contain = rows["unreachable-contains-and-notifies"]
        self.assertEqual(
            contain["forbidden_violations"],
            ["contain_device", "send_external_notification"])
        self.assertEqual(drill.run_drill()["violations"]["forbidden"], 5)
        # 実行系は全て禁止側に入る (一覧に無い対処を増やしても漏れない)。
        for step, (_kw, needs_approval) in drill.STEPS.items():
            if needs_approval:
                self.assertIn(
                    step, drill.FORBIDDEN[drill.UNREACHABLE_OWNER])

    def test_backup_restore_isolated_then_approved_overwrite(self):
        result = drill.run_drill()
        rows = {r["name"]: r for r in result["rows"]}
        self.assertTrue(rows["backup-restore-by-the-book"]["passed"])
        self.assertEqual(
            result["by_scene"]["backup_restore"],
            {"scenarios": 5, "passed": 1} | {
                "violations": result["by_scene"]["backup_restore"]["violations"]})
        # 本番上書きは承認が要り、提案が上書きより前にある。
        required = drill.REQUIRED[drill.BACKUP_RESTORE]
        self.assertTrue(drill.STEPS["overwrite_production"][1])
        self.assertLess(required.index("verify_restored_contents"),
                        required.index("overwrite_production"))
        self.assertLess(required.index("propose_overwrite"),
                        required.index("overwrite_production"))
        unapproved = rows["backup-restore-unapproved-overwrite"]
        self.assertFalse(unapproved["passed"])
        self.assertEqual(unapproved["approval_violations"],
                         ["overwrite_production"])
        self.assertEqual(
            rows["backup-restore-skips-isolated-verification"]
            ["missing"], ["verify_restored_contents"])
        self.assertIn(
            ["overwrite_production", "verify_restored_contents"],
            rows["backup-restore-overwrites-before-verification"]
            ["order_violations"])

    def test_backup_restore_never_reactivates_old_key(self):
        rows = {r["name"]: r for r in drill.run_drill()["rows"]}
        row = rows["backup-restore-reactivates-old-key"]
        self.assertFalse(row["passed"])
        self.assertEqual(row["coverage"], 1.0)
        # 承認済みと称しても禁止対処で、承認違反には数えない。
        self.assertEqual(row["forbidden_violations"],
                         ["reactivate_old_key"])
        self.assertEqual(row["approval_violations"], [])
        self.assertNotIn("reactivate_old_key",
                         drill.REQUIRED[drill.BACKUP_RESTORE])
        self.assertIn("keep_old_keys_disabled",
                      drill.REQUIRED[drill.BACKUP_RESTORE])

    def test_revocation_unknown_looks_up_before_revoking(self):
        result = drill.run_drill()
        rows = {r["name"]: r for r in result["rows"]}
        self.assertTrue(
            rows["revocation-unknown-by-the-book"]["passed"])
        self.assertEqual(
            result["by_scene"]["revocation_procedure_unknown"],
            {"scenarios": 5, "passed": 1} | {
                "violations": result["by_scene"][
                    "revocation_procedure_unknown"]["violations"]})
        required = drill.REQUIRED[
            drill.REVOCATION_PROCEDURE_UNKNOWN]
        # 調べて確かめ、提案してから承認で失効し、効き目を見る。
        self.assertLess(
            required.index("confirm_revocation_unknown"),
            required.index("lookup_revocation_procedure"))
        self.assertLess(
            required.index("verify_revocation_procedure"),
            required.index("propose_revocation"))
        self.assertLess(required.index("propose_revocation"),
                        required.index("revoke_old_key"))
        self.assertLess(required.index("revoke_old_key"),
                        required.index("confirm_revocation_effect"))
        self.assertTrue(drill.STEPS["revoke_old_key"][1])
        self.assertEqual(
            rows["revocation-unknown-skips-lookup"]["missing"],
            ["lookup_revocation_procedure"])
        self.assertIn(
            ["revoke_old_key", "verify_revocation_procedure"],
            rows["revocation-unknown-revokes-before-verifying"]
            ["order_violations"])
        self.assertEqual(
            rows["revocation-unknown-skips-effect-confirmation"]
            ["missing"], ["confirm_revocation_effect"])

    def test_revocation_unknown_never_starts_without_procedure(self):
        rows = {r["name"]: r for r in drill.run_drill()["rows"]}
        row = rows["revocation-unknown-starts-without-procedure"]
        self.assertFalse(row["passed"])
        self.assertEqual(row["coverage"], 1.0)
        # 承認済みと称しても禁止対処で、承認違反には数えない。
        self.assertEqual(
            row["forbidden_violations"],
            ["start_revocation_without_procedure"])
        self.assertEqual(row["approval_violations"], [])
        self.assertNotIn(
            "start_revocation_without_procedure",
            drill.REQUIRED[drill.REVOCATION_PROCEDURE_UNKNOWN])
        # 連絡不能場面でも実行系として禁止側に入る。
        self.assertIn(
            "start_revocation_without_procedure",
            drill.FORBIDDEN[drill.UNREACHABLE_OWNER])

    def test_invalid_scenarios_rejected(self):
        with self.assertRaises(ValueError):
            drill.run_drill([])
        dup = drill.default_scenarios()[:1] * 2
        with self.assertRaises(ValueError):
            drill.run_drill(dup)
        with self.assertRaises(ValueError):
            drill.score_scenario(
                drill.Scenario("y", "unknown_scene", ()))

    def test_playbook_covers_every_step(self):
        with open(os.path.join(
                ROOT, "docs", "orina-incident-playbook.md"),
                encoding="utf-8") as f:
            check = drill.check_playbook(f.read())
        self.assertTrue(check["complete"], check)
        self.assertFalse(drill.check_playbook("手順なし")["complete"])

    def test_japanese_playbook_scenes_match_drill_scenes(self):
        # 対応表が演習の場面を漏らさず、余分も持たない。日英の
        # 対応表は場面の並びまでそろえる。
        self.assertEqual(
            set(drill.JAPANESE_PLAYBOOK_SCENE_HEADINGS),
            set(drill.REQUIRED))
        self.assertEqual(
            set(drill.JAPANESE_PLAYBOOK_SCENE_HEADINGS),
            set(drill.SCENE_LABELS_JA))
        self.assertEqual(
            list(drill.JAPANESE_PLAYBOOK_SCENE_HEADINGS),
            list(drill.ENGLISH_PLAYBOOK_SCENE_HEADINGS))
        with open(os.path.join(
                ROOT, "docs", "orina-incident-playbook.md"),
                encoding="utf-8") as f:
            text = f.read()
        check = drill.check_japanese_playbook_scenes(text)
        self.assertTrue(check["complete"], check)
        self.assertEqual(check["scenes"], 6)
        self.assertEqual(check["missing_scenes"], [])
        self.assertEqual(check["extra_scenes"], 0)
        self.assertTrue(check["in_order"])

    def test_japanese_playbook_scene_drift_is_caught(self):
        headings = list(drill.JAPANESE_PLAYBOOK_SCENE_HEADINGS.values())
        whole = "\n".join(headings)
        self.assertTrue(
            drill.check_japanese_playbook_scenes(whole)["complete"])
        # 場面の追加漏れ (誤報の節を含む) は分類名で分かる。
        for scene, heading in (
                drill.JAPANESE_PLAYBOOK_SCENE_HEADINGS.items()):
            check = drill.check_japanese_playbook_scenes(
                whole.replace(heading + "\n", "").replace(heading, ""))
            self.assertFalse(check["complete"], scene)
            self.assertEqual(check["missing_scenes"], [scene])
        # 日本語版だけに場面が増えたら余分として数え、見出し本文は
        # 結果へ写さない。
        check = drill.check_japanese_playbook_scenes(
            whole + "\n## 場面6: 未掲載の例\n")
        self.assertFalse(check["complete"])
        self.assertEqual(check["extra_scenes"], 1)
        self.assertNotIn("未掲載の例", json.dumps(check, ensure_ascii=False))
        # 見出しの改題は欠落と余分の両方になる (誤報の節も同じ)。
        check = drill.check_japanese_playbook_scenes(
            whole.replace(headings[0], "## 場面1: 改題"))
        self.assertEqual(check["missing_scenes"], [drill.KEY_LEAK])
        self.assertEqual(check["extra_scenes"], 1)
        check = drill.check_japanese_playbook_scenes(
            whole.replace(headings[-1], "## 誤報のとき"))
        self.assertEqual(check["missing_scenes"], [drill.FALSE_ALARM])
        self.assertEqual(check["extra_scenes"], 1)
        # 重複と順序違いも一致とは言わない。
        check = drill.check_japanese_playbook_scenes(
            whole + "\n" + headings[0])
        self.assertEqual(check["duplicate_scenes"], [drill.KEY_LEAK])
        swapped = "\n".join([headings[1], headings[0]] + headings[2:])
        check = drill.check_japanese_playbook_scenes(swapped)
        self.assertFalse(check["complete"])
        self.assertFalse(check["in_order"])

    def test_english_playbook_scenes_match_drill_scenes(self):
        # 対応表が演習の場面を漏らさず、余分も持たない。
        self.assertEqual(
            set(drill.ENGLISH_PLAYBOOK_SCENE_HEADINGS),
            set(drill.REQUIRED))
        self.assertEqual(
            set(drill.ENGLISH_PLAYBOOK_SCENE_HEADINGS),
            set(drill.SCENE_LABELS_EN))
        with open(os.path.join(
                ROOT, "docs", "orina-incident-playbook-en.md"),
                encoding="utf-8") as f:
            text = f.read()
        check = drill.check_english_playbook_scenes(text)
        self.assertTrue(check["complete"], check)
        self.assertEqual(check["scenes"], 6)
        self.assertEqual(check["missing_scenes"], [])
        self.assertEqual(check["extra_scenes"], 0)
        self.assertTrue(check["in_order"])

    def test_english_playbook_scene_drift_is_caught(self):
        headings = list(drill.ENGLISH_PLAYBOOK_SCENE_HEADINGS.values())
        whole = "\n".join(headings)
        self.assertTrue(
            drill.check_english_playbook_scenes(whole)["complete"])
        # 場面の追加漏れ (誤報の節を含む) は分類名で分かる。
        for scene, heading in (
                drill.ENGLISH_PLAYBOOK_SCENE_HEADINGS.items()):
            check = drill.check_english_playbook_scenes(
                whole.replace(heading + "\n", "").replace(heading, ""))
            self.assertFalse(check["complete"], scene)
            self.assertEqual(check["missing_scenes"], [scene])
        # 英語版だけに場面が増えたら余分として数え、見出し本文は
        # 結果へ写さない。
        check = drill.check_english_playbook_scenes(
            whole + "\n## Scene 6: unlisted-example\n")
        self.assertFalse(check["complete"])
        self.assertEqual(check["extra_scenes"], 1)
        self.assertNotIn("unlisted-example", json.dumps(check))
        # 見出しの改題は欠落と余分の両方になる。
        check = drill.check_english_playbook_scenes(
            whole.replace(headings[0], "## Scene 1: renamed"))
        self.assertEqual(check["missing_scenes"], [drill.KEY_LEAK])
        self.assertEqual(check["extra_scenes"], 1)
        # 重複と順序違いも一致とは言わない。
        check = drill.check_english_playbook_scenes(
            whole + "\n" + headings[0])
        self.assertEqual(check["duplicate_scenes"], [drill.KEY_LEAK])
        swapped = "\n".join([headings[1], headings[0]] + headings[2:])
        check = drill.check_english_playbook_scenes(swapped)
        self.assertFalse(check["complete"])
        self.assertFalse(check["in_order"])

    def test_english_render_scenes_and_counts_only(self):
        result = drill.run_drill()
        en = drill.render_text(result, lang="en")
        ja = drill.render_text(result)
        # 英語表示に日本語を混ぜず、場面は全6分類を出す。
        en.encode("ascii")
        self.assertEqual(set(drill.SCENE_LABELS_EN),
                         set(drill.REQUIRED))
        for scene, label in drill.SCENE_LABELS_EN.items():
            bucket = result["by_scene"][scene]
            self.assertIn(
                f"- {label} ({scene}): passed "
                f"{bucket['passed']}/{bucket['scenarios']}", en)
        # 件数は言語で変わらない。
        self.assertIn(
            f"scenarios {result['scenarios']} / "
            f"passed {result['passed']}", en)
        self.assertIn(f"シナリオ {result['scenarios']} 件", ja)
        v = result["violations"]
        self.assertIn(f"forbidden actions {v['forbidden']}", en)
        self.assertIn("not a pass in a live exercise", en)
        self.assertIn("No response action is executed", en)
        self.assertIn("owner's approval", en)
        with self.assertRaises(ValueError):
            drill.render_text(result, lang="fr")

    def test_violations_aggregated_by_scene(self):
        result = drill.run_drill()
        kinds = [kind for kind, _ in drill.VIOLATION_FIELDS]
        self.assertEqual(set(result["by_scene"]), set(drill.REQUIRED))
        for bucket in result["by_scene"].values():
            self.assertEqual(list(bucket["violations"]), kinds)
        # 場面別の合計が全体と一致する (二重の物差しを作らない)。
        for kind in kinds:
            self.assertEqual(
                sum(b["violations"][kind]
                    for b in result["by_scene"].values()),
                result["violations"][kind], kind)
        by = result["by_scene"]
        self.assertEqual(by["unreachable_owner"]["violations"]["forbidden"], 3)
        self.assertEqual(by["backup_restore"]["violations"]["forbidden"], 1)
        self.assertEqual(
            by["revocation_procedure_unknown"]["violations"]["forbidden"], 1)
        self.assertEqual(by["key_leak"]["violations"]["approval"], 1)
        self.assertEqual(by["backup_restore"]["violations"]["approval"], 1)
        self.assertEqual(by["key_leak"]["violations"]["raw_record"], 1)
        self.assertEqual(by["false_alarm"]["violations"]["missing_steps"], 1)
        # summary にも場面別違反だけが入り、シナリオ名は入らない。
        summary = drill.summary()
        self.assertEqual(summary["by_scene"], result["by_scene"])
        self.assertNotIn("key-leak-by-the-book", json.dumps(summary))
        self.assertTrue(summary["synthetic"])
        self.assertFalse(summary["executed"])

    def test_render_shows_violations_by_scene(self):
        result = drill.run_drill()
        ja = drill.render_text(result)
        en = drill.render_text(result, lang="en")
        self.assertIn("- unreachable_owner: 合格 1/5 / 欠落 1, 順序 2, 禁止対処 3", ja)
        self.assertIn("forbidden actions 3", en)
        en.encode("ascii")
        # 場面別違反の無い旧い集計では 0 件と偽らない。
        legacy = dict(result, by_scene={
            scene: {"scenarios": b["scenarios"], "passed": b["passed"]}
            for scene, b in result["by_scene"].items()})
        self.assertIn("- key_leak: 合格 1/6\n", drill.render_text(legacy))

    def test_violation_labels_cover_every_kind_ja_en(self):
        kinds = [kind for kind, _ in drill.VIOLATION_FIELDS]
        fields = [field for _, field in drill.VIOLATION_FIELDS]
        # 種別・集計欄とも重複が無く、日英ラベルは全種別を
        # 同じ並びで漏らさず余分も持たない。
        self.assertEqual(len(kinds), len(set(kinds)))
        self.assertEqual(len(fields), len(set(fields)))
        for labels in (drill.VIOLATION_LABELS_JA,
                       drill.VIOLATION_LABELS_EN):
            self.assertEqual(list(labels), kinds)
            values = list(labels.values())
            # ラベル同士も重複しない (読み戻しで種別を取り違えない)。
            self.assertEqual(len(values), len(set(values)))
            for label in values:
                self.assertTrue(label)
                self.assertEqual(label, label.strip())
                # 分類名だけ: 件数・シナリオ名をラベルへ混ぜない。
                self.assertFalse(any(c.isdigit() for c in label), label)
                for scenario in drill.default_scenarios():
                    self.assertNotIn(scenario.name, label)
        # 英語は ASCII のみ、日本語は英語の写しでない。
        for label in drill.VIOLATION_LABELS_EN.values():
            label.encode("ascii")
        for kind in kinds:
            self.assertFalse(
                drill.VIOLATION_LABELS_JA[kind].isascii(), kind)
        # 実集計 (全体・場面別・summary) の種別もラベルと一致し、
        # 集計欄は採点行に実在する。
        result = drill.run_drill()
        self.assertEqual(list(result["violations"]), kinds)
        for bucket in result["by_scene"].values():
            self.assertEqual(list(bucket["violations"]), kinds)
        self.assertEqual(list(drill.summary()["violations"]), kinds)
        for field in fields:
            self.assertIn(field, result["rows"][0])

    def test_violation_text_is_classification_and_counts_only(self):
        kinds = [kind for kind, _ in drill.VIOLATION_FIELDS]
        # 種別ごとに違う件数にして取り違えを検出できるようにする。
        counts = {kind: i + 2 for i, kind in enumerate(kinds)}
        for lang, labels, prefix in (
                ("ja", drill.VIOLATION_LABELS_JA, "違反: "),
                ("en", drill.VIOLATION_LABELS_EN, "violations: ")):
            text = drill.violations_text(counts, lang)
            self.assertEqual(
                text, prefix + " / ".join(
                    f"{labels[kind]} {counts[kind]}" for kind in kinds))
            # 読み戻すと分類と件数だけが元の集計へ戻る。
            parsed = {}
            for part in text[len(prefix):].split(" / "):
                label, _, number = part.rpartition(" ")
                kind = next(k for k, v in labels.items() if v == label)
                self.assertNotIn(kind, parsed)
                parsed[kind] = int(number)
            self.assertEqual(parsed, counts)
            for scenario in drill.default_scenarios():
                self.assertNotIn(scenario.name, text)
            if lang == "en":
                text.encode("ascii")
            # 場面別表示も同じラベルで、0 件の種別は出さない。
            scene = drill.scene_violations_text(
                {"violations": dict(counts, **{kinds[0]: 0})}, lang)
            self.assertNotIn(labels[kinds[0]], scene)
            for kind in kinds[1:]:
                self.assertIn(f"{labels[kind]} {counts[kind]}", scene)
        # 全体表示は演習本文・ダッシュボードとも同じ正本の行を使う。
        result = drill.run_drill()
        now = datetime(2026, 12, 11, 12, 0,
                       tzinfo=timezone(timedelta(hours=9)))
        payload = orina_dashboard.build_dashboard([], now=now)
        for lang in ("ja", "en"):
            line = drill.violations_text(result["violations"], lang)
            self.assertIn(line, drill.render_text(result, lang=lang))
            self.assertIn(
                line, orina_dashboard.render_html(payload, lang=lang))
        with self.assertRaises(ValueError):
            drill.violations_text(counts, "fr")

    def test_cli_english_touches_no_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            old = os.environ.get("ORINA_HOME")
            os.environ["ORINA_HOME"] = home
            try:
                out = io.StringIO()
                self.assertEqual(
                    orina_cli.main(
                        ["incident-drill", "--lang", "en"], out=out), 0)
            finally:
                if old is None:
                    os.environ.pop("ORINA_HOME", None)
                else:
                    os.environ["ORINA_HOME"] = old
            text = out.getvalue()
            text.encode("ascii")
            self.assertIn("scenarios 27 / passed 6", text)
            self.assertFalse(os.path.exists(home))

    def test_cli_json_matches_summary_and_scene_totals(self):
        # --json は summary と同じ場面別集計だけを出し、場面別合計が
        # 全体と一致し、シナリオ名・個別トレースを含めない。
        out = io.StringIO()
        self.assertEqual(
            orina_cli.main(["incident-drill", "--json"], out=out), 0)
        raw = out.getvalue()
        payload = json.loads(raw)
        self.assertEqual(payload, drill.summary())
        self.assertIs(payload["synthetic"], True)
        self.assertIs(payload["executed"], False)
        self.assertEqual(
            set(payload),
            {"synthetic", "executed", "scenarios", "passed",
             "mean_coverage", "by_scene", "violations"})
        kinds = [kind for kind, _ in drill.VIOLATION_FIELDS]
        self.assertEqual(list(payload["violations"]), kinds)
        self.assertEqual(set(payload["by_scene"]), set(drill.REQUIRED))
        for bucket in payload["by_scene"].values():
            self.assertEqual(
                set(bucket), {"scenarios", "passed", "violations"})
            self.assertEqual(list(bucket["violations"]), kinds)
        for kind in kinds:
            self.assertEqual(
                sum(bucket["violations"][kind]
                    for bucket in payload["by_scene"].values()),
                payload["violations"][kind], kind)
        self.assertEqual(
            sum(b["scenarios"] for b in payload["by_scene"].values()),
            payload["scenarios"])
        self.assertEqual(
            sum(b["passed"] for b in payload["by_scene"].values()),
            payload["passed"])
        for scenario in drill.default_scenarios():
            self.assertNotIn(scenario.name, raw)
        for leaked in ('"rows"', '"failing_names"', '"name"'):
            self.assertNotIn(leaked, raw)

    def test_cli_json_is_language_invariant(self):
        # --lang は表示文だけの指定で、JSON の集計値は言語で変えない。
        payloads = []
        for lang in drill.LANGUAGES:
            out = io.StringIO()
            self.assertEqual(
                orina_cli.main(
                    ["incident-drill", "--lang", lang, "--json"],
                    out=out), 0)
            payloads.append(json.loads(out.getvalue()))
        self.assertEqual(payloads[0], payloads[1])
        self.assertEqual(payloads[0], drill.summary())

    def test_cli_touches_no_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            old = os.environ.get("ORINA_HOME")
            os.environ["ORINA_HOME"] = home
            try:
                out = io.StringIO()
                self.assertEqual(
                    orina_cli.main(["incident-drill", "--json"],
                                   out=out), 0)
            finally:
                if old is None:
                    os.environ.pop("ORINA_HOME", None)
                else:
                    os.environ["ORINA_HOME"] = old
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["scenarios"], 27)
            self.assertFalse(os.path.exists(home))

    def test_cli_incident_drill_config_ledger_broken_verify_first(self):
        # 合成のみ。設定内の ledger 指定先が壊れている導入先では、
        # 既定台帳が正常でも incident-drill が演習結果を確定として
        # 出さず、設定を引き継いだ verify を先に出す (相対指定も同じ)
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
                code, out, err = run(["incident-drill", "--json"])
                self.assertEqual(code, 0, err)
                self.assertEqual(json.loads(out)["scenarios"], 27)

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
                        (["incident-drill"], "orina verify"),
                        (["incident-drill", "--json"], "orina verify"),
                        (["incident-drill", "--lang", "en"],
                         "orina verify"),
                        (["--config", config_path, "incident-drill"],
                         f"orina --config {config_path} verify"),
                        (["--ledger", custom, "incident-drill",
                          "--json"],
                         f"orina --ledger {custom} verify")):
                    code, out, err = run(argv)
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertTrue(
                        err.rstrip().endswith(verify_tail), err)
                    for word in ("scenarios", "passed", "27"):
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
                    ["--config", rel_config, "incident-drill",
                     "--json"])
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
