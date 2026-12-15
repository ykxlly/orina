"""Orina 英語README・英語クイックスタートが現行実装とずれていないか。

英語版が、未公開・記録のみ・遮断しないという線引きを落としたり、
CLI に無いコマンドを案内したり、実在しないファイルへリンクしたり
したら落ちる。
"""
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


class OrinaEnglishDocsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = _read("docs", "orina-readme-en.md")
        cls.quickstart = _read("docs", "orina-quickstart-en.md")
        cls.both = cls.readme + cls.quickstart

    def test_record_only_and_no_blocking(self):
        for phrase in ("only observes and records",
                       "does not block connections",
                       "requires the operator's approval"):
            self.assertIn(phrase, self.readme)
        for phrase in ("It only records", "does not\nblock connections"):
            self.assertIn(phrase, self.quickstart)

    def test_not_published_and_no_dependencies(self):
        for text in (self.readme, self.quickstart):
            self.assertIn("not published on PyPI", text)
            self.assertIn("Python 3.10 or later", text)
            self.assertIn("no dependencies", text)
        self.assertIn("proprietary", self.readme)
        self.assertIn("no public distribution", self.readme)

    def test_hash_only_and_false_positive_floor(self):
        for text in (self.readme, self.quickstart):
            self.assertIn("Raw IP addresses", text)
            self.assertIn("hashes and\n  counts", text.replace(
                "hashes and counts", "hashes and\n  counts"))
            self.assertIn("more than 10", text)

    def test_every_cli_subcommand_is_documented(self):
        cli = _read("rusuban", "orina_cli.py")
        commands = re.findall(r'add_parser\(\s*"([a-z-]+)"', cli)
        self.assertGreaterEqual(len(commands), 6)
        for command in commands:
            self.assertIn("orina " + command, self.quickstart, command)

    def test_quickstart_cli_examples_match_real_commands(self):
        # 英語クイックスタートのCLI例 (字下げ・文中の引用) は
        # 実パーサで解釈できるものだけを書く。存在しないコマンド・
        # 引数・選択肢外の値を書いたら、例の実行ではなく引数解析の
        # 段階で落ちる (外部作用は起こさない)。文中だけに出る
        # --flag も実在する引数か確かめる
        import argparse
        import contextlib
        import io
        import shlex
        import sys

        sys.path.insert(0, ROOT)
        from rusuban import orina_cli

        examples = []
        in_fence = False
        for line in self.quickstart.splitlines():
            if line.startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence or line.startswith("    "):
                examples.append(line.strip())
        examples += re.findall(r"`([^`\n]+)`", self.quickstart)

        parser = orina_cli.build_parser()
        subcommands = set()
        options = set()

        def collect(p):
            for action in p._actions:
                options.update(action.option_strings)
                if isinstance(action, argparse._SubParsersAction):
                    subcommands.update(action.choices)
                    for sub in action.choices.values():
                        collect(sub)

        collect(parser)
        self.assertGreaterEqual(len(subcommands), 6)

        seen = set()
        checked = 0
        for example in examples:
            for part in example.split("&&"):
                part = part.strip()
                try:
                    tokens = shlex.split(part, comments=True)
                except ValueError:
                    continue
                if not tokens:
                    continue
                if tokens[:2] == ["pip", "install"]:
                    # 導入例は現行の配布名・版の wheel か源泉だけ。
                    # PyPI 公開済みに読める素の名前は書かない
                    self.assertEqual(len(tokens), 3, example)
                    self.assertIn(tokens[2], (
                        ".", "orina-0.1.0-py3-none-any.whl"), example)
                    checked += 1
                    continue
                if len(tokens) == 1 and tokens[0].startswith("--"):
                    self.assertIn(tokens[0], options, example)
                    checked += 1
                    continue
                if tokens[0] != "orina" or len(tokens) == 1:
                    continue
                err = io.StringIO()
                try:
                    with contextlib.redirect_stderr(err):
                        args = parser.parse_args(tokens[1:])
                except SystemExit:
                    self.fail(
                        f"orina-quickstart-en.md の例が実コマンドと"
                        f"合わない: {example!r} "
                        f"({err.getvalue().strip()})")
                seen.add(args.command)
                checked += 1
        # 例が消えて検証が空振りする形と、実コマンドの例漏れを防ぐ
        self.assertGreaterEqual(checked, len(subcommands))
        self.assertEqual(seen, subcommands)

    def test_quickstart_json_command_list_matches_parser(self):
        # 英語クイックスタートの orina --json 一覧は、実パーサで
        # --json を持つサブコマンドと順序まで一致させる。一覧に
        # 無いものへ --json を書いたり、実在するものを落としたり、
        # 一覧の外に別の --json 例を足したりしたら落ちる。
        # 例は実行せず引数解析だけを通す (外部作用は起こさない)
        import argparse
        import contextlib
        import io
        import shlex
        import sys

        sys.path.insert(0, ROOT)
        from rusuban import orina_cli

        parser = orina_cli.build_parser()
        subparsers = None
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                subparsers = action.choices
        self.assertIsNotNone(subparsers)
        json_commands = [
            name for name, sub in subparsers.items()
            if any("--json" in act.option_strings
                   for act in sub._actions)
        ]
        self.assertGreaterEqual(len(json_commands), 1)

        marker = "only these, accept `--json`:"
        self.assertIn(marker, self.quickstart)
        lines = self.quickstart.split(marker, 1)[1].splitlines()
        listed = []
        for line in lines:
            if not line.strip():
                if listed:
                    break
                continue
            if not line.startswith("    orina "):
                break
            listed.append(line.strip())
        self.assertTrue(listed)

        documented = []
        for example in listed:
            tokens = shlex.split(example)
            self.assertEqual(tokens[0], "orina", example)
            self.assertIn("--json", tokens, example)
            err = io.StringIO()
            try:
                with contextlib.redirect_stderr(err):
                    args = parser.parse_args(tokens[1:])
            except SystemExit:
                self.fail(
                    f"orina-quickstart-en.md の --json 例が"
                    f"実コマンドと合わない: {example!r} "
                    f"({err.getvalue().strip()})")
            self.assertTrue(args.json, example)
            documented.append(args.command)
        self.assertEqual(documented, json_commands)

        # 一覧の外の字下げ例に、別の orina --json を紛れ込ませない
        stray = set()
        for line in self.quickstart.splitlines():
            if line.startswith("    orina ") and "--json" in line:
                stray.add(shlex.split(line.strip())[1])
        self.assertEqual(stray, set(json_commands))

        # 一覧に無いサブコマンドは、必須引数を満たしても
        # --json を受け付けない (「only these」の裏付け)
        required = {"react": ["task_id", "ok"],
                    "partner-kit-transcribe": [
                        "--file", "kit.json", "--slot", "p1",
                        "--weekly", "weekly.json",
                        "--out", "kit2.json"]}
        for name in subparsers:
            if name in json_commands:
                continue
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(SystemExit, msg=name):
                    parser.parse_args(
                        [name] + required.get(name, []) + ["--json"])
            self.assertIn("unrecognized arguments: --json",
                          err.getvalue(), name)

        for phrase in ("Every other `orina` subcommand has no "
                       "`--json` form",
                       "does not\nsend, publish, restore, or "
                       "revoke anything",
                       "separate from the `rusuban` report and "
                       "benchmark JSON"):
            self.assertIn(phrase, self.quickstart)

    def test_japanese_quickstart_json_command_list_matches_parser(self):
        # 日本語クイックスタートの orina --json 一覧も、実パーサで
        # --json を持つサブコマンド (英語版の一覧) と順序まで一致
        # させる。一覧の外の字下げ例に別の --json を紛れ込ませたり、
        # 一覧に無いものが --json を受け付けたりしたら落ちる。
        # 例は実行せず引数解析だけを通す (外部作用は起こさない)
        import argparse
        import contextlib
        import io
        import shlex
        import sys

        sys.path.insert(0, ROOT)
        from rusuban import orina_cli

        quickstart_ja = _read("docs", "orina-quickstart.md")
        parser = orina_cli.build_parser()
        subparsers = None
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                subparsers = action.choices
        self.assertIsNotNone(subparsers)
        json_commands = [
            name for name, sub in subparsers.items()
            if any("--json" in act.option_strings
                   for act in sub._actions)
        ]
        self.assertGreaterEqual(len(json_commands), 1)

        marker = "`--json` を受ける `orina` サブコマンドは" \
                 "次のものだけである。"
        self.assertIn(marker, quickstart_ja)
        listed = []
        for line in quickstart_ja.split(marker, 1)[1].splitlines():
            if not line.strip():
                if listed:
                    break
                continue
            if not line.startswith("    orina "):
                break
            listed.append(line.strip())
        self.assertTrue(listed)

        documented = []
        for example in listed:
            tokens = shlex.split(example)
            self.assertEqual(tokens[0], "orina", example)
            self.assertIn("--json", tokens, example)
            err = io.StringIO()
            try:
                with contextlib.redirect_stderr(err):
                    args = parser.parse_args(tokens[1:])
            except SystemExit:
                self.fail(
                    f"orina-quickstart.md の --json 例が"
                    f"実コマンドと合わない: {example!r} "
                    f"({err.getvalue().strip()})")
            self.assertTrue(args.json, example)
            documented.append(args.command)
        self.assertEqual(documented, json_commands)

        # 英語版の一覧とも同じ並びにする (片方だけ育てない)
        english = []
        marker_en = "only these, accept `--json`:"
        for line in self.quickstart.split(marker_en, 1)[1].splitlines():
            if line.startswith("    orina "):
                english.append(shlex.split(line.strip())[1])
            elif english:
                break
        self.assertEqual(documented, english)

        stray = set()
        for line in quickstart_ja.splitlines():
            if line.startswith("    orina ") and "--json" in line:
                stray.add(shlex.split(line.strip())[1])
        self.assertEqual(stray, set(json_commands))

        required = {"react": ["task_id", "ok"],
                    "partner-kit-transcribe": [
                        "--file", "kit.json", "--slot", "p1",
                        "--weekly", "weekly.json",
                        "--out", "kit2.json"],
                    "export-csv": ["--out", "aggregates.csv"]}
        for name in subparsers:
            if name in json_commands:
                continue
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(SystemExit, msg=name):
                    parser.parse_args(
                        [name] + required.get(name, []) + ["--json"])
            self.assertIn("unrecognized arguments: --json",
                          err.getvalue(), name)

        for phrase in ("他の `orina` サブコマンドには `--json` の形が無い",
                       "送信・公開・復元・失効はしない",
                       "`rusuban` 側 report / benchmark のJSONとは別"):
            self.assertIn(phrase, quickstart_ja)

    def test_top_level_help_matches_quickstart_commands(self):
        # orina トップレベル --help のサブコマンド一覧と、日英
        # クイックスタートに登場するコマンドが矛盾しないこと。
        # 両クイックスタートは字下げ例で全コマンドに触れるため、
        # 登場集合が一覧とちょうど一致することを固定する
        # (存在しないコマンドの案内も、例の欠落も落ちる)。
        # 遮断・送信・失効・復元などの外部作用コマンドは足さない。
        # 例は実行せず、引数解析の可否だけを見る
        import argparse
        import contextlib
        import io
        import shlex
        import sys

        sys.path.insert(0, ROOT)
        from rusuban import orina_cli

        parser = orina_cli.build_parser()
        subparsers = next(
            action for action in parser._actions
            if isinstance(action, argparse._SubParsersAction))
        # 一覧そのもの (順序・別名なし) を固定する。コマンドを
        # 足す・消す・改名する変更はここで気づく
        expected = [
            "init", "check", "schedule-draft", "init-config",
            "report", "react",
            "verify", "doctor",
            "patrol", "drill", "incident-drill",
            "revocation-template", "revocation-check",
            "restore-record-template", "restore-record-check",
            "restore-test-plan",
            "partner-kit-template", "partner-kit-check",
            "partner-kit-transcribe", "partner-kit-reminders",
            "notify-draft", "notify-check", "notify-send", "weekly-summary",
            "export-csv",
            "dashboard", "metrics",
        ]
        self.assertEqual(list(subparsers.choices), expected)

        # --help 全文にも同じ一覧が出て、記録のみで遮断や
        # 設定変更はしないと明記すること
        help_text = parser.format_help()
        squashed = "".join(help_text.split())
        self.assertIn("{" + ",".join(expected) + "}", squashed)
        self.assertIn("記録のみで、遮断や設定変更はしない",
                      help_text)
        listed = re.findall(r"^    ([a-z][a-z-]*)\s{2,}\S",
                            help_text, re.MULTILINE)
        self.assertEqual(listed, expected)

        quickstart_ja = _read("docs", "orina-quickstart.md")
        for text in (quickstart_ja, self.quickstart):
            # 字下げ例の登場コマンドは一覧とちょうど一致する
            examples = [
                shlex.split(line.strip())[1]
                for line in text.splitlines()
                if line.startswith("    orina ")]
            self.assertTrue(examples)
            self.assertEqual(set(examples), set(expected))
            # 文中の引用 (`orina report` 等) も一覧の内側だけ
            mentioned = re.findall(r"`orina ([a-z][a-z-]*)", text)
            self.assertTrue(mentioned)
            for command in mentioned:
                self.assertIn(command, expected)
            # 引用でない箇所も含め、`orina <語>` の形で
            # 存在しないコマンドを書いていない
            for command in re.findall(r"\borina ([a-z][a-z-]*)",
                                      text):
                self.assertIn(command, expected)

        # 遮断・承認・実行・外部作用のコマンドは一覧に無く、
        # その名前では引数解析も通らない (revocation-check /
        # restore-record-check のような検証だけの形とは別)
        forbidden = {
            "block", "unblock", "approve", "execute", "run",
            "send", "post", "publish", "pay", "delete",
            "revoke", "restore",
        }
        self.assertFalse(forbidden & set(expected))
        for command in sorted(forbidden):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(SystemExit, msg=command):
                    orina_cli.build_parser().parse_args([command])

    def test_readme_and_quickstart_commands_match_help(self):
        # README・英語README・日英クイックスタートに書かれた
        # orina コマンドは、トップレベル --help の一覧の内側
        # だけにし、字下げ・フェンス・文中引用の例はすべて
        # 実パーサで解釈できる形にする (無いコマンド・引数・
        # 選択肢外の値を案内したら落ちる)。例は実行せず
        # 引数解析だけを通す (外部作用は起こさない)。
        # react の模式形は英語版と同じく orina を付けない
        # `react <8字コード> ok|fix|stop` と書き、そのまま
        # 打てるコマンドとは区別する
        import argparse
        import contextlib
        import io
        import shlex
        import sys

        sys.path.insert(0, ROOT)
        from rusuban import orina_cli

        parser = orina_cli.build_parser()
        subparsers = next(
            action for action in parser._actions
            if isinstance(action, argparse._SubParsersAction))
        commands = list(subparsers.choices)
        self.assertGreaterEqual(len(commands), 6)
        all_options = set()

        def collect(p):
            for action in p._actions:
                all_options.update(action.option_strings)
                if isinstance(action, argparse._SubParsersAction):
                    for sub in action.choices.values():
                        collect(sub)

        collect(parser)

        docs = {
            "README.md": _read("README.md"),
            "docs/orina-readme-en.md": self.readme,
            "docs/orina-quickstart.md": _read(
                "docs", "orina-quickstart.md"),
            "docs/orina-quickstart-en.md": self.quickstart,
        }
        for name, text in docs.items():
            for command in re.findall(r"\borina ([a-z][a-z-]*)",
                                      text):
                self.assertIn(command, commands,
                              f"{name}: {command}")
            examples = []
            in_fence = False
            for line in text.splitlines():
                if line.startswith("```"):
                    in_fence = not in_fence
                    continue
                if in_fence or line.startswith("    "):
                    examples.append(line.strip())
            examples += re.findall(r"`([^`\n]+)`", text)
            seen = set()
            checked = 0
            for example in examples:
                for part in example.split("&&"):
                    try:
                        tokens = shlex.split(part.strip(),
                                             comments=True)
                    except ValueError:
                        continue
                    if (not tokens or tokens[0] != "orina"
                            or len(tokens) == 1):
                        continue
                    err = io.StringIO()
                    try:
                        with contextlib.redirect_stderr(err):
                            args = parser.parse_args(tokens[1:])
                    except SystemExit:
                        self.fail(
                            f"{name} の例が実コマンドと合わない: "
                            f"{example!r} "
                            f"({err.getvalue().strip()})")
                    seen.add(args.command)
                    checked += 1
            self.assertGreaterEqual(checked, 2, name)
            if "quickstart" in name:
                # クイックスタートは全コマンドの例を持つ
                self.assertEqual(seen, set(commands), name)
                # 文中に出る --flag も実在する引数だけ
                for flag in re.findall(r"--[a-z][a-z0-9-]*", text):
                    self.assertIn(flag, all_options,
                                  f"{name}: {flag}")
            else:
                self.assertIn("init", seen, name)

    def test_links_resolve_and_readme_points_here(self):
        for target in re.findall(r"\]\(([^)]+)\)", self.both):
            path = os.path.normpath(os.path.join(ROOT, "docs", target))
            self.assertTrue(os.path.isfile(path), target)
        main_readme = _read("README.md")
        self.assertIn("docs/orina-readme-en.md", main_readme)
        self.assertIn("docs/orina-quickstart-en.md", main_readme)

    def test_no_overclaims(self):
        for phrase in ("blocks attackers", "available on PyPI",
                       "guarantee", "prevents attacks"):
            self.assertNotIn(phrase, self.both)
        # PyPI 公開済みに読める素の名前指定は禁止。手元の wheel
        # ファイル名 (orina-0.1.0-...) の指定は可
        self.assertNotRegex(self.both, r"pip install orina(?![-\w])")
        self.assertIn("orina-0.1.0-py3-none-any.whl", self.both)


if __name__ == "__main__":
    unittest.main()
