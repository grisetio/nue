from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


check_comments = load_module("check_comments", ROOT / "scripts" / "check-comments.py")
check_docs = load_module("check_docs", ROOT / "scripts" / "check-docs.py")


class CheckScriptsTest(unittest.TestCase):
    def test_repo_passes_comment_and_doc_checks(self) -> None:
        self.assertEqual(check_comments.check_root(ROOT), [])
        self.assertEqual(check_docs.check_root(ROOT), [])

    def test_rust_comment_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            (base / "bad.rs").write_text(
                "fn main() {\n    // nope\n}\n", encoding="utf-8"
            )
            errors = check_comments.check_root(base)
            self.assertEqual(len(errors), 1)
            self.assertIn("bad.rs:2", errors[0])

    def test_extensionless_shebang_scripts_are_checked_for_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            (base / "pytool").write_text(
                "#!/usr/bin/python3\n# comment\nprint('ok')\n", encoding="utf-8"
            )
            (base / "shtool").write_text(
                "#!/usr/bin/env bash\n# comment\necho ok\n", encoding="utf-8"
            )
            (base / "clean").write_text(
                "#!/usr/bin/python3\nprint('ok')\n", encoding="utf-8"
            )
            errors = check_comments.check_root(base)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("pytool:2" in err for err in errors))
            self.assertTrue(any("shtool:2" in err for err in errors))

    def test_extra_markdown_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            (base / "README.md").write_text("# ok\n", encoding="utf-8")
            (base / "NOTES.md").write_text("# bad\n", encoding="utf-8")
            errors = check_docs.check_root(base)
            self.assertTrue(any("NOTES.md" in err for err in errors))

    def test_unknown_just_recipe_subcommand_and_cli_flag_are_rejected(self) -> None:
        recipe_errors = check_docs.check_recipes(
            "README.md", "Run `just does-not-exist`.\n", {"lint": {}}
        )
        self.assertEqual(len(recipe_errors), 1)
        self.assertIn("does-not-exist", recipe_errors[0])

        commands = {
            (): {"--help", "--version"},
            ("doctor",): {"--help", "--json", "--promote"},
            ("image",): {"--help"},
            ("image", "plan"): {"--help", "--arch", "--json"},
        }
        flag_errors = check_docs.check_cli_flags(
            "README.md", "Run `nue --bogus`.\n", commands
        )
        self.assertEqual(len(flag_errors), 1)
        self.assertIn("--bogus", flag_errors[0])

        wrong_scope_errors = check_docs.check_cli_flags(
            "README.md", "Run `nue doctor --arch arm64`.\n", commands
        )
        self.assertEqual(len(wrong_scope_errors), 1)
        self.assertIn("--arch", wrong_scope_errors[0])
        self.assertIn("nue doctor", wrong_scope_errors[0])

        subcommand_errors = check_docs.check_cli_flags(
            "README.md", "Run `nue image destroy`.\n", commands
        )
        self.assertEqual(len(subcommand_errors), 1)
        self.assertIn("destroy", subcommand_errors[0])

        valid_errors = check_docs.check_cli_flags(
            "README.md",
            "Run `nue image plan --arch arm64 --json` and `nue doctor --promote`.\n",
            commands,
        )
        self.assertEqual(valid_errors, [])

    def test_cargo_executable_is_parsed_from_json_messages(self) -> None:
        messages = (
            '{"reason":"compiler-artifact","target":{"name":"other"},"executable":"/tmp/other"}\n'
            '{"reason":"compiler-artifact","target":{"name":"nue"},"executable":"/custom/target/debug/nue"}\n'
            '{"reason":"build-finished","success":true}\n'
        )
        self.assertEqual(
            check_docs.parse_cargo_executable(messages), "/custom/target/debug/nue"
        )
        with self.assertRaises(RuntimeError):
            check_docs.parse_cargo_executable(
                '{"reason":"build-finished","success":true}\n'
            )


if __name__ == "__main__":
    unittest.main()
