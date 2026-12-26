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

    def test_extra_markdown_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            (base / "README.md").write_text("# ok\n", encoding="utf-8")
            (base / "NOTES.md").write_text("# bad\n", encoding="utf-8")
            errors = check_docs.check_root(base)
            self.assertTrue(any("NOTES.md" in err for err in errors))

    def test_unknown_just_recipe_and_cli_flag_are_rejected(self) -> None:
        recipe_errors = check_docs.check_recipes(
            "README.md", "Run `just does-not-exist`.\n", {"lint": {}}
        )
        self.assertEqual(len(recipe_errors), 1)
        self.assertIn("does-not-exist", recipe_errors[0])

        flag_errors = check_docs.check_cli_flags(
            "README.md", "Run `nue --bogus`.\n", {"--help", "--version"}
        )
        self.assertEqual(len(flag_errors), 1)
        self.assertIn("--bogus", flag_errors[0])


if __name__ == "__main__":
    unittest.main()
