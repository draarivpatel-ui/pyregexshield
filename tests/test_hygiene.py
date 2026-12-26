from __future__ import annotations

# Archive-mode hygiene runs must start with PYTHONDONTWRITEBYTECODE=1. Once a
# test interpreter has started, imports may already have written bytecode, so
# suppression cannot be enabled retroactively inside this module.
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pyregexshield import __version__
from pyregexshield.cli import main

ROOT = Path(__file__).resolve().parents[1]
TEXT_SUFFIXES = {".py", ".md", ".toml", ".yml", ".txt", ".in", ".typed"}
TEXT_NAMES = {"LICENSE", "MANIFEST.in", ".gitignore"}


def cache_path_offenders(paths):
    return [
        path for path in paths
        if path.endswith(".pyc") or "__pycache__" in path.split("/")
    ]


def tracked_text_files():
    result = []
    for path in ROOT.rglob("*"):
        if ".git" in path.parts or not path.is_file():
            continue
        if path.suffix in TEXT_SUFFIXES or path.name in TEXT_NAMES:
            result.append(path)
    return sorted(result)


def archive_file_inventory(root=ROOT):
    result = []
    for current, dirnames, filenames in os.walk(str(root), followlinks=False):
        current_path = Path(current)
        kept_dirnames = []
        for name in dirnames:
            path = current_path / name
            relative = path.relative_to(root)
            if ".git" in relative.parts:
                continue
            result.append(relative.as_posix())
            if not os.path.islink(str(path)):
                kept_dirnames.append(name)
        dirnames[:] = kept_dirnames
        for name in filenames:
            path = current_path / name
            relative = path.relative_to(root)
            if ".git" in relative.parts:
                continue
            result.append(relative.as_posix())
    return sorted(result)


def checkout_file_inventory(root=ROOT):
    if not (root / ".git").exists():
        return archive_file_inventory(root)

    try:
        top_level = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
    except OSError as error:
        raise AssertionError(str(error))
    if top_level.returncode != 0:
        raise AssertionError(top_level.stderr)
    top_text = top_level.stdout.decode("utf-8", "surrogateescape").strip()
    if not top_text or Path(top_text).resolve() != root.resolve():
        raise AssertionError("git worktree root does not match the repository root")

    try:
        completed = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=str(root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
    except OSError as error:
        raise AssertionError(str(error))
    if completed.returncode != 0:
        raise AssertionError(completed.stderr)
    return sorted(
        item.decode("utf-8", "surrogateescape")
        for item in completed.stdout.split(b"\0")
        if item
    )


class ArchiveInventoryTests(unittest.TestCase):
    def test_clean_archive_has_zero_caches_and_generated_cache_is_strictly_visible(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "module.py"
            source.write_text("VALUE = 1\n", encoding="utf-8")
            clean_inventory = archive_file_inventory(root)
            clean_offenders = cache_path_offenders(clean_inventory)
            self.assertEqual(clean_offenders, [])

            cache_path = root / "__pycache__" / "module.cpython-test.pyc"
            cache_path.parent.mkdir()
            py_compile.compile(str(source), cfile=str(cache_path), doraise=True)
            caches = sorted(root.rglob("*.pyc"))
            self.assertTrue(caches)
            inventory = archive_file_inventory(root)
            for cache in caches:
                self.assertIn(cache.relative_to(root).as_posix(), inventory)

    def test_archive_inventory_includes_cache_directories_and_dangling_symlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
            cache_dir = root / "__pycache__"
            cache_dir.mkdir()
            os.symlink("missing-target.pyc", str(cache_dir / "dangling.pyc"))
            nested_cache = root / "nested" / "__pycache__"
            nested_cache.mkdir(parents=True)

            inventory = archive_file_inventory(root)
            self.assertIn("__pycache__", inventory)
            self.assertIn("__pycache__/dangling.pyc", inventory)
            self.assertIn("nested", inventory)
            self.assertIn("nested/__pycache__", inventory)
            self.assertEqual(
                cache_path_offenders(inventory),
                ["__pycache__", "__pycache__/dangling.pyc", "nested/__pycache__"],
            )

    def test_archive_mode_requires_bytecode_suppression(self):
        if (ROOT / ".git").exists():
            self.skipTest("checkout mode uses the Git index")
        self.assertTrue(
            sys.dont_write_bytecode,
            "archive-mode hygiene runs require PYTHONDONTWRITEBYTECODE=1",
        )

    def test_archive_inside_parent_git_does_not_inherit_parent_index(self):
        if shutil.which("git") is None:
            self.skipTest("git is required for this inventory regression")
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary) / "parent"
            child = parent / "archive"
            child.mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=str(parent), check=True, timeout=10)
            (parent / "parent-file.txt").write_text("parent\n", encoding="utf-8")
            subprocess.run(["git", "add", "parent-file.txt"], cwd=str(parent), check=True, timeout=10)

            (child / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
            cache_dir = child / "__pycache__"
            cache_dir.mkdir()
            (cache_dir / "module.cpython-test.pyc").write_bytes(b"cache")

            inventory = checkout_file_inventory(child)
            self.assertEqual(inventory, ["__pycache__", "__pycache__/module.cpython-test.pyc", "module.py"])
            self.assertNotIn("parent-file.txt", inventory)

    def test_git_marker_requires_a_valid_git_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".git").write_text("gitdir: missing\n", encoding="utf-8")
            (root / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
            with self.assertRaises(AssertionError):
                checkout_file_inventory(root)


class RepositoryHygieneTests(unittest.TestCase):
    def test_expected_top_level_files_exist(self):
        for name in ("README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md", "MANIFEST.in", "pyproject.toml", ".gitignore"):
            self.assertTrue((ROOT / name).is_file(), name)

    def test_pytyped_exists(self):
        self.assertTrue((ROOT / "src" / "pyregexshield" / "py.typed").is_file())

    def test_version_matches_package(self):
        self.assertEqual(__version__, "1.1.2")

    def test_pyproject_metadata(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('name = "pyregexshield"', text)
        self.assertIn('version = "1.1.2"', text)
        self.assertIn('requires-python = ">=3.9"', text)
        self.assertIn('license = "MIT"', text)
        self.assertIn('dependencies = []', text)
        self.assertIn('pyregexshield = "pyregexshield.cli:main"', text)
        self.assertIn('draarivpatel-ui/pyregexshield', text)

    def test_no_runtime_dependency_names(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^dependencies = \[\]$")

    def test_no_private_regex_parser_imports(self):
        for path in (ROOT / "src" / "pyregexshield").glob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"(?m)^\s*(import|from)\s+sre_parse\b", path.name)
            self.assertNotRegex(text, r"(?m)^\s*(import|from)\s+re\._parser\b", path.name)

    def test_publish_workflow_uses_oidc(self):
        text = (ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
        self.assertIn("id-token: write", text)
        self.assertIn("environment:", text)
        self.assertIn("name: pypi", text)
        self.assertIn("pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086 # v1.14.3", text)
        self.assertNotIn("PYPI_TOKEN", text)
        self.assertNotIn("password:", text)

    def test_ci_matrix_contains_all_versions(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn('"%s"' % version, text)
        self.assertIn("ubuntu-24.04", text)
        self.assertIn("python -m unittest discover -s tests", text)
        self.assertIn("python -m build", text)

    def test_good_first_issues_has_ten_specs(self):
        text = (ROOT / "docs" / "GOOD_FIRST_ISSUES.md").read_text(encoding="utf-8")
        count = len(re.findall(r"(?m)^## \d+\. ", text))
        self.assertEqual(count, 10)

    def test_no_pycache_or_pyc_in_checkout(self):
        tracked = checkout_file_inventory()
        offenders = cache_path_offenders(tracked)
        self.assertEqual(offenders, [])

    def test_source_files_use_future_annotations(self):
        for path in (ROOT / "src" / "pyregexshield").glob("*.py"):
            if path.name == "py.typed":
                continue
            text = path.read_text(encoding="utf-8")
            self.assertIn("from __future__ import annotations", text, path.name)

    def test_no_match_case_syntax(self):
        for path in (ROOT / "src" / "pyregexshield").glob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"(?m)^\s*match\s+\w")
            self.assertNotRegex(text, r"(?m)^\s*case\s+")

    def test_no_tomllib_import(self):
        for path in ROOT.rglob("*.py"):
            if ".git" in path.parts:
                continue
            self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?m)^\s*import\s+tom" + "llib\b")

    def test_cli_entry_point_importable(self):
        self.assertTrue(callable(main))

    def test_docs_use_the_pypi_install_command(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("python3 -m pip install pyregexshield", text)
        self.assertNotIn("PyPI release status: pending", text)
        self.assertNotIn("git+https://github.com/draarivpatel-ui/pyregexshield", text)

    def test_security_doc_private_reporting(self):
        text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("security/advisories/new", text)
        self.assertNotIn("@gmail.com", text)


def _hygiene_file_cases():
    return tuple((path,) for path in tracked_text_files())


def _hygiene_file_runner(self, path):
    data = path.read_bytes()
    rel = path.relative_to(ROOT).as_posix()
    self.assertNotIn(b"\r\n", data, rel)
    self.assertNotIn(chr(0x2014).encode("utf-8"), data, rel)
    self.assertNotIn(chr(0x2013).encode("utf-8"), data, rel)
    self.assertNotIn(("/" + "Users" + "/").encode("utf-8"), data, rel)
    self.assertNotIn(("someone" + "@" + "gmail.com").encode("utf-8"), data, rel)
    self.assertNotIn(("handle-redacted286" + "@" + "gmail.com").encode("utf-8"), data, rel)


class TextFileHygieneMatrixTests(unittest.TestCase):
    pass


for index, case in enumerate(_hygiene_file_cases()):
    def make_test(bound_path):
        def test_method(self):
            _hygiene_file_runner(self, bound_path)
        return test_method
    setattr(TextFileHygieneMatrixTests, "test_text_file_%03d" % index, make_test(case[0]))
