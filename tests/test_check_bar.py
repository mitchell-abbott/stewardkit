"""Tests for the universal 27-language doc-reader contract and `stewardkit check-bar`."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

import pytest

from stewardkit.check_bar import (
    CheckBarError,
    run_check_bar,
    scan_tests_doc_for_figures,
)
from stewardkit.cli import main
from stewardkit.config import (
    BarConfig,
    DocsConfig,
    GitConfig,
    TestsConfig,
    WorkflowConfig,
    user_config_path,
    write_config,
    write_user_config,
)
from stewardkit.test_parity import find_doc_reader_tests
from stewardkit.test_parsers import (
    ALL_LANGUAGE_ADAPTERS,
    EXTRA_LANGUAGE_ADAPTERS,
    SUPPORTED_LANGUAGE_NAMES,
    VALID_DOC_READER_MODES,
)


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test User",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test User",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
    )
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
    )
    assert proc.returncode == 0, f"git {args} failed: {proc.stderr}\n{proc.stdout}"
    return proc


def _init_git_repo(repo: Path, default_branch: str = "main") -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", default_branch)
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")


def _write_project_config(
    repo: Path,
    *,
    default_branch: str = "main",
    protected_files: list[str] | None = None,
    no_test_figures_in_docs: bool = True,
    check_doc_readers: bool = True,
    docs_tests: str = "docs/tests.md",
    test_roots: list[str] | None = None,
) -> None:
    cfg = WorkflowConfig(
        git=GitConfig(default_branch=default_branch),
        docs=DocsConfig(tests=docs_tests),
        bar=BarConfig(
            protected_files=list(protected_files or []),
            no_test_figures_in_docs=no_test_figures_in_docs,
        ),
        tests=TestsConfig(
            roots=list(test_roots or ["tests"]),
            check_doc_readers=check_doc_readers,
        ),
    )
    write_config(repo, cfg, full=True)


# (filename, positive_source, negative_source) for every file-I/O language
_FILE_IO_LANGUAGE_FIXTURES: dict[str, tuple[str, str, str]] = {
    "Python": (
        "test_sample.py",
        (
            "from pathlib import Path\n"
            "def test_reads_doc():\n"
            '    assert Path("README.md").read_text(encoding="utf-8")\n'
        ),
        (
            "def test_uses_tmp(tmp_path):\n"
            '    p = tmp_path / "README.md"\n'
            '    p.write_text("ok", encoding="utf-8")\n'
            '    assert p.read_text(encoding="utf-8") == "ok"\n'
        ),
    ),
    "JS/TS/TSX": (
        "app.test.ts",
        (
            'import fs from "node:fs";\n'
            'test("reads doc", () => {\n'
            '  const text = fs.readFileSync("docs/intent.md", "utf8");\n'
            "  expect(text.length).toBeGreaterThan(0);\n"
            "});\n"
        ),
        (
            'import fs from "node:fs";\n'
            'import os from "node:os";\n'
            'import path from "node:path";\n'
            '// fs.readFileSync("README.md", "utf8");\n'
            'test("uses tmpDir", () => {\n'
            '  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sk-"));\n'
            '  const p = path.join(tmpDir, "README.md");\n'
            '  const text = fs.readFileSync(p, "utf8");\n'
            "  expect(text).toBeDefined();\n"
            "});\n"
        ),
    ),
    "Go": (
        "app_test.go",
        (
            "package app\n"
            'import ("os"; "testing")\n'
            "func TestDoc(t *testing.T) {\n"
            '    docPath := "README.md"\n'
            "    _, _ = os.ReadFile(docPath)\n"
            "}\n"
        ),
        (
            "package app\n"
            'import ("os"; "path/filepath"; "testing")\n'
            '// _, _ = os.ReadFile("README.md")\n'
            "func TestTmp(t *testing.T) {\n"
            "    dir := t.TempDir()\n"
            '    _, _ = os.ReadFile(filepath.Join(dir, "README.md"))\n'
            "}\n"
        ),
    ),
    "Rust": (
        "integration_test.rs",
        (
            "#[test]\n"
            "fn reads_doc() {\n"
            '    let _ = std::fs::read_to_string(\n'
            '        "docs/how-it-works.md"\n'
            "    ).unwrap();\n"
            "}\n"
        ),
        (
            "/* nested /* std::fs::read_to_string(\"README.md\") */ comment */\n"
            "#[test]\n"
            "fn uses_tempdir<'a>() {\n"
            "    let dir = tempfile::tempdir().unwrap();\n"
            '    let _ = std::fs::read_to_string(dir.path().join("README.md"));\n'
            "}\n"
        ),
    ),
    "Java": (
        "AppTest.java",
        (
            "import java.nio.file.*;\n"
            "class AppTest {\n"
            "    void readsDoc() throws Exception {\n"
            '        Files.readString(Path.of("README.md"));\n'
            "    }\n"
            "}\n"
        ),
        (
            "import java.nio.file.*;\n"
            "class AppTest {\n"
            '    // Files.readString(Path.of("README.md"));\n'
            "    void usesTempDir(Path tempDir) throws Exception {\n"
            '        Files.readString(tempDir.resolve("README.md"));\n'
            "    }\n"
            "}\n"
        ),
    ),
    "Kotlin": (
        "AppTest.kt",
        (
            "import java.io.File\n"
            "class AppTest {\n"
            "    fun readsDoc() {\n"
            '        File("docs/intent.md").readText()\n'
            "    }\n"
            "}\n"
        ),
        (
            "import java.io.File\n"
            "class AppTest {\n"
            '    /* File("README.md").readText() */\n'
            "    fun usesTemp(tempDir: File) {\n"
            '        File(tempDir, "README.md").readText()\n'
            "    }\n"
            "}\n"
        ),
    ),
    "C#": (
        "AppTests.cs",
        (
            "using System.IO;\n"
            "public class AppTests {\n"
            "    public void ReadsDoc() {\n"
            '        var txt = File.ReadAllText("README.md");\n'
            "    }\n"
            "}\n"
        ),
        (
            "using System.IO;\n"
            "public class AppTests {\n"
            '    // File.ReadAllText("README.md");\n'
            "    public void UsesTemp() {\n"
            "        var dir = Path.GetTempPath();\n"
            '        var txt = File.ReadAllText(Path.Combine(dir, "README.md"));\n'
            "    }\n"
            "}\n"
        ),
    ),
    "Swift": (
        "AppTests.swift",
        (
            "import Foundation\n"
            "final class AppTests {\n"
            "    func testReadsDoc() throws {\n"
            '        _ = try String(contentsOfFile: "README.md")\n'
            "    }\n"
            "}\n"
        ),
        (
            "import Foundation\n"
            "final class AppTests {\n"
            '    // _ = try String(contentsOfFile: "README.md")\n'
            "    func testUsesTemp() throws {\n"
            "        let tmp = FileManager.default.temporaryDirectory\n"
            '        let p = tmp.appendingPathComponent("README.md")\n'
            "        _ = try String(contentsOf: p)\n"
            "    }\n"
            "}\n"
        ),
    ),
    "PHP": (
        "AppTest.php",
        (
            "<?php\n"
            "class AppTest {\n"
            "    public function testReadsDoc(): void {\n"
            '        $text = file_get_contents("docs/intent.md");\n'
            "    }\n"
            "}\n"
        ),
        (
            "<?php\n"
            "class AppTest {\n"
            '    # file_get_contents("README.md");\n'
            "    public function testUsesTemp(): void {\n"
            '        $p = sys_get_temp_dir() . "/README.md";\n'
            "        $text = file_get_contents($p);\n"
            "    }\n"
            "}\n"
        ),
    ),
    "Zig": (
        "sample_test.zig",
        (
            'const std = @import("std");\n'
            'test "reads doc" {\n'
            '    const data = @embedFile("README.md");\n'
            "    _ = data;\n"
            "}\n"
        ),
        (
            'const std = @import("std");\n'
            '// const data = @embedFile("README.md");\n'
            'test "uses tmpDir" {\n'
            "    var tmp = std.testing.tmpDir(.{});\n"
            '    _ = tmp.dir.openFile("README.md", .{});\n'
            "}\n"
        ),
    ),
    "C/C++": (
        "sample_test.cpp",
        (
            "#include <fstream>\n"
            "void test_reads_doc() {\n"
            '    std::ifstream in("docs/intent.md");\n'
            "}\n"
        ),
        (
            "#include <fstream>\n"
            '// std::ifstream in("README.md");\n'
            "void test_uses_tmp() {\n"
            "    auto dir = std::filesystem::temp_directory_path();\n"
            '    std::ifstream in(dir / "README.md");\n'
            "}\n"
        ),
    ),
    "Dart": (
        "app_test.dart",
        (
            "import 'dart:io';\n"
            "void main() {\n"
            "  final s = File('README.md').readAsStringSync();\n"
            "}\n"
        ),
        (
            "import 'dart:io';\n"
            "// File('README.md').readAsStringSync();\n"
            "void main() {\n"
            "  final dir = Directory.systemTemp.createTempSync();\n"
            "  final s = File('${dir.path}/README.md').readAsStringSync();\n"
            "}\n"
        ),
    ),
    "Gleam": (
        "app_test.gleam",
        (
            "import simplifile\n"
            "pub fn doc_test() {\n"
            '  let assert Ok(_) = simplifile.read("README.md")\n'
            "}\n"
        ),
        (
            "import simplifile\n"
            '// simplifile.read("README.md")\n'
            "pub fn tmp_test() {\n"
            '  let assert Ok(_) = simplifile.read(temp_dir <> "/README.md")\n'
            "}\n"
        ),
    ),
    "Elixir": (
        "app_test.exs",
        (
            "defmodule AppTest do\n"
            '  test "reads doc" do\n'
            '    _ = File.read!("docs/intent.md")\n'
            "  end\n"
            "end\n"
        ),
        (
            "defmodule AppTest do\n"
            '  # File.read!("README.md")\n'
            '  test "uses tmp_dir", %{tmp_dir: tmp_dir} do\n'
            '    _ = File.read!(Path.join(tmp_dir, "README.md"))\n'
            "  end\n"
            "end\n"
        ),
    ),
    "Scala": (
        "AppSpec.scala",
        (
            "import scala.io.Source\n"
            "class AppSpec {\n"
            '  val text = Source.fromFile("README.md").mkString\n'
            "}\n"
        ),
        (
            "import scala.io.Source\n"
            "class AppSpec {\n"
            '  // Source.fromFile("README.md").mkString\n'
            "  val dir = java.nio.file.Files.createTempDirectory(\"sk\")\n"
            '  val text = Source.fromFile(dir.resolve("README.md").toFile).mkString\n'
            "}\n"
        ),
    ),
    "Ruby": (
        "app_spec.rb",
        (
            'RSpec.describe "app" do\n'
            '  it "reads doc" do\n'
            '    expect(File.read("README.md")).not_to be_empty\n'
            "  end\n"
            "end\n"
        ),
        (
            'RSpec.describe "app" do\n'
            '  # File.read("README.md")\n'
            '  it "uses tmpdir" do\n'
            "    Dir.mktmpdir do |tmpdir|\n"
            '      File.read(File.join(tmpdir, "README.md"))\n'
            "    end\n"
            "  end\n"
            "end\n"
        ),
    ),
    "Lua": (
        "app_spec.lua",
        (
            'describe("app", function()\n'
            '  it("reads doc", function()\n'
            '    local f = io.open("docs/intent.md", "r")\n'
            "  end)\n"
            "end)\n"
        ),
        (
            "--[[ io.open(\"README.md\", \"r\") ]]\n"
            'describe("app", function()\n'
            '  it("uses tmp", function()\n'
            "    local tmp = os.tmpname()\n"
            '    local f = io.open(tmp .. "/README.md", "r")\n'
            "  end)\n"
            "end)\n"
        ),
    ),
    "Perl": (
        "app.t",
        (
            "use strict;\n"
            'open(my $fh, "<", "README.md") or die $!;\n'
        ),
        (
            "use strict;\n"
            '# open(my $fh, "<", "README.md");\n'
            "my $dir = File::Temp->newdir;\n"
            'my $path = "$dir/README.md";\n'
            'open(my $fh, "<", $path);\n'
        ),
    ),
    "Bats": (
        "app.bats",
        (
            '@test "reads doc" {\n'
            "  run cat README.md\n"
            '  [ "$status" -eq 0 ]\n'
            "}\n"
        ),
        (
            '@test "uses bats tmpdir" {\n'
            "  # cat README.md\n"
            '  run cat "$BATS_TEST_TMPDIR/README.md"\n'
            '  [ "$status" -eq 0 ]\n'
            "}\n"
        ),
    ),
    "PowerShell": (
        "App.Tests.ps1",
        (
            'Describe "App" {\n'
            '  It "reads doc" {\n'
            '    $txt = Get-Content -Path "docs/intent.md"\n'
            "  }\n"
            "}\n"
        ),
        (
            'Describe "App" {\n'
            '  <# Get-Content "README.md" #>\n'
            '  It "uses TestDrive" {\n'
            '    $txt = Get-Content -Path "TestDrive:\\README.md"\n'
            "  }\n"
            "}\n"
        ),
    ),
    "R": (
        "test-app.R",
        (
            'test_that("reads doc", {\n'
            '  lines <- readLines("README.md")\n'
            "})\n"
        ),
        (
            'test_that("uses tempdir", {\n'
            '  # readLines("README.md")\n'
            "  d <- tempdir()\n"
            '  lines <- readLines(file.path(d, "README.md"))\n'
            "})\n"
        ),
    ),
    "VB.NET": (
        "AppTests.vb",
        (
            "Imports System.IO\n"
            "Public Class AppTests\n"
            "    Public Sub ReadsDoc()\n"
            '        Dim txt = File.ReadAllText("README.md")\n'
            "    End Sub\n"
            "End Class\n"
        ),
        (
            "Imports System.IO\n"
            "Public Class AppTests\n"
            "    ' File.ReadAllText(\"README.md\")\n"
            "    REM File.ReadAllText(\"docs/intent.md\")\n"
            "    Public Sub UsesTemp()\n"
            "        Dim d = Path.GetTempPath()\n"
            '        Dim txt = File.ReadAllText(Path.Combine(d, "README.md"))\n'
            "    End Sub\n"
            "End Class\n"
        ),
    ),
    "SQL": (
        "app_test.sql",
        (
            "CREATE FUNCTION test_reads_doc() RETURNS void AS $$\n"
            "BEGIN\n"
            "  PERFORM pg_read_file('README.md');\n"
            "END;\n"
            "$$ LANGUAGE plpgsql;\n"
        ),
        (
            "-- PERFORM pg_read_file('README.md');\n"
            "/* PERFORM pg_read_file('docs/intent.md'); */\n"
            "CREATE FUNCTION test_uses_tmp() RETURNS void AS $$\n"
            "BEGIN\n"
            "  PERFORM pg_read_file('/tmp/README.md');\n"
            "END;\n"
            "$$ LANGUAGE plpgsql;\n"
        ),
    ),
    "COBOL": (
        "app_test.cbl",
        (
            "       ENVIRONMENT DIVISION.\n"
            "       INPUT-OUTPUT SECTION.\n"
            '           SELECT DOC-FILE ASSIGN TO "README.md".\n'
        ),
        (
            "      *    SELECT DOC-FILE ASSIGN TO \"README.md\".\n"
            "       *>  SELECT DOC-FILE ASSIGN TO \"docs/intent.md\".\n"
            '           SELECT DOC-FILE ASSIGN TO "/tmp/README.md".\n'
        ),
    ),
    "Terraform/OpenTofu": (
        "app.tftest.hcl",
        (
            'run "reads_doc" {\n'
            "  assert {\n"
            '    condition     = length(file("docs/intent.md")) > 0\n'
            '    error_message = "missing"\n'
            "  }\n"
            "}\n"
        ),
        (
            '# file("README.md")\n'
            'run "uses_tmp" {\n'
            "  assert {\n"
            '    condition     = length(file("${var.tmp_dir}/README.md")) > 0\n'
            '    error_message = "ok"\n'
            "  }\n"
            "}\n"
        ),
    ),
}

_NON_FILE_IO_DSL_FIXTURES: dict[str, tuple[str, str]] = {
    "OPA/Rego": (
        "policy_test.rego",
        (
            "package authz\n"
            'test_allow if { msg := "README.md"; msg != "" }\n'
        ),
    ),
    "Helm": (
        "chart_test.yaml",
        (
            "suite: chart tests\n"
            "tests:\n"
            "  - it: mentions README.md in assertion\n"
            "    asserts:\n"
            "      - equal:\n"
            "          path: metadata.annotations.doc\n"
            "          value: README.md\n"
        ),
    ),
}


def test_universal_27_language_adapter_contract(tmp_path: Path) -> None:
    """Enforce the 27-language adapter contract and verify doc-reader detection on every language."""
    assert len(ALL_LANGUAGE_ADAPTERS) == 27
    assert SUPPORTED_LANGUAGE_NAMES == tuple(a.name for a in ALL_LANGUAGE_ADAPTERS)
    assert len(set(SUPPORTED_LANGUAGE_NAMES)) == 27
    assert len(EXTRA_LANGUAGE_ADAPTERS) == 25

    file_io_langs: list[str] = []
    dsl_langs: list[str] = []

    for adapter in ALL_LANGUAGE_ADAPTERS:
        assert adapter.doc_reader_mode in VALID_DOC_READER_MODES
        if adapter.doc_reader_mode in {"ast", "lexer"}:
            assert callable(adapter.check_doc_readers), (
                f"{adapter.name} must provide a callable check_doc_readers"
            )
            file_io_langs.append(adapter.name)
        else:
            assert adapter.doc_reader_mode == "non_file_io_dsl"
            assert adapter.check_doc_readers is None
            assert adapter.doc_reader_note.strip() != ""
            dsl_langs.append(adapter.name)

    assert len(file_io_langs) == 25
    assert set(file_io_langs) == set(_FILE_IO_LANGUAGE_FIXTURES)
    assert set(dsl_langs) == set(_NON_FILE_IO_DSL_FIXTURES) == {"OPA/Rego", "Helm"}

    # Verify positive detection + zero-false-positive negative case for all 25 file-I/O languages
    for lang, (fname, pos_src, neg_src) in _FILE_IO_LANGUAGE_FIXTURES.items():
        slug = lang.lower().replace("/", "_").replace("#", "sharp").replace(".", "_").replace("+", "p")
        pos_repo = tmp_path / f"pos_{slug}"
        pos_file = pos_repo / "tests" / fname
        pos_file.parent.mkdir(parents=True, exist_ok=True)
        pos_file.write_text(pos_src, encoding="utf-8")

        pos_errors: list[str] = []
        pos_findings = find_doc_reader_tests(pos_repo, parse_errors=pos_errors)
        assert pos_errors == [], f"{lang} positive fixture had parse errors: {pos_errors}"
        assert len(pos_findings) == 1, (
            f"{lang} ({fname}) expected 1 doc-reader finding, got {pos_findings}"
        )
        assert pos_findings[0].language == lang
        assert pos_findings[0].file == f"tests/{fname}"

        neg_repo = tmp_path / f"neg_{slug}"
        neg_file = neg_repo / "tests" / fname
        neg_file.parent.mkdir(parents=True, exist_ok=True)
        neg_file.write_text(neg_src, encoding="utf-8")

        neg_errors: list[str] = []
        neg_findings = find_doc_reader_tests(neg_repo, parse_errors=neg_errors)
        assert neg_errors == [], f"{lang} negative fixture had parse errors: {neg_errors}"
        assert neg_findings == [], (
            f"{lang} ({fname}) expected 0 false positives, got {neg_findings}"
        )

    # Verify both non_file_io_dsl languages cleanly return 0 findings with 0 errors
    for lang, (fname, src) in _NON_FILE_IO_DSL_FIXTURES.items():
        slug = lang.lower().replace("/", "_")
        dsl_repo = tmp_path / f"dsl_{slug}"
        dsl_file = dsl_repo / "tests" / fname
        dsl_file.parent.mkdir(parents=True, exist_ok=True)
        dsl_file.write_text(src, encoding="utf-8")

        dsl_errors: list[str] = []
        dsl_findings = find_doc_reader_tests(dsl_repo, parse_errors=dsl_errors)
        assert dsl_errors == []
        assert dsl_findings == []


def test_check_tests_doc_readers_only_universal_languages(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`check-tests --doc-readers-only --json` flags non-Python doc readers and includes `language`."""
    repo = tmp_path / "polyglot_repo"
    tests_dir = repo / "tests"
    tests_dir.mkdir(parents=True)

    (tests_dir / "web.test.ts").write_text(
        'import fs from "node:fs";\n'
        'test("reads readme", () => { fs.readFileSync("README.md", "utf8"); });\n',
        encoding="utf-8",
    )
    (tests_dir / "svc_test.go").write_text(
        "package svc\n"
        'import ("os"; "testing")\n'
        'func TestDoc(t *testing.T) { _, _ = os.ReadFile("docs/intent.md") }\n',
        encoding="utf-8",
    )
    (tests_dir / "core_test.rs").write_text(
        '#[test]\nfn reads_agents() { let _ = std::fs::read_to_string("AGENTS.md"); }\n',
        encoding="utf-8",
    )

    rc = main(["check-tests", str(repo), "--doc-readers-only", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["mode"] == "doc-readers-only"
    by_lang = {item["language"]: item for item in payload["doc_readers"]}
    assert set(by_lang) == {"JS/TS/TSX", "Go", "Rust"}
    assert by_lang["JS/TS/TSX"]["doc_ref"] == "README.md"
    assert by_lang["Go"]["doc_ref"] == "docs/intent.md"
    assert by_lang["Rust"]["doc_ref"] == "AGENTS.md"


def test_check_bar_protected_files_committed_staged_rename_and_allow_override(
    tmp_path: Path,
) -> None:
    """`protected_files` detects committed, staged/unstaged, and renamed edits, honors overrides, and scopes monorepos."""
    home = tmp_path / "home"
    home.mkdir()

    # 1. Committed diff + --allow-protected override
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "config").mkdir()
    (repo / "config" / "policy.toml").write_text("v = 1\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "tests.md").write_text("# Tests\n", encoding="utf-8")
    _write_project_config(
        repo,
        protected_files=["config/policy.toml"],
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    _git(repo, "checkout", "-b", "feat/change")
    # Clean branch passes
    clean_rep = run_check_bar(repo, home_dir=home)
    assert clean_rep.ok is True
    assert clean_rep.protected_violations == []

    # Invalid base refs rejected cleanly
    for bad_base in ("", "-n", "--all", "main branch", "main\nHEAD", "nonexistent-ref"):
        with pytest.raises(CheckBarError):
            run_check_bar(repo, base_ref=bad_base, home_dir=home)

    # Unstaged edit to protected file fails
    (repo / "config" / "policy.toml").write_text("v = 2\n", encoding="utf-8")
    wt_rep = run_check_bar(repo, home_dir=home)
    assert wt_rep.ok is False
    assert wt_rep.protected_violations == ["config/policy.toml"]
    assert wt_rep.checks[0].status == "FAIL"

    # Committed edit fails by default, downgrades to WARN with allow_protected=True
    _git(repo, "add", "config/policy.toml")
    _git(repo, "commit", "-m", "edit protected")
    commit_rep = run_check_bar(repo, home_dir=home)
    assert commit_rep.ok is False
    assert commit_rep.protected_violations == ["config/policy.toml"]

    allowed_rep = run_check_bar(repo, allow_protected=True, home_dir=home)
    assert allowed_rep.ok is True
    assert allowed_rep.protected_violations == ["config/policy.toml"]
    assert allowed_rep.checks[0].status == "WARN"

    # 2. Staged rename AND committed rename away from protected path are both caught
    rename_repo = tmp_path / "rename_repo"
    _init_git_repo(rename_repo)
    (rename_repo / "config").mkdir()
    (rename_repo / "config" / "policy.toml").write_text("rule = 1\n", encoding="utf-8")
    (rename_repo / "docs").mkdir()
    (rename_repo / "docs" / "tests.md").write_text("# Tests\n", encoding="utf-8")
    _write_project_config(rename_repo, protected_files=["config/policy.toml"])
    _git(rename_repo, "add", ".")
    _git(rename_repo, "commit", "-m", "init")
    _git(rename_repo, "checkout", "-b", "feat/rename")

    _git(rename_repo, "mv", "config/policy.toml", "moved_policy.toml")
    staged_rename_rep = run_check_bar(rename_repo, home_dir=home)
    assert staged_rename_rep.ok is False
    assert staged_rename_rep.protected_violations == ["config/policy.toml"]

    _git(rename_repo, "commit", "-m", "rename protected")
    committed_rename_rep = run_check_bar(rename_repo, home_dir=home)
    assert committed_rename_rep.ok is False
    assert committed_rename_rep.protected_violations == ["config/policy.toml"]

    # 3. Monorepo subdir scoping + POSIX literal backslash safety
    mono = tmp_path / "mono"
    _init_git_repo(mono)
    pkg_a = mono / "packages" / "pkg_a"
    pkg_b = mono / "packages" / "pkg_b"
    for pkg in (pkg_a, pkg_b):
        (pkg / "config").mkdir(parents=True)
        (pkg / "config" / "policy.toml").write_text("ok = true\n", encoding="utf-8")
        (pkg / "docs").mkdir(parents=True)
        (pkg / "docs" / "tests.md").write_text("# Tests\n", encoding="utf-8")
        _write_project_config(pkg, protected_files=["config/policy.toml"])
    _git(mono, "add", ".")
    _git(mono, "commit", "-m", "init mono")
    _git(mono, "checkout", "-b", "feat/pkg-b")

    # Modify pkg_b protected file only — pkg_a must stay PASS
    (pkg_b / "config" / "policy.toml").write_text("ok = false\n", encoding="utf-8")
    if os.name != "nt":
        # Literal backslash filename inside pkg_a must NOT falsely match config/policy.toml
        (pkg_a / "config\\policy.toml").write_text("literal backslash\n", encoding="utf-8")

    pkg_a_rep = run_check_bar(pkg_a, home_dir=home)
    assert pkg_a_rep.ok is True
    assert pkg_a_rep.protected_violations == []

    pkg_b_rep = run_check_bar(pkg_b, home_dir=home)
    assert pkg_b_rep.ok is False
    assert pkg_b_rep.protected_violations == ["config/policy.toml"]


def test_check_bar_no_test_figures_in_docs_catches_leaks_and_avoids_false_positives(
    tmp_path: Path,
) -> None:
    """`scan_tests_doc_for_figures` flags leaked prose figures and avoids technical false positives."""
    repo = tmp_path / "fig_repo"
    docs_dir = repo / "docs"
    docs_dir.mkdir(parents=True)

    # Clean technical prose with safe tokens, headings, inline code, and fenced code
    clean_doc = docs_dir / "clean_tests.md"
    clean_doc.write_text(
        "# Tests 2026-03-15\n\n"
        "### tests/test_2026_03_15.py\n\n"
        "- `test_discover_skills_64kib_multibyte_utf8_truncation_safety`: Verifies 1:1 parity, "
        "UTF-8, UTF-16, SHA-256, RFC 3629, PEP 639, HCL2, Python 3.11, Windows 3.12+, v1.2, "
        "2-level nesting, 3-column tables, 8.3 filenames, and ``nested `$99.00` span``.\n\n"
        "```python\n"
        "assert total == 142.50  # 2026-03-15, 250 ms, 98.5%\n"
        "```\n\n"
        "~~~\n"
        "returns 42\n"
        "~~~\n",
        encoding="utf-8",
    )
    clean_violations, clean_errors = scan_tests_doc_for_figures(repo, "docs/clean_tests.md")
    assert clean_errors == []
    assert clean_violations == []

    # Directory-mode docs/tests/ with leaked figures + ignored README.md index
    tests_doc_dir = docs_dir / "tests"
    tests_doc_dir.mkdir()
    (tests_doc_dir / "README.md").write_text(
        "Index mentioning $999.99 and 2026-03-15 should be skipped.\n",
        encoding="utf-8",
    )
    (tests_doc_dir / "billing.md").write_text(
        "### tests/test_billing.py\n\n"
        "- `test_invoice`: Checks subtotal $142.50 with 98.5% accuracy on 2026-03-15.\n"
        "- `test_perf`: Completes within 250 ms across 17 items and 65,536 bytes.\n"
        "- `test_calc`: Parser expects 42 and returns 3.14 on ratio 0.75.\n",
        encoding="utf-8",
    )
    violations, errors = scan_tests_doc_for_figures(repo, "docs/tests")
    assert errors == []
    reasons = {v.reason for v in violations}
    matches = {v.match for v in violations}
    assert reasons == {
        "currency",
        "percentage",
        "iso_date",
        "quantity_with_unit",
        "assertion_figure",
        "decimal_number",
    }
    assert "$142.50" in matches
    assert "98.5%" in matches
    assert "2026-03-15" in matches
    assert "250 ms" in matches
    assert "17 items" in matches
    assert "65,536 bytes" in matches
    assert "expects 42" in matches
    assert "returns 3.14" in matches
    assert "0.75" in matches
    # Verify deduplication: $142.50 must not double-fire as decimal_number 142.50
    assert "142.50" not in matches
    assert all(v.file == "docs/tests/billing.md" for v in violations)

    # Symlinked docs.tests rejected cleanly
    ext_dir = tmp_path / "external_docs"
    ext_dir.mkdir()
    (ext_dir / "leak.md").write_text("- `test_x`: returns 42\n", encoding="utf-8")
    link_path = docs_dir / "symlinked_tests"
    try:
        link_path.symlink_to(ext_dir, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable on this platform")
    sym_violations, sym_errors = scan_tests_doc_for_figures(repo, "docs/symlinked_tests")
    assert sym_violations == []
    assert len(sym_errors) == 1


def test_check_bar_global_mode_excluded_mode_and_disabled_gates(tmp_path: Path) -> None:
    """Global Mode skips project-only gates, Excluded Mode fails closed, and disabled toggles pass."""
    home = tmp_path / "home"
    home.mkdir()

    # 1. Global Mode runs universal doc_readers and stays zero-footprint
    global_repo = tmp_path / "global_repo"
    (global_repo / "tests").mkdir(parents=True)
    (global_repo / "tests" / "svc_test.go").write_text(
        "package svc\n"
        'import ("os"; "testing")\n'
        'func TestDoc(t *testing.T) { _, _ = os.ReadFile("README.md") }\n',
        encoding="utf-8",
    )
    g_rep = run_check_bar(global_repo, home_dir=home)
    assert g_rep.mode == "global"
    assert g_rep.ok is False
    by_name = {c.name: c for c in g_rep.checks}
    assert by_name["protected_files"].status == "PASS"
    assert by_name["no_test_figures_in_docs"].status == "PASS"
    assert by_name["doc_readers"].status == "FAIL"
    assert len(g_rep.doc_readers) == 1
    assert g_rep.doc_readers[0].language == "Go"
    assert not (global_repo / ".stewardkit.toml").exists()

    # 2. Excluded Mode raises CheckBarError
    excl_repo = tmp_path / "excluded_repo"
    excl_repo.mkdir()
    write_user_config(
        user_config_path(home=home),
        exclude_paths=[str(excl_repo)],
        force=True,
    )
    with pytest.raises(CheckBarError, match="excluded"):
        run_check_bar(excl_repo, home_dir=home)

    # 3. Disabled config toggles pass even when doc-reader / figures exist; missing docs.tests warns
    proj = tmp_path / "disabled_proj"
    proj.mkdir()
    (proj / "tests").mkdir()
    (proj / "tests" / "test_doc.py").write_text(
        'from pathlib import Path\ndef test_x():\n    Path("README.md").read_text()\n',
        encoding="utf-8",
    )
    (proj / "docs").mkdir()
    (proj / "docs" / "tests.md").write_text("- `test_x`: expects 999\n", encoding="utf-8")
    _write_project_config(
        proj,
        protected_files=[],
        check_doc_readers=False,
        no_test_figures_in_docs=False,
    )
    dis_rep = run_check_bar(proj, home_dir=home)
    assert dis_rep.ok is True
    assert all(c.status == "PASS" for c in dis_rep.checks)

    # Missing docs.tests with no_test_figures_in_docs=True emits WARN (ok=True)
    (proj / "docs" / "tests.md").unlink()
    _write_project_config(
        proj,
        protected_files=[],
        check_doc_readers=False,
        no_test_figures_in_docs=True,
    )
    warn_rep = run_check_bar(proj, home_dir=home)
    assert warn_rep.ok is True
    warn_by_name = {c.name: c for c in warn_rep.checks}
    assert warn_by_name["no_test_figures_in_docs"].status == "WARN"


def test_cli_check_bar_table_json_and_terminal_sanitization(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`stewardkit check-bar` renders sanitized tables, compact JSON, accurate exit codes, and non-git WARN."""
    home = tmp_path / "home"
    home.mkdir()

    # Non-git Project Mode repo with protected_files emits WARN (still ok=True when other checks pass)
    nongit = tmp_path / "nongit"
    (nongit / "docs").mkdir(parents=True)
    (nongit / "docs" / "tests.md").write_text("# Tests\n", encoding="utf-8")
    _write_project_config(nongit, protected_files=["config/policy.toml"])

    rc_ng = main(["check-bar", str(nongit), "--home", str(home), "--json"])
    assert rc_ng == 0
    ng_payload = json.loads(capsys.readouterr().out)
    assert ng_payload["ok"] is True
    ng_checks = {c["name"]: c for c in ng_payload["checks"]}
    assert ng_checks["protected_files"]["status"] == "WARN"
    assert "not a git repository" in ng_checks["protected_files"]["detail"]

    # Failing repo with ANSI/bidi/newline injection in docs/tests.md excerpt
    bad_repo = tmp_path / "bad_cli_repo"
    (bad_repo / "docs").mkdir(parents=True)
    (bad_repo / "docs" / "tests.md").write_text(
        "### tests/test_x.py\n"
        "- `test_x`: \x1b[31mRED\x1b[0m \u202ebidi\u202c expects 42\n",
        encoding="utf-8",
    )
    _write_project_config(bad_repo, protected_files=[])

    rc_table = main(["check-bar", str(bad_repo), "--home", str(home)])
    assert rc_table == 1
    table_out = capsys.readouterr().out
    assert "\x1b" not in table_out
    assert "\u202e" not in table_out
    assert "FAIL" in table_out
    assert "no_test_figures_in_docs" in table_out
    assert "figure_violation" in table_out

    rc_json = main(["check-bar", str(bad_repo), "--home", str(home), "--json"])
    assert rc_json == 1
    j_payload = json.loads(capsys.readouterr().out)
    assert j_payload["ok"] is False
    assert j_payload["mode"] == "project"
    assert len(j_payload["figure_violations"]) == 1
    assert j_payload["figure_violations"][0]["match"] == "expects 42"

    # Missing repo path fails closed with structured JSON error
    rc_err = main(["check-bar", str(tmp_path / "missing_dir"), "--home", str(home), "--json"])
    assert rc_err == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert "error" in err_payload
