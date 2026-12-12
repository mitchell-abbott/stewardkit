"""Unit tests for static Python + JS/TS/TSX test discovery and `docs/tests.md` parity."""

from __future__ import annotations

import json
from pathlib import Path
import time
import pytest

from stewardkit.check_bar import run_check_bar
from stewardkit.cli import main
from stewardkit.config import WorkflowConfig, write_config
from stewardkit.test_parity import (
    SUPPORTED_LANGUAGE_SUMMARY,
    TestParityReport,
    _H3_RE,
    check_tests_parity,
    discover_js_tests,
    discover_python_tests,
    find_doc_reader_tests,
    find_unsupported_language_test_files,
    group_missing_tests_by_file,
    parse_tests_doc_entries,
    render_missing_test_stubs,
)


def test_python_ast_discovery_finds_top_level_async_and_test_class_methods(tmp_path: Path) -> None:
    py_file = tmp_path / "test_sample.py"
    py_file.write_text(
        "def helper():\n"
        "    pass\n\n"
        "def test_sync_case():\n"
        "    def test_nested_ignored():\n"
        "        pass\n"
        "    assert True\n\n"
        "async def test_async_case():\n"
        "    assert True\n\n"
        "class TestSuite:\n"
        "    def test_method_one(self):\n"
        "        assert True\n"
        "    async def test_method_two(self):\n"
        "        assert True\n"
        "    def helper_method(self):\n"
        "        pass\n",
        encoding="utf-8",
    )
    assert discover_python_tests(py_file) == [
        "test_sync_case",
        "test_async_case",
        "TestSuite.test_method_one",
        "TestSuite.test_method_two",
    ]


def test_js_tsx_discovery_handles_literals_jsx_regexes_comments_and_dynamic_loops(
    tmp_path: Path,
) -> None:
    tsx_file = tmp_path / "widget.test.tsx"
    tsx_file.write_text(
        '// test("commented out line", () => {});\n'
        '/* it("commented out block", () => {}); */\n'
        'import { test } from "node:test";\n'
        'const el = () => render(<Tag attr={x} />).matchAll(/title="([^"]*)"/g);\n'
        'test("renders: title with colon", () => {\n'
        '  const ok = !/bad|evil/i.test("good");\n'
        '  return ok;\n'
        '});\n'
        "it('supports single quotes', () => {});\n"
        "test.skip(`supports static template`, () => {});\n"
        "for (const [name] of CASES) {\n"
        "  test(name, () => {});\n"
        "}\n",
        encoding="utf-8",
    )
    found = discover_js_tests(tsx_file)
    assert found.literal_tests == [
        "renders: title with colon",
        "supports single quotes",
        "supports static template",
    ]
    assert found.dynamic_count == 1


def test_check_tests_parity_passes_on_matching_python_and_tsx_suite_ignoring_helper_sections(
    tmp_path: Path,
) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "ui" / "test").mkdir(parents=True)
    (tmp_path / "docs").mkdir()

    (tmp_path / "tests" / "test_alpha.py").write_text(
        "def test_one():\n    assert True\n\n"
        "class TestGroup:\n    def test_two(self):\n        assert True\n",
        encoding="utf-8",
    )
    (tmp_path / "ui" / "test" / "panel.test.tsx").write_text(
        'test("Panel: shows balance", () => {});\n'
        "for (const row of ROWS) { test(row.name, () => {}); }\n",
        encoding="utf-8",
    )
    (tmp_path / "docs" / "tests.md").write_text(
        "# Tests\n\n"
        "## 1 Core\n\n"
        "### tests/test_alpha.py\n\n"
        "- `test_one` (param_a; param_b): Protects behavior one.\n"
        "- TestGroup::test_two: Protects grouped behavior two.\n\n"
        "## 2 UI\n\n"
        "### ui/test/panel.test.tsx\n\n"
        '- "Panel: shows balance": Renders balance.\n'
        "- each ROWS entry: Checks every row.\n\n"
        "## 3 Test helpers\n\n"
        "- `tests/conftest.py`: Shared fixtures, not a test.\n",
        encoding="utf-8",
    )

    report = check_tests_parity(
        tmp_path,
        docs_tests_path="docs/tests.md",
        test_roots=["tests", "ui/test"],
    )
    assert report.ok
    assert report.discovered_count == 4
    assert report.documented_count == 4
    assert report.missing == []
    assert report.extra == []
    assert report.wrong_section == []
    assert report.duplicates == []
    assert report.doc_readers == []


def test_check_tests_parity_reports_missing_extra_wrong_section_and_duplicates(
    tmp_path: Path,
) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "docs").mkdir()

    (tmp_path / "tests" / "test_a.py").write_text(
        "def test_ok(): pass\n"
        "def test_missing_from_doc(): pass\n"
        "def test_moved(): pass\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "test_b.py").write_text(
        "def test_b_ok(): pass\n",
        encoding="utf-8",
    )
    (tmp_path / "docs" / "tests.md").write_text(
        "# Tests\n\n"
        "## 1 Group\n\n"
        "### tests/test_a.py\n\n"
        "- test_ok: First listing.\n"
        "- test_ok: Duplicate listing.\n"
        "- test_ghost: Removed from code.\n\n"
        "### tests/test_b.py\n\n"
        "- test_b_ok: Present.\n"
        "- test_moved: Listed under wrong file.\n",
        encoding="utf-8",
    )

    report = check_tests_parity(tmp_path)
    assert not report.ok
    assert report.missing == ["tests/test_a.py::test_missing_from_doc"]
    assert len(report.extra) == 1 and "test_ghost" in report.extra[0]
    assert len(report.duplicates) == 1 and "test_ok" in report.duplicates[0]
    assert len(report.wrong_section) == 1
    ws = report.wrong_section[0]
    assert ws.name == "test_moved"
    assert ws.actual_file == "tests/test_a.py"
    assert ws.documented_file == "tests/test_b.py"


def test_doc_reader_check_flags_repo_doc_reads_and_ignores_alert_text_and_tmp_path(
    tmp_path: Path,
) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_behavior.py").write_text(
        "from pathlib import Path\n\n"
        "README = Path('README.md')\n\n"
        "def test_bad_readme_wording():\n"
        "    assert 'foo' in README.read_text()\n\n"
        "def test_bad_direct_docs_open():\n"
        "    with open('docs/how-it-works.md') as fh:\n"
        "        assert 'bar' in fh.read()\n\n"
        "def test_good_alert_mentions_doc_anchor():\n"
        "    alert = 'See docs/manual-cases.md#orders-refused'\n"
        "    assert alert.endswith('docs/manual-cases.md#orders-refused')\n\n"
        "def test_good_tmp_path_fixture(tmp_path):\n"
        "    home = tmp_path / 'home'\n"
        "    p = home / 'docs' / 'tests.md'\n"
        "    p.parent.mkdir(parents=True)\n"
        "    p.write_text('# Tests\\n')\n"
        "    assert 'Tests' in p.read_text()\n"
        "    assert 'x' not in (home / 'AGENTS.md').read_text()\n",
        encoding="utf-8",
    )

    findings = find_doc_reader_tests(tmp_path)
    flagged = {(f.test_name, f.doc_ref) for f in findings}
    assert flagged == {
        ("test_bad_readme_wording", "README.md"),
        ("test_bad_direct_docs_open", "docs/how-it-works.md"),
    }


def test_cli_check_tests_exits_zero_on_parity_and_one_on_mismatch(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / "tests" / "test_cli_case.py").write_text(
        "def test_passes():\n    assert True\n",
        encoding="utf-8",
    )
    (tmp_path / "docs" / "tests.md").write_text(
        "# Tests\n\n## Core\n\n### tests/test_cli_case.py\n\n- test_passes: Passes.\n",
        encoding="utf-8",
    )
    assert main(["check-tests", str(tmp_path)]) == 0

    (tmp_path / "tests" / "test_cli_case.py").write_text(
        "def test_passes():\n    assert True\n\ndef test_undocumented():\n    assert True\n",
        encoding="utf-8",
    )
    assert main(["check-tests", str(tmp_path)]) == 1


def test_check_tests_parity_respects_ignore_globs_for_discovery_and_doc_readers(
    tmp_path: Path,
) -> None:
    (tmp_path / "tests" / "generated").mkdir(parents=True)
    (tmp_path / "docs").mkdir()

    (tmp_path / "tests" / "test_kept.py").write_text(
        "def test_kept():\n    assert True\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "generated" / "test_auto.py").write_text(
        "from pathlib import Path\n"
        "def test_ignored_gen():\n"
        "    assert Path('README.md').read_text()\n",
        encoding="utf-8",
    )
    (tmp_path / "docs" / "tests.md").write_text(
        "# Tests\n\n## Core\n\n### tests/test_kept.py\n\n- test_kept: Kept test.\n",
        encoding="utf-8",
    )

    without_ignore = check_tests_parity(tmp_path)
    assert not without_ignore.ok
    assert len(without_ignore.missing) == 1
    assert len(without_ignore.doc_readers) == 1

    with_ignore = check_tests_parity(tmp_path, ignore_globs=["tests/generated/*"])
    assert with_ignore.ok
    assert with_ignore.discovered_count == 1
    assert with_ignore.doc_readers == []


def test_doc_reader_ignores_tuple_unpacked_tmp_helpers_and_temporary_directory_and_dedups_roots(
    tmp_path: Path,
) -> None:
    (tmp_path / "tests" / "sub").mkdir(parents=True)
    (tmp_path / "tests" / "sub" / "test_unpacked.py").write_text(
        "from pathlib import Path\n"
        "import tempfile\n\n"
        "def test_tuple_unpacked_tmp_helper(tmp_path):\n"
        "    kit, home, *rest = _setup(tmp_path)\n"
        "    assert (kit / 'AGENTS.md').read_text() == ''\n"
        "    assert (home / 'CLAUDE.md').read_text() == ''\n"
        "    assert (rest[0] / 'README.md').read_text() == ''\n\n"
        "def test_temporary_directory_and_mkdtemp():\n"
        "    with tempfile.TemporaryDirectory() as d:\n"
        "        assert (Path(d) / 'README.md').read_text() == ''\n"
        "    d2 = tempfile.mkdtemp()\n"
        "    assert (Path(d2) / 'AGENTS.md').read_text() == ''\n\n"
        "def test_real_doc_reader_beside_tmp_path(tmp_path):\n"
        "    doc_p, tmp_p = Path('README.md'), tmp_path\n"
        "    assert (tmp_p / 'README.md').read_text() == ''\n"
        "    assert 'x' in doc_p.read_text()\n",
        encoding="utf-8",
    )

    # Overlapping test_roots must deduplicate files so findings are never reported twice
    findings = find_doc_reader_tests(tmp_path, test_roots=["tests", "tests/sub"])
    assert len(findings) == 1
    assert findings[0].test_name == "test_real_doc_reader_beside_tmp_path"
    assert findings[0].doc_ref == "README.md"


def test_check_tests_rejects_outside_and_absolute_test_roots_cleanly(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    (repo / "tests").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    outside.mkdir()
    (outside / "test_leak.py").write_text("def test_leaked():\n    assert True\n", encoding="utf-8")
    (repo / "docs" / "tests.md").write_text("# Tests\n", encoding="utf-8")

    rel_report = check_tests_parity(repo, test_roots=["../outside"])
    assert not rel_report.ok
    assert rel_report.discovered_count == 0
    assert any("outside" in err for err in rel_report.parse_errors)

    abs_report = check_tests_parity(repo, test_roots=[str(outside)])
    assert not abs_report.ok
    assert abs_report.discovered_count == 0
    assert any("relative path" in err for err in abs_report.parse_errors)

    loop_a = repo / "loop_a"
    loop_b = repo / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    loop_report = check_tests_parity(repo, test_roots=["loop_a"])
    assert not loop_report.ok
    assert any("cannot be resolved" in err for err in loop_report.parse_errors)

    assert main(["check-tests", str(repo), "--test-roots", "../outside"]) == 1
    assert main(["check-tests", str(repo), "--test-roots", str(outside)]) == 1
    assert main(["check-tests", str(repo), "--test-roots", "loop_a"]) == 1


def test_check_tests_parity_still_enumerates_discovered_tests_when_tests_doc_missing(
    tmp_path: Path,
) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_day_one.py").write_text(
        "from pathlib import Path\n\n"
        "def test_alpha():\n    assert True\n\n"
        "def test_beta_reads_readme():\n    assert Path('README.md').read_text()\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "widget.test.ts").write_text(
        'test("renders widget", () => {});\n',
        encoding="utf-8",
    )

    report = check_tests_parity(tmp_path)
    assert not report.ok
    assert any("tests doc not found" in err for err in report.parse_errors)
    assert report.documented_count == 0
    assert report.discovered_count == 3
    assert set(report.missing) == {
        "tests/test_day_one.py::test_alpha",
        "tests/test_day_one.py::test_beta_reads_readme",
        "tests/widget.test.ts::renders widget",
    }
    assert len(report.doc_readers) == 1
    assert report.doc_readers[0].test_name == "test_beta_reads_readme"


def test_cli_check_tests_runs_when_parity_disabled_in_config_and_warns_unsupported_langs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Explicit `stewardkit check-tests` always runs even when bar.require_tests_doc_parity = false
    disabled_repo = tmp_path / "disabled_parity"
    (disabled_repo / "tests").mkdir(parents=True)
    (disabled_repo / "docs").mkdir(parents=True)
    cfg = WorkflowConfig()
    assert cfg.bar.require_tests_doc_parity is False
    write_config(disabled_repo, cfg)
    (disabled_repo / "tests" / "test_real.py").write_text(
        "def test_undocumented():\n    assert True\n",
        encoding="utf-8",
    )
    (disabled_repo / "docs" / "tests.md").write_text("# Tests\n", encoding="utf-8")

    assert main(["check-tests", str(disabled_repo)]) == 1
    out_disabled = capsys.readouterr().out
    assert "missing=1" in out_disabled

    # 2. Unsupported-language test files trigger advisory unsupported_lang note when discovered == 0
    poly_repo = tmp_path / "polyglot_repo"
    (poly_repo / "tests").mkdir(parents=True)
    (poly_repo / "docs").mkdir(parents=True)
    (poly_repo / "docs" / "tests.md").write_text("# Tests\n", encoding="utf-8")
    expected_files = [
        "tests/Counter.t.sol",
        "tests/OrderTests.fs",
        "tests/RouterSpec.groovy",
        "tests/UserSpec.hs",
        "tests/auth_test.clj",
        "tests/math_test.jl",
        "tests/runtests.jl",
        "tests/worker_SUITE.erl",
    ]
    for rel in expected_files:
        (poly_repo / rel).write_text("// test\n", encoding="utf-8")
    (poly_repo / "tests" / "helper.go").write_text("package helper\n", encoding="utf-8")

    found = find_unsupported_language_test_files(poly_repo)
    assert found == expected_files

    report = check_tests_parity(poly_repo)
    assert report.ok
    assert report.discovered_count == 0
    assert report.unsupported_test_files == expected_files

    assert main(["check-tests", str(poly_repo)]) == 0
    out_poly = capsys.readouterr().out
    assert "parse_errors=0" in out_poly
    assert "unsupported_lang" in out_poly
    assert SUPPORTED_LANGUAGE_SUMMARY in out_poly
    assert "bar.require_tests_doc_parity = false" in out_poly


def test_rust_test_detection_skips_non_test_files_and_target_dir(tmp_path: Path) -> None:
    repo = tmp_path / "rust_repo"
    for rel_dir in ("src", "tests/common", "target/debug", "docs"):
        (repo / rel_dir).mkdir(parents=True)
    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n"
        "### src/math.rs\n\n"
        "- `adds`: Verifies addition.\n\n"
        "### src/async_worker.rs\n\n"
        "- `runs`: Verifies async worker.\n",
        encoding="utf-8",
    )

    # Non-test Rust files and Cargo target/ outputs must never produce tests
    (repo / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
    (repo / "src" / "lib.rs").write_text("pub fn add(a: i32, b: i32) -> i32 { a + b }\n", encoding="utf-8")
    (repo / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (repo / "tests" / "common" / "mod.rs").write_text("pub fn setup() {}\n", encoding="utf-8")
    (repo / "tests" / "common.rs").write_text("pub fn helper() {}\n", encoding="utf-8")
    (repo / "target" / "debug" / "generated.rs").write_text(
        "#[test]\nfn generated_test() {}\n", encoding="utf-8"
    )

    # Genuine Rust test files: only real attributed tests are discovered; empty/helper files yield 0 tests
    (repo / "tests" / "integration.rs").write_text("fn integration() {}\n", encoding="utf-8")
    (repo / "src" / "math.rs").write_text("#[test]\nfn adds() {}\n", encoding="utf-8")
    (repo / "src" / "cfg_mod.rs").write_text("#[cfg(test)]\nmod tests {}\n", encoding="utf-8")
    (repo / "src" / "async_worker.rs").write_text(
        "#[tokio::test]\nasync fn runs() {}\n", encoding="utf-8"
    )
    (repo / "src" / "foo_test.rs").write_text("fn helper() {}\n", encoding="utf-8")
    (repo / "src" / "test_bar.rs").write_text("fn helper() {}\n", encoding="utf-8")

    assert find_unsupported_language_test_files(repo, test_roots=["."]) == []

    report = check_tests_parity(repo, test_roots=["."])
    assert report.ok
    assert report.discovered_count == 2
    assert report.documented_count == 2
    assert report.unsupported_test_files == []


def test_test_parity_skips_broken_cyclic_and_escaping_file_symlinks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    (repo / "tests").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    outside.mkdir()

    # Valid regular Python test inside the repo
    (repo / "tests" / "test_good.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n### tests/test_good.py\n\n- `test_ok`: Verifies valid behavior.\n",
        encoding="utf-8",
    )

    # Outside files that must never be followed via symlinks inside tests/
    (outside / "secret_test.py").write_text(
        "from pathlib import Path\ndef test_leaked():\n    Path('README.md').read_text()\n",
        encoding="utf-8",
    )
    (outside / "secret.test.ts").write_text('test("leaked", () => {});\n', encoding="utf-8")
    (outside / "secret.rs").write_text("#[test]\nfn leaked() {}\n", encoding="utf-8")
    (outside / "secret_test.go").write_text(
        "package secret\nfunc TestLeaked(t *testing.T) {}\n", encoding="utf-8"
    )
    (outside / "secret_spec.rb").write_text("describe 'leaked' do it 'bad' do end end\n", encoding="utf-8")
    (outside / "SecretTests.vb").write_text(
        "Public Class SecretTests\n  <Fact>\n  Public Sub Leaked()\n  End Sub\nEnd Class\n",
        encoding="utf-8",
    )
    (outside / "secret.tftest.hcl").write_text('run "leaked" {}\n', encoding="utf-8")
    (outside / "SecretSpec.hs").write_text("module SecretSpec where\n", encoding="utf-8")

    # Escaping file symlinks
    (repo / "tests" / "test_escape.py").symlink_to(outside / "secret_test.py")
    (repo / "tests" / "escape.test.ts").symlink_to(outside / "secret.test.ts")
    (repo / "tests" / "escape.rs").symlink_to(outside / "secret.rs")
    (repo / "tests" / "escape_test.go").symlink_to(outside / "secret_test.go")
    (repo / "tests" / "escape_spec.rb").symlink_to(outside / "secret_spec.rb")
    (repo / "tests" / "EscapeTests.vb").symlink_to(outside / "SecretTests.vb")
    (repo / "tests" / "escape.tftest.hcl").symlink_to(outside / "secret.tftest.hcl")
    (repo / "tests" / "EscapeSpec.hs").symlink_to(outside / "SecretSpec.hs")

    # Broken file symlinks
    (repo / "tests" / "test_broken.py").symlink_to(repo / "tests" / "missing.py")
    (repo / "tests" / "broken.test.ts").symlink_to(repo / "tests" / "missing.test.ts")
    (repo / "tests" / "broken.rs").symlink_to(repo / "tests" / "missing.rs")
    (repo / "tests" / "broken_test.go").symlink_to(repo / "tests" / "missing_test.go")
    (repo / "tests" / "broken_spec.rb").symlink_to(repo / "tests" / "missing_spec.rb")
    (repo / "tests" / "BrokenTests.vb").symlink_to(repo / "tests" / "MissingTests.vb")
    (repo / "tests" / "broken.tftest.hcl").symlink_to(repo / "tests" / "missing.tftest.hcl")
    (repo / "tests" / "BrokenSpec.hs").symlink_to(repo / "tests" / "MissingSpec.hs")

    # Cyclic file symlinks
    cyc_a = repo / "tests" / "test_cyc_a.py"
    cyc_b = repo / "tests" / "test_cyc_b.py"
    cyc_a.symlink_to(cyc_b)
    cyc_b.symlink_to(cyc_a)

    rs_cyc_a = repo / "tests" / "cyc_a.rs"
    rs_cyc_b = repo / "tests" / "cyc_b.rs"
    rs_cyc_a.symlink_to(rs_cyc_b)
    rs_cyc_b.symlink_to(rs_cyc_a)

    assert find_unsupported_language_test_files(repo) == []
    assert find_doc_reader_tests(repo) == []

    report = check_tests_parity(repo)
    assert report.ok
    assert report.discovered_count == 1
    assert report.unsupported_test_files == []
    assert report.doc_readers == []
    assert report.parse_errors == []


def test_check_tests_parity_blocks_symlinked_and_escaping_tests_doc(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    (repo / "tests").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    outside.mkdir()

    (repo / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    outside_doc = outside / "tests.md"
    outside_doc.write_text(
        "# Tests\n\n### tests/test_ok.py\n\n- test_ok: Outside doc.\n",
        encoding="utf-8",
    )

    # Escaping relative and absolute docs_tests_path are blocked without reading outside_doc
    for bad_doc in ("../outside/tests.md", str(outside_doc)):
        rep = check_tests_parity(repo, docs_tests_path=bad_doc)
        assert not rep.ok
        assert rep.documented_count == 0
        assert any("escapes repository root" in err for err in rep.parse_errors)

    # Live symlink for docs/tests.md is blocked
    doc_link = repo / "docs" / "tests.md"
    doc_link.symlink_to(outside_doc)
    live_rep = check_tests_parity(repo)
    assert not live_rep.ok
    assert live_rep.documented_count == 0
    assert any("symlink" in err for err in live_rep.parse_errors)
    assert main(["check-tests", str(repo)]) == 1
    doc_link.unlink()

    # Dangling symlink for docs/tests.md is blocked
    doc_link.symlink_to(outside / "missing.md")
    dangling_rep = check_tests_parity(repo)
    assert not dangling_rep.ok
    assert any("symlink" in err for err in dangling_rep.parse_errors)
    doc_link.unlink()

    # Cyclic symlink for docs/tests.md is blocked
    cyc_other = repo / "docs" / "tests_cyc.md"
    doc_link.symlink_to(cyc_other)
    cyc_other.symlink_to(doc_link)
    cyc_rep = check_tests_parity(repo)
    assert not cyc_rep.ok
    assert any("symlink" in err for err in cyc_rep.parse_errors)
    doc_link.unlink()
    cyc_other.unlink()

    # Symlinked intermediate docs/ directory is blocked
    (repo / "docs").rmdir()
    (repo / "docs").symlink_to(outside)
    dir_rep = check_tests_parity(repo)
    assert not dir_rep.ok
    assert dir_rep.documented_count == 0
    assert any("symlink" in err for err in dir_rep.parse_errors)
    (repo / "docs").unlink()

    # Dangling symlink for .stewardkit.toml fails CLI check-tests cleanly
    (repo / ".stewardkit.toml").symlink_to(outside / "nonexistent.toml")
    assert main(["check-tests", str(repo)]) == 1


def test_doc_reader_ignores_custom_pytest_fixtures_and_flags_open_file_keyword(
    tmp_path: Path,
) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_fixtures.py").write_text(
        "import codecs\n"
        "import io\n"
        "from pathlib import Path\n\n"
        "REPO_ROOT = Path('.')\n\n"
        "def test_custom_fixture_not_flagged(sample_repo, *, extra_dir):\n"
        "    assert 'ok' in (sample_repo / 'README.md').read_text()\n"
        "    sub = sample_repo / 'docs'\n"
        "    with open(sub / 'intent.md') as fh:\n"
        "        assert fh.read()\n"
        "    assert (extra_dir / 'AGENTS.md').read_text()\n\n"
        "def test_open_file_keyword_flagged(sample_repo):\n"
        "    with open(file='README.md') as fh:\n"
        "        assert fh.read()\n\n"
        "def test_io_and_codecs_keyword_flagged():\n"
        "    with io.open(file='docs/how-it-works.md') as fh:\n"
        "        assert fh.read()\n"
        "    with codecs.open(filename='CLAUDE.md') as fh:\n"
        "        assert fh.read()\n\n"
        "def test_module_root_still_flagged(sample_repo):\n"
        "    assert (REPO_ROOT / 'README.md').read_text()\n",
        encoding="utf-8",
    )

    findings = find_doc_reader_tests(tmp_path)
    flagged = {(f.test_name, f.doc_ref) for f in findings}
    assert flagged == {
        ("test_open_file_keyword_flagged", "README.md"),
        ("test_io_and_codecs_keyword_flagged", "docs/how-it-works.md"),
        ("test_io_and_codecs_keyword_flagged", "CLAUDE.md"),
        ("test_module_root_still_flagged", "README.md"),
    }


def test_python_discovery_supports_unittest_testcase_and_nested_classes(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "docs").mkdir()
    py_file = tmp_path / "tests" / "test_unittest_nested.py"
    py_file.write_text(
        "import unittest\n"
        "from unittest import IsolatedAsyncioTestCase\n\n"
        "class AuthTests(unittest.TestCase):\n"
        "    def test_login(self):\n"
        "        self.assertTrue(True)\n\n"
        "class ChildAuthSuite(AuthTests):\n"
        "    def test_child_case(self):\n"
        "        self.assertTrue(True)\n\n"
        "class AsyncWorkerCases(IsolatedAsyncioTestCase):\n"
        "    async def test_async_run(self):\n"
        "        self.assertTrue(True)\n\n"
        "class TestOuter:\n"
        "    def test_outer_case(self):\n"
        "        assert True\n"
        "    class TestInner:\n"
        "        def test_inner_leaf(self):\n"
        "            assert True\n\n"
        "class HelperNotATest:\n"
        "    def test_ignored(self):\n"
        "        pass\n",
        encoding="utf-8",
    )

    assert discover_python_tests(py_file) == [
        "AuthTests.test_login",
        "ChildAuthSuite.test_child_case",
        "AsyncWorkerCases.test_async_run",
        "TestOuter.test_outer_case",
        "TestOuter.TestInner.test_inner_leaf",
    ]

    (tmp_path / "docs" / "tests.md").write_text(
        "# Tests\n\n"
        "### tests/test_unittest_nested.py\n\n"
        "- AuthTests.test_login: Checks login.\n"
        "- ChildAuthSuite::test_child_case: Checks inherited suite.\n"
        "- `AsyncWorkerCases.test_async_run`: Checks async unittest case.\n"
        "- TestOuter.test_outer_case: Checks outer class.\n"
        "- TestOuter.TestInner.test_inner_leaf: Checks nested class.\n",
        encoding="utf-8",
    )
    report = check_tests_parity(tmp_path)
    assert report.ok
    assert report.discovered_count == 5


def test_js_ts_discovery_supports_modern_modifiers_and_describe_scoped_duplicates(
    tmp_path: Path,
) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "docs").mkdir()
    ts_file = tmp_path / "tests" / "modern.test.ts"
    ts_file.write_text(
        'test.each([[1, 2], [3, 4]])("adds %i and %i", (a, b) => {});\n'
        'it.each`a | b`("table handles $a", ({ a }) => {});\n'
        'test.for([{ x: 1 }])("for checks $x", ({ x }) => {});\n'
        'it.concurrent("runs concurrently", async () => {});\n'
        'test.fails("captures expected failure", () => {});\n'
        'test.skipIf(process.platform === "win32")("posix only", () => {});\n'
        'test.runIf(process.platform === "darwin")("macos only", () => {});\n'
        'describe("Suite A", { timeout: 5000 }, () => {\n'
        '  it("unique inside suite A", () => {});\n'
        '  test("shared title", () => {});\n'
        '});\n'
        'describe("Suite B", () => {\n'
        '  test("shared title", () => {});\n'
        '  describe("Nested", () => {\n'
        '    it("shared title", () => {});\n'
        '  });\n'
        '});\n',
        encoding="utf-8",
    )

    found = discover_js_tests(ts_file)
    assert found.dynamic_count == 0
    assert found.literal_tests == [
        "adds %i and %i",
        "table handles $a",
        "for checks $x",
        "runs concurrently",
        "captures expected failure",
        "posix only",
        "macos only",
        "unique inside suite A",
        "Suite A > shared title",
        "Suite B > shared title",
        "Suite B > Nested > shared title",
    ]

    (tmp_path / "docs" / "tests.md").write_text(
        "# Tests\n\n### tests/modern.test.ts\n\n"
        + "".join(f'- "{name}": Verified.\n' for name in found.literal_tests),
        encoding="utf-8",
    )
    report = check_tests_parity(tmp_path)
    assert report.ok
    assert report.discovered_count == 11


def test_test_parity_handles_non_utf8_files_and_windows_backslash_ignore_globs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "tests" / "generated").mkdir(parents=True)
    (tmp_path / "docs").mkdir()

    # Non-UTF-8 Python, JS, Rust, and tests.md files never crash with raw UnicodeDecodeError
    (tmp_path / "tests" / "test_bad_utf8.py").write_bytes(b"\xff\xfe def test_x(): pass\n")
    (tmp_path / "tests" / "bad_utf8.test.ts").write_bytes(b"\xff\xfe test('x', () => {});\n")
    (tmp_path / "tests" / "bad_utf8.rs").write_bytes(b"\xff\xfe #[test] fn ok() {}\n")
    (tmp_path / "docs" / "tests.md").write_bytes(b"\xff\xfe # Tests\n")

    assert find_doc_reader_tests(tmp_path) == []
    report = check_tests_parity(tmp_path)
    assert not report.ok
    assert len(report.parse_errors) == 4
    assert any("test_bad_utf8.py" in e and "unable to decode UTF-8" in e for e in report.parse_errors)
    assert any("bad_utf8.test.ts" in e and "unable to decode UTF-8" in e for e in report.parse_errors)
    assert any("bad_utf8.rs" in e and "unable to decode UTF-8" in e for e in report.parse_errors)
    assert any("tests.md" in e and "unable to decode UTF-8" in e for e in report.parse_errors)

    # OSError during file read reports "unable to read file" rather than "unable to decode UTF-8"
    oserr_repo = tmp_path / "oserr_repo"
    (oserr_repo / "tests").mkdir(parents=True)
    (oserr_repo / "docs").mkdir()
    unreadable_py = oserr_repo / "tests" / "test_unreadable.py"
    unreadable_py.write_text("def test_x():\n    assert True\n", encoding="utf-8")
    (oserr_repo / "docs" / "tests.md").write_text(
        "# Tests\n\n### tests/test_unreadable.py\n\n- test_x: ok.\n",
        encoding="utf-8",
    )

    def _raise_oserror(*_args: object, **_kwargs: object) -> object:
        raise PermissionError("simulated EACCES")

    with monkeypatch.context() as mp:
        mp.setattr("stewardkit.test_parity.discover_python_tests", _raise_oserror)
        oserr_report = check_tests_parity(oserr_repo)
        assert any(
            "test_unreadable.py" in e and "unable to read file" in e
            for e in oserr_report.parse_errors
        )
        assert not any("unable to decode UTF-8" in e for e in oserr_report.parse_errors)

        mp.setattr("stewardkit.test_parity.read_regular_utf8_bounded", _raise_oserror)
        dr_errors: list[str] = []
        find_doc_reader_tests(oserr_repo, parse_errors=dr_errors)
        assert any(
            "test_unreadable.py" in e and "unable to read file" in e for e in dr_errors
        )

    # Windows backslash ignore_globs match normalized POSIX paths cleanly
    win_repo = tmp_path / "win_ignore"
    (win_repo / "tests" / "generated").mkdir(parents=True)
    (win_repo / "docs").mkdir()
    (win_repo / "tests" / "test_kept.py").write_text("def test_kept():\n    assert True\n", encoding="utf-8")
    (win_repo / "tests" / "generated" / "test_skip.py").write_text(
        "def test_skip():\n    assert True\n", encoding="utf-8"
    )
    (win_repo / "docs" / "tests.md").write_text(
        "# Tests\n\n### tests/test_kept.py\n\n- test_kept: Kept.\n",
        encoding="utf-8",
    )
    win_report = check_tests_parity(win_repo, ignore_globs=[r"tests\generated\*"])
    assert win_report.ok
    assert win_report.discovered_count == 1


def test_js_ts_discovery_handles_typescript_generic_type_args_on_parameterized_tests(
    tmp_path: Path,
) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "docs").mkdir()
    ts_file = tmp_path / "tests" / "generics.test.ts"
    ts_file.write_text(
        'test.each<[number, number]>([[1, 2], [3, 4]])("adds tuple %i and %i", (a, b) => {});\n'
        'test.for<{ x: number; y: Array<string> }>([{ x: 1, y: ["a"] }])("for typed object $x", ({ x }) => {});\n'
        'it.each<{ a: number; b: string }>`a | b`("tagged template generic $a", ({ a }) => {});\n'
        'test.each<(x: number) => void>([fn1])("fat arrow generic callback", (cb) => {});\n'
        'test.each<(fn: (a: number) => Promise<Array<number>>) => { run: (b: boolean) => void }>([h])("nested arrow and generic", () => {});\n'
        'test.skip.each<readonly [string, boolean]>([["a", true]])("chained modifier generic", () => {});\n'
        'describe.each<string>(["Alpha", "Beta"])("Generic Suite %s", (s: string) => {\n'
        '  test("shared title", () => {});\n'
        '});\n'
        'describe.for<{ name: string }>([{ name: "Gamma" }])("For Suite $name", ({ name }: { name: string }) => {\n'
        '  it("shared title", () => {});\n'
        '});\n'
        '// Unbalanced generic type args are safely ignored without swallowing later tests\n'
        'const broken = test.each<Unclosed;\n'
        'test("after unbalanced generic", () => {});\n',
        encoding="utf-8",
    )

    found = discover_js_tests(ts_file)
    assert found.dynamic_count == 0
    assert found.literal_tests == [
        "adds tuple %i and %i",
        "for typed object $x",
        "tagged template generic $a",
        "fat arrow generic callback",
        "nested arrow and generic",
        "chained modifier generic",
        "Generic Suite %s > shared title",
        "For Suite $name > shared title",
        "after unbalanced generic",
    ]

    (tmp_path / "docs" / "tests.md").write_text(
        "# Tests\n\n### tests/generics.test.ts\n\n"
        + "".join(f'- "{name}": Verified.\n' for name in found.literal_tests),
        encoding="utf-8",
    )
    report = check_tests_parity(tmp_path)
    assert report.ok
    assert report.discovered_count == 9


def test_check_tests_parity_supports_tests_doc_directory_cross_file_duplicates_and_skips_readme_and_symlinks(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    (repo / "tests").mkdir(parents=True)
    (repo / "docs" / "tests" / "nested").mkdir(parents=True)
    outside.mkdir()

    (repo / "tests" / "test_alpha.py").write_text(
        "def test_one():\n    assert True\n\ndef test_two():\n    assert True\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_beta.py").write_text(
        "def test_three():\n    assert True\n",
        encoding="utf-8",
    )

    # README.md (any case) is skipped as a directory index, not parsed as test sections
    (repo / "docs" / "tests" / "README.md").write_text(
        "# Tests Directory\n\n### tests/test_fake.py\n\n- test_ignored_readme: Ignored.\n",
        encoding="utf-8",
    )
    (repo / "docs" / "tests" / "alpha.md").write_text(
        "# Alpha\n\n### tests/test_alpha.py\n\n- test_one: Protects one.\n",
        encoding="utf-8",
    )
    (repo / "docs" / "tests" / "nested" / "more.md").write_text(
        "# More\n\n### tests/test_alpha.py\n\n- test_two: Protects two.\n\n"
        "### tests/test_beta.py\n\n- test_three: Protects three.\n",
        encoding="utf-8",
    )

    # External symlinked file and symlinked dir inside docs/tests/ are safely skipped
    (outside / "leak.md").write_text(
        "# Leak\n\n### tests/test_leak.py\n\n- test_leak: Should never be read.\n",
        encoding="utf-8",
    )
    (repo / "docs" / "tests" / "linked.md").symlink_to(outside / "leak.md")
    (repo / "docs" / "tests" / "linked_dir").symlink_to(outside)

    ok_report = check_tests_parity(repo, docs_tests_path="docs/tests")
    assert ok_report.ok
    assert ok_report.discovered_count == 3
    assert ok_report.documented_count == 3
    assert ok_report.duplicates == []
    assert ok_report.extra == []

    # Cross-file duplicate test entry across docs/tests/alpha.md and docs/tests/nested/more.md
    (repo / "docs" / "tests" / "nested" / "more.md").write_text(
        "# More\n\n### tests/test_alpha.py\n\n"
        "- test_one: Duplicate in second file.\n"
        "- test_two: Protects two.\n\n"
        "### tests/test_beta.py\n\n- test_three: Protects three.\n",
        encoding="utf-8",
    )
    dup_report = check_tests_parity(repo, docs_tests_path="docs/tests")
    assert not dup_report.ok
    assert len(dup_report.duplicates) == 1
    assert "docs/tests/alpha.md" in dup_report.duplicates[0]
    assert "docs/tests/nested/more.md" in dup_report.duplicates[0]

    # Non-UTF-8 file inside docs/tests/ records parse_errors cleanly without crashing
    (repo / "docs" / "tests" / "corrupt.md").write_bytes(b"\xff\xfe# Bad UTF-8\n")
    bad_utf8 = check_tests_parity(repo, docs_tests_path="docs/tests")
    assert not bad_utf8.ok
    assert any("corrupt.md" in err for err in bad_utf8.parse_errors)


def test_cli_check_tests_doc_readers_only_without_config_or_tests_doc(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "plain_repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "tests" / "test_clean.py").write_text(
        "def test_ok():\n    assert 1 + 1 == 2\n",
        encoding="utf-8",
    )

    # 1. Clean repo with NO .stewardkit.toml and NO docs/tests.md passes
    assert main(["check-tests", str(repo), "--doc-readers-only", "--json"]) == 0
    ok_payload = json.loads(capsys.readouterr().out)
    assert ok_payload == {
        "ok": True,
        "mode": "doc-readers-only",
        "repo": str(repo.resolve()),
        "doc_readers": [],
        "parse_errors": [],
    }
    assert main(["check-tests", str(repo), "--doc-readers-only"]) == 0
    assert "PASS" in capsys.readouterr().out

    # 2. Doc-reading test fails with structured finding (human + JSON)
    (repo / "tests" / "test_bad_doc.py").write_text(
        "from pathlib import Path\n"
        "def test_reads_readme():\n"
        "    assert Path('README.md').read_text()\n",
        encoding="utf-8",
    )
    assert main(["check-tests", str(repo), "--doc-readers-only", "--json"]) == 1
    bad_payload = json.loads(capsys.readouterr().out)
    assert bad_payload["ok"] is False
    assert bad_payload["mode"] == "doc-readers-only"
    assert len(bad_payload["doc_readers"]) == 1
    assert bad_payload["doc_readers"][0]["test_name"] == "test_reads_readme"
    assert bad_payload["doc_readers"][0]["doc_ref"] == "README.md"
    assert bad_payload["parse_errors"] == []

    assert main(["check-tests", str(repo), "--doc-readers-only"]) == 1
    human_fail = capsys.readouterr().out
    assert "FAIL" in human_fail
    assert "test_reads_readme" in human_fail

    # 3. Custom --test-roots and --ignore-globs work; syntax errors & outside roots report parse_errors
    (repo / "extra_tests").mkdir()
    (repo / "extra_tests" / "test_good.py").write_text("def test_fine():\n    assert True\n", encoding="utf-8")
    assert (
        main(
            [
                "check-tests",
                str(repo),
                "--doc-readers-only",
                "--test-roots",
                "extra_tests",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["ok"] is True

    (repo / "extra_tests" / "test_syntax_err.py").write_text("def test_broken(:\n", encoding="utf-8")
    assert (
        main(
            [
                "check-tests",
                str(repo),
                "--doc-readers-only",
                "--test-roots",
                "extra_tests",
                "--json",
            ]
        )
        == 1
    )
    syntax_payload = json.loads(capsys.readouterr().out)
    assert syntax_payload["ok"] is False
    assert any("test_syntax_err.py" in e for e in syntax_payload["parse_errors"])

    # Outside test root and nonexistent repo fail closed
    assert (
        main(
            [
                "check-tests",
                str(repo),
                "--doc-readers-only",
                "--test-roots",
                "../outside",
                "--json",
            ]
        )
        == 1
    )
    out_payload = json.loads(capsys.readouterr().out)
    assert out_payload["ok"] is False
    assert out_payload["parse_errors"]

    assert main(["check-tests", str(tmp_path / "missing_repo"), "--doc-readers-only", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False

    # Conflicting flags fail closed
    assert (
        main(
            [
                "check-tests",
                str(repo),
                "--doc-readers-only",
                "--no-doc-reader-check",
                "--json",
            ]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out)["ok"] is False


def test_python_discovery_skips_classes_with_dunder_test_false(tmp_path: Path) -> None:
    py_file = tmp_path / "test_opt_out.py"
    py_file.write_text(
        "import unittest\n\n"
        "class TestHelperData:\n"
        "    __test__ = False\n"
        "    def test_should_be_ignored(self):\n"
        "        assert True\n\n"
        "class TestAnnotatedHelper:\n"
        "    __test__: bool = False\n"
        "    def test_also_ignored(self):\n"
        "        assert True\n\n"
        "class TestBaseCase(unittest.TestCase):\n"
        "    __test__ = False\n"
        "    def test_abstract_base(self):\n"
        "        self.assertTrue(True)\n\n"
        "class ConcreteSubCase(TestBaseCase):\n"
        "    def test_concrete_runs(self):\n"
        "        self.assertTrue(True)\n\n"
        "class TestRealSuite:\n"
        "    def test_real_case(self):\n"
        "        assert True\n",
        encoding="utf-8",
    )

    assert discover_python_tests(py_file) == [
        "ConcreteSubCase.test_concrete_runs",
        "TestRealSuite.test_real_case",
    ]


def test_js_tokenizer_handles_strings_and_comments_with_braces_inside_template_interpolations(
    tmp_path: Path,
) -> None:
    ts_file = tmp_path / "template_braces.test.ts"
    ts_file.write_text(
        'const a = `${fn("}")}`;\n'
        "const b = `${fn('}') /* } */ // }\n}`;\n"
        'const c = `${`nested } ${fn("}")}`}`;\n'
        'test("after template with brace in string", () => {\n'
        '  const label = `${wrap("}")}`;\n'
        "  return label;\n"
        "});\n"
        'it("second test after template", () => {});\n',
        encoding="utf-8",
    )

    found = discover_js_tests(ts_file)
    assert found.dynamic_count == 0
    assert found.literal_tests == [
        "after template with brace in string",
        "second test after template",
    ]


def test_check_tests_scaffold_preserves_source_order_and_round_trips_parity(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "ui").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)

    # Deliberately non-alphabetical source order in Python + descriptive/quoted/backtick/dynamic JS tests
    (repo / "tests" / "test_order.py").write_text(
        "def test_zeta():\n"
        "    assert True\n\n"
        "def test_alpha():\n"
        "    assert True\n\n"
        "class TestFlow:\n"
        "    def test_middle(self):\n"
        "        assert True\n",
        encoding="utf-8",
    )
    (repo / "ui" / "panel.test.ts").write_text(
        'test("renders: title with \\"quotes\\" and $9.99", () => {});\n'
        "it(\"handles user's input cleanly\", () => {});\n"
        "it('formats `inline` code spans', () => {});\n"
        "for (const row of ROWS) { test(row.name, () => {}); }\n",
        encoding="utf-8",
    )
    # Pre-document only test_alpha so scaffold emits only missing tests in exact source order
    tests_doc = repo / "docs" / "tests.md"
    tests_doc.write_text(
        "# Tests\n\n"
        "## 1 Core\n\n"
        "### tests/test_order.py\n\n"
        "- `test_alpha`: Already documented.\n",
        encoding="utf-8",
    )
    cfg = WorkflowConfig()
    cfg.tests.roots = ["tests", "ui"]
    cfg.bar.require_tests_doc_parity = True
    cfg.bar.no_test_figures_in_docs = True
    write_config(repo, cfg)

    report = check_tests_parity(repo, docs_tests_path="docs/tests.md", test_roots=["tests", "ui"])
    assert not report.ok
    assert report.discovered_by_file["tests/test_order.py"] == [
        "test_zeta",
        "test_alpha",
        "TestFlow.test_middle",
    ]

    grouped = group_missing_tests_by_file(report)
    assert list(grouped.keys()) == ["tests/test_order.py", "ui/panel.test.ts"]
    assert grouped["tests/test_order.py"] == ["test_zeta", "TestFlow.test_middle"]
    assert grouped["ui/panel.test.ts"] == [
        'renders: title with "quotes" and $9.99',
        "handles user's input cleanly",
        "formats `inline` code spans",
        "<dynamic test registration>",
    ]

    stubs = render_missing_test_stubs(report)
    assert stubs.index("`test_zeta`") < stubs.index("`TestFlow.test_middle`")
    assert stubs.index("### tests/test_order.py") < stubs.index("### ui/panel.test.ts")

    # Parse stubs directly through parse_tests_doc_entries
    parsed_stubs = parse_tests_doc_entries(stubs)
    assert [(e.file, e.name, e.is_descriptive) for e in parsed_stubs] == [
        ("tests/test_order.py", "test_zeta", False),
        ("tests/test_order.py", "TestFlow.test_middle", False),
        ("ui/panel.test.ts", 'renders: title with "quotes" and $9.99', False),
        ("ui/panel.test.ts", "handles user's input cleanly", False),
        ("ui/panel.test.ts", "formats `inline` code spans", False),
        ("ui/panel.test.ts", "dynamic test registration", True),
    ]

    # CLI --scaffold human mode prints ready-to-paste Markdown directly to stdout and exits 0
    assert main(["check-tests", str(repo), "--scaffold"]) == 0
    cli_stubs = capsys.readouterr().out
    assert cli_stubs == stubs

    # CLI --scaffold --json includes scaffold_markdown and missing_by_file
    assert main(["check-tests", str(repo), "--scaffold", "--json"]) == 0
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json["ok"] is False
    assert cli_json["scaffold_markdown"] == stubs
    assert cli_json["missing_by_file"] == grouped

    # Conflicting flags --scaffold --doc-readers-only fail closed
    assert main(["check-tests", str(repo), "--scaffold", "--doc-readers-only", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False

    # Round-trip: paste stubs into docs/tests.md -> 0 missing, 0 extra, 0 figure violations
    tests_doc.write_text(
        tests_doc.read_text(encoding="utf-8") + "\n" + stubs,
        encoding="utf-8",
    )
    after = check_tests_parity(repo, docs_tests_path="docs/tests.md", test_roots=["tests", "ui"])
    assert after.ok
    assert after.missing == []
    assert after.extra == []
    assert render_missing_test_stubs(after) == ""

    # Verify 0 concrete figure violations via check-bar
    bar_home = tmp_path / "bar_home"
    bar_home.mkdir()
    bar_report = run_check_bar(repo, home_dir=bar_home)
    assert bar_report.figure_violations == []

    # When 0 tests are missing, CLI --scaffold prints INFO line and exits 0
    assert main(["check-tests", str(repo), "--scaffold"]) == 0
    no_missing_out = capsys.readouterr().out.strip()
    assert no_missing_out == "INFO  scaffold  no missing tests to scaffold"

    # Control / Unicode line-break / BiDi chars in test name or file path never inject `### ` headings
    injected_report = TestParityReport(
        missing=[
            "tests/bad\x1c\u2028path\u202e.py::handles\x1c### injected\x1e\u2028\u202ecase",
        ],
        discovered_by_file={
            "tests/bad\x1c\u2028path\u202e.py": ["handles\x1c### injected\x1e\u2028\u202ecase"],
        },
    )
    sanitized_stubs = render_missing_test_stubs(injected_report)
    assert "\x1c" not in sanitized_stubs
    assert "\x1e" not in sanitized_stubs
    assert "\u2028" not in sanitized_stubs
    assert "\u202e" not in sanitized_stubs
    assert "\n### injected" not in sanitized_stubs
    assert sanitized_stubs.startswith("### tests/bad path.py\n\n- `\"handles ### injected case\"`:")

    # parse_tests_doc_entries splits strictly on LF/CR (never on \x1c/\x1e/\u2028)
    raw_doc = "### tests/test_order.py\n\n- `test_one`: ok\x1c### tests/evil.py\x1e- `test_fake`: bad\n"
    parsed_raw_doc = parse_tests_doc_entries(raw_doc)
    assert [(e.file, e.name) for e in parsed_raw_doc] == [("tests/test_order.py", "test_one")]

    # Linear-time _H3_RE sanity check (no O(N^2) backtracking on long whitespace runs)
    long_h3 = "### a" + (" " * 20000) + "b"
    t_start = time.monotonic()
    m_h3 = _H3_RE.match(long_h3)
    elapsed = time.monotonic() - t_start
    assert m_h3 is not None
    assert elapsed < 0.1

    # Human --scaffold exiting 1 on non-missing parity issues prints sanitized error summary to stderr
    tests_doc.write_text(
        tests_doc.read_text(encoding="utf-8") + "\n### tests/test_order.py\n\n- `test_ghost`: Extra entry.\n",
        encoding="utf-8",
    )
    assert main(["check-tests", str(repo), "--scaffold"]) == 1
    captured_err = capsys.readouterr()
    assert "no missing tests to scaffold" in captured_err.out
    assert "extra=1" in captured_err.err






