"""Unit tests for PR 5 IaC & Policy-as-Code static test-parity parsers (Terraform/OpenTofu, OPA/Rego, Helm)."""

from __future__ import annotations

from pathlib import Path

from stewardkit.cli import build_parser
from stewardkit.test_parity import (
    EXTRA_LANGUAGE_ADAPTERS,
    SUPPORTED_LANGUAGE_NAMES,
    SUPPORTED_LANGUAGE_SUMMARY,
    check_tests_parity,
    discover_helm_tests,
    discover_rego_tests,
    discover_terraform_tests,
    find_unsupported_language_test_files,
)
from stewardkit.test_parsers import (
    is_helm_test_file,
    is_rego_test_file,
    is_terraform_test_file,
)


def test_terraform_discovery_handles_hcl_json_tofutest_heredocs_and_interpolations(
    tmp_path: Path,
) -> None:
    assert is_terraform_test_file(Path("network.tftest.hcl"), "tests/network.tftest.hcl")
    assert is_terraform_test_file(Path("network.tftest.json"), "tests/network.tftest.json")
    assert is_terraform_test_file(Path("storage.tofutest.hcl"), "tests/storage.tofutest.hcl")
    assert is_terraform_test_file(Path("STORAGE.TOFUTEST.JSON"), "tests/STORAGE.TOFUTEST.JSON")
    assert not is_terraform_test_file(Path("main.tf"), "main.tf")
    assert not is_terraform_test_file(Path("config.hcl"), "config.hcl")
    assert not is_terraform_test_file(Path("vars.json"), "vars.json")

    hcl_file = tmp_path / "network.tftest.hcl"
    hcl_file.write_text(
        "\ufeff"
        + """# Hash comment: run "fake_hash" {}
// Slash comment: run "fake_slash" {}
/* Block comment:
   run "fake_block" {}
*/

variables {
  run = "not_a_block"
  note = "escaped $${not_interp} %%{not_dir} ${join(",", ["run \\"fake\\" {}", "{}"])} %{ if true }ok%{ endif }"
  doc = <<EOF
run "fake_heredoc" {}
EOF
  indented_doc = <<-INDENT
    run "fake_indented_heredoc" {}
  INDENT
}

mock_provider "aws" {
  override_resource {
    target = aws_vpc.main
  }
}

run "valid_plan" {
  command = plan

  assert {
    condition     = output.vpc_id != ""
    error_message = "expected vpc id"
  }
}

run unquoted-plan-check /* inline comment */ {
  command = apply
}

run "handles \\"quoted\\" \\u0041 label" {} run "inline_second" {}
""",
        encoding="utf-8",
    )
    hcl_res = discover_terraform_tests(hcl_file)
    assert hcl_res.parse_error is None
    assert hcl_res.dynamic_count == 0
    assert hcl_res.literal_tests == [
        "valid_plan",
        "unquoted-plan-check",
        'handles "quoted" A label',
        "inline_second",
    ]

    # JSON object form
    json_obj = tmp_path / "vpc.tftest.json"
    json_obj.write_text(
        '\ufeff{\n'
        '  "variables": {"region": "us-east-1"},\n'
        '  "mock_provider": {"aws": {}},\n'
        '  "run": {\n'
        '    "creates_vpc": {"command": "plan"},\n'
        '    "tags_subnets": {"command": "apply"}\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    obj_res = discover_terraform_tests(json_obj)
    assert obj_res.parse_error is None
    assert obj_res.literal_tests == ["creates_vpc", "tags_subnets"]

    # JSON canonical ordered list form (.tofutest.json)
    json_list = tmp_path / "ordered.tofutest.json"
    json_list.write_text(
        '{\n'
        '  "override_module": {},\n'
        '  "run": [\n'
        '    {"setup_state": {"command": "apply"}},\n'
        '    {"verify_outputs": {"command": "plan"}}\n'
        '  ]\n'
        '}\n',
        encoding="utf-8",
    )
    list_res = discover_terraform_tests(json_list)
    assert list_res.parse_error is None
    assert list_res.literal_tests == ["setup_state", "verify_outputs"]

    # Invalid JSON reports parse_error cleanly
    bad_json = tmp_path / "broken.tftest.json"
    bad_json.write_text('{"run": [}', encoding="utf-8")
    bad_res = discover_terraform_tests(bad_json)
    assert bad_res.literal_tests == []
    assert bad_res.parse_error is not None
    assert "invalid JSON" in bad_res.parse_error

    # Top-level non-object JSON returns empty test list cleanly without crashing
    for idx_case, payload in enumerate(("[1, 2]", '"hello"', "null")):
        non_obj = tmp_path / f"non_obj_{idx_case}.tftest.json"
        non_obj.write_text(payload, encoding="utf-8")
        non_obj_res = discover_terraform_tests(non_obj)
        assert non_obj_res.parse_error is None
        assert non_obj_res.dynamic_count == 0
        assert non_obj_res.literal_tests == []

    # EOF termination safety on unclosed heredoc, string interpolation, and block comment
    unclosed_hcl = tmp_path / "unclosed.tofutest.hcl"
    unclosed_hcl.write_text(
        'run "before_unclosed" {}\n'
        'variables {\n'
        '  x = "${"unclosed\n'
        '  y = <<EOF\n'
        'run "never_reached" {}\n',
        encoding="utf-8",
    )
    assert discover_terraform_tests(unclosed_hcl).literal_tests == ["before_unclosed"]


def test_rego_discovery_handles_v0_v1_rules_helpers_raw_and_template_strings(
    tmp_path: Path,
) -> None:
    assert is_rego_test_file(Path("authz_test.rego"), "policy/authz_test.rego")
    assert is_rego_test_file(Path("RBAC_TEST.REGO"), "policy/RBAC_TEST.REGO")
    assert not is_rego_test_file(Path("authz.rego"), "policy/authz.rego")
    assert not is_rego_test_file(Path("test_helpers.rego"), "policy/test_helpers.rego")

    rego_file = tmp_path / "authz_test.rego"
    rego_file.write_text(
        "\ufeff"
        + """# Comment: test_fake_comment if { true }
package test_authz_pkg

import rego.v1
import data.test_helpers

default test_incremental := false

# Skipped non-test / partial / function / todo rules
todo_test_pending if {
    true
}

Test_WrongCase if {
    true
}

helper_rule if {
    true
}

helper_ok if
    test_flag == true

helper_assign if
    test_unify = true

test_helper_fn(x) if {
    x > 0
}

test_partial_obj[k] := v if {
    k := "a"
    v := 1
}

test_partial_set contains item if {
    item := "ok"
}

test_ref.nested := true

# Discovered complete zero-arg test_* rules (v0 and v1)
test_v0_block {
    msg := "quoted \\"test_fake_str { true }\\""
    raw := `
test_fake_raw { true }
`
    lit_brace := $"literal \\{ brace"
    esc_bs := $"escaped \\\\{"}"}"
    raw_lit_brace := $`literal \\{ brace`
    win_path := $`C:\\path\\`
    set_tmpl := $"val: {{"{"}}"
    raw_set_tmpl := $`val: {{`{`}}`
    tmpl := $"prefix {sprintf("%s", ["test_fake_tmpl { true }"])}"
    raw_tmpl := $`raw {
        # comment inside interp
        "test_fake_raw_tmpl { true }"
    }
test_fake_raw_tmpl_line { true }
`
    10 / 2 == 5
}

test_outer if
    test_expected == data.authz.actual

test_v0_assign_eq = true {
    true
}

test_v1_if if {
    every x in [1, 2] {
        x > 0
    }
}

test_v1_assign := true if {
    true
}

test_v1_single_line if true

test_multiline_head
if {
    true
}

test_incremental if {
    true
}

test_incremental if {
    false
}

test_semi_a if { true }; test_semi_b if { true }
""",
        encoding="utf-8",
    )

    res = discover_rego_tests(rego_file)
    assert res.parse_error is None
    assert res.dynamic_count == 0
    assert res.literal_tests == [
        "test_v0_block",
        "test_outer",
        "test_v0_assign_eq",
        "test_v1_if",
        "test_v1_assign",
        "test_v1_single_line",
        "test_multiline_head",
        "test_incremental",
        "test_semi_a",
        "test_semi_b",
    ]

    # EOF termination safety on unclosed raw/template strings
    unclosed = tmp_path / "unclosed_test.rego"
    unclosed.write_text(
        'test_before_eof if { true }\n'
        'bad := $`unclosed { "x\n'
        'test_hidden if { true }\n',
        encoding="utf-8",
    )
    assert discover_rego_tests(unclosed).literal_tests == ["test_before_eof"]


def test_helm_discovery_handles_unittest_suites_multidoc_block_scalars_and_nested_keys(
    tmp_path: Path,
) -> None:
    assert is_helm_test_file(Path("deployment_test.yaml"), "tests/deployment_test.yaml")
    assert is_helm_test_file(Path("SERVICE_TEST.YML"), "tests/SERVICE_TEST.YML")
    assert not is_helm_test_file(Path("values.yaml"), "values.yaml")
    assert not is_helm_test_file(Path("deployment.yml"), "templates/deployment.yml")
    assert not is_helm_test_file(Path("test_helper.yaml"), "tests/test_helper.yaml")

    helm_file = tmp_path / "deployment_test.yaml"
    helm_file.write_text(
        "\ufeff"
        + """# Helm unittest multi-doc suite
suite: Deployment Suite # trailing comment
templates:
  - deployment.yaml
values:
  - "outside multiline
tests:
  - it: fake inside outside seq quote"
  - |
    tests:
      - it: fake inside outside seq block
  -
    "next line outside quote
tests:
  - it: fake inside next line outside quote"
  -
    {
tests: fake inside next line outside flow
    }
tests:
  - it: renders app#1 cleanly # inline comment
    set:
      it: nested map key must be ignored
      rawConfig: |
        # inside block scalar
        - it: fake inside block scalar
        tests:
          - it: fake nested tests
      nextLineDouble:
        "line one
---#not-a-doc-marker
  - it: fake inside next-line double quote"
      nextLineSingle:
        'line one
  - it: fake inside next-line single quote'
      nextLineFlow:
        {
    it: fake inside next-line flow map
        }
      flowApostrophe: { note: Bob's service }
      flowInch: { label: 5" pipe }
      allowedRoles: [
        admin, # comment with } and '
        user's-role
      ]
      nestedSeq:
        - "nested seq multiline
  - it: fake inside nested seq quote"
        - |
          - it: fake inside nested seq block
    asserts:
      - equal:
          path: data.note
          value: "line one
- it: fake inside multiline double quote"
      - equal:
          path: data.flow
          value: {
    it: fake inside multiline flow map
          }

  - set:
      replicas: 3
    it: "sets \\"replicas\\" \\u0041 and folds
      multiline double quote"

  -
    it: 'handles ''single'' quotes and
      multiline single quote'

  - it: !!str &shared >-
      folds block scalar
      description

  - it:
      next line scalar title

  - it: shared duplicate title
---
tests:
- it: zero-indented first test
- set:
    enabled: true
  it: shared duplicate title
suite: Service Suite
---
suite: Flow Suite
tests: [
  {it: "renders flow double"},
  {set: {it: "nested flow ignored", replicas: 2}, 'it': 'renders ''single'' flow'},
  {"it":"json style flow"},
  {it: shared duplicate title}
]
---
tests:
  - {it: "block seq flow item", asserts: [{equal: {it: "nested ignored"}}]}
---
tests:
  [{it: next line flow item}]
---
suite: Empty Suite
tests: []
...
""",
        encoding="utf-8",
    )

    res = discover_helm_tests(helm_file)
    assert res.parse_error is None
    assert res.dynamic_count == 0
    assert res.literal_tests == [
        "renders app#1 cleanly",
        'sets "replicas" A and folds multiline double quote',
        "handles 'single' quotes and multiline single quote",
        "folds block scalar description",
        "next line scalar title",
        "Deployment Suite > shared duplicate title",
        "zero-indented first test",
        "Service Suite > shared duplicate title",
        "renders flow double",
        "renders 'single' flow",
        "json style flow",
        "Flow Suite > shared duplicate title",
        "block seq flow item",
        "next line flow item",
    ]

    # EOF termination safety on unclosed quote, escaped-newline before doc marker, and block scalar
    unclosed = tmp_path / "unclosed_test.yml"
    unclosed.write_text(
        "tests:\n"
        "  - it: valid before eof\n"
        "    set:\n"
        '      esc: "escaped before marker\\\n'
        "---\n"
        "tests:\n"
        "  - it: recovered after marker\n"
        "    set:\n"
        '      bad: "unterminated quote\n'
        "  - it: swallowed by unclosed quote\n",
        encoding="utf-8",
    )
    assert discover_helm_tests(unclosed).literal_tests == [
        "valid before eof",
        "recovered after marker",
    ]

    # CR-2: Compact flow mappings without space after `:` before `{` or `[`
    compact_flow = tmp_path / "compact_flow_test.yaml"
    compact_flow.write_text(
        "tests:\n"
        '  - {set:{replicas: 2}, it: "renders compact flow"}\n'
        "---\n"
        'tests: [{asserts:[{equal: {path: spec.replicas, value: 2}}], it: "first"}, {it: "second"}]\n',
        encoding="utf-8",
    )
    assert discover_helm_tests(compact_flow).literal_tests == [
        "renders compact flow",
        "first",
        "second",
    ]


def test_check_tests_parity_end_to_end_across_all_iac_and_policy_languages(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "iac_repo"
    (repo / "tests" / ".terraform" / "modules" / "cached").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)

    # Downloaded .terraform cache must be skipped completely
    (repo / "tests" / ".terraform" / "modules" / "cached" / "vendor.tftest.hcl").write_text(
        'run "cached_module_test" {}\n',
        encoding="utf-8",
    )

    (repo / "tests" / "vpc.tftest.hcl").write_text(
        'run "creates_vpc" {\n  command = plan\n}\n',
        encoding="utf-8",
    )
    (repo / "tests" / "bucket.tofutest.hcl").write_text(
        'run enforces_encryption {\n  command = plan\n}\n',
        encoding="utf-8",
    )
    (repo / "tests" / "dns.tftest.json").write_text(
        '{"run": [{"resolves_zone": {"command": "plan"}}]}\n',
        encoding="utf-8",
    )
    (repo / "tests" / "authz_test.rego").write_text(
        "package authz_test\nimport rego.v1\ntest_allows_admin if { true }\n",
        encoding="utf-8",
    )
    (repo / "tests" / "deployment_test.yaml").write_text(
        "suite: deploy\ntests:\n  - it: creates deployment\n",
        encoding="utf-8",
    )
    (repo / "tests" / "service_test.yml").write_text(
        "tests:\n  - it: exposes port 80\n",
        encoding="utf-8",
    )

    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n"
        "### tests/vpc.tftest.hcl\n\n"
        "- `creates_vpc`: Verifies Terraform VPC plan.\n\n"
        "### tests/bucket.tofutest.hcl\n\n"
        "- `enforces_encryption`: Verifies OpenTofu bucket encryption.\n\n"
        "### tests/dns.tftest.json\n\n"
        "- `resolves_zone`: Verifies JSON Terraform DNS test.\n\n"
        "### tests/authz_test.rego\n\n"
        "- `test_allows_admin`: Verifies OPA admin authorization rule.\n\n"
        "### tests/deployment_test.yaml\n\n"
        '- "creates deployment": Verifies Helm deployment manifest.\n\n'
        "### tests/service_test.yml\n\n"
        '- "exposes port 80": Verifies Helm service port.\n',
        encoding="utf-8",
    )

    for lang in ("Terraform/OpenTofu", "OPA/Rego", "Helm"):
        assert lang in SUPPORTED_LANGUAGE_NAMES
        assert lang in SUPPORTED_LANGUAGE_SUMMARY
    assert SUPPORTED_LANGUAGE_SUMMARY == ", ".join(SUPPORTED_LANGUAGE_NAMES)
    assert SUPPORTED_LANGUAGE_NAMES[2:] == tuple(a.name for a in EXTRA_LANGUAGE_ADAPTERS)

    parser = build_parser()
    check_tests_help = next(
        act.choices["check-tests"].format_help()
        for act in parser._actions
        if getattr(act, "choices", None) and "check-tests" in act.choices
    )
    assert SUPPORTED_LANGUAGE_SUMMARY in " ".join(check_tests_help.split())
    assert find_unsupported_language_test_files(repo, test_roots=["tests"]) == []

    report = check_tests_parity(repo, test_roots=["tests"])
    assert report.ok, report
    assert report.discovered_count == 6
    assert report.documented_count == 6
    assert report.missing == []
    assert report.extra == []
    assert report.wrong_section == []
    assert report.duplicates == []
    assert report.parse_errors == []
    assert report.unsupported_test_files == []

    # Invalid .tftest.json surfaces in check_tests_parity parse_errors
    (repo / "tests" / "bad.tftest.json").write_text("{not valid json", encoding="utf-8")
    bad_report = check_tests_parity(repo, test_roots=["tests"])
    assert not bad_report.ok
    assert bad_report.unsupported_test_files == []
    assert any("tests/bad.tftest.json" in err and "invalid JSON" in err for err in bad_report.parse_errors)
