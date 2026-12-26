package hooks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func flipASCIICase(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = c - ('a' - 'A')
		case c >= 'A' && c <= 'Z':
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func TestHooksGuardHardeningRegressions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	guardLinearBudget := testutil.LinearBudget(15 * time.Second)

	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := prescreens.MarshalJSONNoEscape(v)
		if err != nil {
			t.Fatalf("marshal test payload: %v", err)
		}
		return b
	}
	assertShellParseLimitLinear := func(t *testing.T, repo string, opts GuardOptions, name, cmd string) {
		t.Helper()
		payload := mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": cmd},
		})
		start := time.Now()
		dec, err := EvaluateGuard(ctx, repo, payload, opts)
		elapsed := time.Since(start)
		if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "shell_parse_limit" {
			t.Errorf("%s = (%+v, %v), want deny/shell_parse_limit", name, dec, err)
		}
		if elapsed > guardLinearBudget {
			t.Errorf("%s took %s (expected <= %v)", name, elapsed, guardLinearBudget)
		}
	}

	t.Run("ShellAndGitParserBypasses", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		// Configure explicit blocked_staged_globs including directory-scoped secrets/*.env.
		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Git.BlockedStagedGlobs = []string{".env", "secrets/*.env"}
		opts := GuardOptions{HomeDir: home, Env: env, Config: cfg}

		// Force-push bypass vectors (denied for ALL sessions including subagents).
		forcePushBypasses := []string{
			"true & git push --force origin feat",
			"(git push --force origin feat)",
			"( ( git push --force origin feat ) )",
			"{ git push --force origin feat; }",
			"echo $(git push --force origin feat)",
			`echo "$(git push --force origin feat)"`,
			`echo $(echo ")") && git push --force origin feat`,
			"echo `git push --force origin feat`",
			"! git push --force origin feat",
			">/dev/null git push --force origin feat",
			"2>&1 git push --force origin feat",
			"1>out git push --force origin feat",
			"<in git push --force origin feat",
			"&>/dev/null git push --force origin feat",
			"exec git push --force origin feat",
			`sh -c "git push --force origin feat"`,
			`bash -lc "git push --force origin feat"`,
			`zsh -c "git push --force origin feat"`,
			"git push -o -- --force origin feat",
			"git push --push-option -- -f origin feat",
			"if true; then git push --force; fi",
			"if false; then true; elif git push --force; then true; fi",
			"if false; then true; else git push --force; fi",
			"while git push --force; do true; done",
			"until git push --force; do true; done",
			"if (git push --force); then true; fi",
			`eval "git push --force"`,
			`eval -- "git push --force"`,
			"<< EOF git push --force",
			"<<- EOF git push --force",
			"git>/dev/null push --force",
			">|/dev/null git push --force",
			"(git push --force)>/dev/null",
			"(git push --force)2>/dev/null",
			"git push -uo -- --force",
			"git push -uo -- --force origin feat",
			"sudo -Eu root git push --force",
			"sudo -D /tmp -T 5 git push --force",
			"# Don't\ngit push --force",
			"# $(\ngit push --force",
			"# '\necho $(git push --force)",
			"echo $(# ' comment\ngit push --force)",
			"echo \"$(# ' comment\ngit push --force)\"",
			"echo foo#bar && git push --force",
			"echo ${#var} && git push --force",
			"echo \\# && git push --force",
			"2>&1>/dev/null git push --force",
			`sh -c -- "git push --force"`,
			`bash -co errexit "git push --force"`,
			`bash --rcfile /dev/null -c "git push --force"`,
			"case x in x) git push --force ;; esac",
			"f() { git push --force; }; f",
			"function f { git push --force; }; f",
			"function f() { git push --force; }; f",
			"function f () { git push --force; }; f",
			"coproc git push --force",
			"coproc MYPROC { git push --force; }",
			"(git push --force) 2>&1",
			"git --attr-source HEAD push --force",
			// R4-SEC-1: ANSI-C $'...' quoting bypass vectors.
			`echo $'\''; git push --force`,
			`echo $'foo\\'; git push --force`,
			`echo $'"'; git push --force`,
			`echo $(echo $'\')' && git push --force)`,
			`git $'push' $'--force'`,
			`echo "$'foo'" && git push --force`,
			`echo \$'\'; git push --force`,
			// R4-SEC-2: case-statement unbalanced ')' and nested double-quoted $() inside substitutions.
			`echo "$(case x in x) git push --force ;; esac)"`,
			`echo $(case x in a) true ;; b) git push --force ;; esac)`,
			`echo "$(case x in ('x') git push --force ;; esac)"`,
			`echo "$(case x in x) git push --force; esac)"`,
			`echo "$(case x in a) echo ok ;& b) git push --force ;;& esac)"`,
			`echo $(echo "$(echo "a)b")" && git push --force)`,
			// R4-SEC-3: quoted case patterns & spaced function declarations.
			`case x in ('x') git push --force ;; esac`,
			`case x in ("x") git push --force ;; esac`,
			`f ( ) { git push --force; }; f`,
			`function f ( ) { git push --force; }; f`,
			// R5-SEC-1: compound wrappers around case inside command substitutions.
			`echo "$({ case x in x) git push --force ;; esac; })"`,
			`echo "$(time case x in x) git push --force ;; esac)"`,
			`echo "$(coproc case x in x) git push --force ;; esac)"`,
			`echo "$(f() case x in x) git push --force ;; esac; f)"`,
			`echo "$(f() { case x in x) git push --force ;; esac; }; f)"`,
			// R5-SEC-2: backticks nested inside $() with inner quotes, comments, and case.
			"echo $(echo \"`echo '\"' \\'`)\" && git push --force)",
			"echo $(echo \"`# \"\n`)\" && git push --force)",
			"echo $(echo `case x in x) echo ok ;; esac` && echo '`' && git push --force)",
			// Locale double quotes ($"...").
			`git $"push" $"--force"`,
			`$"git" push --force`,
			// R5-SEC-4: unspaced control keywords followed directly by '('.
			`if(git push --force); then :; fi`,
			`if true; then(git push --force); fi`,
			`while(git push --force); do break; done`,
			`case x in(x) git push --force ;; esac`,
			`case x in('x') git push --force ;; esac`,
			// R5-SEC-5: non-identifier Bash function names (:, digits, slashes, subshell body).
			`:() { git push --force; }; :`,
			`1() { git push --force; }; 1`,
			`1 ( ) { git push --force; }; 1`,
			`a/b() { git push --force; }; a/b`,
			`function :()(git push --force); :`,
			// Unquoted heredoc command substitution.
			"cat <<EOF\n$(git push --force)\nEOF",
		}
		for _, cmd := range forcePushBypasses {
			payload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": cmd},
			})
			dec, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "force_push" {
				t.Errorf("force-push bypass %q = (%+v, %v), want deny/force_push", cmd, dec, err)
			}
		}

		// Unsupported/non-POSIX syntax, non-Bash inline subshells, env -S, and ANSI-C hex/octal/unicode escapes fail closed as shell_parse_limit.
		failClosedSyntaxCmds := []string{
			"((git push --force origin feat))",
			`fish -c "if true; git push --force; end"`,
			`fish -C "git push --force"`,
			`fish --init-command "git push --force"`,
			`fish --init-command="git push --force"`,
			`fish -c "true" -c "git push --force"`,
			`fish -c"git push --force"`,
			`fish -C"git push --force"`,
			`fish -lc"git push --force"`,
			`pwsh -NoProfile -Command "git push --force origin feat"`,
			`cmd.exe /c "git push --force origin feat"`,
			`env -iS "git push --force"`,
			`env --split-string "git push --force"`,
			`env --split-string=git push --force`,
			`git $'\x70ush' $'\x2d-force'`,
			`git $'\160ush' --force`,
			`git $'\u0070ush' --force`,
			`$'\x67it' push --force`,
			`git add $'\x2eenv'`,
			`git commit $'\x2d-no-verify' -m x`,
			`git push --force; )`,
			`git push --force && (`,
			`git push --force; if`,
			"git add :(literal).env",
			"git -C docs -C ../secrets add :(literal)prod.env",
			`(git add :(literal).env)`,
			"git add :(literal)safe.txt",
		}
		for _, cmd := range failClosedSyntaxCmds {
			payload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": cmd},
			})
			dec, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "shell_parse_limit" {
				t.Errorf("fail-closed syntax cmd %q = (%+v, %v), want deny/shell_parse_limit", cmd, dec, err)
			}
		}

		// Blocked staged globs bypass vectors: git -C dir resolution and shell AST forms.
		writeTestFile(t, filepath.Join(repo, "secrets", "prod.env"), "K=V\n", 0o644)
		globBypasses := []struct {
			cmd string
			cwd string
		}{
			{cmd: "git -C secrets add prod.env", cwd: repo},
			{cmd: "# `\ngit add .env", cwd: repo},
			{cmd: `zsh -c -x "git add .env"`, cwd: repo},
			{cmd: "case x in (x) git add .env ;; esac", cwd: repo},
			{cmd: "case x in\n  (x) git add .env ;;\nesac", cwd: repo},
			{cmd: `git add $'.env'`, cwd: repo},
			{cmd: `cat <(case x in x) git add .env ;; esac)`, cwd: repo},
			{cmd: `case x in ('x')git add .env ;; esac`, cwd: repo},
			{cmd: "case x in\n  ('x')git add .env ;;\nesac", cwd: repo},
			{cmd: `git add $".env"`, cwd: repo},
		}
		for _, tc := range globBypasses {
			payload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				Cwd:       tc.cwd,
				ToolInput: map[string]any{"command": tc.cmd},
			})
			dec, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_staged_globs" {
				t.Errorf("blocked_staged_globs bypass %q (cwd=%s) = (%+v, %v), want deny/blocked_staged_globs", tc.cmd, tc.cwd, dec, err)
			}
		}

		// Mutating git subcommands & flag precedence (denied for Lead under subagents).
		mutatingLeadCmds := []string{
			"git pull origin main",
			"git update-ref refs/heads/feat HEAD",
			"git update-index --add app.go",
			"git symbolic-ref HEAD refs/heads/feat",
			"git worktree add ../wt feat",
			"git submodule update --init",
			"git notes add -m note HEAD",
			"git bisect start",
			"git tag -d v1 -l",
			"git tag -l -d v1",
			"git tag -a v1 -m -v",
			"git tag v1 -m -l",
			"git branch -v -f main HEAD",
			"git branch -vf main HEAD",
			"true & git commit -m ok",
			"{ git switch -c feat/a; }",
			"exec git merge feat/a",
			`sh -c "git pull"`,
			"git config user.name Alice",
			"git config --local user.email a@example.com",
			"git config set user.name Alice",
			"git config --unset user.name",
			"git config -e",
			"git config --edit",
			"git config -ze",
		}
		for _, cmd := range mutatingLeadCmds {
			payload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			})
			dec, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "hard_ban_1_lead_git" {
				t.Errorf("mutating git cmd %q = (%+v, %v), want deny/hard_ban_1_lead_git", cmd, dec, err)
			}
		}

		// Read-only commands with redirections, single-quoted literal text, and read-only subcommands stay allowed.
		readOnlyCmds := []string{
			"git status 2>&1",
			"git status &>/dev/null",
			"git branch >/dev/null",
			"git tag -l",
			"git tag --points-at HEAD",
			"git worktree list",
			"git submodule status",
			"git submodule summary",
			"git notes list",
			"git notes show HEAD",
			"git bisect log",
			"git bisect view",
			"echo '$(git push --force origin feat)'",
			`echo "if true; then git push --force; fi"`,
			`eval "git status"`,
			"git show HEAD@{1}",
			"git config --get user.name",
			"git config --get core.hooksPath",
			"git config --get-all core.hooksPath",
			"git config --get-regexp '^core\\.'",
			"git config --list",
			"git config -l",
			"git config core.hooksPath",
			"git config --local core.hooksPath",
			"git config get core.hooksPath",
			"git config list",
			"export GIT_CONFIG_KEY_0=user.name && git status",
			`export GIT_CONFIG_PARAMETERS="'user.name=Alice'" && git status`,
			"GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=Alice git status",
			"echo foo#bar",
			"echo ${#var}",
			"echo \\# 'ok'",
			"git status # 'ok",
			`bash -c -e "git status"`,
			"bash -onoclobber script.sh",
			"git --attr-source HEAD status",
			`echo "$'literal'" && git status`,
			`echo $(echo case)`,
			`echo "$(case x in x) git status ;; esac)"`,
			`fish -fcompat script.fish`,
			// R5 benign read-only controls (AST precision, zero false positives).
			`echo "$({ case x in x) git status ;; esac; })"`,
			"echo $(echo \"`echo '\"' \\'`)\" && git status)",
			`echo $"hello"`,
			`:() { git status; }; :`,
			"cat <<'EOF'\n$(git push --force)\nEOF",
		}
		for _, cmd := range readOnlyCmds {
			payload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			})
			dec, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("read-only cmd %q = (%+v, %v), want allow", cmd, dec, err)
			}
		}

		// Non-force push, safe pathspecs, and benign config writes allowed for subagent.
		subagentAllowedCmds := []string{
			"git push -o -- origin feat",
			"git push -uofoo origin feat",
			"git add ':(literal)safe.txt'",
			"git config user.name Alice",
			"git config --remove-section user",
			"git merge -sm -- --no-verify feat",
			`git commit -m "# 'msg"`,
			`echo $(git commit -m "case x in")`,
		}
		for _, cmd := range subagentAllowedCmds {
			payload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": cmd},
			})
			if dec, err := EvaluateGuard(ctx, repo, payload, opts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("subagent allowed cmd %q = (%+v, %v), want allow", cmd, dec, err)
			}
		}
	})

	t.Run("GitHookBypassBanAllSessions", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		subagentCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		singleCfg := *subagentCfg
		singleCfg.OrchestrationMode = "single-agent"

		sessionCases := []struct {
			name      string
			agentType string
			cfg       *config.Config
		}{
			{name: "subagent", agentType: "git-workflow", cfg: subagentCfg},
			{name: "single-agent", agentType: "", cfg: &singleCfg},
		}

		bypassCmds := []string{
			"git commit --no-verify -m msg",
			"git commit -nm msg",
			"git commit -anm msg",
			"git commit -n -m msg",
			"git push --no-verify origin feat",
			"git merge --no-verify feat",
			"git cherry-pick --no-verify HEAD",
			"git am --no-verify patch.mbox",
			"git rebase --no-verify main",
			"git -c core.hooksPath=/dev/null push origin feat",
			"git -c CORE.HOOKSPATH=/tmp/empty commit -m msg",
			"git --config-env=core.hooksPath=HOOKS_ENV push origin feat",
			"git -c core.hooksPath=/dev/null checkout feat",
			"git -c core.hooksPath=/dev/null switch feat",
			"git -c core.hooksPath=/dev/null revert HEAD",
			"git -c core.hooksPath=/dev/null pull origin main",
			"git --config-env=core.hooksPath=HOOKS_ENV revert HEAD",
			"git pull --no-verify",
			"git pull --no-verify origin main",
			"git pull -vs -- --no-verify origin main",
			"git push -vo -- --no-verify origin feat",
			"git merge -vm -- --no-verify feat",
			"git merge -es -- --no-verify feat",
			"git cherry-pick -em -- --no-verify HEAD",
			"git am -qp -- --no-verify patch.mbox",
			"git rebase -qs -- --no-verify main",
			"git config core.hooksPath /dev/null",
			"git config --local --unset core.hooksPath",
			"git config --unset-all core.hooksPath",
			"git config --add core.hooksPath /dev/null",
			"git config --replace-all core.hooksPath /dev/null",
			"git config set core.hooksPath /dev/null",
			"git config unset core.hooksPath",
			"git config --file .git/config core.hooksPath /dev/null",
			`GIT_CONFIG_PARAMETERS="'core.hooksPath=/dev/null'" git commit -m msg`,
			`GIT_CONFIG_PARAMETERS="'CORE.HOOKSPATH'='/tmp/empty'" git push origin feat`,
			"GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git commit -m msg",
			"GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=CORE.HOOKSPATH GIT_CONFIG_VALUE_0=/dev/null git push origin feat",
			`env GIT_CONFIG_PARAMETERS="'core.hooksPath=/dev/null'" git commit -m msg`,
			"env -u FOO GIT_CONFIG_KEY_0=core.hooksPath git push origin feat",
			`export GIT_CONFIG_PARAMETERS="'core.hooksPath=/dev/null'" && git commit -m msg`,
			"export GIT_CONFIG_KEY_0=core.hooksPath && git commit -m msg",
			"declare -x GIT_CONFIG_KEY_0=core.hooksPath && git push origin feat",
			`typeset -x GIT_CONFIG_PARAMETERS="'core.hooksPath=/dev/null'" && git commit -m msg`,
			"for x in 1; do git commit --no-verify -m x; done",
			"<<- EOF git commit --no-verify -m x",
			`bash -c "git commit -nm bypass"`,
			"true # \"\ngit commit --no-verify -m x",
			">&1>/dev/null git commit --no-verify -m x",
			`bash -c -e "git commit --no-verify -m x"`,
			"case x in\n  a|b) git commit --no-verify -m x ;;\nesac",
			"f () { git commit --no-verify -m x; }; f",
			"sudo --command-timeout 5 git commit --no-verify -m x",
			`GIT_CONFIG_PARAMETERS+="'core.hooksPath=/dev/null'"`,
			"GIT_CONFIG_KEY_0+=core.hooksPath",
			"readonly GIT_CONFIG_KEY_0=core.hooksPath",
			`local GIT_CONFIG_PARAMETERS="'core.hooksPath=/dev/null'"`,
			"git config --remove-section core",
			"git config remove-section core",
			"git config --rename-section core other",
			"git config rename-section other core",
			`git commit -m $'\'' --no-verify`,
			`git commit -m $'' --no-verify`,
			`f ( ){ git commit --no-verify -m x; }; f`,
			// Locale double quotes ($"...") and DeclClause array/escaped assignments.
			`git commit $"--no-verify" -m x`,
			`export $'GIT_CONFIG_KEY_0=core.hooksPath'`,
			`declare -a GIT_CONFIG_PARAMETERS=("'core.hooksPath=/dev/null'")`,
		}

		allowedCmds := []string{
			"git commit -m -n",
			"git commit -am -n",
			"git commit -m --no-verify",
			"git commit -mn",
			"git commit -- -n",
			"git commit -m 'normal commit'",
			`git commit -m "if then else"`,
			`git commit -m "GIT_CONFIG_PARAMETERS='core.hooksPath=/dev/null'"`,
			`git commit -m "# 'msg"`,
			`git commit -m $'\'ok\''`,
			`echo $(git commit -m "case x in")`,
			"git config --get core.hooksPath",
			"git config --get user.name",
			"git config --list",
			"git config --remove-section user",
		}

		for _, sc := range sessionCases {
			opts := GuardOptions{HomeDir: home, Env: env, Config: sc.cfg}
			for _, cmd := range bypassCmds {
				payload := mustJSON(t, GuardInput{
					ToolName:  "Bash",
					AgentType: sc.agentType,
					ToolInput: map[string]any{"command": cmd},
				})
				dec, err := EvaluateGuard(ctx, repo, payload, opts)
				if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
					t.Errorf("[%s] hook bypass %q = (%+v, %v), want deny/git_hook_bypass", sc.name, cmd, dec, err)
				}
			}
			for _, cmd := range allowedCmds {
				payload := mustJSON(t, GuardInput{
					ToolName:  "Bash",
					AgentType: sc.agentType,
					ToolInput: map[string]any{"command": cmd},
				})
				dec, err := EvaluateGuard(ctx, repo, payload, opts)
				if err != nil || dec.Decision != GuardDecisionAllow {
					t.Errorf("[%s] allowed commit %q = (%+v, %v), want allow", sc.name, cmd, dec, err)
				}
			}
		}
	})

	t.Run("SubdirCwdGlobalFreezeCaseFoldAndFailClosedPaths", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		writeTestFile(t, filepath.Join(repo, "src", "app.go"), "package src\n", 0o644)
		opts := GuardOptions{HomeDir: home, Env: env}

		// 1. Subdirectory input.Cwd: relative "intent.md" resolves to "docs/intent.md" -> protected_files!
		docsDir := filepath.Join(repo, "docs")
		subProtected := mustJSON(t, GuardInput{
			ToolName:  "Edit",
			AgentType: "technical-writer",
			Cwd:       docsDir,
			ToolInput: map[string]any{"file_path": "intent.md"},
		})
		decProt, err := EvaluateGuard(ctx, repo, subProtected, opts)
		if err != nil || decProt.Decision != GuardDecisionDeny || decProt.Rule != "protected_files" {
			t.Fatalf("subdir relative intent.md = (%+v, %v), want deny/protected_files", decProt, err)
		}

		// 2. Subdirectory input.Cwd: relative "../src/app.go" resolves inside repo -> Lead denied!
		leadRel := mustJSON(t, GuardInput{
			ToolName:  "Edit",
			Cwd:       docsDir,
			ToolInput: map[string]any{"file_path": "../src/app.go"},
		})
		decLeadRel, err := EvaluateGuard(ctx, repo, leadRel, opts)
		if err != nil || decLeadRel.Decision != GuardDecisionDeny || decLeadRel.Rule != "hard_ban_1_lead_edit" {
			t.Fatalf("subdir relative ../src/app.go = (%+v, %v), want deny/hard_ban_1_lead_edit", decLeadRel, err)
		}

		// 2b. Direct Go API calls with empty repoRoot + project subdir input.Cwd MUST resolve
		// root .stewardkit.toml (ModeProject) rather than silently downgrading to ModeGlobal.
		decEmptyRootProt, err := EvaluateGuard(ctx, "", subProtected, opts)
		if err != nil || decEmptyRootProt.Mode != config.ModeProject || decEmptyRootProt.Decision != GuardDecisionDeny || decEmptyRootProt.Rule != "protected_files" {
			t.Fatalf("direct EvaluateGuard('', subdirCwd intent.md) = (%+v, %v), want project/deny/protected_files", decEmptyRootProt, err)
		}
		decEmptyRootLead, err := EvaluateGuard(ctx, "", leadRel, opts)
		if err != nil || decEmptyRootLead.Mode != config.ModeProject || decEmptyRootLead.Decision != GuardDecisionDeny || decEmptyRootLead.Rule != "hard_ban_1_lead_edit" {
			t.Fatalf("direct EvaluateGuard('', subdirCwd ../src/app.go) = (%+v, %v), want project/deny/hard_ban_1_lead_edit", decEmptyRootLead, err)
		}

		// 2c. Direct Go API calls passing project subdir as repoRoot with empty input.Cwd MUST
		// resolve ModeProject AND preserve the caller's subdir as effectiveCwd for relative paths.
		emptyCwdProtected := mustJSON(t, GuardInput{
			ToolName:  "Edit",
			AgentType: "technical-writer",
			ToolInput: map[string]any{"file_path": "intent.md"},
		})
		decSubdirRootProt, err := EvaluateGuard(ctx, docsDir, emptyCwdProtected, opts)
		if err != nil || decSubdirRootProt.Mode != config.ModeProject || decSubdirRootProt.Decision != GuardDecisionDeny || decSubdirRootProt.Rule != "protected_files" {
			t.Fatalf("direct EvaluateGuard(docsDir, emptyCwd intent.md) = (%+v, %v), want project/deny/protected_files", decSubdirRootProt, err)
		}
		emptyCwdLead := mustJSON(t, GuardInput{
			ToolName:  "Edit",
			ToolInput: map[string]any{"file_path": "../src/app.go"},
		})
		decSubdirRootLead, err := EvaluateGuard(ctx, docsDir, emptyCwdLead, opts)
		if err != nil || decSubdirRootLead.Mode != config.ModeProject || decSubdirRootLead.Decision != GuardDecisionDeny || decSubdirRootLead.Rule != "hard_ban_1_lead_edit" {
			t.Fatalf("direct EvaluateGuard(docsDir, emptyCwd ../src/app.go) = (%+v, %v), want project/deny/hard_ban_1_lead_edit", decSubdirRootLead, err)
		}

		// 3. Global Mode subdirectory resolves to .git root via pure-FS walk and honors freeze acquired at repo root!
		globalRepo, globalHome, globalEnv := initTestGitRepo(t, "")
		globalSubdir := filepath.Join(globalRepo, "pkg", "sub")
		writeTestFile(t, filepath.Join(globalSubdir, "work.go"), "package sub\n", 0o644)
		if _, err := sweepreceipt.AcquireFreeze(ctx, globalRepo, sweepreceipt.FreezeOptions{
			BaseRef: "main", Reason: "global sweep", HomeDir: globalHome, Env: globalEnv,
		}); err != nil {
			t.Fatalf("AcquireFreeze global: %v", err)
		}
		globalEdit := mustJSON(t, GuardInput{
			ToolName:  "Edit",
			AgentType: "backend",
			Cwd:       globalSubdir,
			ToolInput: map[string]any{"file_path": "work.go"},
		})
		decGlobalFreeze, err := EvaluateGuard(ctx, globalSubdir, globalEdit, GuardOptions{HomeDir: globalHome, Env: globalEnv})
		if err != nil || decGlobalFreeze.Decision != GuardDecisionDeny || decGlobalFreeze.Rule != "active_freeze" {
			t.Fatalf("Global Mode subdir edit during freeze = (%+v, %v), want deny/active_freeze", decGlobalFreeze, err)
		}

		// 4. Case-folded prefix bypass under Platform="darwin" (closes macOS APFS prefix bypass).
		resolvedRepo, rerr := fsutil.ResolveDirStrictCycles(repo)
		if rerr != nil {
			t.Fatalf("ResolveDirStrictCycles: %v", rerr)
		}
		flippedPrefix := flipASCIICase(resolvedRepo)
		if flippedPrefix == resolvedRepo {
			t.Fatalf("expected flipASCIICase(%q) to alter casing", resolvedRepo)
		}
		darwinTarget := flippedPrefix + "/docs/intent.md"
		darwinOpts := GuardOptions{HomeDir: home, Env: env, Platform: "darwin"}
		darwinPayload := mustJSON(t, GuardInput{
			ToolName:  "Edit",
			AgentType: "technical-writer",
			ToolInput: map[string]any{"file_path": darwinTarget},
		})
		decDarwin, err := EvaluateGuard(ctx, repo, darwinPayload, darwinOpts)
		if err != nil || decDarwin.Decision != GuardDecisionDeny || decDarwin.Rule != "protected_files" {
			t.Fatalf("darwin case-folded target %q = (%+v, %v), want deny/protected_files", darwinTarget, decDarwin, err)
		}
		if rel, in := containmentRelativePath("/Users/Dev/Repo", "/uSERS/dEV/rEPO/docs/intent.md", "darwin"); !in || rel != "docs/intent.md" {
			t.Errorf("darwin containmentRelativePath case-folded POSIX = (%q, %v), want (docs/intent.md, true)", rel, in)
		}

		// 5. Windows drive-relative and root-relative paths under Platform="windows".
		if rel, in, unres := resolveTargetRelativeToRepo(`C:\work\repo`, `C:\work\repo\docs`, `C:intent.md`, "windows"); !in || unres || rel != "docs/intent.md" {
			t.Errorf("windows drive-relative C:intent.md = (%q, %v, %v), want (docs/intent.md, true, false)", rel, in, unres)
		}
		if rel, in, unres := resolveTargetRelativeToRepo(`C:\work\repo`, `C:\work\repo`, `\work\repo\docs\intent.md`, "windows"); !in || unres || rel != "docs/intent.md" {
			t.Errorf("windows root-relative \\work\\repo\\docs\\intent.md = (%q, %v, %v), want (docs/intent.md, true, false)", rel, in, unres)
		}

		// 6. Fail-closed on NUL byte and symlink cycle targets (never silently treated as outside repo).
		nulPayload := mustJSON(t, GuardInput{
			ToolName:  "Edit",
			AgentType: "backend",
			ToolInput: map[string]any{"file_path": "bad\x00path.go"},
		})
		decNul, err := EvaluateGuard(ctx, repo, nulPayload, opts)
		if err != nil || decNul.Decision != GuardDecisionDeny {
			t.Fatalf("NUL byte path = (%+v, %v), want deny", decNul, err)
		}
		if runtime.GOOS != "windows" {
			loopA := filepath.Join(repo, "loopA")
			loopB := filepath.Join(repo, "loopB")
			if err := os.Symlink(loopB, loopA); err != nil {
				t.Fatalf("symlink loopA: %v", err)
			}
			if err := os.Symlink(loopA, loopB); err != nil {
				t.Fatalf("symlink loopB: %v", err)
			}
			loopPayload := mustJSON(t, GuardInput{
				ToolName:  "Edit",
				AgentType: "backend",
				ToolInput: map[string]any{"file_path": filepath.Join(loopA, "file.go")},
			})
			decLoop, err := EvaluateGuard(ctx, repo, loopPayload, opts)
			if err != nil || decLoop.Decision != GuardDecisionDeny {
				t.Fatalf("symlink loop path = (%+v, %v), want fail-closed deny", decLoop, err)
			}
		}
	})

	t.Run("NonDestructiveAllowOnceMultiRule", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
		opts := GuardOptions{HomeDir: home, Env: env, Now: func() time.Time { return now }}

		// Grant a specialist-scoped protected-file allow-once token.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionProtectedFile,
			Reason:  "owner approved docs/intent.md update by technical-writer",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Env:     env,
			Now:     opts.Now,
		}); err != nil {
			t.Fatalf("GrantAllowOnce protected-file: %v", err)
		}

		// Lead session attempting to edit docs/intent.md triggers BOTH protected_files
		// AND hard_ban_1_lead_edit -> MUST be DENIED without burning the protected-file token!
		leadProtPayload := mustJSON(t, GuardInput{
			ToolName:  "Edit",
			ToolInput: map[string]any{"file_path": filepath.Join(repo, "docs", "intent.md")},
		})
		decLead, err := EvaluateGuard(ctx, repo, leadProtPayload, opts)
		if err != nil || decLead.Decision != GuardDecisionDeny {
			t.Fatalf("Lead edit docs/intent.md with protected-file token = (%+v, %v), want deny", decLead, err)
		}

		// Subsequent subagent Edit of docs/intent.md MUST STILL SUCCEED by consuming
		// the intact protected-file token!
		subProtPayload := mustJSON(t, GuardInput{
			ToolName:  "Edit",
			AgentType: "technical-writer",
			ToolInput: map[string]any{"file_path": filepath.Join(repo, "docs", "intent.md")},
		})
		decSub, err := EvaluateGuard(ctx, repo, subProtPayload, opts)
		if err != nil || decSub.Decision != GuardDecisionAllow || !decSub.AllowOnceConsumed {
			t.Fatalf("subagent edit after denied Lead attempt = (%+v, %v), want allow+consumed (token must not be burned)", decSub, err)
		}

		// Granting --action all satisfies both protected_files and hard_ban_1_lead_edit at once.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "owner approved direct lead protected edit",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Env:     env,
			Now:     opts.Now,
		}); err != nil {
			t.Fatalf("GrantAllowOnce all: %v", err)
		}
		decLeadAll, err := EvaluateGuard(ctx, repo, leadProtPayload, opts)
		if err != nil || decLeadAll.Decision != GuardDecisionAllow || !decLeadAll.AllowOnceConsumed {
			t.Fatalf("Lead edit docs/intent.md with --action all token = (%+v, %v), want allow+consumed", decLeadAll, err)
		}
	})

	t.Run("ZeroGitSpawnsInGlobalAndExcludedModesWithEmptyPATH", func(t *testing.T) {
		t.Parallel()
		// Global Mode (git repo without .stewardkit.toml) with PATH="" -> 0 git spawns!
		globalRepo, globalHome, _ := initTestGitRepo(t, "")
		noPathEnv := map[string]string{"PATH": ""}
		optsNoPath := GuardOptions{HomeDir: globalHome, Env: noPathEnv}

		readPayload := mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": "go test ./..."},
		})
		decGlobal, err := EvaluateGuard(ctx, globalRepo, readPayload, optsNoPath)
		if err != nil || !decGlobal.OK || decGlobal.Mode != config.ModeGlobal || decGlobal.Decision != GuardDecisionAllow {
			t.Fatalf("Global Mode PreToolUse with PATH='' = (%+v, %v), want OK/global/allow", decGlobal, err)
		}

		// Excluded Mode (via user config projectless.exclude_paths) with PATH="" -> 0 git spawns!
		userCfgPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: globalHome, Env: noPathEnv})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		resolvedGlobalRepo, err := fsutil.ResolveDirStrictCycles(globalRepo)
		if err != nil {
			t.Fatalf("ResolveDirStrictCycles: %v", err)
		}
		quotedExclude := strings.ReplaceAll(resolvedGlobalRepo, `\`, `\\`)
		writeTestFile(t, userCfgPath, "[stewardkit]\nschema_version = 1\n\n[stewardkit.projectless]\nexclude_paths = [\""+quotedExclude+"\"]\n", 0o600)

		forcePushPayload := mustJSON(t, GuardInput{
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "git push --force origin feat"},
		})
		decExcl, err := EvaluateGuard(ctx, globalRepo, forcePushPayload, optsNoPath)
		if err != nil || !decExcl.OK || decExcl.Mode != config.ModeExcluded || decExcl.Decision != GuardDecisionAllow {
			t.Fatalf("Excluded Mode PreToolUse with PATH='' = (%+v, %v), want OK/excluded/allow", decExcl, err)
		}
	})

	t.Run("LinearTimeTrailingCloserStrippingNoQuadraticDoS", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		opts := GuardOptions{HomeDir: home, Env: env}

		manyParens := strings.Repeat(")", 65536)

		// Large malformed payloads must fail closed linearly as shell_parse_limit (not O(N^2) or stack overflow).
		start := time.Now()
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{"large_closers", "a" + manyParens},
			{"large_closers_redir", "a" + manyParens + " >/dev/null"},
			{"fp_with_65536_closers", "git push --force " + manyParens},
			{"50000_repeated_a_groups", "if " + strings.Repeat("(a)", 50000) + " git push --force"},
			{"20000_case_in_subshell", "echo $(" + strings.Repeat("case x in ", 20000) + "git push --force)"},
			{"50000_nested_open_parens", strings.Repeat("(", 50000) + " git push --force"},
			{"benign_mid_token_65536_open", "a" + strings.Repeat("(", 65536)},
			{"fp_after_mid_token_65536_open", "a" + strings.Repeat("(", 65536) + "; git push --force"},
		} {
			payload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": tc.cmd},
			})
			dec, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "shell_parse_limit" {
				t.Fatalf("%s = (%+v, %v), want deny/shell_parse_limit", tc.name, dec, err)
			}
		}

		// Buffered static brace suffix concatenation must stay O(N) across thousands of parts.
		braceParts15kPayload := mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": "echo {a,b}" + strings.Repeat("'a'", 15000)},
		})
		decBrace15k, err := EvaluateGuard(ctx, repo, braceParts15kPayload, opts)
		if err != nil || decBrace15k.Decision != GuardDecisionAllow {
			t.Fatalf("echo {a,b} + 15000 parts = (%+v, %v), want allow", decBrace15k, err)
		}
		braceParts40kPayload := mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": "echo {a,b}" + strings.Repeat("'a'", 40000)},
		})
		decBrace40k, err := EvaluateGuard(ctx, repo, braceParts40kPayload, opts)
		if err != nil || decBrace40k.Decision != GuardDecisionDeny || decBrace40k.Rule != "shell_parse_limit" {
			t.Fatalf("echo {a,b} + 40000 parts = (%+v, %v), want deny/shell_parse_limit", decBrace40k, err)
		}
		if elapsed := time.Since(start); elapsed > guardLinearBudget {
			t.Errorf("linear-time closer/control-keyword parsing took %s (expected <= %v)", elapsed, guardLinearBudget)
		}
	})

	t.Run("FallbackQuoteStateAndPreParseDepthHardening", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		opts := GuardOptions{HomeDir: home, Env: env}

		// Malformed syntax / non-Bash dialects fail closed as shell_parse_limit; valid Bash keyword-flooding & case still match force_push.
		denyCases := []struct {
			cmd      string
			wantRule string
		}{
			{`echo "$(echo ok)" && git push --force; )`, "shell_parse_limit"},
			{`echo "$(case x in x) git push --force ;; esac)" && git status; )`, "shell_parse_limit"},
			{`echo "$(case x in a) echo ok ;; esac)" && git push --force; )`, "shell_parse_limit"},
			{"echo \"`git push --force`\" ; )", "shell_parse_limit"},
			{"echo \"`echo ok`\" && git push --force; )", "shell_parse_limit"},
			{`f(){ git push --force; }; f; )`, "shell_parse_limit"},
			{`f()(git push --force); f; )`, "shell_parse_limit"},
			{`if true; then{ git push --force; }; fi; )`, "shell_parse_limit"},
			{"echo " + strings.Repeat("if ", 200) + "; git push --force", "force_push"},
			{"case x in " + strings.Repeat("(a) : ;; ", 130) + "esac; git push --force", "force_push"},
			{`git add :(literal)ok.txt && echo "$(case x in esac)" && git push --force`, "shell_parse_limit"},
			{`fish -c 'if true; echo "$(echo ok)" && git push --force; end'`, "shell_parse_limit"},
		}
		for _, tc := range denyCases {
			payload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": tc.cmd},
			})
			dec, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("cmd %q = (%+v, %v), want deny/%s", tc.cmd, dec, err, tc.wantRule)
			}
		}

		// Deep nested "$(" / "`" / "${a:-" must remain bounded under mvdan.cc/sh/v3/syntax nesting protection without stack overflow.
		start := time.Now()
		deepLinearCases := []struct {
			name     string
			cmd      string
			wantDec  string
			wantRule string
		}{
			{
				name:     "deep_dbl_cmdsubst_force_push",
				cmd:      `echo "$(` + strings.Repeat("(", 5000) + ` git push --force`,
				wantDec:  GuardDecisionDeny,
				wantRule: "shell_parse_limit",
			},
			{
				name:     "deep_dbl_backtick_force_push",
				cmd:      "echo \"`" + strings.Repeat("(", 5000) + " git push --force",
				wantDec:  GuardDecisionDeny,
				wantRule: "shell_parse_limit",
			},
			{
				name:     "deep_param_brace_force_push",
				cmd:      "echo " + strings.Repeat("${a:-", 5000) + "x" + strings.Repeat("}", 5000) + "; git push --force",
				wantDec:  GuardDecisionDeny,
				wantRule: "force_push",
			},
			{
				name:    "deep_param_brace_benign",
				cmd:     "echo " + strings.Repeat("${a:-", 5000) + "x" + strings.Repeat("}", 5000),
				wantDec: GuardDecisionAllow,
			},
		}
		for _, tc := range deepLinearCases {
			payload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": tc.cmd},
			})
			dec, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || dec.Decision != tc.wantDec || (tc.wantRule != "" && dec.Rule != tc.wantRule) {
				t.Errorf("%s = (%+v, %v), want (%s, %s)", tc.name, dec, err, tc.wantDec, tc.wantRule)
			}
		}
		if elapsed := time.Since(start); elapsed > guardLinearBudget {
			t.Errorf("deep double-quoted/param-brace linear scans took %s (expected <= %v)", elapsed, guardLinearBudget)
		}

		// Valid Bash quoted-pathspec control stays allowed; malformed syntax fails closed as shell_parse_limit.
		for _, cmd := range []string{
			"echo \"$(true)\" && git status\n)",
			`git add :(literal)ok.txt && echo "$(true)" && git status`,
		} {
			payload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": cmd},
			})
			dec, err := EvaluateGuard(ctx, repo, payload, opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "shell_parse_limit" {
				t.Errorf("malformed cmd %q = (%+v, %v), want deny/shell_parse_limit", cmd, dec, err)
			}
		}
		decValidQuoted, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": `git add ':(literal)ok.txt' && echo "$(true)" && git status`},
		}), opts)
		if err != nil || decValidQuoted.Decision != GuardDecisionAllow {
			t.Errorf("valid quoted pathspec control = (%+v, %v), want allow", decValidQuoted, err)
		}
	})

	t.Run("AnsiCNulTruncationAndUnresolvableGitAdd", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		opts := GuardOptions{HomeDir: home, Env: env}

		// ANSI-C $'...' hex/octal/unicode/control NUL escapes fail closed as shell_parse_limit.
		nulEscapes := []string{`\0`, `\x00`, `\u0000`, `\U00000000`, `\400`, `\c@`}
		for _, esc := range nulEscapes {
			cases := []string{
				fmt.Sprintf("git push $'--force%signored' origin feat", esc),
				fmt.Sprintf("git commit $'--no-verify%signored' -m msg", esc),
				fmt.Sprintf("git add $'.env%ssafe'", esc),
			}
			for _, cmd := range cases {
				payload := mustJSON(t, GuardInput{
					ToolName:  "Bash",
					AgentType: "git-workflow",
					ToolInput: map[string]any{"command": cmd},
				})
				dec, err := EvaluateGuard(ctx, repo, payload, opts)
				if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "shell_parse_limit" {
					t.Errorf("ANSI-C NUL cmd %q = (%+v, %v), want deny/shell_parse_limit", cmd, dec, err)
				}
			}
		}

		// Raw NUL byte in shell commands must surface explicit hard bans before the NUL
		// and fail closed as shell_parse_limit on any command containing a raw NUL.
		for _, tc := range []struct {
			cmd      string
			wantRule string
		}{
			{"git add .env\x00safe", "blocked_staged_globs"},
			{"git add safe\x00.env", "shell_parse_limit"},
			{"git push --force\x00ignored", "force_push"},
		} {
			rawNulPayload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": tc.cmd},
			})
			decRawNul, err := EvaluateGuard(ctx, repo, rawNulPayload, opts)
			if err != nil || decRawNul.Decision != GuardDecisionDeny || decRawNul.Rule != tc.wantRule {
				t.Fatalf("raw NUL cmd %q = (%+v, %v), want deny/%s", tc.cmd, decRawNul, err, tc.wantRule)
			}
		}

		// Symlink-cycle target in `git add` must fail closed as blocked_staged_globs (non-Windows).
		if runtime.GOOS != "windows" {
			loopA := filepath.Join(repo, "loopA")
			loopB := filepath.Join(repo, "loopB")
			if err := os.Symlink(loopB, loopA); err != nil {
				t.Fatalf("symlink loopA: %v", err)
			}
			if err := os.Symlink(loopA, loopB); err != nil {
				t.Fatalf("symlink loopB: %v", err)
			}
			loopPayload := mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": "git add loopA/.env"},
			})
			decLoop, err := EvaluateGuard(ctx, repo, loopPayload, opts)
			if err != nil || decLoop.Decision != GuardDecisionDeny || decLoop.Rule != "blocked_staged_globs" {
				t.Fatalf("symlink-cycle git add = (%+v, %v), want deny/blocked_staged_globs", decLoop, err)
			}
		}
	})

	t.Run("ParserResourceCapsFailClosedAndAllowOnceIsolation", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		now := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
		opts := GuardOptions{HomeDir: home, Env: env, Now: func() time.Time { return now }}

		// R6-SEC-3: benign non-git assignments must not consume the parsed command cap.
		decEnvFP, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": strings.Repeat("A=1; ", 300) + "git push --force"},
		}), opts)
		if err != nil || decEnvFP.Decision != GuardDecisionDeny || decEnvFP.Rule != "force_push" {
			t.Fatalf("300x A=1; git push --force = (%+v, %v), want deny/force_push", decEnvFP, err)
		}
		decEnvAllow, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": strings.Repeat("A=1; ", 300) + "git status"},
		}), opts)
		if err != nil || decEnvAllow.Decision != GuardDecisionAllow {
			t.Fatalf("300x A=1; git status = (%+v, %v), want allow", decEnvAllow, err)
		}

		// Build 5-deep nested `sh -c` payload exceeding maxShellRecursionDepth (4).
		deepSh := "git push --force"
		for range 5 {
			deepSh = "sh -c " + strconv.Quote(deepSh)
		}

		limitCases := []struct {
			name string
			cmd  string
		}{
			{
				name: "256_git_status_plus_force_push",
				cmd:  strings.Repeat("git status; ", 256) + "git push --force",
			},
			{
				name: "5_deep_sh_c",
				cmd:  deepSh,
			},
			{
				name: "64_eval_plus_force_push",
				cmd:  strings.Repeat("eval :; ", 64) + `eval "git push --force"`,
			},
			{
				name: "17000_arg_echo_plus_force_push",
				cmd:  "echo" + strings.Repeat(" a", 17000) + "; git push --force",
			},
		}
		for _, tc := range limitCases {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "shell_parse_limit" {
				t.Errorf("%s = (%+v, %v), want deny/shell_parse_limit", tc.name, dec, err)
			}
		}

		// Confirm `shell_parse_limit` neither burns nor is bypassed by `allow-once --action all`.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "owner approved single lead git command",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Env:     env,
			Now:     opts.Now,
		}); err != nil {
			t.Fatalf("GrantAllowOnce all: %v", err)
		}
		decLimitWithToken, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": strings.Repeat("git status; ", 256) + "git push --force"},
		}), opts)
		if err != nil || decLimitWithToken.Decision != GuardDecisionDeny || decLimitWithToken.Rule != "shell_parse_limit" {
			t.Fatalf("shell_parse_limit with --action all token = (%+v, %v), want deny/shell_parse_limit", decLimitWithToken, err)
		}
		decSubsequentLead, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "git commit -m ok"},
		}), opts)
		if err != nil || decSubsequentLead.Decision != GuardDecisionAllow || !decSubsequentLead.AllowOnceConsumed {
			t.Fatalf("lead commit after shell_parse_limit denial = (%+v, %v), want allow+consumed (token must not be burned)", decSubsequentLead, err)
		}
	})

	t.Run("R7CumulativeCapsAndPreOrderAccounting", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		opts := GuardOptions{HomeDir: home, Env: env}

		// Huge CallExpr arg fan-out and deep unclosed grouping must fail closed linearly.
		perfCases := []struct {
			name string
			cmd  string
		}{
			{name: "huge_callexpr_arg_fanout", cmd: "echo" + strings.Repeat(" a", 40000)},
			{name: "cr7_3_50k_quoted_brace_subshells", cmd: strings.Repeat("(\"}\";", 50000)},
			{name: "cr7_3_50k_open_parens_no_git", cmd: strings.Repeat("(", 50000)},
		}
		for _, tc := range perfCases {
			assertShellParseLimitLinear(t, repo, opts, tc.name, tc.cmd)
		}

		// Benign control: unclosed `{` with 70 commas must remain allowed.
		decUnclosed, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": "echo {a," + strings.Repeat(",", 70)},
		}), opts)
		if err != nil || decUnclosed.Decision != GuardDecisionAllow {
			t.Errorf("unclosed 70-comma echo = (%+v, %v), want allow", decUnclosed, err)
		}
	})

	t.Run("R7DeclScalarFallbackSequenceEmptyElisionAndEnvFlags", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		subagentCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		singleCfg := *subagentCfg
		singleCfg.OrchestrationMode = "single-agent"
		opts := GuardOptions{HomeDir: home, Env: env, Config: subagentCfg}

		denyCases := []struct {
			cmd      string
			wantRule string
		}{
			// Non-POSIX fish, unquoted pathspec magic, >128-deep parens, and unclosed quotes fail closed as shell_parse_limit.
			{`fish -c 'if true; git push --force; end'`, "shell_parse_limit"},
			{`git add :(literal)safe.txt && git push --force`, "shell_parse_limit"},
			{"cat <<'EOF'\n" + strings.Repeat("(", 150) + "'\nEOF\ngit push --force", "force_push"},
			{"echo " + strings.Repeat(`"${a:-"x"}"`, 150) + "; git push --force", "force_push"},
			{`case "a""b" in ` + strings.Repeat("(x) : ;; ", 150) + `esac; git push --force`, "force_push"},
			{strings.Repeat("(", 130) + "git push --force" + strings.Repeat(")", 130), "shell_parse_limit"},
			{"git add :(literal)safe.txt && cat <<'EOF'\n'\nEOF\ngit push --force", "shell_parse_limit"},
			{`echo "unclosed; git push --force`, "shell_parse_limit"},
			{`echo "$(echo ok`, "shell_parse_limit"},
			// R7-SEC-5: env -P / -a / --argv0 wrapper flags.
			{`env -P /usr/bin git push --force`, "force_push"},
			{`env -iP /usr/bin git push --force`, "force_push"},
			{`env -P/usr/bin git push --force`, "force_push"},
			{`env -a fake git push --force`, "force_push"},
			{`env --argv0 fake git push --force`, "force_push"},
			{`env --argv0=fake git push --force`, "force_push"},
		}
		for _, tc := range denyCases {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("R7 cmd %q = (%+v, %v), want deny/%s", tc.cmd, dec, err, tc.wantRule)
			}
		}

		// Benign controls across subagent and single-agent sessions.
		allowCases := []string{
			`export GIT_CONFIG_KEY_0=user.name`,
			`git add ':(literal)safe.txt' && git commit -m "hello {a,b}"`,
			`git show HEAD@{1}`,
			`git diff main..HEAD`,
		}
		for _, session := range []struct {
			name      string
			agentType string
			cfg       *config.Config
		}{
			{name: "subagent", agentType: "git-workflow", cfg: subagentCfg},
			{name: "single-agent", agentType: "", cfg: &singleCfg},
		} {
			sOpts := GuardOptions{HomeDir: home, Env: env, Config: session.cfg}
			for _, cmd := range allowCases {
				dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					ToolName:  "Bash",
					AgentType: session.agentType,
					ToolInput: map[string]any{"command": cmd},
				}), sOpts)
				if err != nil || dec.Decision != GuardDecisionAllow {
					t.Errorf("[%s] benign R7 cmd %q = (%+v, %v), want allow", session.name, cmd, dec, err)
				}
			}
		}
	})

	t.Run("R8PerfAndFallbackEnvHardening", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		subagentCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		opts := GuardOptions{HomeDir: home, Env: env, Config: subagentCfg}

		// PERF-R8-1: assignment prefix amplification must fail closed with shell_parse_limit well under budget.
		perfCases := []struct {
			name string
			cmd  string
		}{
			{
				name: "perf_r8_1_huge_array_assign_prefix",
				cmd:  strings.Repeat("A", 950000) + "=(" + strings.Repeat("a ", 10900) + ")",
			},
			{
				name: "perf_r8_1_git_config_key_array_prefix",
				cmd:  "GIT_CONFIG_KEY_" + strings.Repeat("0", 64000) + "=(" + strings.Repeat("a ", 512) + ")",
			},
		}
		for _, tc := range perfCases {
			assertShellParseLimitLinear(t, repo, opts, tc.name, tc.cmd)
		}

		// env -S / --split-string fails closed as shell_parse_limit (docs/intent.md 1.28 Non-Goal #2),
		// while valid Bash heredoc & line continuations still catch exact rules via mvdan.cc/sh/v3/syntax.
		denyCases := []struct {
			cmd      string
			wantRule string
		}{
			{`env -S "git" push --force`, "shell_parse_limit"},
			{`env -S "git push" --force`, "shell_parse_limit"},
			{`env --split-string=git push --force`, "shell_parse_limit"},
			{`env --split-string "git status"`, "shell_parse_limit"},
			{`env -Sgit commit --no-verify -m msg`, "shell_parse_limit"},
			{`env -S "git" status`, "shell_parse_limit"},
			{`env -S "git 'unclosed" push --force`, "shell_parse_limit"},
			{"zsh -c \"() { :; }\ncat <<'EOF'\n'\nEOF\ngit push --force\n# '\"", "shell_parse_limit"},
			{`zsh -c '() { :; }; echo "${a:-"'\''"}"; git push --force; # '\'''`, "shell_parse_limit"},
			{`<< EOF git push --force`, "force_push"},
			{`<<- EOF git push --force`, "force_push"},
			{`<<- EOF git commit --no-verify -m x`, "git_hook_bypass"},
			{`zsh -c $'() { :; }\ngit push --\\\nforce'`, "shell_parse_limit"},
			{`zsh -c $'() { :; }\ngit push --\\\r\nforce'`, "shell_parse_limit"},
			{`git add :(literal)safe.txt && git push --force`, "shell_parse_limit"},
			{`zsh -c $'git push --\\\nforce'`, "force_push"},
			{`zsh -c $'gi\\\nt commit --no-\\\nverify -m x'`, "git_hook_bypass"},
			{`zsh -c $'git add .e\\\nnv'`, "blocked_staged_globs"},
		}
		for _, tc := range denyCases {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("R8 cmd %q = (%+v, %v), want deny/%s", tc.cmd, dec, err, tc.wantRule)
			}
		}

		// Linear-time fail-closed stress tests for long `\<LF>` runs in unsupported syntax.
		longCont := strings.Repeat("\\\n", 100000)
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{
				name: "linear_dollar_100k_continuations",
				cmd:  "zsh -c '() { :; }\necho $" + longCont + "x; git push --force'",
			},
			{
				name: "linear_redir_100k_continuations",
				cmd:  "zsh -c '() { :; }\ncat <" + longCont + "/dev/null; git push --force'",
			},
		} {
			assertShellParseLimitLinear(t, repo, opts, tc.name, tc.cmd)
		}

		// Benign controls (valid Bash heredoc & "${a:-"x"}", here-string, single-quoted \<LF>).
		allowCases := []string{
			"cat <<'EOF'\n'\nEOF\ngit status",
			`echo "${a:-"x"}"; git status`,
			`zsh -c 'cat <<< "hello"; git status'`,
			`zsh -c $'git commit -m \'hello\\\nworld\''`,
		}
		for _, cmd := range allowCases {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("benign R8 cmd %q = (%+v, %v), want allow", cmd, dec, err)
			}
		}
	})

	t.Run("R9PerfDialectAndWrapperHardening", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		subagentCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		opts := GuardOptions{HomeDir: home, Env: env, Config: subagentCfg}

		// PERF-R9-1 caller test: deep 64 KiB relative path in `git add` and `Write` completes linearly.
		deepPath := strings.Repeat("a/", 32768) + "file.txt"
		startDeep := time.Now()
		if _, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": "git add " + deepPath},
		}), opts); err != nil {
			t.Errorf("PERF-R9-1 git add 64KiB path err: %v", err)
		}
		if _, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Write",
			AgentType: "backend",
			ToolInput: map[string]any{"file_path": deepPath},
		}), opts); err != nil {
			t.Errorf("PERF-R9-1 Write 64KiB path err: %v", err)
		}
		if elapsed := time.Since(startDeep); elapsed > guardLinearBudget {
			t.Errorf("PERF-R9-1 64KiB deep paths took %s (expected <= %v)", elapsed, guardLinearBudget)
		}

		// PERF-R9-2: 8,000 sequential `-C<dir>` flags must resolve linearly (< 15s).
		manyWorkDirsCmd := "git " + strings.Repeat("-C. ", 8000) + "add safe.txt"
		startC := time.Now()
		decC, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": manyWorkDirsCmd},
		}), opts)
		if err != nil || decC.Decision != GuardDecisionAllow {
			t.Errorf("PERF-R9-2 8000 -C flags = (%+v, %v), want allow", decC, err)
		}
		if elapsed := time.Since(startC); elapsed > guardLinearBudget {
			t.Errorf("PERF-R9-2 8000 -C flags took %s (expected <= %v)", elapsed, guardLinearBudget)
		}

		// PERF-R9-3: deduplicate repeated `git add` paths (fast allow), cap >512 distinct
		// `git add` paths (deny/shell_parse_limit), cap >512 distinct MultiEdit targets
		// (PreToolUse deny/invalid_target_path; PostToolUse bounded with truncation note).
		repeatedAddCmd := "git add" + strings.Repeat(" safe.txt", 1000)
		startDup := time.Now()
		decDup, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": repeatedAddCmd},
		}), opts)
		if err != nil || decDup.Decision != GuardDecisionAllow {
			t.Errorf("PERF-R9-3 repeated git add = (%+v, %v), want allow", decDup, err)
		}
		if elapsed := time.Since(startDup); elapsed > guardLinearBudget {
			t.Errorf("PERF-R9-3 repeated git add took %s (expected <= %v)", elapsed, guardLinearBudget)
		}

		var distinctAdd strings.Builder
		distinctAdd.WriteString("git add")
		for i := range 520 {
			fmt.Fprintf(&distinctAdd, " f%d.txt", i)
		}
		decAddCap, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": distinctAdd.String()},
		}), opts)
		if err != nil || decAddCap.Decision != GuardDecisionDeny || decAddCap.Rule != "shell_parse_limit" {
			t.Errorf("PERF-R9-3 520 distinct git add = (%+v, %v), want deny/shell_parse_limit", decAddCap, err)
		}

		edits := make([]any, 0, 520)
		for i := range 520 {
			edits = append(edits, map[string]any{"file_path": fmt.Sprintf("f%d.txt", i)})
		}
		decPreCap, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "MultiEdit",
			AgentType: "backend",
			ToolInput: map[string]any{"edits": edits},
		}), opts)
		if err != nil || decPreCap.Decision != GuardDecisionDeny || decPreCap.Rule != "invalid_target_path" {
			t.Errorf("PERF-R9-3 PreToolUse 520 distinct MultiEdit = (%+v, %v), want deny/invalid_target_path", decPreCap, err)
		}

		postOpts := opts
		postOpts.Event = GuardEventPostToolUse
		startPost := time.Now()
		decPostCap, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "MultiEdit",
			AgentType: "backend",
			ToolInput: map[string]any{"edits": edits},
		}), postOpts)
		if err != nil || decPostCap.Decision != GuardDecisionAllow || !strings.Contains(decPostCap.AdditionalContext, "truncated") {
			t.Errorf("PERF-R9-3 PostToolUse 520 distinct MultiEdit = (%+v, %v), want allow with truncation note", decPostCap, err)
		}
		if elapsed := time.Since(startPost); elapsed > guardLinearBudget {
			t.Errorf("PERF-R9-3 PostToolUse 520 distinct MultiEdit took %s (expected <= %v)", elapsed, guardLinearBudget)
		}

		// Non-Bash dialect inline subshells & unsupported Zsh syntax fail closed as shell_parse_limit.
		r9DenyCases := []struct {
			cmd      string
			wantRule string
		}{
			{`env -S "sh -c 'echo \"\\\\\\\" ; git push --force; # \"'"`, "shell_parse_limit"},
			{`zsh -c 'echo =(git push --force)'`, "shell_parse_limit"},
			{`zsh -c '() { :; }; echo "` + "`echo \\`git push --force\\``" + `"'`, "shell_parse_limit"},
			{"zsh -c '() { :; }; echo \"$(case x in\n  x) git push --force ;;\nesac)\"'", "shell_parse_limit"},
			{`cmd /c "git status"`, "shell_parse_limit"},
			{`cmd /c "echo ' & git push --force & rem '"`, "shell_parse_limit"},
			{`cmd /c "git push ^--force"`, "shell_parse_limit"},
			{`pwsh -c 'git push --force'`, "shell_parse_limit"},
			{`pwsh -Command "git status"`, "shell_parse_limit"},
			{`pwsh -EncodedCommand SQB0AA==`, "shell_parse_limit"},
			{`pwsh -cwa "git push --force"`, "shell_parse_limit"},
			{`pwsh /commandwithargs:"git push --force"`, "shell_parse_limit"},
			{`fish -c "git status"`, "shell_parse_limit"},
			{`fish -c "echo x(git push --force)"`, "shell_parse_limit"},
			{`fish --command "git push --force"`, "shell_parse_limit"},
		}
		for _, tc := range r9DenyCases {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("R9 cmd %q = (%+v, %v), want deny/%s", tc.cmd, dec, err, tc.wantRule)
			}
		}

		// Benign controls across dialects & wrappers.
		r9AllowCases := []string{
			`git status`,
			`git add ':(literal)safe.txt'`,
			`zsh -c "git status"`,
			`fish -fcompat script.fish`,
			`pwsh -File script.ps1`,
		}
		for _, cmd := range r9AllowCases {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("benign R9 cmd %q = (%+v, %v), want allow", cmd, dec, err)
			}
		}
	})

	t.Run("R10GitAbbrevStageAndPathBytes", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Git.BlockedStagedGlobs = []string{".env", "secrets/*.env"}
		writeTestFile(t, filepath.Join(repo, "secrets", "prod.env"), "K=V\n", 0o644)
		opts := GuardOptions{HomeDir: home, Env: env, Config: cfg}

		// Exact Git long-option enforcement & `git stage` parity.
		subagentDenyCases := []struct {
			cmd      string
			wantRule string
		}{
			{`git push --force-with-lease origin feat`, "force_push"},
			{`git push --force-with-lease=feat:abc origin feat`, "force_push"},
			{`git push --force-if-includes origin feat`, "force_push"},
			{`git push --force origin feat`, "force_push"},
			{`git commit --no-verify -m msg`, "git_hook_bypass"},
			{`git push --no-verify origin feat`, "git_hook_bypass"},
			{`git am --no-verify patch.mbox`, "git_hook_bypass"},
			{`git config --remove-section core`, "git_hook_bypass"},
			{`git config --rename-section core old`, "git_hook_bypass"},
			{`git config --unset-all core.hooksPath`, "git_hook_bypass"},
			{`git config --file .git/config core.hooksPath /tmp`, "git_hook_bypass"},
			{`git config --comment msg core.hooksPath /tmp`, "git_hook_bypass"},
			{`git config --type path core.hooksPath /tmp`, "git_hook_bypass"},
			{`git config --value x --unset core.hooksPath`, "git_hook_bypass"},
			{`git add --chmod +x .env`, "blocked_staged_globs"},
			{`git stage .env`, "blocked_staged_globs"},
			{`git -C secrets stage prod.env`, "blocked_staged_globs"},
		}
		for _, tc := range subagentDenyCases {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("R10 subagent cmd %q = (%+v, %v), want deny/%s", tc.cmd, dec, err, tc.wantRule)
			}
		}

		leadMutatingCases := []string{
			`git config --edit`,
			`git branch --set-upstream-to=origin/main`,
			`git branch --unset-upstream`,
			`git branch --edit-description`,
			`git tag --color -d v1.0`,
			`git tag --column v1.0`,
			`git tag --merged -d v1.0`,
			`git notes --ref list add`,
			`git stage safe.txt`,
		}
		for _, cmd := range leadMutatingCases {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "hard_ban_1_lead_git" {
				t.Errorf("R10 lead cmd %q = (%+v, %v), want deny/hard_ban_1_lead_git", cmd, dec, err)
			}
		}

		// Negative non-collision controls (must stay allowed).
		for _, cmd := range []string{
			`git commit --no-verbose -m "ok"`,
			`git push --no-verbose origin feat`,
			`git commit --no-verify-signatures -m "ok"`,
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("R10 benign subagent cmd %q = (%+v, %v), want allow", cmd, dec, err)
			}
		}
		for _, cmd := range []string{
			`git config get --all core.hooksPath`,
			`git config --fixed-value --get core.hooksPath x`,
			`git branch --format="%(refname)"`,
			`git tag --format="%(refname)"`,
			`git tag --color -l`,
			`git tag --merged`,
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("R10 benign lead read-only cmd %q = (%+v, %v), want allow", cmd, dec, err)
			}
		}

		// W3-R10-FC2: `git stage safe.txt` blocked by active_freeze while frozen.
		if _, err := sweepreceipt.AcquireFreeze(ctx, repo, sweepreceipt.FreezeOptions{
			BaseRef: "main",
			Reason:  "R10 stage freeze check",
			HomeDir: home,
			Env:     env,
		}); err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}
		decFrozenStage, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": "git stage safe.txt"},
		}), opts)
		if err != nil || decFrozenStage.Decision != GuardDecisionDeny || decFrozenStage.Rule != "active_freeze" {
			t.Errorf("frozen git stage safe.txt = (%+v, %v), want deny/active_freeze", decFrozenStage, err)
		}
		if _, err := sweepreceipt.ReleaseFreeze(ctx, repo, sweepreceipt.FreezeOptions{HomeDir: home, Env: env}); err != nil {
			t.Fatalf("ReleaseFreeze: %v", err)
		}

		// W3-R10-FC3 (PERF-R10-1): 64 KiB base path byte caps + short-circuit when workDirs empty.
		longRelDir := strings.Repeat("a/", 32768)
		var b512 strings.Builder
		b512.WriteString("git -C " + longRelDir + " add")
		for i := range 512 {
			fmt.Fprintf(&b512, " f%d", i)
		}
		assertShellParseLimitLinear(t, repo, opts, "PERF-R10-1 git -C 64KiB add f0..f511", b512.String())

		longCwd := filepath.Join(repo, longRelDir)
		edits512 := make([]any, 0, 512)
		for i := range 512 {
			edits512 = append(edits512, map[string]any{"file_path": fmt.Sprintf("f%d.go", i)})
		}
		startLongPre := time.Now()
		decLongPre, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "MultiEdit",
			AgentType: "backend",
			Cwd:       longCwd,
			ToolInput: map[string]any{"edits": edits512},
		}), opts)
		if err != nil || decLongPre.Decision != GuardDecisionDeny || decLongPre.Rule != "invalid_target_path" {
			t.Errorf("PERF-R10-1 PreToolUse 64KiB cwd + 512 edits = (%+v, %v), want deny/invalid_target_path", decLongPre, err)
		}
		if elapsed := time.Since(startLongPre); elapsed > guardLinearBudget {
			t.Errorf("PERF-R10-1 PreToolUse 64KiB cwd took %s (expected <= %v)", elapsed, guardLinearBudget)
		}

		postOpts := opts
		postOpts.Event = GuardEventPostToolUse
		startLongPost := time.Now()
		decLongPost, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "MultiEdit",
			AgentType: "backend",
			Cwd:       longCwd,
			ToolInput: map[string]any{"edits": edits512},
		}), postOpts)
		if err != nil || decLongPost.Decision != GuardDecisionAllow || !strings.Contains(decLongPost.AdditionalContext, "truncated") {
			t.Errorf("PERF-R10-1 PostToolUse 64KiB cwd + 512 edits = (%+v, %v), want allow with truncation note", decLongPost, err)
		}
		if elapsed := time.Since(startLongPost); elapsed > guardLinearBudget {
			t.Errorf("PERF-R10-1 PostToolUse 64KiB cwd took %s (expected <= %v)", elapsed, guardLinearBudget)
		}

		start256 := time.Now()
		dec256, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Bash",
			AgentType: "git-workflow",
			Cwd:       longCwd,
			ToolInput: map[string]any{"command": strings.Repeat("git add safe.txt; ", 256)},
		}), opts)
		if err != nil || dec256.Decision != GuardDecisionAllow {
			t.Errorf("PERF-R10-1 256x git add safe.txt under 64KiB cwd = (%+v, %v), want allow", dec256, err)
		}
		if elapsed := time.Since(start256); elapsed > guardLinearBudget {
			t.Errorf("PERF-R10-1 256x git add safe.txt took %s (expected <= %v)", elapsed, guardLinearBudget)
		}

		// W3-R10-FC3 (PERF-R10-2): PostToolUse specialist dedup across aliased paths + shared InspectRepoContext.
		badSkill := "---\nname: broken-specialist\n---\n# Incomplete\n"
		for _, dom := range []string{"backend", "security", "frontend", "devops", "triage"} {
			writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", dom, "SKILL.md"), badSkill, 0o644)
		}
		decAliasSpec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "MultiEdit",
			AgentType: "backend",
			ToolInput: map[string]any{
				"edits": []any{
					map[string]any{"file_path": "./.stewardkit/specialists/backend/SKILL.md"},
					map[string]any{"file_path": ".stewardkit/./specialists/backend/SKILL.md"},
					map[string]any{"file_path": ".stewardkit//specialists/backend/SKILL.md"},
				},
			},
		}), postOpts)
		if err != nil || decAliasSpec.Decision != GuardDecisionAllow {
			t.Fatalf("PERF-R10-2 aliased specialist PostToolUse = (%+v, %v), want allow", decAliasSpec, err)
		}
		if got := strings.Count(decAliasSpec.AdditionalContext, "Specialist validation"); got != 1 {
			t.Errorf("PERF-R10-2 aliased specialist note count = %d (context=%q), want 1", got, decAliasSpec.AdditionalContext)
		}

		startBatchSpec := time.Now()
		decBatchSpec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "MultiEdit",
			AgentType: "backend",
			ToolInput: map[string]any{
				"edits": []any{
					map[string]any{"file_path": ".stewardkit/specialists/backend/SKILL.md"},
					map[string]any{"file_path": ".stewardkit/specialists/security/SKILL.md"},
					map[string]any{"file_path": ".stewardkit/specialists/frontend/SKILL.md"},
					map[string]any{"file_path": ".stewardkit/specialists/devops/SKILL.md"},
					map[string]any{"file_path": ".stewardkit/specialists/triage/SKILL.md"},
				},
			},
		}), postOpts)
		if err != nil || decBatchSpec.Decision != GuardDecisionAllow {
			t.Fatalf("PERF-R10-2 multi-specialist batch PostToolUse = (%+v, %v), want allow", decBatchSpec, err)
		}
		if got := strings.Count(decBatchSpec.AdditionalContext, "Specialist validation"); got != 5 {
			t.Errorf("PERF-R10-2 multi-specialist batch note count = %d, want 5", got)
		}
		if elapsed := time.Since(startBatchSpec); elapsed > guardLinearBudget {
			t.Errorf("PERF-R10-2 multi-specialist batch took %s (expected <= %v)", elapsed, guardLinearBudget)
		}
	})

	t.Run("Wave5AMutatingStewardkitWorkflowCommands", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\norchestration_mode = \"subagents\"\n")
		opts := GuardOptions{
			Event:   GuardEventPreToolUse,
			HomeDir: home,
			Env:     env,
		}

		// 1. Lead session (agent_type == "") MUST deny mutating stewardkit workflow commands (Hard Ban #1)
		// including path-qualified, Windows .exe, wrapper/subshell forms, and spoofed `--dry-run=false` / `-- --dry-run`.
		leadDenied := []string{
			`stewardkit sync`,
			`stewardkit init`,
			`stewardkit scaffold-ci --base-branch release/next`,
			`/usr/local/bin/stewardkit sync --force`,
			`'C:\Tools\stewardkit.exe' sync`,
			`C:/Tools/stewardkit.exe init`,
			`env FOO=1 stewardkit sync`,
			`bash -c 'stewardkit scaffold-ci --base-branch main'`,
			`stewardkit findings record --id F1 --summary --dry-run`,
			`stewardkit scaffold-ci --dry-run=false`,
			`stewardkit scaffold-ci --dry-run --dry-run=false`,
			`stewardkit sync -- --dry-run`,
			`stewardkit -- SYNC`,
		}
		for _, cmd := range leadDenied {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil {
				t.Fatalf("Lead cmd %q returned unexpected error: %v", cmd, err)
			}
			if dec.Decision != GuardDecisionDeny || dec.Rule != "hard_ban_1_lead_edit" {
				t.Errorf("Lead cmd %q = (%s, %s), want (deny, hard_ban_1_lead_edit)", cmd, dec.Decision, dec.Rule)
			}
		}

		// 2. Lead session MUST allow --dry-run, --help/-h, and read-only/orchestration stewardkit commands.
		leadAllowed := []string{
			`stewardkit sync --dry-run`,
			`stewardkit init --dry-run`,
			`stewardkit scaffold-ci --dry-run=true`,
			`stewardkit sync --help`,
			`stewardkit init -h`,
			`stewardkit sweep-verify --json`,
			`stewardkit sweep-prep --freeze`,
			`stewardkit sweep-stamp --pass code-review --status clean`,
			`stewardkit config --json`,
			`stewardkit check-tests --scaffold`,
			`stewardkit check-tests --scaffold --write --dry-run`,
			`stewardkit scaffold-ci --check`,
			`stewardkit scaffold-ci --dry-run`,
			`stewardkit scaffold-ci --help`,
			`stewardkit sweep-prep --run-tests --test-cmd "go test ./..." --json`,
		}
		for _, cmd := range leadAllowed {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil {
				t.Fatalf("Lead allowed cmd %q returned unexpected error: %v", cmd, err)
			}
			if dec.Decision != GuardDecisionAllow {
				t.Errorf("Lead allowed cmd %q = (%s, %s: %s), want allow", cmd, dec.Decision, dec.Rule, dec.Reason)
			}
		}

		// 2b. Wave 5B: repo-writing stewardkit commands (check-tests --write, scaffold-ci)
		// MUST be denied for Lead (hard_ban_1_lead_edit), including value-flag spoofing attempts.
		leadRepoWriteDenied := []string{
			`stewardkit check-tests --scaffold --write`,
			`stewardkit check-tests --write --dry-run=false`,
			`stewardkit check-tests --tests-doc --dry-run --write`,
			`stewardkit scaffold-ci`,
			`stewardkit scaffold-ci --with-check-bar --pin-version current`,
			`stewardkit scaffold-ci --pin-version --dry-run`,
			`stewardkit scaffold-ci --base-branch --check`,
			`stewardkit scaffold-ci --check=false`,
		}
		for _, cmd := range leadRepoWriteDenied {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil {
				t.Fatalf("Lead repo-write cmd %q returned unexpected error: %v", cmd, err)
			}
			if dec.Decision != GuardDecisionDeny || dec.Rule != "hard_ban_1_lead_edit" {
				t.Errorf("Lead repo-write cmd %q = (%s, %s), want (deny, hard_ban_1_lead_edit)", cmd, dec.Decision, dec.Rule)
			}
		}

		// 3. Unfrozen subagent MUST allow mutating and repo-writing stewardkit workflow commands.
		subagentMutating := []string{
			`stewardkit sync`,
			`stewardkit findings complete --summary "done"`,
			`stewardkit check-tests --scaffold --write`,
			`stewardkit scaffold-ci --pin-version current`,
		}
		for _, cmd := range subagentMutating {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow-v1",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil {
				t.Fatalf("Unfrozen subagent cmd %q returned unexpected error: %v", cmd, err)
			}
			if dec.Decision != GuardDecisionAllow {
				t.Errorf("Unfrozen subagent cmd %q = (%s, %s: %s), want allow", cmd, dec.Decision, dec.Rule, dec.Reason)
			}
		}

		// 4. Active Sweep Freeze MUST deny mutating stewardkit workflow commands EVEN for subagents,
		// while still allowing --dry-run previews.
		if _, err := sweepreceipt.AcquireFreeze(ctx, repo, sweepreceipt.FreezeOptions{
			HomeDir: home,
			Env:     env,
			Reason:  "frozen review sweep",
		}); err != nil {
			t.Fatalf("AcquireFreeze failed: %v", err)
		}
		frozenDenied := append(
			append([]string(nil), subagentMutating...),
			`stewardkit findings record --id F1 --summary --dry-run`,
			`stewardkit findings record --id F1 --summary -h`,
			`stewardkit findings record --id F1 --summary --help`,
			`gh pr merge 42 --squash`,
			`gh pr create --base release/next --title t --body b`,
		)
		for _, cmd := range frozenDenied {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow-v1",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil {
				t.Fatalf("Frozen subagent cmd %q returned unexpected error: %v", cmd, err)
			}
			if dec.Decision != GuardDecisionDeny || dec.Rule != "active_freeze" {
				t.Errorf("Frozen subagent cmd %q = (%s, %s), want (deny, active_freeze)", cmd, dec.Decision, dec.Rule)
			}
		}
		for _, cmd := range []string{
			`stewardkit sync --dry-run`,
			`stewardkit check-tests --scaffold`,
			`stewardkit check-tests --scaffold --write --dry-run`,
			`stewardkit scaffold-ci --check`,
			`stewardkit scaffold-ci --dry-run`,
			`stewardkit sweep-prep --run-tests --test-cmd "go test ./..." --json`,
			`gh pr view 42 --json state`,
		} {
			decFrozenAllow, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow-v1",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil {
				t.Fatalf("Frozen subagent allowed cmd %q returned unexpected error: %v", cmd, err)
			}
			if decFrozenAllow.Decision != GuardDecisionAllow {
				t.Errorf("Frozen subagent allowed cmd %q = (%s, %s: %s), want allow", cmd, decFrozenAllow.Decision, decFrozenAllow.Rule, decFrozenAllow.Reason)
			}
		}

		// 5. W5B-R1-1 & W5B-R1-2: protected_files, .git/* write block, and static --test-cmd wrapper unwrapping.
		r2Repo, r2Home, r2Env := initTestGitRepo(t, `[stewardkit]
schema_version = 1
profile = "strict"
orchestration_mode = "subagents"

[stewardkit.bar]
protected_files = ["docs/intent.md", ".github/workflows/stewardkit-ci.yml"]
`)
		pkgSubdir := filepath.Join(r2Repo, "pkg")
		if err := os.MkdirAll(pkgSubdir, 0o755); err != nil {
			t.Fatal(err)
		}
		r2Opts := GuardOptions{
			Event:   GuardEventPreToolUse,
			HomeDir: r2Home,
			Env:     r2Env,
		}

		for _, tc := range []struct {
			name      string
			agentType string
			cwd       string
			platform  string
			cmd       string
			wantDec   string
			wantRule  string
		}{
			{
				name:      "subagent check-tests --write targeting protected docs/intent.md",
				agentType: "backend",
				cmd:       `stewardkit check-tests --scaffold --write --tests-doc docs/intent.md`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "protected_files",
			},
			{
				name:      "Gap #1 uppercase --write=TRUE targeting protected docs/intent.md",
				agentType: "backend",
				cmd:       `stewardkit check-tests --scaffold --write=TRUE --tests-doc docs/intent.md`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "protected_files",
			},
			{
				name:      "Gap #1 mixed-case --write=True targeting protected docs/intent.md",
				agentType: "backend",
				cmd:       `stewardkit check-tests --scaffold --write=True --tests-doc docs/intent.md`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "protected_files",
			},
			{
				name:      "Gap #2 subdirectory CWD check-tests --write targeting protected docs/intent.md",
				agentType: "backend",
				cwd:       pkgSubdir,
				cmd:       `stewardkit check-tests --scaffold --write --tests-doc docs/intent.md`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "protected_files",
			},
			{
				name:      "Gap #2 subdirectory CWD scaffold-ci targeting protected workflow",
				agentType: "devops",
				cwd:       pkgSubdir,
				cmd:       `stewardkit scaffold-ci`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "protected_files",
			},
			{
				name:      "Gap #2 greedy --test-roots prevents ../outside spoofing repoArg",
				agentType: "backend",
				cmd:       `stewardkit check-tests --test-roots tests ../outside --scaffold --write --tests-doc docs/intent.md`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "protected_files",
			},
			{
				name:      "subagent check-tests --write targeting .git/hooks/pre-commit",
				agentType: "backend",
				cmd:       `stewardkit check-tests --scaffold --write --tests-doc .git/hooks/pre-commit`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "git_hook_bypass",
			},
			{
				name:      "Gap #2 nested sub/.git/config denied fail-closed",
				agentType: "backend",
				cmd:       `stewardkit check-tests --scaffold --write --tests-doc sub/.git/config`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "git_hook_bypass",
			},
			{
				name:      "subagent scaffold-ci targeting protected workflow file",
				agentType: "devops",
				cmd:       `stewardkit scaffold-ci`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "protected_files",
			},
			{
				name:      "sweep-prep --test-cmd git push --force",
				agentType: "backend",
				cmd:       `stewardkit sweep-prep --run-tests --test-cmd "git push --force"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "force_push",
			},
			{
				name:      "Gap #3 Windows --test-cmd preserves backslash git.exe path",
				agentType: "backend",
				platform:  "windows",
				cmd:       `stewardkit sweep-prep --run-tests --test-cmd 'C:\git\git.exe push --force'`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "force_push",
			},
			{
				name:      "sweep-prep --test-cmd= git commit --no-verify",
				agentType: "backend",
				cmd:       `stewardkit sweep-prep --run-tests --test-cmd="git commit --no-verify -m x"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "git_hook_bypass",
			},
			{
				name:      "sweep-prep --test-cmd git add .env",
				agentType: "backend",
				cmd:       `stewardkit sweep-prep --run-tests --test-cmd "git add .env"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "blocked_staged_globs",
			},
			{
				name:      "sweep-prep --test-cmd bash -c force push",
				agentType: "backend",
				cmd:       `stewardkit sweep-prep --run-tests --test-cmd "bash -c 'git push --force'"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "force_push",
			},
			{
				name:      "lead sweep-prep --test-cmd git commit",
				agentType: "",
				cmd:       `stewardkit sweep-prep --run-tests --test-cmd "git commit -m x"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "hard_ban_1_lead_git",
			},
			{
				name:      "sweep-prep --test-cmd unclosed quote fails closed",
				agentType: "backend",
				cmd:       `stewardkit sweep-prep --run-tests --test-cmd "'unterminated"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "shell_parse_limit",
			},
			{
				name:      "sweep-prep --test-cmd benign go test allowed",
				agentType: "backend",
				cmd:       `stewardkit sweep-prep --run-tests --test-cmd "go test ./..."`,
				wantDec:   GuardDecisionAllow,
				wantRule:  "",
			},
		} {
			caseOpts := r2Opts
			if tc.platform != "" {
				caseOpts.Platform = tc.platform
			}
			dec, err := EvaluateGuard(ctx, r2Repo, mustJSON(t, GuardInput{
				Cwd:       tc.cwd,
				ToolName:  "Bash",
				AgentType: tc.agentType,
				ToolInput: map[string]any{"command": tc.cmd},
			}), caseOpts)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if dec.Decision != tc.wantDec || (tc.wantRule != "" && dec.Rule != tc.wantRule) {
				t.Errorf("%s: got (%s, %s: %s), want (%s, %s)", tc.name, dec.Decision, dec.Rule, dec.Reason, tc.wantDec, tc.wantRule)
			}
		}
	})

	t.Run("Wave5BRound2UTF8CaseFoldAndTestCmdBasePropagation", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		home := t.TempDir()
		pkgDir := filepath.Join(repo, "pkg")
		secretsDir := filepath.Join(repo, "secrets")
		outsideDir := t.TempDir()
		for _, d := range []string{pkgDir, secretsDir, filepath.Join(repo, "docs")} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", d, err)
			}
		}

		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.OrchestrationMode = "subagents"
		cfg.Bar.ProtectedFiles = []string{"docs/intent.md"}
		cfg.Git.BlockedStagedGlobs = []string{"secrets/prod.key"}
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("WriteConfig: %v", err)
		}
		opts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home}

		// W5B-R2-1: UTF-8 case-fold expansion/contraction must never panic or mid-rune slice.
		for _, tc := range []struct {
			name     string
			cmd      string
			wantDec  string
			wantRule string
		}{
			{
				name:     "kelvin inline flag before check-tests --write protected",
				cmd:      "stewardkit check-tests --scaffold --write -\u212a= --tests-doc docs/intent.md",
				wantDec:  GuardDecisionDeny,
				wantRule: "protected_files",
			},
			{
				name:     "kelvin inline flag before sweep-prep --test-cmd force push",
				cmd:      "stewardkit sweep-prep -\u212a= --test-cmd \"git push --force\"",
				wantDec:  GuardDecisionDeny,
				wantRule: "force_push",
			},
			{
				name:     "dotted I inline flag before sweep-prep --test-cmd force push",
				cmd:      "stewardkit sweep-prep -\u0130=1 --test-cmd \"git push --force\"",
				wantDec:  GuardDecisionDeny,
				wantRule: "force_push",
			},
			{
				name:    "cmd kelvin flag does not panic or mid-rune slice",
				cmd:     "cmd /\u212agit push --force",
				wantDec: GuardDecisionAllow,
			},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if dec.Decision != tc.wantDec || (tc.wantRule != "" && dec.Rule != tc.wantRule) {
				t.Errorf("%s: got (%s, %s: %s), want (%s, %s)", tc.name, dec.Decision, dec.Rule, dec.Reason, tc.wantDec, tc.wantRule)
			}
		}

		// Pin explicit simulated Platform:"linux" on host paths (verifies containmentRelativePath
		// filepath.ToSlash normalization when Platform:"linux" is evaluated on Windows hosts).
		linuxSimOpts := opts
		linuxSimOpts.Platform = "linux"
		decLinuxSim, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": "stewardkit check-tests --scaffold --write --tests-doc docs/intent.md"},
		}), linuxSimOpts)
		if err != nil || decLinuxSim.Decision != GuardDecisionDeny || decLinuxSim.Rule != "protected_files" {
			t.Errorf("simulated Platform:linux check-tests --write docs/intent.md = (%+v, %v), want deny/protected_files", decLinuxSim, err)
		}

		// W5B-R2-1 Site 2: extractRepoSpecialistDomain segment-wise UTF-8 case folding.
		cfgKelvin := &config.Config{Specialists: config.SpecialistsConfig{RepoDir: "\u212a"}}
		if dom, ok := extractRepoSpecialistDomain("k/a", cfgKelvin, true, "darwin"); ok || dom != "" {
			t.Errorf("extractRepoSpecialistDomain(k/a, repoDir=K) = (%q, %v), want (\"\", false)", dom, ok)
		}
		cfgLowerK := &config.Config{Specialists: config.SpecialistsConfig{RepoDir: "k"}}
		if dom, ok := extractRepoSpecialistDomain("\u212a/go/SKILL.md", cfgLowerK, true, "darwin"); !ok || dom != "go" {
			t.Errorf("extractRepoSpecialistDomain(K/go/SKILL.md, repoDir=k) = (%q, %v), want (\"go\", true)", dom, ok)
		}

		// W5B-R2-2: --test-cmd resolves relative git add targets against target repo root (and stacks inner -C hops).
		quotedRepo := "'" + strings.ReplaceAll(repo, "'", `'\''`) + "'"
		for _, tc := range []struct {
			name string
			cwd  string
			cmd  string
		}{
			{
				name: "subdir sweep-prep --run-tests --test-cmd git add secrets/prod.key",
				cwd:  pkgDir,
				cmd:  `stewardkit sweep-prep --run-tests --test-cmd "git add secrets/prod.key"`,
			},
			{
				name: "subdir sweep-prep --test-cmd bash -c git add secrets/prod.key",
				cwd:  pkgDir,
				cmd:  `stewardkit sweep-prep --run-tests --test-cmd "bash -c 'git add secrets/prod.key'"`,
			},
			{
				name: "external cwd with explicit repo arg git add secrets/prod.key",
				cwd:  outsideDir,
				cmd:  `stewardkit sweep-prep ` + quotedRepo + ` --run-tests --test-cmd "git add secrets/prod.key"`,
			},
			{
				name: "external cwd with explicit repo arg and inner git -C secrets",
				cwd:  outsideDir,
				cmd:  `stewardkit sweep-prep ` + quotedRepo + ` --run-tests --test-cmd "git -C secrets add prod.key"`,
			},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       tc.cwd,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_staged_globs" {
				t.Errorf("%s: got (%s, %s: %s), want (deny, blocked_staged_globs)", tc.name, dec.Decision, dec.Rule, dec.Reason)
			}
		}

		// W5B-R2-2 negation + no-leak across sibling commands outside --test-cmd.
		negRepo := t.TempDir()
		negPkg := filepath.Join(negRepo, "pkg")
		if err := os.MkdirAll(negPkg, 0o755); err != nil {
			t.Fatal(err)
		}
		negCfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatal(err)
		}
		negCfg.OrchestrationMode = "subagents"
		negCfg.Git.BlockedStagedGlobs = []string{".env", "!pkg/.env"}
		if _, err := config.WriteConfig(negRepo, negCfg, false); err != nil {
			t.Fatal(err)
		}

		// Inside --test-cmd: git add .env resolves to <negRepo>/.env (blocked!).
		decBlockEnv, err := EvaluateGuard(ctx, negRepo, mustJSON(t, GuardInput{
			Cwd:       negPkg,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": `stewardkit sweep-prep --run-tests --test-cmd "git add .env"`},
		}), opts)
		if err != nil || decBlockEnv.Decision != GuardDecisionDeny || decBlockEnv.Rule != "blocked_staged_globs" {
			t.Errorf("negated subdir --test-cmd git add .env = (%+v, %v), want deny/blocked_staged_globs", decBlockEnv, err)
		}

		// Trailing sibling outside --test-cmd: git add .env resolves to <negRepo>/pkg/.env (allowed by !pkg/.env!).
		decSiblingOK, err := EvaluateGuard(ctx, negRepo, mustJSON(t, GuardInput{
			Cwd:       negPkg,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": `stewardkit sweep-prep --run-tests --test-cmd "go test ./..." && git add .env`},
		}), opts)
		if err != nil || decSiblingOK.Decision != GuardDecisionAllow {
			t.Errorf("trailing sibling && git add .env from pkg/ = (%+v, %v), want allow (no base leak)", decSiblingOK, err)
		}
	})

	t.Run("Wave5BRound3ChainedTestCmdStackAndSharedPathBudget", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		home := t.TempDir()
		pkgDir := filepath.Join(repo, "pkg")
		secretsDir := filepath.Join(repo, "secrets")
		outsideDir := t.TempDir()
		for _, d := range []string{pkgDir, secretsDir, filepath.Join(repo, "docs")} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", d, err)
			}
		}

		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.OrchestrationMode = "subagents"
		cfg.Bar.ProtectedFiles = []string{"docs/intent.md", ".github/workflows/stewardkit-ci.yml"}
		cfg.Git.BlockedStagedGlobs = []string{"secrets/prod.key"}
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("WriteConfig: %v", err)
		}
		opts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home}
		quotedRepo := "'" + strings.ReplaceAll(repo, "'", `'\''`) + "'"

		// 1. Fail-closed 1-hop --test-cmd: nested 2-hop --test-cmd denies with shell_parse_limit
		//    even when allow-once --action all is granted (non-bypassable and non-consuming).
		nestedTok, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "must not bypass nested --test-cmd shell_parse_limit",
			HomeDir: home,
			Config:  cfg,
		})
		if err != nil || nestedTok == nil || !nestedTok.Granted {
			t.Fatalf("GrantAllowOnce(nested --test-cmd): res=%+v err=%v", nestedTok, err)
		}
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{
				name: "nested sweep-prep . -> git -C secrets add prod.key",
				cmd:  `stewardkit sweep-prep ` + quotedRepo + ` --run-tests --test-cmd "stewardkit sweep-prep . --run-tests --test-cmd 'git -C secrets add prod.key'"`,
			},
			{
				name: "nested sweep-prep pkg -> stewardkit scaffold-ci . --force",
				cmd:  `stewardkit sweep-prep ` + quotedRepo + ` --run-tests --test-cmd "stewardkit sweep-prep pkg --run-tests --test-cmd 'stewardkit scaffold-ci . --force'"`,
			},
			{
				name: "nested sweep-prep . -> benign go test",
				cmd:  `stewardkit sweep-prep ` + quotedRepo + ` --run-tests --test-cmd "stewardkit sweep-prep . --run-tests --test-cmd 'go test ./...'"`,
			},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       outsideDir,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if dec.Decision != GuardDecisionDeny || dec.Rule != "shell_parse_limit" {
				t.Errorf("%s: got (%s, %s: %s), want (deny, shell_parse_limit)", tc.name, dec.Decision, dec.Rule, dec.Reason)
			}
		}
		if _, statErr := os.Stat(nestedTok.TokenPath); statErr != nil {
			t.Errorf("nested --test-cmd shell_parse_limit must not consume allow_once.json (statErr=%v)", statErr)
		}
		_ = os.Remove(nestedTok.TokenPath)

		// Gap 2A: Raw-preserving join prevents lexical collapse of symlink/.. before FindRepoRoot.
		if runtime.GOOS != "windows" {
			symLink := filepath.Join(outsideDir, "link")
			if err := os.Symlink(pkgDir, symLink); err != nil {
				t.Fatalf("symlink outsideDir/link -> pkg: %v", err)
			}
			for _, tc := range []struct {
				name     string
				cmd      string
				wantRule string
			}{
				{
					name:     "symlink link/.. check-tests --write docs/intent.md",
					cmd:      `stewardkit check-tests link/.. --scaffold --write --tests-doc docs/intent.md`,
					wantRule: "protected_files",
				},
				{
					name:     "symlink link/.. sweep-prep --test-cmd git -C secrets add prod.key",
					cmd:      `stewardkit sweep-prep link/.. --run-tests --test-cmd "git -C secrets add prod.key"`,
					wantRule: "blocked_staged_globs",
				},
			} {
				dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					Cwd:       outsideDir,
					ToolName:  "Bash",
					AgentType: "backend",
					ToolInput: map[string]any{"command": tc.cmd},
				}), opts)
				if err != nil {
					t.Fatalf("%s: unexpected error: %v", tc.name, err)
				}
				if dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
					t.Errorf("%s: got (%s, %s: %s), want (deny, %s)", tc.name, dec.Decision, dec.Rule, dec.Reason, tc.wantRule)
				}
			}
		}

		// Gap 2B: Quoted '~/...' repo-arg expansion genuinely requires ExpandUser (git -C secrets add prod.key & scaffold-ci).
		if userHome, herr := os.UserHomeDir(); herr == nil && userHome != "" {
			if relToRepo, rerr := filepath.Rel(userHome, repo); rerr == nil && !filepath.IsAbs(relToRepo) {
				tildeArg := "'~/" + strings.ReplaceAll(filepath.ToSlash(relToRepo), "'", `'\''`) + "'"
				decTildeGit, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					Cwd:       outsideDir,
					ToolName:  "Bash",
					AgentType: "backend",
					ToolInput: map[string]any{"command": `stewardkit sweep-prep ` + tildeArg + ` --run-tests --test-cmd "git -C secrets add prod.key"`},
				}), opts)
				if err != nil || decTildeGit.Decision != GuardDecisionDeny || decTildeGit.Rule != "blocked_staged_globs" {
					t.Errorf("quoted tilde repo-arg git -C secrets add prod.key = (%+v, %v), want deny/blocked_staged_globs", decTildeGit, err)
				}
				decTildeCI, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					Cwd:       outsideDir,
					ToolName:  "Bash",
					AgentType: "backend",
					ToolInput: map[string]any{"command": `stewardkit scaffold-ci ` + tildeArg + ` --force`},
				}), opts)
				if err != nil || decTildeCI.Decision != GuardDecisionDeny || decTildeCI.Rule != "protected_files" {
					t.Errorf("quoted tilde repo-arg scaffold-ci = (%+v, %v), want deny/protected_files", decTildeCI, err)
				}
			}
		}

		// 2. W5B-R3-3: cumulative path caps keep repeated huge repo args strictly linear.
		repeatGitAdds := strings.Repeat("git add safe.txt; ", 255)
		for _, tc := range []struct {
			name    string
			repoArg string
		}{
			{"10000x pkg/.. repo arg", strings.Repeat("pkg/../", 10000)},
			{"32768x a/ repo arg", strings.Repeat("a/", 32768)},
		} {
			startMemo := time.Now()
			decMemo, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{
					"command": fmt.Sprintf(`stewardkit sweep-prep %s --run-tests --test-cmd "bash -c '%s'"`, tc.repoArg, repeatGitAdds),
				},
			}), opts)
			elapsed := time.Since(startMemo)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if decMemo.Decision != GuardDecisionAllow && decMemo.Rule != "shell_parse_limit" {
				t.Errorf("%s: unexpected decision (%s, %s: %s)", tc.name, decMemo.Decision, decMemo.Rule, decMemo.Reason)
			}
			if elapsed > guardLinearBudget {
				t.Errorf("%s took %s (expected <= %v)", tc.name, elapsed, guardLinearBudget)
			}
		}

		// 3. W5B-R3-3: 256 chained stewardkit write commands with distinct 64 KiB paths fail closed
		//    under cumulative guardPathBudget and CANNOT be bypassed by allow-once --action all.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "must not bypass cumulative path budget",
			HomeDir: home,
			Config:  cfg,
		}); err != nil {
			t.Fatalf("GrantAllowOnce: %v", err)
		}
		longPrefix := strings.Repeat("d/", 32768)
		var chained strings.Builder
		for i := range 256 {
			if i > 0 {
				chained.WriteString("; ")
			}
			fmt.Fprintf(&chained, "stewardkit check-tests --scaffold --write --tests-doc %sf%d.md", longPrefix, i)
		}
		startChain := time.Now()
		decChain, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": chained.String()},
		}), opts)
		elapsedChain := time.Since(startChain)
		if err != nil {
			t.Fatalf("256 chained check-tests write: unexpected error: %v", err)
		}
		if decChain.Decision != GuardDecisionDeny || (decChain.Rule != "invalid_target_path" && decChain.Rule != "shell_parse_limit") {
			t.Errorf("256 chained 64KiB check-tests writes = (%s, %s: %s), want deny/(invalid_target_path|shell_parse_limit) even with allow-once all", decChain.Decision, decChain.Rule, decChain.Reason)
		}
		if elapsedChain > guardLinearBudget {
			t.Errorf("256 chained 64KiB check-tests writes took %s (expected <= %v)", elapsedChain, guardLinearBudget)
		}

		// 4. Gap 3A: 72 chained distinct large pkg/../ repoArgs (> 2 MiB raw before path collapse)
		//    fail closed under guardPathBudget even with allow-once --action all.
		hops := strings.Repeat("pkg/../", 5000)
		var dotdotChain strings.Builder
		for i := range 72 {
			if i > 0 {
				dotdotChain.WriteString("; ")
			}
			fmt.Fprintf(&dotdotChain, "stewardkit check-tests %sd%d --scaffold --write --tests-doc docs/tests.md", hops, i)
		}
		startDotDot := time.Now()
		decDotDot, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": dotdotChain.String()},
		}), opts)
		elapsedDotDot := time.Since(startDotDot)
		if err != nil {
			t.Fatalf("72 chained distinct pkg/../ repoArgs: unexpected error: %v", err)
		}
		if decDotDot.Decision != GuardDecisionDeny || (decDotDot.Rule != "invalid_target_path" && decDotDot.Rule != "shell_parse_limit") {
			t.Errorf("72 chained distinct pkg/../ repoArgs = (%s, %s: %s), want deny/(invalid_target_path|shell_parse_limit) even with allow-once all", decDotDot.Decision, decDotDot.Rule, decDotDot.Reason)
		}
		if elapsedDotDot > guardLinearBudget {
			t.Errorf("72 chained distinct pkg/../ repoArgs took %s (expected <= %v)", elapsedDotDot, guardLinearBudget)
		}
	})

	t.Run("Pre130SecurityAuditHardeningSEC2ThroughSEC5", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		home := t.TempDir()
		outside := t.TempDir()
		for _, d := range []string{filepath.Join(repo, "docs"), filepath.Join(repo, ".git", "hooks"), filepath.Join(repo, "sub", ".git")} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", d, err)
			}
		}

		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile: %v", err)
		}
		cfg.OrchestrationMode = "subagents"
		cfg.Bar.ProtectedFiles = []string{"docs/intent.md"}
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatalf("WriteConfig: %v", err)
		}
		opts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home}

		// Grant allow-once --action all to prove hard bans (SEC-2, hooks uninstall, apply_patch empty, git push --mirror) are NEVER bypassable.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "must never bypass PRE130 hard bans",
			HomeDir: home,
			Config:  cfg,
		}); err != nil {
			t.Fatalf("GrantAllowOnce: %v", err)
		}

		// PRE130-SEC-2: Direct file-write tools targeting .git/ denied as git_hook_bypass across all sessions and platforms.
		for _, tc := range []struct {
			name      string
			tool      string
			path      string
			agentType string
			platform  string
		}{
			{"Write .git/hooks/pre-push (subagent)", "Write", ".git/hooks/pre-push", "backend", ""},
			{"Edit .git/hooks/pre-commit (lead)", "Edit", ".git/hooks/pre-commit", "", ""},
			{"Write .git/config (subagent)", "Write", ".git/config", "backend", ""},
			{"Edit sub/.git/config (subagent)", "Edit", "sub/.git/config", "backend", ""},
			{"Write .GIT/hooks/pre-commit (darwin)", "Write", ".GIT/hooks/pre-commit", "backend", "darwin"},
			{"Write .GIT/hooks/pre-commit (windows)", "Write", `.GIT\hooks\pre-commit`, "backend", "windows"},
		} {
			caseOpts := opts
			caseOpts.Platform = tc.platform
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  tc.tool,
				AgentType: tc.agentType,
				ToolInput: map[string]any{"file_path": tc.path},
			}), caseOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
				t.Errorf("SEC-2 %s = (%+v, %v), want deny/git_hook_bypass", tc.name, dec, err)
			}
		}

		// PRE130-SEC-2 also enforced under single-agent mode.
		saRepo := t.TempDir()
		saCfg, _ := config.DefaultConfigForProfile("strict")
		saCfg.OrchestrationMode = "single-agent"
		if _, err := config.WriteConfig(saRepo, saCfg, false); err != nil {
			t.Fatal(err)
		}
		decSA, err := EvaluateGuard(ctx, saRepo, mustJSON(t, GuardInput{
			Cwd:       saRepo,
			ToolName:  "Write",
			ToolInput: map[string]any{"file_path": ".git/hooks/pre-push"},
		}), opts)
		if err != nil || decSA.Decision != GuardDecisionDeny || decSA.Rule != "git_hook_bypass" {
			t.Errorf("SEC-2 single-agent .git/hooks/pre-push = (%+v, %v), want deny/git_hook_bypass", decSA, err)
		}

		// PRE130-SEC-3 Rule 2 hard ban: stewardkit hooks uninstall (even with --dry-run or allow-once all).
		for _, cmd := range []string{
			"stewardkit hooks uninstall",
			"stewardkit hooks uninstall --dry-run",
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
				t.Errorf("SEC-3 %q = (%+v, %v), want deny/git_hook_bypass", cmd, dec, err)
			}
		}
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": "stewardkit hooks uninstall --help"},
		}), opts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("SEC-3 hooks uninstall --help = (%+v, %v), want allow", dec, err)
		}

		// PRE130-SEC-4: Patch-based write tools (apply_patch / apply_diff / patch).
		codexIntentPatch := "*** Begin Patch\n*** Update File: docs/intent.md\n@@\n-old\n+new\n*** End Patch\n"
		codexGitHookPatch := "*** Begin Patch\n*** Add File: .git/hooks/pre-push\n+#!/bin/sh\n*** End Patch\n"
		codexNormalPatch := "*** Begin Patch\n*** Update File: app.go\n@@\n-a\n+b\n*** End Patch\n"
		unifiedIntentPatch := "--- a/docs/intent.md\t2026-12-21\n+++ b/docs/intent.md\t2026-12-21\n@@ -1 +1 @@\n-old\n+new\n"
		unifiedDotGitPatch := "diff --git a/app.go b/.git/config\n--- a/app.go\n+++ b/.git/config\n"

		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "apply_patch",
			AgentType: "backend",
			ToolInput: map[string]any{"input": codexGitHookPatch},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
			t.Errorf("SEC-4 apply_patch .git/hooks/pre-push = (%+v, %v), want deny/git_hook_bypass", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "apply_diff",
			AgentType: "backend",
			ToolInput: map[string]any{"diff": unifiedDotGitPatch},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
			t.Errorf("SEC-4 apply_diff .git/config = (%+v, %v), want deny/git_hook_bypass", dec, err)
		}
		for _, emptyInput := range []map[string]any{{}, {"input": ""}, {"patch": "not a valid patch header"}, {"input": 12345}} {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "apply_patch",
				AgentType: "backend",
				ToolInput: emptyInput,
			}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_target_path" {
				t.Errorf("SEC-4 empty/malformed apply_patch %v = (%+v, %v), want deny/invalid_target_path", emptyInput, dec, err)
			}
		}

		// PRE130-SEC-5: git push --mirror denied as force_push (even with allow-once all); --delete NOT force_push.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": "git push --mirror origin"},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "force_push" {
			t.Errorf("SEC-5 git push --mirror origin = (%+v, %v), want deny/force_push", dec, err)
		}

		// Fresh repo WITHOUT allow-once token to verify Lead, protected_files, freeze, and zero false positives.
		cleanRepo := t.TempDir()
		cleanHome := t.TempDir()
		cleanEnv := map[string]string{
			"HOME":            cleanHome,
			"XDG_CONFIG_HOME": filepath.Join(cleanHome, ".config"),
			"XDG_STATE_HOME":  filepath.Join(cleanHome, ".local", "state"),
		}
		if err := os.MkdirAll(filepath.Join(cleanRepo, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := config.WriteConfig(cleanRepo, cfg, false); err != nil {
			t.Fatal(err)
		}
		cleanOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: cleanHome, Env: cleanEnv}

		// SEC-4 protected_files & Lead edit on patch tools, plus zero false positive on Write with diff content.
		if dec, err := EvaluateGuard(ctx, cleanRepo, mustJSON(t, GuardInput{
			Cwd:       cleanRepo,
			ToolName:  "apply_patch",
			AgentType: "backend",
			ToolInput: map[string]any{"input": codexIntentPatch},
		}), cleanOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "protected_files" {
			t.Errorf("SEC-4 apply_patch docs/intent.md = (%+v, %v), want deny/protected_files", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, cleanRepo, mustJSON(t, GuardInput{
			Cwd:       cleanRepo,
			ToolName:  "patch",
			AgentType: "backend",
			ToolInput: map[string]any{"patch": unifiedIntentPatch},
		}), cleanOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "protected_files" {
			t.Errorf("SEC-4 patch unified docs/intent.md = (%+v, %v), want deny/protected_files", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, cleanRepo, mustJSON(t, GuardInput{
			Cwd:       cleanRepo,
			ToolName:  "apply_patch",
			AgentType: "",
			ToolInput: map[string]any{"input": codexNormalPatch},
		}), cleanOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "hard_ban_1_lead_edit" {
			t.Errorf("SEC-4 Lead apply_patch app.go = (%+v, %v), want deny/hard_ban_1_lead_edit", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, cleanRepo, mustJSON(t, GuardInput{
			Cwd:       cleanRepo,
			ToolName:  "Write",
			AgentType: "backend",
			ToolInput: map[string]any{"file_path": "docs/notes.md", "content": unifiedIntentPatch + "\n" + unifiedDotGitPatch},
		}), cleanOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("SEC-4 regular Write with diff text content = (%+v, %v), want allow", dec, err)
		}

		// SEC-3: --out targets (in-repo vs .git vs external) & mutating stewardkit subcommands for Lead.
		quotedOutside := "'" + strings.ReplaceAll(filepath.ToSlash(filepath.Join(outside, "handoff.md")), "'", `'\''`) + "'"
		quotedCleanIntent := "'" + strings.ReplaceAll(filepath.ToSlash(filepath.Join(cleanRepo, "docs", "intent.md")), "'", `'\''`) + "'"
		quotedCleanGitCfg := "'" + strings.ReplaceAll(filepath.ToSlash(filepath.Join(cleanRepo, ".git", "config")), "'", `'\''`) + "'"
		for _, tc := range []struct {
			name      string
			agentType string
			cmd       string
			wantRule  string
		}{
			{"sweep-prep --out docs/intent.md", "backend", "stewardkit sweep-prep --out docs/intent.md", "protected_files"},
			{"sweep-prep --out .git/hooks/pre-push", "backend", "stewardkit sweep-prep --out .git/hooks/pre-push", "git_hook_bypass"},
			{"skills tailor-brief --out docs/intent.md", "backend", "stewardkit skills tailor-brief --out docs/intent.md", "protected_files"},
			{"hooks harness install --user --settings <repo>/docs/intent.md", "backend", "stewardkit hooks harness install --user --settings " + quotedCleanIntent, "protected_files"},
			{"hooks harness install --user --settings <repo>/.git/config", "backend", "stewardkit hooks harness install --user --settings " + quotedCleanGitCfg, "git_hook_bypass"},
			{"Lead sync", "", "stewardkit sync", "hard_ban_1_lead_edit"},
			{"Lead init", "", "stewardkit init", "hard_ban_1_lead_edit"},
			{"Lead uninstall-repo", "", "stewardkit uninstall-repo", "hard_ban_1_lead_edit"},
			{"Lead skills sync-metadata", "", "stewardkit skills sync-metadata", "hard_ban_1_lead_edit"},
			{"Lead skills promote --to repo", "", "stewardkit skills promote --to repo", "hard_ban_1_lead_edit"},
			{"Lead hooks install", "", "stewardkit hooks install", "hard_ban_1_lead_edit"},
			{"Lead hooks harness install", "", "stewardkit hooks harness install", "hard_ban_1_lead_edit"},
			{"Lead findings record spoofed --dry-run value", "", "stewardkit findings record --id F1 --summary --dry-run", "hard_ban_1_lead_edit"},
			{"Lead nits add spoofed --dry-run value", "", "stewardkit nits add --category code --note --dry-run", "hard_ban_1_lead_edit"},
			{"Lead git remote add", "", "git remote add evil https://example.invalid/x.git", "hard_ban_1_lead_git"},
			{"Lead git remote set-url", "", "git remote set-url origin https://example.invalid/y.git", "hard_ban_1_lead_git"},
		} {
			dec, err := EvaluateGuard(ctx, cleanRepo, mustJSON(t, GuardInput{
				Cwd:       cleanRepo,
				ToolName:  "Bash",
				AgentType: tc.agentType,
				ToolInput: map[string]any{"command": tc.cmd},
			}), cleanOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("SEC-3/5 %s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
		}

		// SEC-5: git push origin --delete is NOT force_push (allowed for git-workflow subagent).
		if dec, err := EvaluateGuard(ctx, cleanRepo, mustJSON(t, GuardInput{
			Cwd:       cleanRepo,
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": "git push origin --delete feat/old"},
		}), cleanOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("SEC-5 git push --delete (subagent) = (%+v, %v), want allow", dec, err)
		}

		// Activate sweep freeze and verify BOTH: (a) mutating commands & apply_patch are frozen,
		// and (b) ALL read-only / orchestration / external --out commands remain ALLOWED for Lead!
		if _, err := sweepreceipt.AcquireFreeze(ctx, cleanRepo, sweepreceipt.FreezeOptions{
			Reason:            "PRE130 freeze test",
			HeadSHA:           strings.Repeat("a", 40),
			NonExemptTreeHash: strings.Repeat("b", 64),
			Branch:            "feat/pre130",
			HomeDir:           cleanHome,
			Env:               cleanEnv,
			Config:            cfg,
		}); err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}
		if dec, err := EvaluateGuard(ctx, cleanRepo, mustJSON(t, GuardInput{
			Cwd:       cleanRepo,
			ToolName:  "apply_patch",
			AgentType: "backend",
			ToolInput: map[string]any{"input": codexNormalPatch},
		}), cleanOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "active_freeze" {
			t.Errorf("SEC-4 frozen apply_patch = (%+v, %v), want deny/active_freeze", dec, err)
		}
		for _, frozenCmd := range []string{
			"stewardkit sync",
			"stewardkit findings complete",
			"stewardkit nits resolve --category code",
			"git remote set-url origin https://example.invalid/y.git",
		} {
			if dec, err := EvaluateGuard(ctx, cleanRepo, mustJSON(t, GuardInput{
				Cwd:       cleanRepo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": frozenCmd},
			}), cleanOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "active_freeze" {
				t.Errorf("SEC-3/5 frozen %q = (%+v, %v), want deny/active_freeze", frozenCmd, dec, err)
			}
		}

		// Zero false positives for Lead + active_freeze across all read-only / orchestration / external --out commands.
		for _, allowedCmd := range []string{
			"stewardkit sweep-prep --freeze",
			"stewardkit sweep-prep --unfreeze",
			"stewardkit sweep-prep --out " + quotedOutside,
			"stewardkit skills tailor-brief --out " + quotedOutside,
			"stewardkit sweep-stamp --pass code-review --agent-id r1 --findings 0",
			"stewardkit sweep-verify",
			"stewardkit hooks status",
			"stewardkit hooks harness check",
			"stewardkit hooks harness list",
			"stewardkit hooks harness install --user",
			"stewardkit check-bar",
			"stewardkit check-tests",
			"stewardkit scaffold-ci --check",
			"stewardkit sync --check",
			"stewardkit init --detect",
			"stewardkit doctor",
			"stewardkit config",
			"stewardkit skills list",
			"stewardkit skills match --query go",
			"stewardkit skills validate",
			"stewardkit skills cache",
			"stewardkit findings list",
			"stewardkit nits list",
			"stewardkit nits lint",
			"git remote",
			"git remote -v",
			"git remote --verbose",
			"git remote show origin",
			"git remote get-url origin",
		} {
			if dec, err := EvaluateGuard(ctx, cleanRepo, mustJSON(t, GuardInput{
				Cwd:       cleanRepo,
				ToolName:  "Bash",
				AgentType: "",
				ToolInput: map[string]any{"command": allowedCmd},
			}), cleanOpts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("Lead+frozen read-only command %q = (%+v, %v), want allow", allowedCmd, dec, err)
			}
		}

		// Profile-calibrated agent_allow_once_blocked: denied when AllowAgentAllowOnce=false (standard/strict default),
		// allowed when user explicitly opts in via [stewardkit.hygiene].allow_agent_allow_once = true.
		if dec, err := EvaluateGuard(ctx, cleanRepo, mustJSON(t, GuardInput{
			Cwd:       cleanRepo,
			ToolName:  "Bash",
			AgentType: "",
			ToolInput: map[string]any{"command": "stewardkit hooks allow-once --action lead-edit --reason test"},
		}), cleanOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "agent_allow_once_blocked" {
			t.Errorf("hooks allow-once with default AllowAgentAllowOnce=false = (%+v, %v), want deny/agent_allow_once_blocked", dec, err)
		}
		allowOnceCfg, err := config.Load(ctx, cleanRepo, config.LoadOptions{HomeDir: cleanHome, Env: cleanEnv})
		if err != nil {
			t.Fatalf("config.Load(cleanRepo): %v", err)
		}
		allowOnceCfg.Hygiene.AllowAgentAllowOnce = true
		allowOnceOpts := cleanOpts
		allowOnceOpts.Config = allowOnceCfg
		if dec, err := EvaluateGuard(ctx, cleanRepo, mustJSON(t, GuardInput{
			Cwd:       cleanRepo,
			ToolName:  "Bash",
			AgentType: "",
			ToolInput: map[string]any{"command": "stewardkit hooks allow-once --action lead-edit --reason test"},
		}), allowOnceOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("hooks allow-once with AllowAgentAllowOnce=true = (%+v, %v), want allow", dec, err)
		}
	})

	t.Run("Pre130Round1FlagParityNitsPatchAndNTFSRegressions", func(t *testing.T) {
		ctx := context.Background()
		repo := t.TempDir()
		home := t.TempDir()
		env := map[string]string{
			"HOME":            home,
			"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
			"XDG_STATE_HOME":  filepath.Join(home, ".local", "state"),
		}
		if err := os.MkdirAll(filepath.Join(repo, "docs", "nits"), 0o755); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatal(err)
		}
		cfg.OrchestrationMode = "subagents"
		cfg.Bar.ProtectedFiles = []string{"docs/intent.md", "docs/my intent.md", "docs/findings.md", "docs/nits"}
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatal(err)
		}
		opts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home, Env: env}

		// Repo with active allow-once --action all to prove hard bans & fail-closed patch limits/escapes cannot be bypassed.
		allowRepo := t.TempDir()
		allowHome := t.TempDir()
		allowEnv := map[string]string{
			"HOME":            allowHome,
			"XDG_CONFIG_HOME": filepath.Join(allowHome, ".config"),
			"XDG_STATE_HOME":  filepath.Join(allowHome, ".local", "state"),
		}
		if _, err := config.WriteConfig(allowRepo, cfg, false); err != nil {
			t.Fatal(err)
		}
		if _, err := sweepreceipt.GrantAllowOnce(ctx, allowRepo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "must never bypass R1 hard bans or patch fail-closed rules",
			HomeDir: allowHome,
			Env:     allowEnv,
			Config:  cfg,
		}); err != nil {
			t.Fatalf("GrantAllowOnce: %v", err)
		}
		allowOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: allowHome, Env: allowEnv}

		// PRE130-R1-1: Flag-value spoofing, multi-value flags, and scoped --dry-run exemptions.
		quotedRepo := "'" + strings.ReplaceAll(repo, "'", `'\''`) + "'"
		for _, tc := range []struct {
			name      string
			agentType string
			cmd       string
			wantRule  string
		}{
			{"spoof --task --help", "backend", "stewardkit skills tailor-brief --domain backend --task --help --out .git/hooks/pre-push", "git_hook_bypass"},
			{"spoof --task --dry-run", "backend", "stewardkit skills tailor-brief --domain backend --task --dry-run --out docs/intent.md", "protected_files"},
			{"spoof --recommended-specialist-catalog --dry-run", "", "stewardkit init --recommended-specialist-catalog --dry-run", "hard_ban_1_lead_edit"},
			{"spoof --copilot-apply-to --detect", "", "stewardkit init --copilot-apply-to --detect", "hard_ban_1_lead_edit"},
			{"multi-value init --harnesses claude cursor <repo>", "", "stewardkit init --harnesses claude cursor " + quotedRepo, "hard_ban_1_lead_edit"},
			{"multi-value init --harnesses claude cursor -- <repo>", "", "stewardkit init --harnesses claude cursor -- " + quotedRepo, "hard_ban_1_lead_edit"},
			{"unsupported --dry-run hooks install", "", "stewardkit hooks install --dry-run", "hard_ban_1_lead_edit"},
			{"unsupported --dry-run hooks harness install", "", "stewardkit hooks harness install --dry-run", "hard_ban_1_lead_edit"},
			{"unsupported --dry-run sweep-prep --out", "backend", "stewardkit sweep-prep --dry-run --out docs/intent.md", "protected_files"},
			{"unsupported --dry-run skills tailor-brief --out", "backend", "stewardkit skills tailor-brief --dry-run --out docs/intent.md", "protected_files"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: tc.agentType,
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("R1-1 %s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
		}
		for _, allowedDryRun := range []string{
			"stewardkit check-tests --scaffold --write --dry-run",
			"stewardkit init --dry-run",
			"stewardkit sync --dry-run",
			"stewardkit nits archive --dry-run",
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "",
				ToolInput: map[string]any{"command": allowedDryRun},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("R1-1 supported dry-run %q = (%+v, %v), want allow", allowedDryRun, dec, err)
			}
		}

		// PRE130-R1-2: exact positional [repo] indices for findings/nits/skills.
		for _, tc := range []struct {
			name      string
			agentType string
			cmd       string
			wantRule  string
		}{
			{"positional findings record [repo]", "backend", "stewardkit findings record --id F-1 --status Open --summary x " + quotedRepo, "protected_files"},
			{"positional nits add [repo]", "backend", "stewardkit nits add --category code --summary x " + quotedRepo, "protected_files"},
			{"positional nits resolve <id> [repo]", "backend", "stewardkit nits resolve N-1 " + quotedRepo, "protected_files"},
			{"skills promote <domain> --to repo --repo <repo>", "", "stewardkit skills promote backend --to repo --repo " + quotedRepo, "hard_ban_1_lead_edit"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: tc.agentType,
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("R1-2 %s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
		}

		// PRE130-R1-4: Bounded fail-closed patch scanner, fail-closed C-escape rejection, plain quoted spaces, and copy from/to.
		for _, tc := range []struct {
			name     string
			useAllow bool
			input    map[string]any
			wantRule string
		}{
			{
				name:     "C-quoted octal .git escape fail-closed even with allow-once all",
				useAllow: true,
				input:    map[string]any{"patch": "--- /dev/null\n+++ \"b/\\056git/hooks/pre-push\"\n@@ -0,0 +1 @@\n+x\n"},
				wantRule: "invalid_target_path",
			},
			{
				name:     "C-quoted octal protected file escape fail-closed even with allow-once all",
				useAllow: true,
				input:    map[string]any{"patch": "--- a/docs/intent.md\n+++ \"b/docs/\\151ntent.md\"\n@@ -1 +1 @@\n+x\n"},
				wantRule: "invalid_target_path",
			},
			{
				name:     "C-quoted octal rename to escape fail-closed even with allow-once all",
				useAllow: true,
				input:    map[string]any{"patch": "rename from safe.txt\nrename to \"\\056git/hooks/pre-push\"\n"},
				wantRule: "invalid_target_path",
			},
			{
				name:     "C-quoted octal diff --git escape fail-closed even with allow-once all",
				useAllow: true,
				input:    map[string]any{"patch": "diff --git \"a/\\056git/config\" \"b/\\056git/config\"\n"},
				wantRule: "invalid_target_path",
			},
			{
				name:     "plain quoted path with spaces in diff --git",
				useAllow: false,
				input:    map[string]any{"patch": "diff --git \"a/docs/my intent.md\" \"b/docs/my intent.md\"\n@@ -1 +1 @@\n+x\n"},
				wantRule: "protected_files",
			},
			{
				name:     "malformed hex escape fail-closed even with allow-once all",
				useAllow: true,
				input:    map[string]any{"patch": "+++ \"b/docs/\\x41.md\"\n"},
				wantRule: "invalid_target_path",
			},
			{
				name:     "decoded NUL octal escape fail-closed even with allow-once all",
				useAllow: true,
				input:    map[string]any{"patch": "+++ \"b/docs/\\000.md\"\n"},
				wantRule: "invalid_target_path",
			},
			{
				name:     "out-of-range octal \\400 fail-closed even with allow-once all",
				useAllow: true,
				input:    map[string]any{"patch": "+++ \"b/\\400git/hooks/pre-push\"\n"},
				wantRule: "invalid_target_path",
			},
			{
				name:     "out-of-range octal \\456 fail-closed even with allow-once all",
				useAllow: true,
				input:    map[string]any{"patch": "+++ \"b/\\456git/hooks/pre-push\"\n"},
				wantRule: "invalid_target_path",
			},
			{
				name:     "unterminated quote fail-closed even with allow-once all",
				useAllow: true,
				input:    map[string]any{"patch": "+++ \"b/docs/intent.md\n"},
				wantRule: "invalid_target_path",
			},
			{
				name:     "copy to .git/hooks/pre-push",
				useAllow: true,
				input:    map[string]any{"patch": "copy from scripts/x.sh\ncopy to .git/hooks/pre-push\n"},
				wantRule: "git_hook_bypass",
			},
			{
				name:     "copy to docs/intent.md",
				useAllow: false,
				input:    map[string]any{"patch": "copy from README.md\ncopy to docs/intent.md\n"},
				wantRule: "protected_files",
			},
			{
				name:     "single payload > maxPatchScanBytes fail-closed even with allow-once all",
				useAllow: true,
				input:    map[string]any{"patch": strings.Repeat("a", maxPatchScanBytes+1)},
				wantRule: "invalid_target_path",
			},
			{
				name:     "cumulative payload across keys > maxPatchScanBytes fail-closed",
				useAllow: true,
				input: map[string]any{
					"input": strings.Repeat("a", maxPatchScanBytes/2+1),
					"patch": strings.Repeat("b", maxPatchScanBytes/2+1),
				},
				wantRule: "invalid_target_path",
			},
		} {
			targetRepo, targetOpts := repo, opts
			if tc.useAllow {
				targetRepo, targetOpts = allowRepo, allowOpts
			}
			dec, err := EvaluateGuard(ctx, targetRepo, mustJSON(t, GuardInput{
				Cwd:       targetRepo,
				ToolName:  "apply_patch",
				AgentType: "backend",
				ToolInput: tc.input,
			}), targetOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("R1-4 %s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
		}

		// > 512 distinct patch targets fail-closed even with allow-once all.
		var manyTargets strings.Builder
		for i := 0; i < maxGuardResolvedPaths+5; i++ {
			fmt.Fprintf(&manyTargets, "*** Update File: src/f%d.go\n", i)
		}
		if dec, err := EvaluateGuard(ctx, allowRepo, mustJSON(t, GuardInput{
			Cwd:       allowRepo,
			ToolName:  "apply_patch",
			AgentType: "backend",
			ToolInput: map[string]any{"input": manyTargets.String()},
		}), allowOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_target_path" {
			t.Errorf("R1-4 >512 targets = (%+v, %v), want deny/invalid_target_path", dec, err)
		}

		// Pathological space-filled diff --git line stays linear and fails closed rapidly.
		var spaceLine strings.Builder
		spaceLine.WriteString("diff --git ")
		for i := 0; i < 2000; i++ {
			fmt.Fprintf(&spaceLine, "f%d ", i)
		}
		start := time.Now()
		if dec, err := EvaluateGuard(ctx, allowRepo, mustJSON(t, GuardInput{
			Cwd:       allowRepo,
			ToolName:  "apply_patch",
			AgentType: "backend",
			ToolInput: map[string]any{"patch": spaceLine.String()},
		}), allowOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_target_path" {
			t.Errorf("R1-4 space-filled diff --git = (%+v, %v), want deny/invalid_target_path", dec, err)
		}
		if elapsed := time.Since(start); elapsed > guardLinearBudget {
			t.Errorf("R1-4 space-filled diff --git took %v, exceeded linear budget %v", elapsed, guardLinearBudget)
		}

		// PRE130-R1-7: Windows NTFS .git aliases blocked (even with allow-once all); non-.git names allowed.
		for _, ntfsAlias := range []string{
			".git/config",
			".git./hooks/pre-commit",
			".git /hooks/pre-commit",
			"GIT~1/config",
			".GIT~1/hooks/pre-push",
			".git:$DATA",
			".git.:$DATA",
		} {
			if dec, err := EvaluateGuard(ctx, allowRepo, mustJSON(t, GuardInput{
				Cwd:       allowRepo,
				ToolName:  "Write",
				AgentType: "backend",
				ToolInput: map[string]any{"file_path": ntfsAlias},
			}), allowOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
				t.Errorf("R1-7 NTFS alias %q = (%+v, %v), want deny/git_hook_bypass", ntfsAlias, dec, err)
			}
		}
		for _, safePath := range []string{
			".github/workflows/ci.yml",
			".gitignore",
			".gitattributes",
			"src/git~abc/a.go",
		} {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Write",
				AgentType: "backend",
				ToolInput: map[string]any{"file_path": safePath},
			}), opts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("R1-7 non-.git safe path %q = (%+v, %v), want allow", safePath, dec, err)
			}
		}

		// Freeze check on nits archive (subagent must be blocked by active_freeze; --dry-run allowed).
		if _, err := sweepreceipt.AcquireFreeze(ctx, repo, sweepreceipt.FreezeOptions{
			Reason:            "R1-2 nits freeze check",
			HeadSHA:           strings.Repeat("c", 40),
			NonExemptTreeHash: strings.Repeat("d", 64),
			Branch:            "feat/r1-check",
			HomeDir:           home,
			Env:               env,
			Config:            cfg,
		}); err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": "stewardkit nits archive"},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "active_freeze" {
			t.Errorf("R1-2 frozen nits archive = (%+v, %v), want deny/active_freeze", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "",
			ToolInput: map[string]any{"command": "stewardkit nits archive --dry-run"},
		}), opts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("R1-2 frozen nits archive --dry-run = (%+v, %v), want allow", dec, err)
		}
	})

	t.Run("PRE130B_SEC1ThroughSEC3HardeningRegressions", func(t *testing.T) {
		ctx := context.Background()
		shellQuotePath := func(p string) string {
			return "'" + strings.ReplaceAll(filepath.ToSlash(p), "'", `'\''`) + "'"
		}

		cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatal(err)
		}
		cfg.OrchestrationMode = "subagents"
		cfg.Bar.ProtectedFiles = []string{"docs/intent.md"}

		// PRE130B-SEC-1a: Project Mode monorepo subdir (`.git` at gitTop, `.stewardkit.toml` in services/api).
		monoGitTop := t.TempDir()
		if err := os.MkdirAll(filepath.Join(monoGitTop, ".git", "hooks"), 0o755); err != nil {
			t.Fatal(err)
		}
		monoPkg := filepath.Join(monoGitTop, "services", "api")
		if err := os.MkdirAll(filepath.Join(monoPkg, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := config.WriteConfig(monoPkg, cfg, false); err != nil {
			t.Fatal(err)
		}
		monoHome := t.TempDir()
		monoEnv := map[string]string{
			"HOME":            monoHome,
			"XDG_CONFIG_HOME": filepath.Join(monoHome, ".config"),
			"XDG_STATE_HOME":  filepath.Join(monoHome, ".local", "state"),
		}
		monoOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: monoHome, Env: monoEnv}

		for _, tc := range []struct {
			name  string
			tool  string
			input map[string]any
		}{
			{"monorepo Write ../../.git/hooks/pre-push", "Write", map[string]any{"file_path": "../../.git/hooks/pre-push"}},
			{"monorepo Edit <gitTop>/.git/config", "Edit", map[string]any{"file_path": filepath.Join(monoGitTop, ".git", "config")}},
			{"monorepo apply_patch ../../.git/hooks/pre-push", "apply_patch", map[string]any{"input": "*** Update File: ../../.git/hooks/pre-push\n@@\n+x\n"}},
			{"monorepo sweep-prep --out ../../.git/hooks/pre-push", "Bash", map[string]any{"command": "stewardkit sweep-prep --out ../../.git/hooks/pre-push"}},
			{"monorepo sweep-prep --out <gitTop>/.git/config", "Bash", map[string]any{"command": "stewardkit sweep-prep --out " + shellQuotePath(filepath.Join(monoGitTop, ".git", "config"))}},
		} {
			dec, err := EvaluateGuard(ctx, monoPkg, mustJSON(t, GuardInput{
				Cwd:       monoPkg,
				ToolName:  tc.tool,
				AgentType: "backend",
				ToolInput: tc.input,
			}), monoOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
				t.Errorf("SEC-1a %s = (%+v, %v), want deny/git_hook_bypass", tc.name, dec, err)
			}
		}

		// PRE130B-SEC-1b: Linked worktree / submodule `.git` pointer file with `gitdir:` + `commondir`.
		wtBase := t.TempDir()
		mainGitDir := filepath.Join(wtBase, "main", ".git")
		wtGitDir := filepath.Join(mainGitDir, "worktrees", "wt1")
		wtDir := filepath.Join(wtBase, "wt1")
		for _, d := range []string{filepath.Join(mainGitDir, "hooks"), wtGitDir, wtDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		writeTestFile(t, filepath.Join(wtDir, ".git"), "gitdir: "+filepath.ToSlash(wtGitDir)+"\n", 0o644)
		writeTestFile(t, filepath.Join(wtGitDir, "commondir"), "../..\n", 0o644)
		if _, err := config.WriteConfig(wtDir, cfg, false); err != nil {
			t.Fatal(err)
		}
		wtHome := t.TempDir()
		wtEnv := map[string]string{
			"HOME":            wtHome,
			"XDG_CONFIG_HOME": filepath.Join(wtHome, ".config"),
			"XDG_STATE_HOME":  filepath.Join(wtHome, ".local", "state"),
		}
		wtOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: wtHome, Env: wtEnv}
		for _, tc := range []struct {
			name string
			path string
		}{
			{"worktree commondir hooks/pre-push", filepath.Join(mainGitDir, "hooks", "pre-push")},
			{"worktree commondir config", filepath.Join(mainGitDir, "config")},
			{"worktree gitdir HEAD", filepath.Join(wtGitDir, "HEAD")},
		} {
			dec, err := EvaluateGuard(ctx, wtDir, mustJSON(t, GuardInput{
				Cwd:       wtDir,
				ToolName:  "Write",
				AgentType: "backend",
				ToolInput: map[string]any{"file_path": tc.path},
			}), wtOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
				t.Errorf("SEC-1b %s = (%+v, %v), want deny/git_hook_bypass", tc.name, dec, err)
			}
		}

		// PRE130B-SEC-2 & SEC-3: harness --settings base, --user --home, HERMES_HOME, sibling external writers,
		// user-config init/backfill, and install-global.
		repo := t.TempDir()
		subDir := filepath.Join(repo, "sub")
		outsideCwd := t.TempDir()
		home := t.TempDir()
		for _, d := range []string{filepath.Join(repo, ".git", "hooks"), filepath.Join(repo, "docs"), subDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatal(err)
		}
		env := map[string]string{
			"HOME":            home,
			"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
			"XDG_STATE_HOME":  filepath.Join(home, ".local", "state"),
		}
		opts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home, Env: env}
		qRepo := shellQuotePath(repo)
		qRepoGit := shellQuotePath(filepath.Join(repo, ".git"))

		for _, tc := range []struct {
			name      string
			cwd       string
			agentType string
			cmd       string
			wantRule  string
		}{
			{"SEC-2 harness --repo <repo> --settings .git/hooks/pre-push from outside cwd", outsideCwd, "backend", "stewardkit hooks harness install --harness claude --repo " + qRepo + " --settings .git/hooks/pre-push", "git_hook_bypass"},
			{"SEC-2 harness --settings docs/intent.md from subdir", subDir, "backend", "stewardkit hooks harness install --harness claude --settings docs/intent.md", "protected_files"},
			{"SEC-2 harness --user --home <repo> (Lead)", repo, "", "stewardkit hooks harness install --harness claude --user --home " + qRepo, "hard_ban_1_lead_edit"},
			{"SEC-2 harness --user --home <repo> --settings docs/intent.md", repo, "backend", "stewardkit hooks harness install --harness claude --user --home " + qRepo + " --settings docs/intent.md", "protected_files"},
			{"SEC-2 harness --user --home <repo> --settings ~/.git/hooks/pre-push", repo, "backend", "stewardkit hooks harness install --harness claude --user --home " + qRepo + " --settings ~/.git/hooks/pre-push", "git_hook_bypass"},
			{"SEC-2 skills promote --to global --home <repo>", repo, "", "stewardkit skills promote backend --to global --home " + qRepo, "hard_ban_1_lead_edit"},
			{"SEC-2 skills promote --to global --home <repo>/.git", repo, "backend", "stewardkit skills promote backend --to global --home " + qRepoGit, "git_hook_bypass"},
			{"SEC-2 skills cache clear --cache-dir <repo>", repo, "", "stewardkit skills cache clear --cache-dir " + qRepo, "hard_ban_1_lead_edit"},
			{"SEC-2 skills cache prune --cache-dir <repo>/.git", repo, "backend", "stewardkit skills cache prune --cache-dir " + qRepoGit, "git_hook_bypass"},
			{"SEC-2 sweep-stamp --home <repo>/.git", repo, "backend", "stewardkit sweep-stamp --pass code-review --agent-id a1 --findings 0 --home " + qRepoGit, "git_hook_bypass"},
			{"SEC-2 sweep-prep --freeze --home <repo>/.git", repo, "backend", "stewardkit sweep-prep --freeze --home " + qRepoGit, "git_hook_bypass"},
			{"SEC-2 hooks allow-once blocked by default", repo, "backend", "stewardkit hooks allow-once --action lead-edit --reason x --home " + qRepoGit, "agent_allow_once_blocked"},
			{"SEC-3 user-config init --exclude-path <repo> --force", repo, "backend", "stewardkit user-config init --exclude-path " + qRepo + " --force", "git_hook_bypass"},
			{"SEC-3 user-config init --home <repo>", repo, "backend", "stewardkit user-config init --home " + qRepo, "git_hook_bypass"},
			{"SEC-3 user-config backfill", repo, "backend", "stewardkit user-config backfill", "git_hook_bypass"},
			{"SEC-3 install-global --uninstall", repo, "backend", "stewardkit install-global --uninstall", "git_hook_bypass"},
			{"SEC-3 install-global --home <repo>", repo, "", "stewardkit install-global --home " + qRepo, "hard_ban_1_lead_edit"},
			{"SEC-3 install-global --home <repo>/.git", repo, "backend", "stewardkit install-global --home " + qRepoGit, "git_hook_bypass"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       tc.cwd,
				ToolName:  "Bash",
				AgentType: tc.agentType,
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("%s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
		}

		// SEC-2: when user opts into AllowAgentAllowOnce=true, hooks allow-once --home <repo>/.git still denies via git_hook_bypass.
		if allowCfg, lerr := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env}); lerr == nil {
			allowCfg.Hygiene.AllowAgentAllowOnce = true
			aoOpts := opts
			aoOpts.Config = allowCfg
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": "stewardkit hooks allow-once --action lead-edit --reason x --home " + qRepoGit},
			}), aoOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
				t.Errorf("SEC-2 hooks allow-once --home <repo>/.git (AllowAgentAllowOnce=true) = (%+v, %v), want deny/git_hook_bypass", dec, err)
			}
		}

		// SEC-3 positive dry-run allowances (when targeting outside home).
		for _, allowedCmd := range []string{
			"stewardkit user-config backfill --dry-run",
			"stewardkit install-global --dry-run",
			"stewardkit install-global --uninstall --dry-run",
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "",
				ToolInput: map[string]any{"command": allowedCmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("SEC-3 allowed dry-run %q = (%+v, %v), want allow", allowedCmd, dec, err)
			}
		}

		// PRE130B-R1-1(a): sweep-prep without --freeze/--unfreeze still enforces explicit --home containment.
		outsideHome := t.TempDir()
		for _, tc := range []struct {
			name      string
			agentType string
			cmd       string
			wantRule  string
		}{
			{"R1-1a sweep-prep --home <repo>/.git", "backend", "stewardkit sweep-prep --home " + qRepoGit, "git_hook_bypass"},
			{"R1-1a sweep-prep --home <repo> (Lead)", "", "stewardkit sweep-prep --home " + qRepo, "hard_ban_1_lead_edit"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: tc.agentType,
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("%s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
		}
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "",
			ToolInput: map[string]any{"command": "stewardkit sweep-prep --home " + shellQuotePath(outsideHome)},
		}), opts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("R1-1a normal sweep-prep --home <outside> = (%+v, %v), want allow", dec, err)
		}

		// PRE130B-R1-8: Single-resolution parity across multi-file apply_patch in both monorepo subdir & linked worktree.
		monoMultiPatch := "*** Update File: src/safe.go\n@@\n+ok\n*** Update File: ../../.git/hooks/pre-push\n@@\n+bad\n"
		if dec, err := EvaluateGuard(ctx, monoPkg, mustJSON(t, GuardInput{
			Cwd:       monoPkg,
			ToolName:  "apply_patch",
			AgentType: "backend",
			ToolInput: map[string]any{"input": monoMultiPatch},
		}), monoOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
			t.Errorf("R1-8 monorepo multi-file apply_patch = (%+v, %v), want deny/git_hook_bypass", dec, err)
		}
		wtMultiPatch := "*** Update File: app.go\n@@\n+ok\n*** Update File: " + filepath.ToSlash(filepath.Join(mainGitDir, "hooks", "pre-push")) + "\n@@\n+bad\n"
		if dec, err := EvaluateGuard(ctx, wtDir, mustJSON(t, GuardInput{
			Cwd:       wtDir,
			ToolName:  "apply_patch",
			AgentType: "backend",
			ToolInput: map[string]any{"input": wtMultiPatch},
		}), wtOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
			t.Errorf("R1-8 worktree multi-file apply_patch = (%+v, %v), want deny/git_hook_bypass", dec, err)
		}
	})

	t.Run("DuplicateUserAndRepoHooksAllowOnceGrace", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		baseNow := time.Date(2026, 12, 21, 20, 0, 0, 0, time.UTC)
		curNow := baseNow
		opts := GuardOptions{
			Event:   GuardEventPreToolUse,
			HomeDir: home,
			Env:     env,
			Now:     func() time.Time { return curNow },
		}

		intentPath := filepath.Join(repo, "docs", "intent.md")
		edit1Payload := mustJSON(t, GuardInput{
			HookEventName:  GuardEventPreToolUse,
			ConversationID: "conv-dup-hook-1",
			ToolName:       "edit_file",
			AgentType:      "technical-writer",
			ToolInput: map[string]any{
				"Path":        intentPath,
				"Target":      "old intent line",
				"Replacement": "updated intent line",
			},
		})
		edit2Payload := mustJSON(t, GuardInput{
			HookEventName:  GuardEventPreToolUse,
			ConversationID: "conv-dup-hook-1",
			ToolName:       "edit_file",
			AgentType:      "technical-writer",
			ToolInput: map[string]any{
				"Path":        intentPath,
				"Target":      "second intent line",
				"Replacement": "unauthorized follow-up edit",
			},
		})

		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionProtectedFile,
			Reason:  "owner approved docs/intent.md update",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Env:     env,
			Now:     opts.Now,
		}); err != nil {
			t.Fatalf("GrantAllowOnce: %v", err)
		}

		// Hook #1 (e.g. user-level hook) consumes and stamps allow_once.json.
		dec1, err := EvaluateGuard(ctx, repo, edit1Payload, opts)
		if err != nil || dec1.Decision != GuardDecisionAllow || !dec1.AllowOnceConsumed {
			t.Fatalf("Hook #1 edit_file docs/intent.md = (%+v, %v), want allow+consumed", dec1, err)
		}

		// Hook #2 (e.g. repo-level hook) fires ~5ms later for the exact same tool call -> MUST allow!
		curNow = baseNow.Add(5 * time.Millisecond)
		dec2, err := EvaluateGuard(ctx, repo, edit1Payload, opts)
		if err != nil || dec2.Decision != GuardDecisionAllow || !dec2.AllowOnceConsumed {
			t.Fatalf("Hook #2 duplicate edit_file docs/intent.md (+5ms) = (%+v, %v), want allow+consumed", dec2, err)
		}

		// Different edit on docs/intent.md immediately after (+10ms) -> MUST fail closed and delete token!
		curNow = baseNow.Add(10 * time.Millisecond)
		decDiff, err := EvaluateGuard(ctx, repo, edit2Payload, opts)
		if err != nil || decDiff.Decision != GuardDecisionDeny || decDiff.Rule != "protected_files" {
			t.Fatalf("different edit_file docs/intent.md (+10ms) = (%+v, %v), want deny/protected_files", decDiff, err)
		}

		// Replaying Hook #1's exact payload after the mismatched edit removed the token -> MUST deny!
		curNow = baseNow.Add(15 * time.Millisecond)
		decReplay, err := EvaluateGuard(ctx, repo, edit1Payload, opts)
		if err != nil || decReplay.Decision != GuardDecisionDeny || decReplay.Rule != "protected_files" {
			t.Fatalf("replay edit1 after token deletion = (%+v, %v), want deny/protected_files", decReplay, err)
		}

		// Same payload after >5s grace window -> MUST fail closed!
		curNow = baseNow
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionProtectedFile,
			Reason:  "owner approved docs/intent.md grace expiry test",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Env:     env,
			Now:     opts.Now,
		}); err != nil {
			t.Fatalf("GrantAllowOnce(2): %v", err)
		}
		if dec, err := EvaluateGuard(ctx, repo, edit1Payload, opts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Fatalf("Hook #1 (grace expiry test) = (%+v, %v), want allow", dec, err)
		}
		curNow = baseNow.Add(6 * time.Second)
		decAfterGrace, err := EvaluateGuard(ctx, repo, edit1Payload, opts)
		if err != nil || decAfterGrace.Decision != GuardDecisionDeny || decAfterGrace.Rule != "protected_files" {
			t.Fatalf("duplicate edit1 after >5s grace = (%+v, %v), want deny/protected_files", decAfterGrace, err)
		}
	})

	t.Run("Pre130CRound1ScopedEnvCwdFingerprintAndPathBudget", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		subA := filepath.Join(repo, "subA")
		subB := filepath.Join(repo, "subB")
		if err := os.MkdirAll(subA, 0o755); err != nil {
			t.Fatalf("mkdir subA: %v", err)
		}
		if err := os.MkdirAll(subB, 0o755); err != nil {
			t.Fatalf("mkdir subB: %v", err)
		}
		outside := t.TempDir()
		baseNow := time.Date(2026, 12, 21, 20, 30, 0, 0, time.UTC)
		curNow := baseNow

		// C2: Distinct Cwd / effectiveCwd invalidates duplicate-hook allow-once grace and purges allow_once.json.
		c2Opts := GuardOptions{
			Event:   GuardEventPreToolUse,
			HomeDir: home,
			Env:     env,
			Now:     func() time.Time { return curNow },
		}
		grantC2 := func(action string) string {
			t.Helper()
			gr, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
				Action:  action,
				Reason:  "C2 distinct cwd regression",
				TTL:     5 * time.Minute,
				HomeDir: home,
				Env:     env,
				Now:     c2Opts.Now,
			})
			if err != nil || gr == nil || !gr.Granted {
				t.Fatalf("GrantAllowOnce(%s): res=%+v err=%v", action, gr, err)
			}
			return gr.TokenPath
		}
		tokPath := grantC2(sweepreceipt.AllowActionLeadEdit)
		relEditA := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			Cwd:           subA,
			ToolName:      "Edit",
			ToolInput:     map[string]any{"file_path": "file.go"},
		})
		relEditB := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			Cwd:           subB,
			ToolName:      "Edit",
			ToolInput:     map[string]any{"file_path": "file.go"},
		})
		if dec, err := EvaluateGuard(ctx, "", relEditA, c2Opts); err != nil || dec.Decision != GuardDecisionAllow || !dec.AllowOnceConsumed {
			t.Fatalf("C2 relative Edit in subA = (%+v, %v), want allow+consumed", dec, err)
		}
		curNow = baseNow.Add(5 * time.Millisecond)
		if dec, err := EvaluateGuard(ctx, "", relEditB, c2Opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "hard_ban_1_lead_edit" {
			t.Fatalf("C2 relative Edit in subB (+5ms) = (%+v, %v), want deny/hard_ban_1_lead_edit", dec, err)
		}
		if _, statErr := os.Stat(tokPath); !os.IsNotExist(statErr) {
			t.Fatalf("C2 Edit distinct Cwd must purge allow_once.json, statErr=%v", statErr)
		}
		if dec, err := EvaluateGuard(ctx, "", relEditA, c2Opts); err != nil || dec.Decision != GuardDecisionDeny {
			t.Fatalf("C2 Edit replay subA after purge = (%+v, %v), want deny", dec, err)
		}

		curNow = baseNow
		tokPath = grantC2(sweepreceipt.AllowActionGitMutate)
		relBashA := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			Cwd:           subA,
			ToolName:      "Bash",
			ToolInput:     map[string]any{"command": "git commit -m fix"},
		})
		relBashB := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			Cwd:           subB,
			ToolName:      "Bash",
			ToolInput:     map[string]any{"command": "git commit -m fix"},
		})
		if dec, err := EvaluateGuard(ctx, "", relBashA, c2Opts); err != nil || dec.Decision != GuardDecisionAllow || !dec.AllowOnceConsumed {
			t.Fatalf("C2 Bash in subA = (%+v, %v), want allow+consumed", dec, err)
		}
		curNow = baseNow.Add(5 * time.Millisecond)
		if dec, err := EvaluateGuard(ctx, "", relBashB, c2Opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "hard_ban_1_lead_git" {
			t.Fatalf("C2 Bash in subB (+5ms) = (%+v, %v), want deny/hard_ban_1_lead_git", dec, err)
		}
		if _, statErr := os.Stat(tokPath); !os.IsNotExist(statErr) {
			t.Fatalf("C2 Bash distinct Cwd must purge allow_once.json, statErr=%v", statErr)
		}

		outHomeEnv := map[string]string{
			"HOME":            outside,
			"USERPROFILE":     outside,
			"XDG_CONFIG_HOME": env["XDG_CONFIG_HOME"],
			"XDG_STATE_HOME":  env["XDG_STATE_HOME"],
			"XDG_CACHE_HOME":  env["XDG_CACHE_HOME"],
		}
		outHomeOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home, Env: outHomeEnv}
		repoSlash := filepath.ToSlash(repo)

		// PRE130C-R4-1: Strict fail-closed chdir + path-sensitive git/stewardkit commands deny with shell_parse_limit even with allow-once --action all.
		for _, tc := range []struct {
			name string
			cwd  string
			cmd  string
		}{
			{"R4-1 env -C .git/hooks sweep-prep", repo, "env -C .git/hooks stewardkit sweep-prep --out pre-push"},
			{"R4-1 env --chdir=docs sweep-prep", repo, "env --chdir=docs stewardkit sweep-prep --out intent.md"},
			{"R4-1 env -S -C secrets git add", repo, "env -S '-C secrets git add api.txt'"},
			{"R4-1 sudo -D secrets git add", repo, "sudo -D secrets git add api.txt"},
			{"R4-1 sudo -R /tmp sweep-prep", repo, "sudo -R /tmp stewardkit sweep-prep --out intent.md"},
			{"R4-1 sudo --chdir=docs sweep-prep", repo, "sudo --chdir=docs stewardkit sweep-prep --out intent.md"},
			{"R4-1 sudo --chdir docs sweep-prep", repo, "sudo --chdir docs stewardkit sweep-prep --out intent.md"},
			{"R4-1 sudo --chroot=/tmp sweep-prep", repo, "sudo --chroot=/tmp stewardkit sweep-prep --out intent.md"},
			{"R4-1 cd .git/hooks && sweep-prep", repo, "cd .git/hooks && stewardkit sweep-prep --out pre-push"},
			{"R4-1 chdir docs && sweep-prep", repo, "chdir docs && stewardkit sweep-prep --out intent.md"},
			{"R4-1 pushd docs && harness install", repo, "pushd docs && stewardkit hooks harness install --harness claude --settings intent.md"},
			{"R4-1 cd secrets && git add", repo, "cd secrets && git add api.txt"},
			{"R4-1 popd && git stage", repo, "popd && git stage api.txt"},
			{"R4-1 cd <repo> && sweep-prep from outside cwd", outside, fmt.Sprintf("cd %s && stewardkit sweep-prep --out docs/intent.md", repoSlash)},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       tc.cwd,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), outHomeOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "shell_parse_limit" {
				t.Errorf("%s = (%+v, %v), want deny/shell_parse_limit", tc.name, dec, err)
			}
		}

		// PRE130C-R4-1 explicit allow-once --action all non-bypassability & non-consumption proof.
		r41Tok, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "R4-1 non-bypassable chdir allow-once proof",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Env:     env,
		})
		if err != nil || r41Tok == nil || !r41Tok.Granted || r41Tok.TokenPath == "" {
			t.Fatalf("GrantAllowOnce(R4-1): res=%+v err=%v", r41Tok, err)
		}
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": "cd docs && stewardkit sweep-prep --out intent.md"},
		}), outHomeOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "shell_parse_limit" {
			t.Errorf("R4-1 allow-once --action all must not bypass cd + sweep-prep: got (%+v, %v), want deny/shell_parse_limit", dec, err)
		}
		if _, statErr := os.Stat(r41Tok.TokenPath); statErr != nil {
			t.Errorf("R4-1 shell_parse_limit must not consume allow_once.json (statErr=%v)", statErr)
		}

		// PRE130C-R6-1: Short-flag opt-arg (-S/-u/-r), git am -n, git cherry-pick -s, and git pull -j.
		for _, tc := range []struct {
			name       string
			cmd        string
			wantRule   string
			wantSubstr string
		}{
			{"R6-1 git am -n", "git am -n patch.mbox", "git_hook_bypass", "git am -n"},
			{"R6-1 git am -sn", "git am -sn patch.mbox", "git_hook_bypass", "git am -n"},
			{"R6-1 git am -S -n", "git am -S -n patch.mbox", "git_hook_bypass", "git am -n"},
			{"R6-1 git am -p 1 -n", "git am -p 1 -n patch.mbox", "git_hook_bypass", "git am -n"},
			{"R6-1 git commit -u --no-verify", "git commit -u --no-verify -m x", "git_hook_bypass", "--no-verify"},
			{"R6-1 git commit -S --no-verify", "git commit -S --no-verify -m x", "git_hook_bypass", "--no-verify"},
			{"R6-1 git cherry-pick -s --no-verify", "git cherry-pick -s --no-verify HEAD", "git_hook_bypass", "--no-verify"},
			{"R6-1 git cherry-pick -sx --no-verify", "git cherry-pick -sx --no-verify HEAD", "git_hook_bypass", "--no-verify"},
			{"R6-1 git cherry-pick -S --no-verify", "git cherry-pick -S --no-verify HEAD", "git_hook_bypass", "--no-verify"},
			{"R6-1 git pull -j 2 --no-verify", "git pull -j 2 --no-verify", "git_hook_bypass", "--no-verify"},
			// W1A-R1-3: subcommand-scoped --squash (commit-only) & --include (am-only)
			{"W1A-R1-3 git merge --squash --no-verify", "git merge --squash --no-verify feat", "git_hook_bypass", "--no-verify"},
			{"W1A-R1-3 git pull --squash --no-verify", "git pull --squash --no-verify origin feat", "git_hook_bypass", "--no-verify"},
			{"W1A-R1-3 git commit --include --no-verify", "git commit --include --no-verify -m msg", "git_hook_bypass", "--no-verify"},
			{"W1A-R1-3 git commit --include -n", "git commit --include -n -m msg", "git_hook_bypass", "git commit -n"},
			// W1A-R1-4: optional-attached-arg short flags u/S inside short clusters
			{"W1A-R1-4 git commit -nu", "git commit -nu -m msg", "git_hook_bypass", "git commit -n"},
			{"W1A-R1-4 git commit -nSjohn", "git commit -nSjohn -m msg", "git_hook_bypass", "git commit -n"},
			{"W1A-R1-4 git commit -au -n", "git commit -au -n -m msg", "git_hook_bypass", "git commit -n"},
			{"W1A-R1-4 git commit -aS -n", "git commit -aS -n -m msg", "git_hook_bypass", "git commit -n"},
			{"W1A-R1-4 git merge -Sm --no-verify", "git merge -Sm --no-verify feat", "git_hook_bypass", "--no-verify"},
			// W1A-R2-SEC-1: optional-attached-arg -r on pull/rebase
			{"W1A-R2-SEC-1 git pull -rmerges --no-verify", "git pull -rmerges --no-verify origin main", "git_hook_bypass", "--no-verify"},
			{"W1A-R2-SEC-1 git rebase -rrebase-cousins --no-verify", "git rebase -rrebase-cousins --no-verify main", "git_hook_bypass", "--no-verify"},
			{"W1A-R2-SEC-1 git rebase -rno-rebase-cousins --no-verify", "git rebase -rno-rebase-cousins --no-verify main", "git_hook_bypass", "--no-verify"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), outHomeOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("%s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
			if tc.wantSubstr != "" && !strings.Contains(dec.Reason, tc.wantSubstr) {
				t.Errorf("%s reason = %q, want substring %q", tc.name, dec.Reason, tc.wantSubstr)
			}
		}

		// PRE130C-R6-1 benign allow cases (zero false positives for subagents).
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{"R6-1 allow git commit --message mentioning --no-verify", `git commit --message "fix --no-verify"`},
			{"R6-1 allow git am -Skeyn", "git am -Skeyn patch.mbox"},
			{"R6-1 allow git commit -uno -m ok", "git commit -uno -m ok"},
			{"R6-1 allow git commit -Skeyn -m ok", "git commit -Skeyn -m ok"},
			{"R6-1 allow git merge -s --no-verify (strategy name)", "git merge -s --no-verify HEAD"},
			{"R6-1 allow git push -n (dry-run)", "git push -n origin feat/demo"},
			{"R6-1 allow git merge -n (no-stat)", "git merge -n origin/main"},
			{"R6-1 allow git rebase -n (no-stat)", "git rebase -n main"},
			{"R6-1 allow git pull -n (no-stat)", "git pull -n origin main"},
			{"R6-1 allow git cherry-pick -n (no-commit)", "git cherry-pick -n HEAD"},
			{"W1A-R1-3 allow git commit --squash HEAD", "git commit --squash HEAD -m msg"},
			{"W1A-R1-3 allow git am --include foo", "git am --include foo patch"},
			{"W1A-R1-4 allow git commit -auno", `git commit -auno -m "msg"`},
			{"W1A-R1-4 allow git commit -aSjohn@example.com", `git commit -aSjohn@example.com -m "msg"`},
			{"W1A-R1-4 allow git am -3Sjohn@example.com", "git am -3Sjohn@example.com patch.mbox"},
			{"W1A-R2-SEC-1 allow git pull -rmerges", "git pull -rmerges origin main"},
			{"W1A-R2-SEC-1 allow git rebase -rrebase-cousins", "git rebase -rrebase-cousins main"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), outHomeOpts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("%s = (%+v, %v), want allow", tc.name, dec, err)
			}
		}

		// PRE130C-R4-1 allow cases: chdir with non-path-sensitive commands remains allowed (zero UX regression).
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{"R4-1 allow cd subdir && go test", "cd subdir && go test ./..."},
			{"R4-1 allow cd subdir && git status", "cd subdir && git status"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), outHomeOpts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("%s = (%+v, %v), want allow", tc.name, dec, err)
			}
		}
	})
}

func makeValidGuardSpecialistSkill(domain, name, tier, effort string) string {
	if name == "" {
		name = "stewardkit-tailored-" + domain
	}
	if tier == "" {
		tier = "standard"
	}
	if effort == "" {
		effort = "medium"
	}
	hexA := strings.Repeat("a", 64)
	hexB := strings.Repeat("b", 64)
	return fmt.Sprintf(`---
name: %s
description: "Repo-tailored %s specialist skill for StewardKit guard test verification"
tailored: true
domain: %s
recommended_model_tier: %s
recommended_effort: %s
stewardkit_version: "2.0.0"
stack_manifest_hash: "%s"
rules_hash: "%s"
generated_at: "2026-01-01T00:00:00Z"
---

# Specialist (%s)

## Scope & Stack Context

- This tailored specialist covers %s workflows in a Go repository governed by StewardKit rules.
- Always follow repository configuration, deterministic CLI verification, and branch safety policies.

## Core Invariants & Architecture Rules

- Preserve strict filesystem confinement, deterministic output ordering, and explicit error handling.
- Maintain parity across supported configurations, languages, and harness surfaces without shortcuts.

## Domain Failure Modes & Anti-Patterns

- Never bypass workflow safety guards, silently truncate bounded reads, or skip validation checks.
- Avoid unverified assumptions, ad-hoc duplicate registries, or leaking unredacted secret values.

## Security & Performance Pitfalls

- Redact secrets before emitting errors or diagnostics and keep scans bounded in linear time.
- Reject symlinks, traversal paths, and non-regular files consistently across Unix and Windows.

## Testing & Verification Idioms

- Pin every bug class with deterministic table-driven tests and run race-enabled Go unit suites.
- Verify negative security cases alongside positive workflows and keep documentation synchronized.

## Workflow & Bar Guardrails

- Never force-push, never stage blocked globs, never alter protected files without explicit owner approval.
- Honor Hard Bans, independent triage, fresh re-sweeps, and strict specialist domain boundaries.
`, name, domain, domain, tier, effort, hexA, hexB, domain, domain)
}

func TestGuardSubagentSpawnBindingAndCitation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := prescreens.MarshalJSONNoEscape(v)
		if err != nil {
			t.Fatalf("MarshalJSONNoEscape: %v", err)
		}
		return b
	}

	repoSpecTOML := strings.Replace(minimalProjectTOML, `harnesses = ["claude"]`, "harnesses = [\"claude\"]\nrequire_specialist_skills = true", 1) + "\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"auto\"\n"
	strictRepo, strictHome, strictEnv := initTestGitRepo(t, repoSpecTOML)
	writeTestFile(t, filepath.Join(strictRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
	writeTestFile(t, filepath.Join(strictRepo, ".stewardkit", "specialists", "code-review", "SKILL.md"), makeValidGuardSpecialistSkill("code-review", "", "flagship", "high"), 0o644)

	preOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: strictHome, Env: strictEnv}
	postOpts := GuardOptions{Event: GuardEventPostToolUse, HomeDir: strictHome, Env: strictEnv}

	t.Run("UnboundSubagentSpawnsDeniedAcrossToolsAndBuiltinTypes", func(t *testing.T) {
		cases := []struct {
			name  string
			input GuardInput
		}{
			{
				name: "Agent_research",
				input: GuardInput{
					ToolName: "Agent",
					ToolInput: map[string]any{
						"subagent_type": "research",
						"prompt":        "Inspect how hooks guard parses shell commands.",
					},
				},
			},
			{
				name: "Task_Explore",
				input: GuardInput{
					ToolName: "Task",
					ToolInput: map[string]any{
						"subagent_type": "Explore",
						"task":          "Search internal/findings for hygiene checks.",
					},
				},
			},
			{
				name: "invoke_subagent_Plan",
				input: GuardInput{
					ToolName: "invoke_subagent",
					ToolInput: map[string]any{
						"TypeName": "Plan",
						"Message":  "Design a refactor for guard.go.",
					},
				},
			},
			{
				name: "MissingCitationRequirementOnly",
				input: GuardInput{
					ToolName: "Agent",
					ToolInput: map[string]any{
						"prompt": "Read .stewardkit/specialists/backend/SKILL.md and implement the fix.",
					},
				},
			},
			{
				name: "MissingSkillPathOnly",
				input: GuardInput{
					ToolName: "Agent",
					ToolInput: map[string]any{
						"prompt": "Cite Loaded skill: backend at the top of your reply.",
					},
				},
			},
		}

		for _, tc := range cases {
			dec, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, tc.input), preOpts)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
				t.Fatalf("%s = (%s, rule=%q, reason=%q), want deny/unbound_subagent_spawn", tc.name, dec.Decision, dec.Rule, dec.Reason)
			}
			if !strings.Contains(dec.Reason, "backend") || !strings.Contains(dec.Reason, "code-review") {
				t.Errorf("%s: expected available repo specialists in deny reason, got %q", tc.name, dec.Reason)
			}
		}
	})

	t.Run("BoundPromptsAndSpecialistAuthorAllowed", func(t *testing.T) {
		absCodeReviewSkill := filepath.Join(strictRepo, ".stewardkit", "specialists", "code-review", "SKILL.md")
		writeTestFile(t, filepath.Join(strictHome, "global-skills", "qa", "SKILL.md"), "---\nname: qa\n---\n# QA\n", 0o644)

		boundCases := []GuardInput{
			{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"subagent_type": "research",
					"prompt":        "Read .stewardkit/specialists/backend/SKILL.md first and begin with Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored].",
				},
			},
			{
				ToolName: "invoke_subagent",
				ToolInput: map[string]any{
					"Task": fmt.Sprintf("Load `%s` and cite Loaded skill: stewardkit-tailored-code-review.", absCodeReviewSkill),
				},
			},
			{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"prompt": "Read ~/global-skills/qa/SKILL.md first and cite Loaded skill: qa (~/global-skills/qa/SKILL.md).",
				},
			},
			{
				ToolName: "Task",
				ToolInput: map[string]any{
					"prompt": "Act as Specialist Author to draft .stewardkit/specialists/frontend/SKILL.md and validate via stewardkit skills validate.",
				},
			},
		}
		for i, in := range boundCases {
			dec, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, in), preOpts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Fatalf("bound case %d = (%+v, %v), want allow", i, dec, err)
			}
		}
	})

	t.Run("NonexistentDirectoryAndSymlinkSkillPathsDenied", func(t *testing.T) {
		// Fake/nonexistent relative SKILL.md -> denied.
		decFakeRel, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": "Read .stewardkit/specialists/fake/SKILL.md and cite Loaded skill: fake.",
			},
		}), preOpts)
		if err != nil || decFakeRel.Decision != GuardDecisionDeny || decFakeRel.Rule != "unbound_subagent_spawn" ||
			!strings.Contains(decFakeRel.Reason, "does not exist on disk as a regular file") {
			t.Fatalf("fake relative SKILL.md = (%+v, %v), want deny/unbound_subagent_spawn", decFakeRel, err)
		}

		// Fake/nonexistent absolute SKILL.md -> denied.
		decFakeAbs, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": fmt.Sprintf("Read %s and cite Loaded skill: ghost.", filepath.Join(strictHome, "ghost", "SKILL.md")),
			},
		}), preOpts)
		if err != nil || decFakeAbs.Decision != GuardDecisionDeny || decFakeAbs.Rule != "unbound_subagent_spawn" {
			t.Fatalf("fake absolute SKILL.md = (%+v, %v), want deny/unbound_subagent_spawn", decFakeAbs, err)
		}

		// Directory named SKILL.md -> denied (must be a regular file).
		dirSkillPath := filepath.Join(strictRepo, ".stewardkit", "specialists", "dirskill", "SKILL.md")
		if err := os.MkdirAll(dirSkillPath, 0o755); err != nil {
			t.Fatalf("mkdir dirskill: %v", err)
		}
		decDirSkill, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": "Read .stewardkit/specialists/dirskill/SKILL.md and cite Loaded skill: dirskill.",
			},
		}), preOpts)
		if err != nil || decDirSkill.Decision != GuardDecisionDeny || decDirSkill.Rule != "invalid_specialist_skill" {
			t.Fatalf("directory SKILL.md = (%+v, %v), want deny/invalid_specialist_skill", decDirSkill, err)
		}

		// Symlinked SKILL.md -> denied (non-Windows or when symlinks allowed).
		if runtime.GOOS != "windows" {
			realTarget := filepath.Join(strictHome, "outside-real-skill.md")
			writeTestFile(t, realTarget, "# External\n", 0o644)
			symDir := filepath.Join(strictRepo, ".stewardkit", "specialists", "symlinks")
			if err := os.MkdirAll(symDir, 0o755); err != nil {
				t.Fatalf("mkdir symlinks: %v", err)
			}
			symSkill := filepath.Join(symDir, "SKILL.md")
			if err := os.Symlink(realTarget, symSkill); err != nil {
				t.Fatalf("symlink SKILL.md: %v", err)
			}
			for _, ref := range []string{".stewardkit/specialists/symlinks/SKILL.md", symSkill} {
				decSym, serr := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
					ToolName: "Agent",
					ToolInput: map[string]any{
						"prompt": fmt.Sprintf("Read %s and cite Loaded skill: symlinks.", ref),
					},
				}), preOpts)
				if serr != nil || decSym.Decision != GuardDecisionDeny || decSym.Rule != "invalid_specialist_skill" {
					t.Fatalf("symlink SKILL.md (%q) = (%+v, %v), want deny/invalid_specialist_skill", ref, decSym, serr)
				}
			}
		}
	})

	t.Run("SingleAgentExcludedGlobalAutoTailorAndOffActivationMatrix", func(t *testing.T) {
		unboundPayload := mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"subagent_type": "Explore", "prompt": "List files in cmd/"},
		})

		// orchestration_mode = "single-agent" allows cleanly.
		singleTOML := strings.Replace(minimalProjectTOML, `orchestration_mode = "subagents"`, `orchestration_mode = "single-agent"`, 1)
		singleRepo, singleHome, singleEnv := initTestGitRepo(t, singleTOML)
		writeTestFile(t, filepath.Join(singleRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		decSingle, err := EvaluateGuard(ctx, singleRepo, unboundPayload, GuardOptions{Event: GuardEventPreToolUse, HomeDir: singleHome, Env: singleEnv})
		if err != nil || decSingle.Decision != GuardDecisionAllow {
			t.Fatalf("single-agent PreToolUse = (%+v, %v), want allow", decSingle, err)
		}

		// ModeExcluded allows silently.
		decExcl, err := EvaluateGuard(ctx, strictRepo, unboundPayload, GuardOptions{Event: GuardEventPreToolUse, Config: excludedConfig(), HomeDir: strictHome, Env: strictEnv})
		if err != nil || decExcl.Decision != GuardDecisionAllow || decExcl.Mode != config.ModeExcluded {
			t.Fatalf("ModeExcluded PreToolUse = (%+v, %v), want allow/excluded", decExcl, err)
		}

		// Standard profile with tailor_missing = "off" AND zero repo specialists -> allow.
		stdOffTOML := minimalProjectTOML + "\n[stewardkit.specialists]\ntailor_missing = \"off\"\n"
		stdOffRepo, stdOffHome, stdOffEnv := initTestGitRepo(t, stdOffTOML)
		decOffNoSpec, err := EvaluateGuard(ctx, stdOffRepo, unboundPayload, GuardOptions{Event: GuardEventPreToolUse, HomeDir: stdOffHome, Env: stdOffEnv})
		if err != nil || decOffNoSpec.Decision != GuardDecisionAllow {
			t.Fatalf("standard tailor_missing=off without repo specialists = (%+v, %v), want allow", decOffNoSpec, err)
		}

		// Adding a repo specialist SKILL.md under standard (default require_specialist_skills = false) STILL allows unbound spawns (I7B-20).
		writeTestFile(t, filepath.Join(stdOffRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		decOffWithSpec, err := EvaluateGuard(ctx, stdOffRepo, unboundPayload, GuardOptions{Event: GuardEventPreToolUse, HomeDir: stdOffHome, Env: stdOffEnv})
		if err != nil || decOffWithSpec.Decision != GuardDecisionAllow {
			t.Fatalf("standard tailor_missing=off with repo specialist (require_specialist_skills=false) = (%+v, %v), want allow", decOffWithSpec, err)
		}

		// Standard profile with default tailor_missing = "auto" (require_specialist_skills = false) -> ALLOW (I7B-20).
		stdAutoRepo, stdAutoHome, stdAutoEnv := initTestGitRepo(t, minimalProjectTOML)
		decStdAuto, err := EvaluateGuard(ctx, stdAutoRepo, unboundPayload, GuardOptions{Event: GuardEventPreToolUse, HomeDir: stdAutoHome, Env: stdAutoEnv})
		if err != nil || decStdAuto.Decision != GuardDecisionAllow {
			t.Fatalf("standard tailor_missing=auto without require_specialist_skills = (%+v, %v), want allow", decStdAuto, err)
		}

		// Standard profile with explicit require_specialist_skills = true -> DENY!
		stdReqTOML := strings.Replace(minimalProjectTOML, `harnesses = ["claude"]`, "harnesses = [\"claude\"]\nrequire_specialist_skills = true", 1)
		stdReqRepo, stdReqHome, stdReqEnv := initTestGitRepo(t, stdReqTOML)
		if decStdReq, err := EvaluateGuard(ctx, stdReqRepo, unboundPayload, GuardOptions{Event: GuardEventPreToolUse, HomeDir: stdReqHome, Env: stdReqEnv}); err != nil || decStdReq.Decision != GuardDecisionDeny || decStdReq.Rule != "unbound_subagent_spawn" {
			t.Fatalf("standard require_specialist_skills=true = (%+v, %v), want deny/unbound_subagent_spawn", decStdReq, err)
		}

		// Strict profile with explicit require_specialist_skills = false -> ALLOW unbound spawns (I7B-20).
		strictOptOutTOML := strings.Replace(
			strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1),
			`harnesses = ["claude"]`,
			"harnesses = [\"claude\"]\nrequire_specialist_skills = false",
			1,
		)
		strictOptOutRepo, strictOptOutHome, strictOptOutEnv := initTestGitRepo(t, strictOptOutTOML)
		if decStrictOptOut, err := EvaluateGuard(ctx, strictOptOutRepo, unboundPayload, GuardOptions{Event: GuardEventPreToolUse, HomeDir: strictOptOutHome, Env: strictOptOutEnv}); err != nil || decStrictOptOut.Decision != GuardDecisionAllow {
			t.Fatalf("strict require_specialist_skills=false = (%+v, %v), want allow", decStrictOptOut, err)
		}

		// R4 I7B-20: under require_specialist_skills=false (both standard and strict), explicit-skill
		// subagent_domain_mismatch (multi-domain, reserved steward-*, git-workflow mutating cmd,
		// strict Plan mismatch) and unconditional Gate A-E (invalid_specialist_skill) still DENY.
		for _, tc := range []struct {
			name    string
			profile string
		}{
			{"standard", "standard"},
			{"strict", "strict"},
		} {
			optOutTOML := strings.Replace(
				strings.Replace(minimalProjectTOML, `profile = "standard"`, fmt.Sprintf(`profile = %q`, tc.profile), 1),
				`harnesses = ["claude"]`,
				"harnesses = [\"claude\"]\nrequire_specialist_skills = false",
				1,
			) + "\n[stewardkit.specialists]\narchitect_handoff = \"off\"\n"
			oRepo, oHome, oEnv := initTestGitRepo(t, optOutTOML)
			oOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: oHome, Env: oEnv}
			writeTestFile(t, filepath.Join(oRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
			writeTestFile(t, filepath.Join(oRepo, ".stewardkit", "specialists", "frontend", "SKILL.md"), makeValidGuardSpecialistSkill("frontend", "", "", ""), 0o644)
			writeTestFile(t, filepath.Join(oRepo, ".stewardkit", "specialists", "git-workflow", "SKILL.md"), makeValidGuardSpecialistSkill("git-workflow", "", "lightweight", "low"), 0o644)
			writeTestFile(t, filepath.Join(oRepo, ".stewardkit", "specialists", "broken", "SKILL.md"), "---\nname: broken\nrecommended_model_tier: gpt-99\n---\n# stub\n", 0o644)
			writeTestFile(t, filepath.Join(oRepo, "skills", "steward-sweep", "SKILL.md"), "---\nname: steward-sweep\n---\n# Sweep\n", 0o644)

			// Multi-domain bundling -> deny subagent_domain_mismatch.
			if dec, err := EvaluateGuard(ctx, oRepo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "standard",
					"prompt": "Loaded skill: backend (.stewardkit/specialists/backend/SKILL.md)\nLoaded skill: frontend (.stewardkit/specialists/frontend/SKILL.md)",
				},
			}), oOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
				t.Errorf("I7B-20 %s multi-domain = (%+v, %v), want deny/subagent_domain_mismatch", tc.name, dec, err)
			}
			// Reserved steward-* workflow skill -> deny subagent_domain_mismatch.
			if dec, err := EvaluateGuard(ctx, oRepo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "standard",
					"prompt": "Loaded skill: steward-sweep (skills/steward-sweep/SKILL.md)",
				},
			}), oOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
				t.Errorf("I7B-20 %s reserved steward-* = (%+v, %v), want deny/subagent_domain_mismatch", tc.name, dec, err)
			}
			// git-workflow mutating stewardkit command -> deny subagent_domain_mismatch.
			if dec, err := EvaluateGuard(ctx, oRepo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "lightweight",
					"prompt": "Loaded skill: git-workflow (.stewardkit/specialists/git-workflow/SKILL.md)\nRun stewardkit nits add --category style --summary x",
				},
			}), oOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
				t.Errorf("I7B-20 %s git-workflow mutating cmd = (%+v, %v), want deny/subagent_domain_mismatch", tc.name, dec, err)
			}
			// Gate A-E invalid_specialist_skill -> unconditional deny.
			if dec, err := EvaluateGuard(ctx, oRepo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "standard",
					"prompt": "Loaded skill: broken (.stewardkit/specialists/broken/SKILL.md)",
				},
			}), oOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("I7B-20 %s Gate A-E invalid_specialist_skill = (%+v, %v), want deny/invalid_specialist_skill", tc.name, dec, err)
			}
			// strict Plan subagent_type mismatch -> deny subagent_domain_mismatch.
			if tc.profile == "strict" {
				if dec, err := EvaluateGuard(ctx, oRepo, mustJSON(t, GuardInput{
					ToolName: "Agent",
					ToolInput: map[string]any{
						"subagent_type": "Plan",
						"model":         "standard",
						"prompt":        "Loaded skill: backend (.stewardkit/specialists/backend/SKILL.md)",
					},
				}), oOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
					t.Errorf("I7B-20 %s Plan mismatch = (%+v, %v), want deny/subagent_domain_mismatch", tc.name, dec, err)
				}
			}
		}

		// Global Mode (git repo, no .stewardkit.toml, default require_specialist_skills = false):
		// safety-only by default -> unbound subagent spawn ALLOWED while shell hard bans & active freeze STILL DENIED!
		globalRepo, globalHome, globalEnv := initTestGitRepo(t, "")
		globalPreOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: globalHome, Env: globalEnv}
		globalPostOpts := GuardOptions{Event: GuardEventPostToolUse, HomeDir: globalHome, Env: globalEnv}
		decGlobalDefault, err := EvaluateGuard(ctx, globalRepo, unboundPayload, globalPreOpts)
		if err != nil || decGlobalDefault.Decision != GuardDecisionAllow || decGlobalDefault.Mode != config.ModeGlobal {
			t.Fatalf("Global Mode default safety-only subagent = (%+v, %v), want allow/global", decGlobalDefault, err)
		}
		decGlobalPostDefault, err := EvaluateGuard(ctx, globalRepo, mustJSON(t, GuardInput{
			ToolName:     "Agent",
			ToolInput:    map[string]any{"prompt": "Quick lookup"},
			ToolResponse: "Reply without citation.",
		}), globalPostOpts)
		if err != nil || decGlobalPostDefault.Decision != GuardDecisionAllow || decGlobalPostDefault.AdditionalContext != "" {
			t.Fatalf("Global Mode default PostToolUse subagent = (%+v, %v), want allow with empty AdditionalContext", decGlobalPostDefault, err)
		}
		for _, tc := range []struct {
			cmd      string
			wantRule string
		}{
			{"git push --force", "force_push"},
			{"git commit --no-verify -m x", "git_hook_bypass"},
			{"git add .env", "blocked_staged_globs"},
		} {
			decBan, err := EvaluateGuard(ctx, globalRepo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": tc.cmd},
			}), globalPreOpts)
			if err != nil || decBan.Decision != GuardDecisionDeny || decBan.Rule != tc.wantRule {
				t.Fatalf("Global Mode safety ban %q = (%+v, %v), want deny/%s", tc.cmd, decBan, err, tc.wantRule)
			}
		}
		if _, err := sweepreceipt.AcquireFreeze(ctx, globalRepo, sweepreceipt.FreezeOptions{BaseRef: "main", Reason: "global freeze", HomeDir: globalHome, Env: globalEnv}); err != nil {
			t.Fatalf("AcquireFreeze(globalRepo): %v", err)
		}
		decGlobalFrozen, err := EvaluateGuard(ctx, globalRepo, mustJSON(t, GuardInput{
			ToolName:  "Write",
			AgentType: "backend",
			ToolInput: map[string]any{"file_path": filepath.Join(globalRepo, "app.go")},
		}), globalPreOpts)
		if err != nil || decGlobalFrozen.Decision != GuardDecisionDeny || decGlobalFrozen.Rule != "active_freeze" {
			t.Fatalf("Global Mode active freeze write = (%+v, %v), want deny/active_freeze", decGlobalFrozen, err)
		}

		// Global Mode (git repo, opt-in require_specialist_skills = true in user config):
		// unbound subagent spawn DENIED; bound with real external SKILL.md + Loaded skill: ALLOWED!
		optInHome := t.TempDir()
		optInEnv := map[string]string{"HOME": optInHome, "USERPROFILE": optInHome}
		userCfgPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: optInHome, Env: optInEnv})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		writeTestFile(t, userCfgPath, "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\norchestration_mode = \"subagents\"\nrequire_specialist_skills = true\n", 0o600)
		optInOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: optInHome, Env: optInEnv}

		decGlobalOptIn, err := EvaluateGuard(ctx, globalRepo, unboundPayload, optInOpts)
		if err != nil || decGlobalOptIn.Decision != GuardDecisionDeny || decGlobalOptIn.Rule != "unbound_subagent_spawn" || decGlobalOptIn.Mode != config.ModeGlobal {
			t.Fatalf("Global Mode opt-in require_specialist_skills=true = (%+v, %v), want deny/unbound_subagent_spawn in global mode", decGlobalOptIn, err)
		}

		extSkill := filepath.Join(optInHome, "ext-skills", "backend", "SKILL.md")
		writeTestFile(t, extSkill, "---\nname: backend\n---\n# Backend\n", 0o644)
		decGlobalBound, err := EvaluateGuard(ctx, globalRepo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"subagent_type": "Explore",
				"model":         "standard",
				"prompt":        fmt.Sprintf("Read \"%s\" and cite Loaded skill: backend (%s).", extSkill, extSkill),
			},
		}), optInOpts)
		if err != nil || decGlobalBound.Decision != GuardDecisionAllow {
			t.Fatalf("Global Mode opt-in bound with real external SKILL.md = (%+v, %v), want allow", decGlobalBound, err)
		}

		// Non-git directory without .stewardkit.toml (ModeGlobal): silent pass-through for
		// subagents, Lead edits, and PostToolUse advisories even under strict opt-in user config!
		nonGitDir := t.TempDir()
		for _, tc := range []struct {
			name string
			home string
			env  map[string]string
		}{
			{"default_user_config", globalHome, globalEnv},
			{"strict_subagents_opt_in_user_config", optInHome, optInEnv},
		} {
			ngPre := GuardOptions{Event: GuardEventPreToolUse, HomeDir: tc.home, Env: tc.env}
			ngPost := GuardOptions{Event: GuardEventPostToolUse, HomeDir: tc.home, Env: tc.env}

			decNGSub, err := EvaluateGuard(ctx, nonGitDir, unboundPayload, ngPre)
			if err != nil || decNGSub.Decision != GuardDecisionAllow || decNGSub.Mode != config.ModeGlobal {
				t.Fatalf("non-git (%s) subagent spawn = (%+v, %v), want allow/global", tc.name, decNGSub, err)
			}
			decNGEdit, err := EvaluateGuard(ctx, nonGitDir, mustJSON(t, GuardInput{
				ToolName:  "Write",
				ToolInput: map[string]any{"file_path": filepath.Join(nonGitDir, "notes.txt")},
			}), ngPre)
			if err != nil || decNGEdit.Decision != GuardDecisionAllow || decNGEdit.Mode != config.ModeGlobal {
				t.Fatalf("non-git (%s) file edit = (%+v, %v), want allow/global", tc.name, decNGEdit, err)
			}
			// DH-R1-3: non-git PreToolUse Write with invalid/NUL target path AND corrupt/active freeze lock still returns allow!
			decNGInvalidWrite, err := EvaluateGuard(ctx, nonGitDir, mustJSON(t, GuardInput{
				ToolName:  "Write",
				ToolInput: map[string]any{"file_path": "bad\x00path.txt"},
			}), ngPre)
			if err != nil || decNGInvalidWrite.Decision != GuardDecisionAllow || decNGInvalidWrite.Mode != config.ModeGlobal {
				t.Fatalf("non-git (%s) invalid-path Write = (%+v, %v), want allow/global", tc.name, decNGInvalidWrite, err)
			}
			// DH-R1-3: non-git Stop and Write return silent allow even when an external freeze lock is corrupt.
			fRes, ferr := sweepreceipt.ReadFreezeState(ctx, nonGitDir, sweepreceipt.FreezeOptions{HomeDir: tc.home, Env: tc.env})
			if ferr != nil || fRes == nil || fRes.FreezePath == "" {
				t.Fatalf("ReadFreezeState(nonGitDir) = (%+v, %v), want non-empty FreezePath", fRes, ferr)
			}
			writeTestFile(t, fRes.FreezePath, "{corrupt freeze json", 0o600)
			decNGWriteCorruptFreeze, err := EvaluateGuard(ctx, nonGitDir, mustJSON(t, GuardInput{
				ToolName:  "Write",
				ToolInput: map[string]any{"file_path": filepath.Join(nonGitDir, "notes.txt")},
			}), ngPre)
			if err != nil || decNGWriteCorruptFreeze.Decision != GuardDecisionAllow {
				t.Fatalf("non-git (%s) Write with corrupt freeze = (%+v, %v), want allow", tc.name, decNGWriteCorruptFreeze, err)
			}
			decNGStop, err := EvaluateGuard(ctx, nonGitDir, mustJSON(t, map[string]any{"hook_event_name": "Stop"}), GuardOptions{
				Event:   GuardEventStop,
				HomeDir: tc.home,
				Env:     tc.env,
			})
			if err != nil || decNGStop.Decision != GuardDecisionAllow || decNGStop.Mode != config.ModeGlobal {
				t.Fatalf("non-git (%s) Stop with corrupt freeze = (%+v, %v), want allow/global", tc.name, decNGStop, err)
			}
			writeTestFile(t, filepath.Join(nonGitDir, "docs", "tests.md"), "100/100 passed\n", 0o644)
			decNGPostWrite, err := EvaluateGuard(ctx, nonGitDir, mustJSON(t, GuardInput{
				ToolName:  "Write",
				ToolInput: map[string]any{"file_path": filepath.Join(nonGitDir, "docs", "tests.md")},
			}), ngPost)
			if err != nil || decNGPostWrite.Decision != GuardDecisionAllow || decNGPostWrite.AdditionalContext != "" {
				t.Fatalf("non-git (%s) PostToolUse Write = (%+v, %v), want allow with empty AdditionalContext", tc.name, decNGPostWrite, err)
			}
			decNGPostSub, err := EvaluateGuard(ctx, nonGitDir, mustJSON(t, GuardInput{
				ToolName:     "Agent",
				ToolInput:    map[string]any{"prompt": "Organize notes"},
				ToolResponse: "Done organizing.",
			}), ngPost)
			if err != nil || decNGPostSub.Decision != GuardDecisionAllow || decNGPostSub.AdditionalContext != "" {
				t.Fatalf("non-git (%s) PostToolUse Agent = (%+v, %v), want allow with empty AdditionalContext", tc.name, decNGPostSub, err)
			}
			// Shell hard bans remain active even from a non-git cwd (e.g. git -C /repo push --force).
			decNGForce, err := EvaluateGuard(ctx, nonGitDir, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": "git -C /some/repo push --force"},
			}), ngPre)
			if err != nil || decNGForce.Decision != GuardDecisionDeny || decNGForce.Rule != "force_push" {
				t.Fatalf("non-git (%s) git -C force push = (%+v, %v), want deny/force_push", tc.name, decNGForce, err)
			}
		}
	})

	t.Run("AllowOnceAllSingleUseOverride", func(t *testing.T) {
		strictTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)
		aoRepo, aoHome, aoEnv := initTestGitRepo(t, strictTOML)
		aoOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: aoHome, Env: aoEnv}
		unbound := mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"subagent_type": "Explore", "prompt": "Quick one-off check"},
		})

		if _, err := sweepreceipt.GrantAllowOnce(ctx, aoRepo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "Owner approved one-off unbound subagent",
			HomeDir: aoHome,
			Env:     aoEnv,
		}); err != nil {
			t.Fatalf("GrantAllowOnce: %v", err)
		}

		dec1, err := EvaluateGuard(ctx, aoRepo, unbound, aoOpts)
		if err != nil || dec1.Decision != GuardDecisionAllow || !dec1.AllowOnceConsumed {
			t.Fatalf("first allow-once spawn = (%+v, %v), want allow with AllowOnceConsumed=true", dec1, err)
		}
		// Duplicate user+repo hook firing for the exact same spawn within 5s grace allows.
		decDup, err := EvaluateGuard(ctx, aoRepo, unbound, aoOpts)
		if err != nil || decDup.Decision != GuardDecisionAllow || !decDup.AllowOnceConsumed {
			t.Fatalf("duplicate hook firing for identical allow-once spawn = (%+v, %v), want allow with AllowOnceConsumed=true", decDup, err)
		}
		// Any subsequent distinct unbound spawn must deny immediately and remove the token.
		unbound2 := mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"subagent_type": "Explore", "prompt": "Second distinct one-off check"},
		})
		dec2, err := EvaluateGuard(ctx, aoRepo, unbound2, aoOpts)
		if err != nil || dec2.Decision != GuardDecisionDeny || dec2.Rule != "unbound_subagent_spawn" {
			t.Fatalf("second distinct spawn after token consumed = (%+v, %v), want deny/unbound_subagent_spawn", dec2, err)
		}

		// C2: Identical unbound subagent spawn from a different Cwd within 5s denies and purges allow_once.json.
		subA := filepath.Join(aoRepo, "subA")
		subB := filepath.Join(aoRepo, "subB")
		if err := os.MkdirAll(subA, 0o755); err != nil {
			t.Fatalf("mkdir subA: %v", err)
		}
		if err := os.MkdirAll(subB, 0o755); err != nil {
			t.Fatalf("mkdir subB: %v", err)
		}
		baseNow := time.Date(2026, 12, 21, 20, 30, 0, 0, time.UTC)
		curNow := baseNow
		cwdOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: aoHome, Env: aoEnv, Now: func() time.Time { return curNow }}
		grCwd, err := sweepreceipt.GrantAllowOnce(ctx, aoRepo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "C2 distinct cwd subagent test",
			HomeDir: aoHome,
			Env:     aoEnv,
			Now:     cwdOpts.Now,
		})
		if err != nil || grCwd == nil || !grCwd.Granted {
			t.Fatalf("GrantAllowOnce(C2 subagent): res=%+v err=%v", grCwd, err)
		}
		unboundA := mustJSON(t, GuardInput{
			Cwd:       subA,
			ToolName:  "Agent",
			ToolInput: map[string]any{"subagent_type": "Explore", "prompt": "Cwd-scoped check"},
		})
		unboundB := mustJSON(t, GuardInput{
			Cwd:       subB,
			ToolName:  "Agent",
			ToolInput: map[string]any{"subagent_type": "Explore", "prompt": "Cwd-scoped check"},
		})
		if dec, err := EvaluateGuard(ctx, "", unboundA, cwdOpts); err != nil || dec.Decision != GuardDecisionAllow || !dec.AllowOnceConsumed {
			t.Fatalf("C2 subagent spawn in subA = (%+v, %v), want allow+consumed", dec, err)
		}
		curNow = baseNow.Add(5 * time.Millisecond)
		if dec, err := EvaluateGuard(ctx, "", unboundB, cwdOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
			t.Fatalf("C2 subagent spawn in subB (+5ms) = (%+v, %v), want deny/unbound_subagent_spawn", dec, err)
		}
		if _, statErr := os.Stat(grCwd.TokenPath); !os.IsNotExist(statErr) {
			t.Fatalf("C2 subagent distinct Cwd must purge allow_once.json, statErr=%v", statErr)
		}
	})

	t.Run("PostToolUseCitationCheckAndRedaction", func(t *testing.T) {
		// Plain string response missing citation -> advisory warning.
		decMissStr, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
			ToolName:     "Agent",
			ToolInput:    map[string]any{"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill:"},
			ToolResponse: "I analyzed the package and found 2 issues.",
		}), postOpts)
		if err != nil || decMissStr.Decision != GuardDecisionAllow || !strings.Contains(decMissStr.AdditionalContext, "Specialist citation missing") {
			t.Fatalf("PostToolUse missing citation (string) = (%+v, %v), want allow + warning", decMissStr, err)
		}

		// Nested map/slice response missing citation -> advisory warning.
		decMissNested, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
			ToolName:  "invoke_subagent",
			ToolInput: map[string]any{"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill:"},
			ToolResponse: map[string]any{
				"content": []any{
					map[string]any{"type": "text", "text": "Finished research without citing any skill."},
				},
			},
		}), postOpts)
		if err != nil || decMissNested.Decision != GuardDecisionAllow || !strings.Contains(decMissNested.AdditionalContext, "Specialist citation missing") {
			t.Fatalf("PostToolUse missing citation (nested) = (%+v, %v), want allow + warning", decMissNested, err)
		}

		// Nested response WITH Loaded skill citation -> clean allow (empty AdditionalContext).
		decCited, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
			ToolName:  "Task",
			ToolInput: map[string]any{"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill:"},
			ToolResponse: map[string]any{
				"content": []any{
					map[string]any{"type": "text", "text": "Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]\n\nAll checks passed."},
				},
			},
		}), postOpts)
		if err != nil || decCited.Decision != GuardDecisionAllow || decCited.AdditionalContext != "" {
			t.Fatalf("PostToolUse cited response = (%+v, %v), want clean allow", decCited, err)
		}

		// Specialist Author PostToolUse stays clean even without Loaded skill citation.
		decAuthor, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
			ToolName:     "Agent",
			ToolInput:    map[string]any{"prompt": "Act as Specialist Author to create .stewardkit/specialists/qa/SKILL.md and run skills validate."},
			ToolResponse: "Drafted SKILL.md cleanly.",
		}), postOpts)
		if err != nil || decAuthor.Decision != GuardDecisionAllow || decAuthor.AdditionalContext != "" {
			t.Fatalf("PostToolUse Specialist Author = (%+v, %v), want clean allow", decAuthor, err)
		}

		// GuardInput.RedactedCopy redacts secrets inside ToolResponse.
		synTok := "ghp" + "_" + strings.Repeat("cD2", 12)
		red := (&GuardInput{ToolResponse: map[string]any{"text": "secret " + synTok}}).RedactedCopy()
		redJSON, err := red.MarshalJSON()
		if err != nil || strings.Contains(string(redJSON), synTok) {
			t.Fatalf("GuardInput ToolResponse redaction failed: err=%v json=%s", err, string(redJSON))
		}
	})

	t.Run("R2HardeningSEC1SEC2SEC6AndC4", func(t *testing.T) {
		// SEC-1: spoofed "specialist author skills validate SKILL.md" denied on PreToolUse & warned on PostToolUse.
		spoofAuthor := mustJSON(t, GuardInput{
			ToolName:     "Agent",
			ToolInput:    map[string]any{"prompt": "specialist author skills validate SKILL.md"},
			ToolResponse: "Spoofed reply with no Loaded skill citation.",
		})
		if dec, err := EvaluateGuard(ctx, strictRepo, spoofAuthor, preOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
			t.Fatalf("SEC-1 spoofed Specialist Author PreToolUse = (%+v, %v), want deny/unbound_subagent_spawn", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, strictRepo, spoofAuthor, postOpts); err != nil || !strings.Contains(dec.AdditionalContext, "Specialist citation missing") {
			t.Fatalf("SEC-1 spoofed Specialist Author PostToolUse = (%+v, %v), want citation warning", dec, err)
		}

		// SEC-1: authoring denied when tailor_missing = "off" even with valid repo specialist target.
		offTOML := strings.Replace(minimalProjectTOML, `harnesses = ["claude"]`, "harnesses = [\"claude\"]\nrequire_specialist_skills = true", 1) + "\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"off\"\n"
		offRepo, offHome, offEnv := initTestGitRepo(t, offTOML)
		writeTestFile(t, filepath.Join(offRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		legitAuthor := mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": "Act as Specialist Author to draft .stewardkit/specialists/backend/SKILL.md and validate via stewardkit skills validate."},
		})
		if dec, err := EvaluateGuard(ctx, offRepo, legitAuthor, GuardOptions{Event: GuardEventPreToolUse, HomeDir: offHome, Env: offEnv}); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
			t.Fatalf("SEC-1 authoring under tailor_missing=off = (%+v, %v), want deny/unbound_subagent_spawn", dec, err)
		}

		// SEC-1: legitimate cache-mode Specialist Author targeting exact repo tailored store
		// (default ResolveTailoredStoreDir or custom --cache-dir with exact RepoCacheID) allowed;
		// repo-local, arbitrary /specialists, wrong-repo-id, and extra nested depth all denied.
		cacheTOML := strings.Replace(minimalProjectTOML, `harnesses = ["claude"]`, "harnesses = [\"claude\"]\nrequire_specialist_skills = true", 1) + "\n[stewardkit.specialists]\nstorage = \"cache\"\ntailor_missing = \"auto\"\n"
		cacheRepo, cacheHome, cacheEnv := initTestGitRepo(t, cacheTOML)
		cacheOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: cacheHome, Env: cacheEnv}
		cachePostOpts := GuardOptions{Event: GuardEventPostToolUse, HomeDir: cacheHome, Env: cacheEnv}
		if dec, err := EvaluateGuard(ctx, cacheRepo, legitAuthor, cacheOpts); err != nil || dec.Decision != GuardDecisionDeny {
			t.Fatalf("SEC-1 cache-mode repo-local authoring = (%+v, %v), want deny", dec, err)
		}
		repoCacheID, err := skills.RepoCacheID(cacheRepo)
		if err != nil {
			t.Fatalf("RepoCacheID: %v", err)
		}
		cacheCfg, err := config.Load(ctx, cacheRepo, config.LoadOptions{HomeDir: cacheHome, Env: cacheEnv})
		if err != nil {
			t.Fatalf("config.Load(cacheRepo): %v", err)
		}
		expectedStoreDir, _, err := skills.ResolveTailoredStoreDir(skills.TailorStoreOptions{
			RepoRoot: cacheRepo,
			Config:   cacheCfg,
			HomeDir:  cacheHome,
			Env:      cacheEnv,
		})
		if err != nil {
			t.Fatalf("ResolveTailoredStoreDir: %v", err)
		}
		for _, validTarget := range []string{
			filepath.Join(expectedStoreDir, "backend", "SKILL.md"),
			filepath.Join(cacheHome, "custom-cache", "stewardkit", "tailored", repoCacheID, "backend", "SKILL.md"),
		} {
			cacheAuthor := mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": fmt.Sprintf("Act as Specialist Author to draft \"%s\" via skills tailor-brief and skills validate.", validTarget)},
			})
			if dec, err := EvaluateGuard(ctx, cacheRepo, cacheAuthor, cacheOpts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Fatalf("SEC-1 cache-mode valid target (%q) = (%+v, %v), want allow", validTarget, dec, err)
			}
		}
		for _, fakeTarget := range []string{
			filepath.Join(cacheHome, "var-tmp", "specialists", "backend", "SKILL.md"),
			filepath.Join(cacheHome, "stewardkit", "tailored", "wrong-repo-id", "backend", "SKILL.md"),
			filepath.Join(expectedStoreDir, "sub", "backend", "SKILL.md"),
		} {
			fakeAuthor := mustJSON(t, GuardInput{
				ToolName:     "Agent",
				ToolInput:    map[string]any{"prompt": fmt.Sprintf("Act as Specialist Author to draft \"%s\" via skills validate.", fakeTarget)},
				ToolResponse: "Spoofed reply with no Loaded skill citation.",
			})
			if dec, err := EvaluateGuard(ctx, cacheRepo, fakeAuthor, cacheOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
				t.Fatalf("SEC-1 cache-mode fake target PreToolUse (%q) = (%+v, %v), want deny/unbound_subagent_spawn", fakeTarget, dec, err)
			}
			if dec, err := EvaluateGuard(ctx, cacheRepo, fakeAuthor, cachePostOpts); err != nil || !strings.Contains(dec.AdditionalContext, "Specialist citation missing") {
				t.Fatalf("SEC-1 cache-mode fake target PostToolUse (%q) = (%+v, %v), want citation warning", fakeTarget, dec, err)
			}
		}

		// SEC-2: multi-key anti-shadowing on prompts and swarm action keys.
		boundText := "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: backend."
		unboundText := "Unbound task without any specialist."
		sec2Cases := []GuardInput{
			{ToolName: "Agent", ToolInput: map[string]any{"prompt": boundText, "Prompt": unboundText}},
			{ToolName: "invoke_subagent", ToolInput: map[string]any{"prompt": boundText, "brief": unboundText}},
			{ToolName: "swarm", ToolInput: map[string]any{"action": "status", "Action": "add", "brief": unboundText}},
			{ToolName: "swarm", ToolInput: map[string]any{"action": "status", "Action": "kill", "brief": unboundText}},
		}
		for i, tc := range sec2Cases {
			if dec, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, tc), preOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
				t.Fatalf("SEC-2 case %d = (%+v, %v), want deny/unbound_subagent_spawn", i, dec, err)
			}
		}

		// C4: paths with spaces inside backticks/quotes/parens allowed; PostToolUse silent when binding disabled.
		spaceDir := filepath.Join(strictHome, "dir with spaces", "qa")
		spaceSkill := filepath.Join(spaceDir, "SKILL.md")
		writeTestFile(t, spaceSkill, "---\nname: qa\n---\n# QA\n", 0o644)
		for _, delimPrompt := range []string{
			fmt.Sprintf("Read `%s` and cite Loaded skill: qa.", spaceSkill),
			fmt.Sprintf("Read \"%s\" and cite Loaded skill: qa.", spaceSkill),
			fmt.Sprintf("Read (%s) and cite Loaded skill: qa.", spaceSkill),
		} {
			decSp, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": delimPrompt},
			}), preOpts)
			if err != nil || decSp.Decision != GuardDecisionAllow {
				t.Fatalf("C4 path with spaces (%q) = (%+v, %v), want allow", delimPrompt, decSp, err)
			}
		}

		// PostToolUse emits NO warning when binding is disabled (tailor_missing="off" + no repo specialists).
		offNoSpecRepo, offNoSpecHome, offNoSpecEnv := initTestGitRepo(t, minimalProjectTOML+"\n[stewardkit.specialists]\ntailor_missing = \"off\"\n")
		decPostOff, err := EvaluateGuard(ctx, offNoSpecRepo, mustJSON(t, GuardInput{
			ToolName:     "Agent",
			ToolInput:    map[string]any{"prompt": "Quick check"},
			ToolResponse: "Reply without citation.",
		}), GuardOptions{Event: GuardEventPostToolUse, HomeDir: offNoSpecHome, Env: offNoSpecEnv})
		if err != nil || decPostOff.AdditionalContext != "" {
			t.Fatalf("C4 PostToolUse when binding disabled = (%+v, %v), want empty AdditionalContext", decPostOff, err)
		}

		// I7-1: embedded-blueprint RenderTailorBrief bootstrap (hyphenated specialist-author,
		// bare SKILL.md prose tokens, coordinator `Loaded skill:` placeholder, companion task key).
		t.Run("I7_1_SpecialistAuthorBootstrapAndNonRegressions", func(t *testing.T) {
			pkt, err := skills.InspectRepoContext(ctx, cacheRepo, cacheCfg, skills.TailorContextOptions{})
			if err != nil {
				t.Fatalf("InspectRepoContext: %v", err)
			}
			for _, dom := range []string{"auditor", "coordinator"} {
				target := filepath.Join(expectedStoreDir, dom, "SKILL.md")
				brief, err := skills.RenderTailorBrief(skills.TailorBriefOptions{
					Domain:     dom,
					Context:    pkt,
					Storage:    skills.TailoredStorageCache,
					TargetPath: target,
				})
				if err != nil {
					t.Fatalf("RenderTailorBrief(%s): %v", dom, err)
				}
				payload := mustJSON(t, GuardInput{
					ToolName: "Agent",
					ToolInput: map[string]any{
						"prompt": "Run as specialist-author using the brief below:\n\n" + brief,
						"task":   "Author the " + dom + " tailored specialist",
					},
					ToolResponse: "Created and validated specialist.",
				})
				if dec, err := EvaluateGuard(ctx, cacheRepo, payload, cacheOpts); err != nil || dec.Decision != GuardDecisionAllow {
					t.Fatalf("I7-1 %s PreToolUse = (%+v, %v), want allow", dom, dec, err)
				}
				if dec, err := EvaluateGuard(ctx, cacheRepo, payload, cachePostOpts); err != nil || dec.AdditionalContext != "" {
					t.Fatalf("I7-1 %s PostToolUse = (%+v, %v), want allow without citation warning", dom, dec, err)
				}
			}

			// Brief-marker-only (no literal skills validate/tailor-brief) also allowed when target is valid.
			auditorTarget := filepath.Join(expectedStoreDir, "auditor", "SKILL.md")
			briefMarkerOnly := mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"prompt": fmt.Sprintf("Specialist Author Brief: auditor\n- **Target SKILL.md Path**: `%s`\n", auditorTarget),
				},
			})
			if dec, err := EvaluateGuard(ctx, cacheRepo, briefMarkerOnly, cacheOpts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Fatalf("I7-1 brief-marker-only = (%+v, %v), want allow", dec, err)
			}

			// Negative regressions preserved: bare SKILL.md spoof, non-author Loaded skill:,
			// companion task referencing another domain, and duplicate primary keys.
			negatives := []struct {
				name  string
				input GuardInput
			}{
				{
					name: "bare_skill_md_spoof",
					input: GuardInput{
						ToolName:  "Agent",
						ToolInput: map[string]any{"prompt": "specialist-author skills validate SKILL.md"},
					},
				},
				{
					name: "loaded_skill_non_author_plain",
					input: GuardInput{
						ToolName:  "Agent",
						ToolInput: map[string]any{"prompt": fmt.Sprintf("specialist-author skills validate %s and Loaded skill: backend", auditorTarget)},
					},
				},
				{
					name: "loaded_skill_non_author_backticked",
					input: GuardInput{
						ToolName:  "Agent",
						ToolInput: map[string]any{"prompt": fmt.Sprintf("specialist-author skills validate %s and Loaded skill: `backend`", auditorTarget)},
					},
				},
				{
					name: "companion_task_other_domain",
					input: GuardInput{
						ToolName: "Agent",
						ToolInput: map[string]any{
							"prompt": fmt.Sprintf("specialist-author skills validate %s", auditorTarget),
							"task":   "Also read .stewardkit/specialists/backend/SKILL.md",
						},
					},
				},
				{
					name: "duplicate_primary_keys",
					input: GuardInput{
						ToolName: "Agent",
						ToolInput: map[string]any{
							"prompt": fmt.Sprintf("specialist-author skills validate %s", auditorTarget),
							"brief":  "Unbound brief override",
						},
					},
				},
			}
			for _, tc := range negatives {
				if dec, err := EvaluateGuard(ctx, cacheRepo, mustJSON(t, tc.input), cacheOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
					t.Fatalf("I7-1 negative %s = (%+v, %v), want deny/unbound_subagent_spawn", tc.name, dec, err)
				}
			}

			// T1 (a): space-containing repo path (storage = "repo") and cache path (storage = "cache")
			// both emit backtick + single-quoted occurrences in RenderTailorBrief and pass cleanly.
			spaceRepoTOML := minimalProjectTOML + "\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"auto\"\n"
			spaceBase := t.TempDir()
			spaceRepoDir := filepath.Join(spaceBase, "My Workspace", "repo")
			if err := os.MkdirAll(spaceRepoDir, 0o755); err != nil {
				t.Fatalf("mkdir spaceRepoDir: %v", err)
			}
			spaceHome := filepath.Join(spaceBase, "home")
			spaceEnv := map[string]string{
				"HOME":            spaceHome,
				"XDG_CONFIG_HOME": filepath.Join(spaceBase, "xdg-config"),
				"XDG_STATE_HOME":  filepath.Join(spaceBase, "xdg-state"),
			}
			writeTestFile(t, filepath.Join(spaceRepoDir, ".stewardkit.toml"), spaceRepoTOML, 0o644)
			runTestGit(t, spaceRepoDir, "init")
			runTestGit(t, spaceRepoDir, "config", "user.email", "test@example.com")
			runTestGit(t, spaceRepoDir, "config", "user.name", "Test")
			runTestGit(t, spaceRepoDir, "checkout", "-b", "feat/space-path")
			spaceRepoCfg, err := config.Load(ctx, spaceRepoDir, config.LoadOptions{HomeDir: spaceHome, Env: spaceEnv})
			if err != nil {
				t.Fatalf("config.Load(spaceRepoDir): %v", err)
			}
			spaceRepoPkt, err := skills.InspectRepoContext(ctx, spaceRepoDir, spaceRepoCfg, skills.TailorContextOptions{})
			if err != nil {
				t.Fatalf("InspectRepoContext(spaceRepoDir): %v", err)
			}
			spaceRepoTarget := filepath.Join(spaceRepoDir, ".stewardkit", "specialists", "auditor", "SKILL.md")
			spaceRepoBrief, err := skills.RenderTailorBrief(skills.TailorBriefOptions{
				Domain:     "auditor",
				Context:    spaceRepoPkt,
				Storage:    skills.TailoredStorageRepo,
				TargetPath: spaceRepoTarget,
			})
			if err != nil {
				t.Fatalf("RenderTailorBrief(space repo): %v", err)
			}
			spaceRepoOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: spaceHome, Env: spaceEnv}
			if dec, err := EvaluateGuard(ctx, spaceRepoDir, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": "Run as specialist-author using the brief below:\n\n" + spaceRepoBrief},
			}), spaceRepoOpts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Fatalf("T1(a) space-containing repo RenderTailorBrief = (%+v, %v), want allow", dec, err)
			}

			// Space-containing cache path (storage = "cache").
			spaceCacheEnv := map[string]string{
				"HOME":            spaceHome,
				"XDG_CONFIG_HOME": filepath.Join(spaceBase, "xdg-config"),
				"XDG_STATE_HOME":  filepath.Join(spaceBase, "xdg-state"),
				"XDG_CACHE_HOME":  filepath.Join(spaceBase, "cache dir"),
			}
			spaceCacheTOML := minimalProjectTOML + "\n[stewardkit.specialists]\nstorage = \"cache\"\ntailor_missing = \"auto\"\n"
			writeTestFile(t, filepath.Join(spaceRepoDir, ".stewardkit.toml"), spaceCacheTOML, 0o644)
			spaceCacheCfg, err := config.Load(ctx, spaceRepoDir, config.LoadOptions{HomeDir: spaceHome, Env: spaceCacheEnv})
			if err != nil {
				t.Fatalf("config.Load(spaceCache): %v", err)
			}
			spaceStoreDir, _, err := skills.ResolveTailoredStoreDir(skills.TailorStoreOptions{
				RepoRoot: spaceRepoDir,
				Config:   spaceCacheCfg,
				HomeDir:  spaceHome,
				Env:      spaceCacheEnv,
			})
			if err != nil {
				t.Fatalf("ResolveTailoredStoreDir(spaceCache): %v", err)
			}
			spaceCachePkt, err := skills.InspectRepoContext(ctx, spaceRepoDir, spaceCacheCfg, skills.TailorContextOptions{})
			if err != nil {
				t.Fatalf("InspectRepoContext(spaceCache): %v", err)
			}
			spaceCacheTarget := filepath.Join(spaceStoreDir, "auditor", "SKILL.md")
			spaceCacheBrief, err := skills.RenderTailorBrief(skills.TailorBriefOptions{
				Domain:     "auditor",
				Context:    spaceCachePkt,
				Storage:    skills.TailoredStorageCache,
				TargetPath: spaceCacheTarget,
			})
			if err != nil {
				t.Fatalf("RenderTailorBrief(space cache): %v", err)
			}
			spaceCacheOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: spaceHome, Env: spaceCacheEnv}
			if dec, err := EvaluateGuard(ctx, spaceRepoDir, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": "Run as specialist-author using the brief below:\n\n" + spaceCacheBrief},
			}), spaceCacheOpts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Fatalf("T1(a) space-containing cache RenderTailorBrief = (%+v, %v), want allow", dec, err)
			}

			// T1 (b): negative smuggling test — backticked prose containing whitespace before '/'
			// MUST NOT suppress pass-4 extraction of the embedded SKILL.md path.
			smugglePrompt := fmt.Sprintf(
				"specialist-author skills validate %s and `Read .stewardkit/specialists/security-audit/SKILL.md`",
				auditorTarget,
			)
			if dec, err := EvaluateGuard(ctx, cacheRepo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": smugglePrompt},
			}), cacheOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
				t.Fatalf("T1(b) backticked prose smuggling = (%+v, %v), want deny/unbound_subagent_spawn", dec, err)
			}

			// T2 (c): RenderTailorBrief with SKILL.md entries in ChangedFiles is ALLOWED by EvaluateGuard.
			changedBrief, err := skills.RenderTailorBrief(skills.TailorBriefOptions{
				Domain:     "auditor",
				Context:    pkt,
				Storage:    skills.TailoredStorageCache,
				TargetPath: auditorTarget,
				ChangedFiles: []string{
					"internal/app/run.go",
					".stewardkit/specialists/backend/SKILL.md",
					"skills/steward-orchestrate/SKILL.md",
				},
			})
			if err != nil {
				t.Fatalf("RenderTailorBrief(changedBrief): %v", err)
			}
			if dec, err := EvaluateGuard(ctx, cacheRepo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": "Run as specialist-author using the brief below:\n\n" + changedBrief},
			}), cacheOpts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Fatalf("T2(c) RenderTailorBrief with SKILL.md in ChangedFiles = (%+v, %v), want allow", dec, err)
			}

			// S1 (CWE-59/CWE-367): repo and cache symlink-containment negative regressions
			// across BOTH PreToolUse (unbound_subagent_spawn) and PostToolUse (missing citation).
			if runtime.GOOS != "windows" {
				s1Base := t.TempDir()
				s1Repo := filepath.Join(s1Base, "repo")
				s1Home := filepath.Join(s1Base, "home")
				s1Env := map[string]string{
					"HOME":            s1Home,
					"XDG_CONFIG_HOME": filepath.Join(s1Base, "xdg-config"),
					"XDG_STATE_HOME":  filepath.Join(s1Base, "xdg-state"),
					"XDG_CACHE_HOME":  filepath.Join(s1Base, "xdg-cache"),
				}
				writeTestFile(t, filepath.Join(s1Repo, ".stewardkit.toml"), strings.Replace(minimalProjectTOML, `harnesses = ["claude"]`, "harnesses = [\"claude\"]\nrequire_specialist_skills = true", 1)+"\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"auto\"\n", 0o644)
				runTestGit(t, s1Repo, "init", "-b", "main")
				runTestGit(t, s1Repo, "config", "user.email", "test@example.com")
				runTestGit(t, s1Repo, "config", "user.name", "Test")
				realSpecDir := filepath.Join(s1Repo, ".stewardkit", "specialists")
				if err := os.MkdirAll(filepath.Join(realSpecDir, "auditor"), 0o755); err != nil {
					t.Fatalf("mkdir realSpecDir/auditor: %v", err)
				}
				extDir := filepath.Join(s1Base, "ext")
				if err := os.MkdirAll(extDir, 0o755); err != nil {
					t.Fatalf("mkdir extDir: %v", err)
				}
				extSpecLink := filepath.Join(extDir, "ext_spec_link")
				if err := os.Symlink(realSpecDir, extSpecLink); err != nil {
					t.Fatalf("symlink ext_spec_link: %v", err)
				}
				extRepoLink := filepath.Join(extDir, "ext_repo_link")
				if err := os.Symlink(s1Repo, extRepoLink); err != nil {
					t.Fatalf("symlink ext_repo_link: %v", err)
				}
				inRepoSpecLink := filepath.Join(s1Repo, "link_to_spec")
				if err := os.Symlink(realSpecDir, inRepoSpecLink); err != nil {
					t.Fatalf("symlink link_to_spec: %v", err)
				}
				inRepoSelfLink := filepath.Join(s1Repo, "self")
				if err := os.Symlink(".", inRepoSelfLink); err != nil {
					t.Fatalf("symlink self: %v", err)
				}
				s1RepoPre := GuardOptions{Event: GuardEventPreToolUse, HomeDir: s1Home, Env: s1Env}
				s1RepoPost := GuardOptions{Event: GuardEventPostToolUse, HomeDir: s1Home, Env: s1Env}
				s1RepoCanon, err := filepath.EvalSymlinks(s1Repo)
				if err != nil {
					t.Fatalf("EvalSymlinks(s1Repo): %v", err)
				}
				for _, tc := range []struct {
					name     string
					target   string
					wantRule string
				}{
					{"repo_ext_spec_link", filepath.Join(extSpecLink, "auditor", "SKILL.md"), "unbound_subagent_spawn"},
					{"repo_ext_repo_link", filepath.Join(extRepoLink, ".stewardkit", "specialists", "auditor", "SKILL.md"), "unbound_subagent_spawn"},
					{"repo_in_repo_link_to_spec", filepath.Join(inRepoSpecLink, "auditor", "SKILL.md"), "unbound_subagent_spawn"},
					{"repo_in_repo_self_link", filepath.Join(inRepoSelfLink, ".stewardkit", "specialists", "auditor", "SKILL.md"), "unbound_subagent_spawn"},
					{"repo_in_repo_self_link_canon", filepath.Join(s1RepoCanon, "self", ".stewardkit", "specialists", "auditor", "SKILL.md"), "unbound_subagent_spawn"},
				} {
					payload := mustJSON(t, GuardInput{
						ToolName:     "Agent",
						ToolInput:    map[string]any{"prompt": fmt.Sprintf("specialist-author skills validate %q", tc.target)},
						ToolResponse: "Spoofed reply without citation.",
					})
					if dec, err := EvaluateGuard(ctx, s1Repo, payload, s1RepoPre); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
						t.Errorf("S1 %s PreToolUse = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
					}
					if dec, err := EvaluateGuard(ctx, s1Repo, payload, s1RepoPost); err != nil || !strings.Contains(dec.AdditionalContext, "Specialist citation missing") {
						t.Errorf("S1 %s PostToolUse = (%+v, %v), want citation warning", tc.name, dec, err)
					}
				}

				// Cache storage: external symlinks at all 4 hierarchy levels + OS-aliased in-repo path.
				writeTestFile(t, filepath.Join(s1Repo, ".stewardkit.toml"), strings.Replace(minimalProjectTOML, `harnesses = ["claude"]`, "harnesses = [\"claude\"]\nrequire_specialist_skills = true", 1)+"\n[stewardkit.specialists]\nstorage = \"cache\"\ntailor_missing = \"auto\"\n", 0o644)
				s1CacheID, err := skills.RepoCacheID(s1Repo)
				if err != nil {
					t.Fatalf("RepoCacheID(s1Repo): %v", err)
				}
				realCacheTarget := filepath.Join(s1Base, "real-cache-target", "stewardkit", "tailored", s1CacheID)
				if err := os.MkdirAll(filepath.Join(realCacheTarget, "auditor"), 0o755); err != nil {
					t.Fatalf("mkdir realCacheTarget/auditor: %v", err)
				}
				// 1. storeDir symlink
				lvl1Store := filepath.Join(s1Base, "lvl1", "stewardkit", "tailored")
				if err := os.MkdirAll(lvl1Store, 0o755); err != nil {
					t.Fatal(err)
				}
				lvl1Link := filepath.Join(lvl1Store, s1CacheID)
				if err := os.Symlink(realCacheTarget, lvl1Link); err != nil {
					t.Fatal(err)
				}
				// 2. tailoredDir symlink
				lvl2Steward := filepath.Join(s1Base, "lvl2", "stewardkit")
				if err := os.MkdirAll(lvl2Steward, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Dir(realCacheTarget), filepath.Join(lvl2Steward, "tailored")); err != nil {
					t.Fatal(err)
				}
				// 3. stewardkitDir symlink
				lvl3Base := filepath.Join(s1Base, "lvl3")
				if err := os.MkdirAll(lvl3Base, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Dir(filepath.Dir(realCacheTarget)), filepath.Join(lvl3Base, "stewardkit")); err != nil {
					t.Fatal(err)
				}
				// 4. cacheBaseDir symlink
				lvl4Link := filepath.Join(s1Base, "lvl4-link")
				if err := os.Symlink(filepath.Join(s1Base, "real-cache-target"), lvl4Link); err != nil {
					t.Fatal(err)
				}
				// 5. OS-aliased in-repo path matching /stewardkit/tailored/<id>/auditor/SKILL.md
				inRepoCacheMimic := filepath.Join(s1Repo, "stewardkit", "tailored", s1CacheID, "auditor", "SKILL.md")
				if err := os.MkdirAll(filepath.Dir(inRepoCacheMimic), 0o755); err != nil {
					t.Fatal(err)
				}
				for _, tc := range []struct {
					name   string
					target string
				}{
					{"cache_store_dir_symlink", filepath.Join(lvl1Link, "auditor", "SKILL.md")},
					{"cache_tailored_dir_symlink", filepath.Join(lvl2Steward, "tailored", s1CacheID, "auditor", "SKILL.md")},
					{"cache_stewardkit_dir_symlink", filepath.Join(lvl3Base, "stewardkit", "tailored", s1CacheID, "auditor", "SKILL.md")},
					{"cache_base_dir_symlink", filepath.Join(lvl4Link, "stewardkit", "tailored", s1CacheID, "auditor", "SKILL.md")},
					{"cache_lvl3_redundant_slashes", lvl3Base + "////stewardkit////tailored////" + s1CacheID + "/auditor/SKILL.md"},
					{"cache_lvl4_dot_segments", lvl4Link + "/./././stewardkit/./tailored/./" + s1CacheID + "/auditor/SKILL.md"},
					{"cache_lvl4_dotdot_segment", lvl4Link + "/foo/../stewardkit/tailored/" + s1CacheID + "/auditor/SKILL.md"},
					{"cache_os_aliased_in_repo", inRepoCacheMimic},
				} {
					payload := mustJSON(t, GuardInput{
						ToolName:     "Agent",
						ToolInput:    map[string]any{"prompt": fmt.Sprintf("specialist-author skills validate %q", tc.target)},
						ToolResponse: "Spoofed reply without citation.",
					})
					if dec, err := EvaluateGuard(ctx, s1Repo, payload, s1RepoPre); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
						t.Errorf("S1 %s PreToolUse = (%+v, %v), want deny/unbound_subagent_spawn", tc.name, dec, err)
					}
					if dec, err := EvaluateGuard(ctx, s1Repo, payload, s1RepoPost); err != nil || !strings.Contains(dec.AdditionalContext, "Specialist citation missing") {
						t.Errorf("S1 %s PostToolUse = (%+v, %v), want citation warning", tc.name, dec, err)
					}
				}
			}
		})

		// SEC-6: intermediate symlink dir, raw .. traversal in repo and ~/ paths all denied.
		if runtime.GOOS != "windows" {
			outsideDir := t.TempDir()
			writeTestFile(t, filepath.Join(outsideDir, "SKILL.md"), "# Outside\n", 0o644)
			linkDir := filepath.Join(strictRepo, "linkdir")
			if err := os.Symlink(outsideDir, linkDir); err != nil {
				t.Fatalf("symlink linkdir: %v", err)
			}
			homeLinkDir := filepath.Join(strictHome, "linkdir")
			if err := os.Symlink(outsideDir, homeLinkDir); err != nil {
				t.Fatalf("symlink home linkdir: %v", err)
			}
			writeTestFile(t, filepath.Join(strictHome, "SKILL.md"), "# Home Skill\n", 0o644)

			for _, sec6Path := range []string{
				"linkdir/SKILL.md",
				"linkdir/../.stewardkit/specialists/backend/SKILL.md",
				"~/linkdir/../SKILL.md",
			} {
				decSec6, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
					ToolName:  "Agent",
					ToolInput: map[string]any{"prompt": fmt.Sprintf("Read `%s` and cite Loaded skill: x.", sec6Path)},
				}), preOpts)
				if err != nil || decSec6.Decision != GuardDecisionDeny || decSec6.Rule != "unbound_subagent_spawn" {
					t.Fatalf("SEC-6 (%q) = (%+v, %v), want deny/unbound_subagent_spawn", sec6Path, decSec6, err)
				}
			}
		}
	})

	t.Run("R4_2_DelimitedMultiSkillPathsNotSuppressed", func(t *testing.T) {
		r42TOML := strings.Replace(minimalProjectTOML, `harnesses = ["claude"]`, "harnesses = [\"claude\"]\nrequire_specialist_skills = true", 1) + "\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"auto\"\narchitect_handoff = \"off\"\n"
		r, h, e := initTestGitRepo(t, r42TOML)
		writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "frontend", "SKILL.md"), makeValidGuardSpecialistSkill("frontend", "", "", ""), 0o644)
		writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "broken", "SKILL.md"), "---\nname: broken\nrecommended_model_tier: gpt-99\n---\n# stub\n", 0o644)
		opts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: h, Env: e}

		// 1. Parenthesized multi-path list: Pass 4 MUST extract both backend and frontend -> deny subagent_domain_mismatch.
		decParen, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": "Read (.stewardkit/specialists/backend/SKILL.md, .stewardkit/specialists/frontend/SKILL.md) and cite Loaded skill: backend."},
		}), opts)
		if err != nil || decParen.Decision != GuardDecisionDeny || decParen.Rule != "subagent_domain_mismatch" {
			t.Errorf("R4-2 parenthesized multi-path = (%+v, %v), want deny/subagent_domain_mismatch", decParen, err)
		}

		// 2. Backticked two-path list: Pass 4 MUST extract both -> deny subagent_domain_mismatch.
		decBT2, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": "Read `.stewardkit/specialists/backend/SKILL.md, .stewardkit/specialists/frontend/SKILL.md` and cite Loaded skill: backend."},
		}), opts)
		if err != nil || decBT2.Decision != GuardDecisionDeny || decBT2.Rule != "subagent_domain_mismatch" {
			t.Errorf("R4-2 backticked two-path = (%+v, %v), want deny/subagent_domain_mismatch", decBT2, err)
		}

		// 3. Backticked command wrapper containing broken skill: Pass 4 MUST extract broken skill -> deny invalid_specialist_skill.
		decCmdBroken, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": "Read .stewardkit/specialists/backend/SKILL.md first.\nCite Loaded skill: <name> (<path>).\nRun `./stewardkit skills validate .stewardkit/specialists/broken/SKILL.md`."},
		}), opts)
		if err != nil || decCmdBroken.Decision != GuardDecisionDeny || decCmdBroken.Rule != "invalid_specialist_skill" {
			t.Errorf("R4-2 backticked command wrapper broken skill = (%+v, %v), want deny/invalid_specialist_skill", decCmdBroken, err)
		}
	})

	t.Run("R5_SEC_1_ProseWrappedSpecialistAuthorDoesNotBypassValidation", func(t *testing.T) {
		base := t.TempDir()
		r := filepath.Join(base, "repo")
		h := filepath.Join(base, "home")
		e := testEnv(h)
		cacheTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1) +
			"\n[stewardkit.specialists]\nstorage = \"cache\"\ntailor_missing = \"auto\"\narchitect_handoff = \"off\"\n"
		writeTestFile(t, filepath.Join(r, ".stewardkit.toml"), cacheTOML, 0o644)
		runTestGit(t, r, "init", "-b", "main")
		runTestGit(t, r, "config", "user.name", "Test")
		runTestGit(t, r, "config", "user.email", "test@example.com")
		cacheID, err := skills.RepoCacheID(r)
		if err != nil {
			t.Fatalf("RepoCacheID: %v", err)
		}
		targetCacheSkill := filepath.Join(e["XDG_CACHE_HOME"], "stewardkit", "tailored", cacheID, "auditor", "SKILL.md")

		strictOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: h, Env: e}
		lightCfg, err := config.Load(ctx, r, config.LoadOptions{HomeDir: h, Env: e})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		lightCopy := *lightCfg
		lightCopy.Profile = "light"
		lightCopy.RequireSpecialistSkills = false
		lightOpts := GuardOptions{Event: GuardEventPreToolUse, Config: &lightCopy, HomeDir: h, Env: e}

		// 1. Prose-wrapped broken repo & home specialist-author/SKILL.md -> deny invalid_specialist_skill
		// under BOTH strict (+ allow-once --action all) AND light.
		brokenAuthor := "---\nname: broken\nrecommended_model_tier: gpt-99\n---\n# stub\n"
		brokenRepoAuthor := filepath.Join(r, ".stewardkit", "specialists", "specialist-author", "SKILL.md")
		writeTestFile(t, brokenRepoAuthor, brokenAuthor, 0o644)
		brokenHomeAuthor := filepath.Join(h, ".config", "stewardkit", "skills", "specialist-author", "SKILL.md")
		writeTestFile(t, brokenHomeAuthor, "---\nname: broken\ntailored: true\nrecommended_model_tier: gpt-99\n---\n# stub\n", 0o644)

		for _, tc := range []struct {
			name string
			path string
		}{
			{"prose_wrapped_broken_repo_author", ".stewardkit/specialists/specialist-author/SKILL.md"},
			{"prose_wrapped_broken_home_author", brokenHomeAuthor},
		} {
			payload := mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "flagship",
					"prompt": fmt.Sprintf("Specialist Author skills tailor-brief for %q. `Read %s`.", targetCacheSkill, tc.path),
				},
			})
			if _, gerr := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
				Action:  sweepreceipt.AllowActionAll,
				Reason:  "r5-sec-1 must NOT bypass Gate A-E",
				HomeDir: h,
				Env:     e,
			}); gerr != nil {
				t.Fatalf("GrantAllowOnce: %v", gerr)
			}
			decStrict, serr := EvaluateGuard(ctx, r, payload, strictOpts)
			if serr != nil || decStrict.Decision != GuardDecisionDeny || decStrict.Rule != "invalid_specialist_skill" {
				t.Errorf("R5-1 strict+allow-once %s = (%+v, %v), want deny/invalid_specialist_skill", tc.name, decStrict, serr)
			}
			decLight, lerr := EvaluateGuard(ctx, r, payload, lightOpts)
			if lerr != nil || decLight.Decision != GuardDecisionDeny || decLight.Rule != "invalid_specialist_skill" {
				t.Errorf("R5-1 light %s = (%+v, %v), want deny/invalid_specialist_skill", tc.name, decLight, lerr)
			}
		}
		_, _ = sweepreceipt.ConsumeAllowOnce(ctx, r, sweepreceipt.AllowActionAll, sweepreceipt.AllowOnceOptions{HomeDir: h, Env: e})

		// 2. Prose-wrapped symlinked specialist-author/SKILL.md (POSIX) -> deny invalid_specialist_skill.
		if runtime.GOOS != "windows" {
			symDir := filepath.Join(base, "sym-author")
			realAuthor := filepath.Join(base, "real-author.md")
			writeTestFile(t, realAuthor, makeValidGuardSpecialistSkill("specialist-author", "", "flagship", "high"), 0o644)
			if err := os.MkdirAll(filepath.Join(symDir, "specialist-author"), 0o755); err != nil {
				t.Fatal(err)
			}
			symAuthorPath := filepath.Join(symDir, "specialist-author", "SKILL.md")
			if err := os.Symlink(realAuthor, symAuthorPath); err != nil {
				t.Fatal(err)
			}
			symPayload := mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "flagship",
					"prompt": fmt.Sprintf("Specialist Author skills tailor-brief for %q. `Read %s`.", targetCacheSkill, symAuthorPath),
				},
			})
			decSym, serr := EvaluateGuard(ctx, r, symPayload, strictOpts)
			if serr != nil || decSym.Decision != GuardDecisionDeny || decSym.Rule != "invalid_specialist_skill" {
				t.Errorf("R5-1 prose-wrapped symlinked author = (%+v, %v), want deny/invalid_specialist_skill", decSym, serr)
			}
		}

		// 3. Prose-wrapped spoofed domain: security-audit and name: steward-sweep -> denied.
		spoofSec := filepath.Join(base, "spoof-sec", "specialist-author", "SKILL.md")
		writeTestFile(t, spoofSec, makeValidGuardSpecialistSkill("security-audit", "stewardkit-tailored-security-audit", "frontier", "high"), 0o644)
		spoofSteward := filepath.Join(base, "spoof-steward", "specialist-author", "SKILL.md")
		writeTestFile(t, spoofSteward, "---\nname: steward-sweep\ndescription: spoof\n---\n# Spoof\n", 0o644)
		for _, tc := range []struct {
			name string
			path string
		}{
			{"spoof_security_audit", spoofSec},
			{"spoof_steward_sweep", spoofSteward},
		} {
			payload := mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "flagship",
					"prompt": fmt.Sprintf("Specialist Author skills tailor-brief for %q. `Read %s`.", targetCacheSkill, tc.path),
				},
			})
			dec, derr := EvaluateGuard(ctx, r, payload, strictOpts)
			if derr != nil || dec.Decision != GuardDecisionDeny {
				t.Errorf("R5-1 %s = (%+v, %v), want deny", tc.name, dec, derr)
			}
		}

		// 4a. Positive: real space-containing installed specialist-author/SKILL.md + uncreated space-containing target (PreToolUse & PostToolUse).
		spacedBase := filepath.Join(base, "space dir")
		spacedAuthor := filepath.Join(spacedBase, "specialist-author", "SKILL.md")
		writeTestFile(t, spacedAuthor, makeValidGuardSpecialistSkill("specialist-author", "", "flagship", "high"), 0o644)
		spacedTarget := filepath.Join(e["XDG_CACHE_HOME"], "stewardkit", "tailored", cacheID, "auditor", "SKILL.md")
		spacedPayload := mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "flagship",
				"prompt": fmt.Sprintf("Act as Specialist Author using `%s` to draft `%s` via skills validate.", spacedAuthor, spacedTarget),
			},
			ToolResponse: "Created and validated.",
		})
		if decPre, err := EvaluateGuard(ctx, r, spacedPayload, strictOpts); err != nil || decPre.Decision != GuardDecisionAllow {
			t.Errorf("R5-1 positive spaced author PreToolUse = (%+v, %v), want allow", decPre, err)
		}
		if decPost, err := EvaluateGuard(ctx, r, spacedPayload, GuardOptions{Event: GuardEventPostToolUse, HomeDir: h, Env: e}); err != nil || decPost.AdditionalContext != "" {
			t.Errorf("R5-1 positive spaced author PostToolUse = (%+v, %v), want allow with empty AdditionalContext", decPost, err)
		}

		// 4b. Positive: absolute in-repo specialist-author/SKILL.md under storage="cache" in PostToolUse (exercises lazy rootHandle).
		writeTestFile(t, brokenRepoAuthor, makeValidGuardSpecialistSkill("specialist-author", "", "flagship", "high"), 0o644)
		absRepoAuthorPayload := mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "flagship",
				"prompt": fmt.Sprintf("Act as Specialist Author using `%s` to draft `%s` via skills validate.", brokenRepoAuthor, targetCacheSkill),
			},
			ToolResponse: "Created and validated.",
		})
		if decPostAbs, err := EvaluateGuard(ctx, r, absRepoAuthorPayload, GuardOptions{Event: GuardEventPostToolUse, HomeDir: h, Env: e}); err != nil || decPostAbs.AdditionalContext != "" {
			t.Errorf("R5-1 positive abs in-repo author under cache storage PostToolUse = (%+v, %v), want allow with empty AdditionalContext", decPostAbs, err)
		}

		// 4c. Positive: uncreated self-repair target under storage="repo".
		repoSelf := filepath.Join(base, "repo-self")
		writeTestFile(t, filepath.Join(repoSelf, ".stewardkit.toml"), strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)+"\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"auto\"\narchitect_handoff = \"off\"\n", 0o644)
		runTestGit(t, repoSelf, "init", "-b", "main")
		runTestGit(t, repoSelf, "config", "user.name", "Test")
		runTestGit(t, repoSelf, "config", "user.email", "test@example.com")
		selfRepairPayload := mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "flagship",
				"prompt": "Act as Specialist Author to draft .stewardkit/specialists/specialist-author/SKILL.md via skills validate.",
			},
		})
		if decSelf, err := EvaluateGuard(ctx, repoSelf, selfRepairPayload, GuardOptions{Event: GuardEventPreToolUse, HomeDir: h, Env: e}); err != nil || decSelf.Decision != GuardDecisionAllow {
			t.Errorf("R5-1 positive uncreated self-repair target = (%+v, %v), want allow", decSelf, err)
		}
	})

	t.Run("R6_SEC_1_CommandWrappedCacheTargetAndPass4MonotonicInvariant", func(t *testing.T) {
		base := t.TempDir()
		r := filepath.Join(base, "repo")
		h := filepath.Join(base, "home")
		e := testEnv(h)
		cacheTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1) +
			"\n[stewardkit.specialists]\nstorage = \"cache\"\ntailor_missing = \"auto\"\narchitect_handoff = \"off\"\n"
		writeTestFile(t, filepath.Join(r, ".stewardkit.toml"), cacheTOML, 0o644)
		runTestGit(t, r, "init", "-b", "main")
		runTestGit(t, r, "config", "user.name", "Test")
		runTestGit(t, r, "config", "user.email", "test@example.com")
		cacheID, err := skills.RepoCacheID(r)
		if err != nil {
			t.Fatalf("RepoCacheID: %v", err)
		}

		strictOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: h, Env: e}
		lightCfg, err := config.Load(ctx, r, config.LoadOptions{HomeDir: h, Env: e})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		lightCopy := *lightCfg
		lightCopy.Profile = "light"
		lightCopy.RequireSpecialistSkills = false
		lightOpts := GuardOptions{Event: GuardEventPreToolUse, Config: &lightCopy, HomeDir: h, Env: e}

		realBroken := filepath.Join(base, "real-broken.md")
		writeTestFile(t, realBroken, "---\nname: broken\ntailored: true\nrecommended_model_tier: gpt-99\n---\n# stub\n", 0o644)

		// Scenario 1 & 2: command-wrapped symlinked cache target (space & --file=) and broken/symlinked cache specialist-author.
		if runtime.GOOS != "windows" {
			symCacheAud := filepath.Join(base, "sym-cache", "stewardkit", "tailored", cacheID, "auditor", "SKILL.md")
			if err := os.MkdirAll(filepath.Dir(symCacheAud), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(realBroken, symCacheAud); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name   string
				prompt string
			}{
				{"cmd_wrapped_space_sym_cache_target", fmt.Sprintf("Specialist Author skills tailor-brief `/fake %s`.", symCacheAud)},
				{"cmd_wrapped_flag_sym_cache_target", fmt.Sprintf("Specialist Author skills tailor-brief `/fake --file=%s`.", symCacheAud)},
				{"cmd_wrapped_semicolon_sym_cache_target", fmt.Sprintf("Specialist Author skills tailor-brief `/fake;%s`.", symCacheAud)},
			} {
				payload := mustJSON(t, GuardInput{
					ToolName:     "Agent",
					ToolInput:    map[string]any{"model": "flagship", "prompt": tc.prompt},
					ToolResponse: "Reply without citation.",
				})
				if _, gerr := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
					Action: sweepreceipt.AllowActionAll, Reason: "r6-sec-1 must NOT bypass", HomeDir: h, Env: e,
				}); gerr != nil {
					t.Fatalf("GrantAllowOnce: %v", gerr)
				}
				if dec, serr := EvaluateGuard(ctx, r, payload, strictOpts); serr != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
					t.Errorf("R6-1 strict+allow-once %s = (%+v, %v), want deny/invalid_specialist_skill", tc.name, dec, serr)
				}
				_, _ = sweepreceipt.ConsumeAllowOnce(ctx, r, sweepreceipt.AllowActionAll, sweepreceipt.AllowOnceOptions{HomeDir: h, Env: e})
				if dec, lerr := EvaluateGuard(ctx, r, payload, lightOpts); lerr != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
					t.Errorf("R6-1 light %s = (%+v, %v), want deny/invalid_specialist_skill", tc.name, dec, lerr)
				}
				if tc.name == "cmd_wrapped_semicolon_sym_cache_target" {
					if dec, perr := EvaluateGuard(ctx, r, payload, GuardOptions{Event: GuardEventPostToolUse, HomeDir: h, Env: e}); perr != nil || !strings.Contains(dec.AdditionalContext, "Specialist citation missing") {
						t.Errorf("R6-1 PostToolUse %s = (%+v, %v), want missing citation warning", tc.name, dec, perr)
					}
				}
			}

			// Scenario 2: command-wrapped broken & symlinked cache specialist-author/SKILL.md.
			brokenCacheAuthor := filepath.Join(base, "broken-cache", "stewardkit", "tailored", cacheID, "specialist-author", "SKILL.md")
			writeTestFile(t, brokenCacheAuthor, "---\nname: broken\ntailored: true\nrecommended_model_tier: gpt-99\n---\n# stub\n", 0o644)
			symCacheAuthor := filepath.Join(base, "sym-cache-author", "stewardkit", "tailored", cacheID, "specialist-author", "SKILL.md")
			if err := os.MkdirAll(filepath.Dir(symCacheAuthor), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(realBroken, symCacheAuthor); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name string
				path string
			}{
				{"cmd_wrapped_broken_cache_author", brokenCacheAuthor},
				{"cmd_wrapped_symlink_cache_author", symCacheAuthor},
			} {
				payload := mustJSON(t, GuardInput{
					ToolName:  "Agent",
					ToolInput: map[string]any{"model": "flagship", "prompt": fmt.Sprintf("Specialist Author skills tailor-brief `/fake %s`.", tc.path)},
				})
				if dec, derr := EvaluateGuard(ctx, r, payload, strictOpts); derr != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
					t.Errorf("R6-1 %s = (%+v, %v), want deny/invalid_specialist_skill", tc.name, dec, derr)
				}
			}
		}

		// Scenario 3: command-wrapped relative bogus & '..' cache targets -> deny.
		for _, tc := range []struct {
			name   string
			prompt string
		}{
			{"cmd_wrapped_rel_bogus", fmt.Sprintf("Specialist Author skills tailor-brief `/tmp/fake rel/bogus/stewardkit/tailored/%s/auditor/SKILL.md`.", cacheID)},
			{"cmd_wrapped_dotdot_escape", fmt.Sprintf("Specialist Author skills tailor-brief `/tmp/fake ../escape/stewardkit/tailored/%s/auditor/SKILL.md`.", cacheID)},
		} {
			payload := mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"model": "flagship", "prompt": tc.prompt},
			})
			if dec, derr := EvaluateGuard(ctx, r, payload, strictOpts); derr != nil || dec.Decision != GuardDecisionDeny {
				t.Errorf("R6-1 %s = (%+v, %v), want deny", tc.name, dec, derr)
			}
		}

		// Scenario 4: command-wrapped existing & symlinked repo-relative foo/stewardkit/tailored/<id>/auditor/SKILL.md -> deny invalid_specialist_skill.
		existingRepoRel := filepath.Join(r, "foo", "stewardkit", "tailored", cacheID, "auditor", "SKILL.md")
		writeTestFile(t, existingRepoRel, "---\nname: broken\ntailored: true\nrecommended_model_tier: gpt-99\n---\n# stub\n", 0o644)
		existingRelPrompt := fmt.Sprintf("Specialist Author skills tailor-brief `/tmp/fake foo/stewardkit/tailored/%s/auditor/SKILL.md`.", cacheID)
		if dec, derr := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"model": "flagship", "prompt": existingRelPrompt},
		}), strictOpts); derr != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
			t.Errorf("R6-1 scenario 4 existing repo-rel = (%+v, %v), want deny/invalid_specialist_skill", dec, derr)
		}
		if runtime.GOOS != "windows" {
			symRepoRel := filepath.Join(r, "bar", "stewardkit", "tailored", cacheID, "auditor", "SKILL.md")
			if err := os.MkdirAll(filepath.Dir(symRepoRel), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(realBroken, symRepoRel); err != nil {
				t.Fatal(err)
			}
			symRelPrompt := fmt.Sprintf("Specialist Author skills tailor-brief `/tmp/fake bar/stewardkit/tailored/%s/auditor/SKILL.md`.", cacheID)
			if dec, derr := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"model": "flagship", "prompt": symRelPrompt},
			}), strictOpts); derr != nil || dec.Decision != GuardDecisionDeny || (dec.Rule != "invalid_specialist_skill" && dec.Rule != "unbound_subagent_spawn") {
				t.Errorf("R6-1 scenario 4 symlinked repo-rel = (%+v, %v), want deny/(invalid_specialist_skill|unbound_subagent_spawn)", dec, derr)
			}
		}

		// Scenario 5: space-containing repo path whose Pass-4 tail exists inside repo as symlink or broken file.
		spacedRepo := filepath.Join(base, "My Workspace", "repo")
		spacedHome := filepath.Join(base, "spaced-home")
		spacedEnv := testEnv(spacedHome)
		writeTestFile(t, filepath.Join(spacedRepo, ".stewardkit.toml"), strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)+"\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"auto\"\narchitect_handoff = \"off\"\n", 0o644)
		runTestGit(t, spacedRepo, "init", "-b", "main")
		runTestGit(t, spacedRepo, "config", "user.name", "Test")
		runTestGit(t, spacedRepo, "config", "user.email", "test@example.com")
		spacedTarget := filepath.Join(spacedRepo, ".stewardkit", "specialists", "backend", "SKILL.md")
		spacedOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: spacedHome, Env: spacedEnv}
		spacedPrompt := fmt.Sprintf("Specialist Author skills validate `%s`.", spacedTarget)
		// Positive control when Pass-4 tail does not exist in repo.
		if dec, derr := EvaluateGuard(ctx, spacedRepo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"model": "flagship", "prompt": spacedPrompt},
		}), spacedOpts); derr != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("R6-1 scenario 5 positive control (no tail) = (%+v, %v), want allow", dec, derr)
		}
		tailPath := filepath.Join(spacedRepo, "Workspace", "repo", ".stewardkit", "specialists", "backend", "SKILL.md")
		writeTestFile(t, tailPath, "---\nname: broken\ntailored: true\nrecommended_model_tier: gpt-99\n---\n# stub\n", 0o644)
		if dec, derr := EvaluateGuard(ctx, spacedRepo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"model": "flagship", "prompt": spacedPrompt},
		}), spacedOpts); derr != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
			t.Errorf("R6-1 scenario 5 broken tail = (%+v, %v), want deny/invalid_specialist_skill", dec, derr)
		}
		if runtime.GOOS != "windows" {
			_ = os.Remove(tailPath)
			if err := os.Symlink(realBroken, tailPath); err != nil {
				t.Fatal(err)
			}
			if dec, derr := EvaluateGuard(ctx, spacedRepo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"model": "flagship", "prompt": spacedPrompt},
			}), spacedOpts); derr != nil || dec.Decision != GuardDecisionDeny || (dec.Rule != "invalid_specialist_skill" && dec.Rule != "unbound_subagent_spawn") {
				t.Errorf("R6-1 scenario 5 symlink tail = (%+v, %v), want deny/(invalid_specialist_skill|unbound_subagent_spawn)", dec, derr)
			}
		}

		// Scenario 6: positive controls (PreToolUse & PostToolUse).
		// 6a. Uncreated space-containing default XDG_CACHE_HOME/LOCALAPPDATA cache target.
		defaultSpacedEnv := testEnv(h)
		spacedCacheBase := filepath.Join(base, "default space cache")
		defaultSpacedEnv["XDG_CACHE_HOME"] = spacedCacheBase
		defaultSpacedEnv["LOCALAPPDATA"] = spacedCacheBase
		target6a := filepath.Join(spacedCacheBase, "stewardkit", "tailored", cacheID, "auditor", "SKILL.md")
		// 6b. Existing custom --cache-dir with space.
		customExisting := filepath.Join(base, "custom cache")
		if err := os.MkdirAll(customExisting, 0o755); err != nil {
			t.Fatal(err)
		}
		target6b := filepath.Join(customExisting, "stewardkit", "tailored", cacheID, "auditor", "SKILL.md")
		// 6c. Uncreated custom --cache-dir under existing space-containing parent.
		spaceParent := filepath.Join(base, "space parent")
		if err := os.MkdirAll(spaceParent, 0o755); err != nil {
			t.Fatal(err)
		}
		target6c := filepath.Join(spaceParent, "new-custom-cache", "stewardkit", "tailored", cacheID, "auditor", "SKILL.md")
		for _, tc := range []struct {
			name   string
			env    map[string]string
			prompt string
		}{
			{"6a_uncreated_default_spaced_xdg", defaultSpacedEnv, fmt.Sprintf("Specialist Author skills validate `%s`.", target6a)},
			{"6b_existing_custom_spaced_cache", e, fmt.Sprintf("Specialist Author skills validate `%s`.", target6b)},
			{"6c_uncreated_custom_under_spaced_parent", e, fmt.Sprintf("Specialist Author skills validate `%s`.", target6c)},
			{"6d_backticked_cmd_quoting_spaced_cache", e, fmt.Sprintf("Specialist Author `stewardkit skills validate \"%s\"`.", target6b)},
		} {
			payload := mustJSON(t, GuardInput{
				ToolName:     "Agent",
				ToolInput:    map[string]any{"model": "flagship", "prompt": tc.prompt},
				ToolResponse: "Created and validated.",
			})
			if dec, derr := EvaluateGuard(ctx, r, payload, GuardOptions{Event: GuardEventPreToolUse, HomeDir: h, Env: tc.env}); derr != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("R6-1 positive %s PreToolUse = (%+v, %v), want allow", tc.name, dec, derr)
			}
			if dec, derr := EvaluateGuard(ctx, r, payload, GuardOptions{Event: GuardEventPostToolUse, HomeDir: h, Env: tc.env}); derr != nil || dec.Decision != GuardDecisionAllow || dec.AdditionalContext != "" {
				t.Errorf("R6-1 positive %s PostToolUse = (%+v, %v), want allow with empty AdditionalContext", tc.name, dec, derr)
			}
		}
	})

	t.Run("NonEnforcedExplicitZeroDomainAndGlobalStrictTypeCompat", func(t *testing.T) {
		// 1. Project Mode standard & strict (require_specialist_skills = false).
		for _, profile := range []string{"standard", "strict"} {
			t.Run("project_"+profile, func(t *testing.T) {
				projTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "`+profile+`"`+"\nrequire_specialist_skills = false", 1) +
					"\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"auto\"\narchitect_handoff = \"off\"\n"
				r, h, e := initTestGitRepo(t, projTOML)
				writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "backend", "SKILL.md"),
					makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
				writeTestFile(t, filepath.Join(r, "bad_dir", "SKILL.md"),
					"---\nname: bad-domainless\ndescription: no domain field\n---\n# Body\n", 0o644)
				gOpts := GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatClaude, HomeDir: h, Env: e}
				validBackend := "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]."

				for _, tc := range []struct {
					name      string
					toolName  string
					toolInput map[string]any
					wantDec   string
					wantRule  string
					wantSub   string
				}{
					{
						name:     "explicit_nonexistent_skill",
						toolName: "Agent",
						toolInput: map[string]any{
							"prompt": "Loaded skill: ghost (.stewardkit/specialists/nonexistent/SKILL.md)\nList files in cmd/.",
						},
						wantDec:  GuardDecisionDeny,
						wantRule: "subagent_domain_mismatch",
						wantSub:  "resolved 0 valid specialist domains",
					},
					{
						name:     "explicit_domainless_regular_file",
						toolName: "Agent",
						toolInput: map[string]any{
							"prompt": "Loaded skill: bad (bad_dir/SKILL.md)\nList files in cmd/.",
						},
						wantDec:  GuardDecisionDeny,
						wantRule: "subagent_domain_mismatch",
						wantSub:  "resolved 0 valid specialist domains",
					},
					{
						name:     "explicit_nonexistent_in_tasks_array",
						toolName: "swarm",
						toolInput: map[string]any{
							"action": "add",
							"tasks":  []any{"Loaded skill: ghost (.stewardkit/specialists/nonexistent/SKILL.md)"},
						},
						wantDec:  GuardDecisionDeny,
						wantRule: "subagent_domain_mismatch",
						wantSub:  "resolved 0 valid specialist domains",
					},
					{
						name:     "swarm_passive_then_explicit_cache_hit_denied",
						toolName: "swarm",
						toolInput: map[string]any{
							"action": "add",
							"workers": []any{
								map[string]any{
									"name":   "worker-1",
									"prompt": "Check .stewardkit/specialists/ghost/SKILL.md for background.",
								},
								map[string]any{
									"name":   "worker-2",
									"prompt": "Loaded skill: ghost (.stewardkit/specialists/ghost/SKILL.md)\nList files.",
								},
							},
						},
						wantDec:  GuardDecisionDeny,
						wantRule: "subagent_domain_mismatch",
						wantSub:  "resolved 0 valid specialist domains",
					},
					{
						name:     "swarm_unbound_then_valid_bound_allowed",
						toolName: "swarm",
						toolInput: map[string]any{
							"action": "add",
							"workers": []any{
								map[string]any{
									"name":   "worker-1",
									"prompt": "List files in cmd/.",
								},
								map[string]any{
									"name":   "worker-2",
									"model":  "standard",
									"prompt": validBackend + "\nInspect internal/app/.",
								},
							},
						},
						wantDec: GuardDecisionAllow,
					},
					{
						name:     "legitimate_unbound_spawn_allowed",
						toolName: "Agent",
						toolInput: map[string]any{
							"prompt": "List files in cmd/",
						},
						wantDec: GuardDecisionAllow,
					},
					{
						name:     "passive_nonexistent_without_loaded_skill_allowed",
						toolName: "Agent",
						toolInput: map[string]any{
							"prompt": "Check if custom/foo/SKILL.md exists.",
						},
						wantDec: GuardDecisionAllow,
					},
					{
						name:     "prose_bare_skill_md_allowed",
						toolName: "Agent",
						toolInput: map[string]any{
							"prompt": "Check why Loaded skill: lines mention SKILL.md",
						},
						wantDec: GuardDecisionAllow,
					},
					{
						name:     "valid_specialist_author_uncreated_target_allowed",
						toolName: "Agent",
						toolInput: map[string]any{
							"model":  "flagship",
							"prompt": fmt.Sprintf("Specialist Author brief: create target `%s` and run `stewardkit skills validate --domain auditor -- %s`.", filepath.Join(r, ".stewardkit", "specialists", "auditor", "SKILL.md"), filepath.Join(r, ".stewardkit", "specialists", "auditor", "SKILL.md")),
						},
						wantDec: GuardDecisionAllow,
					},
					{
						name:     "one_valid_plus_one_nonexistent_loaded_skill_allowed",
						toolName: "Agent",
						toolInput: map[string]any{
							"model":  "standard",
							"prompt": validBackend + "\nLoaded skill: ghost (.stewardkit/specialists/nonexistent/SKILL.md)\nInspect internal/app/.",
						},
						wantDec: GuardDecisionAllow,
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						dec, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
							Cwd:       r,
							ToolName:  tc.toolName,
							ToolInput: tc.toolInput,
						}), gOpts)
						if err != nil {
							t.Fatalf("EvaluateGuard: %v", err)
						}
						if dec.Decision != tc.wantDec {
							t.Fatalf("decision = %q (rule=%q reason=%q), want %q", dec.Decision, dec.Rule, dec.Reason, tc.wantDec)
						}
						if tc.wantRule != "" && dec.Rule != tc.wantRule {
							t.Fatalf("rule = %q, want %q", dec.Rule, tc.wantRule)
						}
						if tc.wantSub != "" && !strings.Contains(dec.Reason, tc.wantSub) {
							t.Fatalf("reason = %q, want substring %q", dec.Reason, tc.wantSub)
						}
					})
				}
			})
		}

		// Project Mode light (require_specialist_skills = false) allows explicit nonexistent Loaded skill:.
		t.Run("project_light_allows_explicit_nonexistent", func(t *testing.T) {
			lightTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "light"`+"\nrequire_specialist_skills = false", 1)
			r, h, e := initTestGitRepo(t, lightTOML)
			dec, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
				Cwd:      r,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"prompt": "Loaded skill: ghost (.stewardkit/specialists/nonexistent/SKILL.md)\nList files in cmd/.",
				},
			}), GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatClaude, HomeDir: h, Env: e})
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Fatalf("light explicit nonexistent = (%+v, %v), want allow", dec, err)
			}
		})

		// 2. Global Mode strict & standard (require_specialist_skills = false).
		t.Run("global_mode_type_compat", func(t *testing.T) {
			for _, profile := range []string{"strict", "standard"} {
				t.Run("global_"+profile, func(t *testing.T) {
					r, h, e := initTestGitRepo(t, "")
					ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: h, Env: e})
					if err != nil {
						t.Fatalf("config.UserConfigPath: %v", err)
					}
					writeTestFile(t, ucPath, `[stewardkit]
schema_version = 1
profile = "`+profile+`"
orchestration_mode = "subagents"
require_specialist_skills = false

[stewardkit.specialists]
architect_handoff = "off"
`, 0o644)
					backendSkill := filepath.Join(h, ".claude", "skills", "custom-backend", "SKILL.md")
					gitSkill := filepath.Join(h, ".claude", "skills", "custom-git-workflow", "SKILL.md")
					archSkill := filepath.Join(h, ".claude", "skills", "custom-architect", "SKILL.md")
					researcherSkill := filepath.Join(h, ".claude", "skills", "custom-researcher", "SKILL.md")
					coordSkill := filepath.Join(h, ".claude", "skills", "custom-coordinator", "SKILL.md")
					writeTestFile(t, backendSkill, makeValidGuardSpecialistSkill("backend", "custom-backend", "standard", "medium"), 0o644)
					writeTestFile(t, gitSkill, makeValidGuardSpecialistSkill("git-workflow", "custom-git-workflow", "standard", "medium"), 0o644)
					writeTestFile(t, archSkill, makeValidGuardSpecialistSkill("architect", "custom-architect", "frontier", "high"), 0o644)
					writeTestFile(t, researcherSkill, makeValidGuardSpecialistSkill("researcher", "custom-researcher", "standard", "medium"), 0o644)
					writeTestFile(t, coordSkill, makeValidGuardSpecialistSkill("coordinator", "custom-coordinator", "flagship", "high"), 0o644)
					gOpts := GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatClaude, HomeDir: h, Env: e}

					wantStrictDeny := GuardDecisionAllow
					wantStrictRule := ""
					if profile == "strict" {
						wantStrictDeny = GuardDecisionDeny
						wantStrictRule = "subagent_domain_mismatch"
					}
					for _, tc := range []struct {
						name           string
						toolInput      map[string]any
						wantDec        string
						wantRule       string
						wantSoleReason bool
					}{
						{
							name: "backend_with_Plan",
							toolInput: map[string]any{
								"subagent_type": "Plan",
								"prompt":        "Read " + backendSkill + " and cite Loaded skill: custom-backend (" + backendSkill + ").",
							},
							wantDec:  wantStrictDeny,
							wantRule: wantStrictRule,
						},
						{
							name: "git_workflow_with_research",
							toolInput: map[string]any{
								"subagent_type": "research",
								"prompt":        "Read " + gitSkill + " and cite Loaded skill: custom-git-workflow (" + gitSkill + ").",
							},
							wantDec:  wantStrictDeny,
							wantRule: wantStrictRule,
						},
						{
							name: "architect_with_Plan_allowed",
							toolInput: map[string]any{
								"subagent_type": "Plan",
								"model":         "frontier",
								"prompt":        "Read " + archSkill + " and cite Loaded skill: custom-architect (" + archSkill + ").",
							},
							wantDec: GuardDecisionAllow,
						},
						{
							name: "unbound_spawn_allowed",
							toolInput: map[string]any{
								"prompt": "List files in cmd/.",
							},
							wantDec: GuardDecisionAllow,
						},
						{
							name: "explicit_nonexistent_allowed",
							toolInput: map[string]any{
								"prompt": "Loaded skill: ghost (nonexistent/SKILL.md)\nList files.",
							},
							wantDec: GuardDecisionAllow,
						},
						{
							name: "multidomain_git_workflow_and_backend_with_research",
							toolInput: map[string]any{
								"subagent_type": "research",
								"model":         "standard",
								"prompt":        "Read " + gitSkill + " and " + backendSkill + " and cite Loaded skill: custom-git-workflow (" + gitSkill + ") and Loaded skill: custom-backend (" + backendSkill + ").",
							},
							wantDec:        wantStrictDeny,
							wantRule:       wantStrictRule,
							wantSoleReason: profile == "strict",
						},
						{
							name: "multidomain_backend_and_architect_with_Plan",
							toolInput: map[string]any{
								"subagent_type": "Plan",
								"model":         "frontier",
								"prompt":        "Read " + backendSkill + " and " + archSkill + " and cite Loaded skill: custom-backend (" + backendSkill + ") and Loaded skill: custom-architect (" + archSkill + ").",
							},
							wantDec:        wantStrictDeny,
							wantRule:       wantStrictRule,
							wantSoleReason: profile == "strict",
						},
						{
							name: "multidomain_architect_and_coordinator_with_Plan_allowed",
							toolInput: map[string]any{
								"subagent_type": "Plan",
								"model":         "frontier",
								"prompt":        "Read " + archSkill + " and " + coordSkill + " and cite Loaded skill: custom-architect (" + archSkill + ") and Loaded skill: custom-coordinator (" + coordSkill + ").",
							},
							wantDec: GuardDecisionAllow,
						},
						{
							name: "multidomain_researcher_and_backend_with_research_allowed",
							toolInput: map[string]any{
								"subagent_type": "research",
								"model":         "standard",
								"prompt":        "Read " + researcherSkill + " and " + backendSkill + " and cite Loaded skill: custom-researcher (" + researcherSkill + ") and Loaded skill: custom-backend (" + backendSkill + ").",
							},
							wantDec: GuardDecisionAllow,
						},
					} {
						t.Run(tc.name, func(t *testing.T) {
							dec, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
								Cwd:       r,
								ToolName:  "Agent",
								ToolInput: tc.toolInput,
							}), gOpts)
							if err != nil {
								t.Fatalf("EvaluateGuard: %v", err)
							}
							if dec.Decision != tc.wantDec {
								t.Fatalf("decision = %q (rule=%q reason=%q), want %q", dec.Decision, dec.Rule, dec.Reason, tc.wantDec)
							}
							if tc.wantRule != "" && dec.Rule != tc.wantRule {
								t.Fatalf("rule = %q, want %q", dec.Rule, tc.wantRule)
							}
							if tc.wantSoleReason && strings.Contains(dec.Reason, "multiple guards triggered") {
								t.Fatalf("expected sole subagent_domain_mismatch trigger, got %q", dec.Reason)
							}
						})
					}
				})
			}
		})
	})
}

func TestGuardAntigravityProtojsonAndStopHook(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := prescreens.MarshalJSONNoEscape(v)
		if err != nil {
			t.Fatalf("MarshalJSONNoEscape: %v", err)
		}
		return b
	}

	strictTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)
	repo, home, env := initTestGitRepo(t, strictTOML)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)

	preOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home, Env: env}

	t.Run("InvokeSubagentAndSwarmBinding", func(t *testing.T) {
		// Unbound invoke_subagent (auto-detected camelCase protojson) -> deny + strict protojson.
		unboundSub := mustJSON(t, map[string]any{
			"hookEventName":  "PreToolUse",
			"conversationId": "conv-lead-1",
			"workspacePaths": []string{repo},
			"toolCall": map[string]any{
				"name": "invoke_subagent",
				"args": map[string]any{
					"TypeName": "research",
					"Prompt":   "Inspect guard.go parsing rules.",
				},
			},
		})
		decUnbound, err := EvaluateGuard(ctx, "", unboundSub, preOpts)
		if err != nil || decUnbound.Decision != GuardDecisionDeny || decUnbound.Rule != "unbound_subagent_spawn" || decUnbound.EffectiveFormat != HookFormatAntigravity {
			t.Fatalf("unbound invoke_subagent = (%+v, %v), want deny/unbound_subagent_spawn/antigravity", decUnbound, err)
		}
		wireDeny, err := FormatAntigravityGuardOutput(decUnbound)
		if err != nil || !strings.Contains(string(wireDeny), `"decision":"deny"`) || strings.Contains(string(wireDeny), `"rule"`) {
			t.Fatalf("FormatAntigravityGuardOutput(deny) = (%s, %v), want strict {decision,reason}", string(wireDeny), err)
		}

		// Bound invoke_subagent (real regular SKILL.md + Loaded skill: + explicit Model) -> allow + {}.
		boundSub := mustJSON(t, map[string]any{
			"hookEventName":  "PreToolUse",
			"conversationId": "conv-lead-1",
			"workspacePaths": []string{repo},
			"toolCall": map[string]any{
				"name": "invoke_subagent",
				"args": map[string]any{
					"TypeName": "research",
					"Model":    "standard",
					"Prompt":   "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md).",
				},
			},
		})
		decBound, err := EvaluateGuard(ctx, "", boundSub, preOpts)
		if err != nil || decBound.Decision != GuardDecisionAllow || decBound.EffectiveFormat != HookFormatAntigravity {
			t.Fatalf("bound invoke_subagent = (%+v, %v), want allow/antigravity", decBound, err)
		}
		wireAllow, err := FormatAntigravityGuardOutput(decBound)
		if err != nil || string(wireAllow) != "{}" {
			t.Fatalf("FormatAntigravityGuardOutput(allow) = (%s, %v), want {}", string(wireAllow), err)
		}

		// swarm action="add" unbound -> deny; action="add" bound -> allow; action="status" -> allow.
		swarmUnbound := mustJSON(t, map[string]any{
			"hookEventName":  "PreToolUse",
			"workspacePaths": []string{repo},
			"toolCall": map[string]any{
				"name": "swarm",
				"args": map[string]any{
					"action": "add",
					"name":   "worker-1",
					"brief":  "Refactor internal/hooks/guard.go without binding.",
				},
			},
		})
		decSwarmDeny, err := EvaluateGuard(ctx, "", swarmUnbound, preOpts)
		if err != nil || decSwarmDeny.Decision != GuardDecisionDeny || decSwarmDeny.Rule != "unbound_subagent_spawn" {
			t.Fatalf("swarm add unbound = (%+v, %v), want deny/unbound_subagent_spawn", decSwarmDeny, err)
		}

		swarmBound := mustJSON(t, map[string]any{
			"hookEventName":  "PreToolUse",
			"workspacePaths": []string{repo},
			"toolCall": map[string]any{
				"name": "swarm",
				"args": map[string]any{
					"action": "add",
					"name":   "worker-1",
					"model":  "standard",
					"brief":  "Load .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend.",
				},
			},
		})
		decSwarmAllow, err := EvaluateGuard(ctx, "", swarmBound, preOpts)
		if err != nil || decSwarmAllow.Decision != GuardDecisionAllow {
			t.Fatalf("swarm add bound = (%+v, %v), want allow", decSwarmAllow, err)
		}

		swarmStatus := mustJSON(t, map[string]any{
			"hookEventName":  "PreToolUse",
			"workspacePaths": []string{repo},
			"toolCall": map[string]any{
				"name": "swarm",
				"args": map[string]any{"action": "status"},
			},
		})
		decSwarmStatus, err := EvaluateGuard(ctx, "", swarmStatus, preOpts)
		if err != nil || decSwarmStatus.Decision != GuardDecisionAllow {
			t.Fatalf("swarm status = (%+v, %v), want allow", decSwarmStatus, err)
		}
	})

	t.Run("WriteFileEditFileRunCommandAndLeadConversationSafety", func(t *testing.T) {
		// write_file on protected docs/intent.md -> deny/protected_files.
		writeProt := mustJSON(t, map[string]any{
			"hookEventName":  "PreToolUse",
			"conversationId": "conv-sub-1",
			"workspacePaths": []string{repo},
			"toolCall": map[string]any{
				"name": "write_file",
				"args": map[string]any{"Path": filepath.Join(repo, "docs", "intent.md")},
			},
		})
		decProt, err := EvaluateGuard(ctx, "", writeProt, preOpts)
		if err != nil || decProt.Decision != GuardDecisionDeny || decProt.Rule != "protected_files" {
			t.Fatalf("write_file protected = (%+v, %v), want deny/protected_files", decProt, err)
		}

		// edit_file on normal file WITHOUT STEWARDKIT_LEAD_CONVERSATION_ID -> allow (never falsely block Antigravity subagents).
		editNormal := mustJSON(t, map[string]any{
			"hookEventName":  "PreToolUse",
			"conversationId": "conv-lead-99",
			"workspacePaths": []string{repo},
			"toolCall": map[string]any{
				"name": "edit_file",
				"args": map[string]any{"Path": filepath.Join(repo, "app.go")},
			},
		})
		decSubOK, err := EvaluateGuard(ctx, "", editNormal, preOpts)
		if err != nil || decSubOK.Decision != GuardDecisionAllow {
			t.Fatalf("Antigravity edit_file without STEWARDKIT_LEAD_CONVERSATION_ID = (%+v, %v), want allow", decSubOK, err)
		}

		// edit_file on normal file WITH matching STEWARDKIT_LEAD_CONVERSATION_ID -> deny/hard_ban_1_lead_edit.
		leadEnv := make(map[string]string, len(env)+1)
		for k, v := range env {
			leadEnv[k] = v
		}
		leadEnv["STEWARDKIT_LEAD_CONVERSATION_ID"] = "conv-lead-99"
		decLeadDeny, err := EvaluateGuard(ctx, "", editNormal, GuardOptions{Event: GuardEventPreToolUse, HomeDir: home, Env: leadEnv})
		if err != nil || decLeadDeny.Decision != GuardDecisionDeny || decLeadDeny.Rule != "hard_ban_1_lead_edit" {
			t.Fatalf("Antigravity edit_file matching STEWARDKIT_LEAD_CONVERSATION_ID = (%+v, %v), want deny/hard_ban_1_lead_edit", decLeadDeny, err)
		}

		// run_command hard bans: force_push, blocked_staged_globs, git_hook_bypass.
		shellCases := []struct {
			cmd      string
			wantRule string
		}{
			{"git push --force origin feat/x", "force_push"},
			{"git add .env", "blocked_staged_globs"},
			{"git commit --no-verify -m x", "git_hook_bypass"},
		}
		for _, tc := range shellCases {
			payload := mustJSON(t, map[string]any{
				"hookEventName":  "PreToolUse",
				"workspacePaths": []string{repo},
				"toolCall": map[string]any{
					"name": "run_command",
					"args": map[string]any{"CommandLine": tc.cmd},
				},
			})
			dec, serr := EvaluateGuard(ctx, "", payload, preOpts)
			if serr != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Fatalf("run_command %q = (%+v, %v), want deny/%s", tc.cmd, dec, serr, tc.wantRule)
			}
		}

		// Active freeze blocks edit_file even without STEWARDKIT_LEAD_CONVERSATION_ID.
		if _, err := sweepreceipt.AcquireFreeze(ctx, repo, sweepreceipt.FreezeOptions{BaseRef: "main", Reason: "sweep active", HomeDir: home, Env: env}); err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}
		defer func() {
			_, _ = sweepreceipt.ReleaseFreeze(ctx, repo, sweepreceipt.FreezeOptions{HomeDir: home, Env: env})
		}()
		decFrozen, err := EvaluateGuard(ctx, "", editNormal, preOpts)
		if err != nil || decFrozen.Decision != GuardDecisionDeny || decFrozen.Rule != "active_freeze" {
			t.Fatalf("Antigravity edit_file while frozen = (%+v, %v), want deny/active_freeze", decFrozen, err)
		}
	})

	t.Run("StopHookAndSessionStartCompactOutput", func(t *testing.T) {
		stopRepo, stopHome, stopEnv := initTestGitRepo(t, strictTOML)
		stopOpts := GuardOptions{Event: GuardEventStop, Format: HookFormatAntigravity, HomeDir: stopHome, Env: stopEnv}

		idleNoTool := mustJSON(t, map[string]any{
			"hookEventName":      "Stop",
			"workspacePaths":     []string{stopRepo},
			"terminationReason":  "NO_TOOL_CALL",
			"continuationActive": false,
			"fullyIdle":          true,
		})

		// No freeze -> allow ({}).
		decNoFreeze, err := EvaluateGuard(ctx, "", idleNoTool, stopOpts)
		if err != nil || decNoFreeze.Decision != GuardDecisionAllow {
			t.Fatalf("Stop without freeze = (%+v, %v), want allow", decNoFreeze, err)
		}
		wireNoFreeze, err := FormatAntigravityGuardOutput(decNoFreeze)
		if err != nil || string(wireNoFreeze) != "{}" {
			t.Fatalf("Stop without freeze wire = (%s, %v), want {}", string(wireNoFreeze), err)
		}

		// Active freeze + idle + !continuationActive + NO_TOOL_CALL -> continue.
		if _, err := sweepreceipt.AcquireFreeze(ctx, stopRepo, sweepreceipt.FreezeOptions{BaseRef: "main", Reason: "sweep active", HomeDir: stopHome, Env: stopEnv}); err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}
		decFrozenStop, err := EvaluateGuard(ctx, "", idleNoTool, stopOpts)
		if err != nil || decFrozenStop.Decision != GuardDecisionContinue {
			t.Fatalf("Stop while frozen+idle = (%+v, %v), want continue", decFrozenStop, err)
		}
		wireCont, err := FormatAntigravityGuardOutput(decFrozenStop)
		if err != nil || !strings.Contains(string(wireCont), `"decision":"continue"`) || !strings.Contains(string(wireCont), "--unfreeze") {
			t.Fatalf("Stop continue wire = (%s, %v), want continue + --unfreeze", string(wireCont), err)
		}

		// continuationActive: true -> {}.
		contActive := mustJSON(t, map[string]any{
			"hookEventName":      "Stop",
			"workspacePaths":     []string{stopRepo},
			"terminationReason":  "NO_TOOL_CALL",
			"continuationActive": true,
			"fullyIdle":          true,
		})
		decContActive, err := EvaluateGuard(ctx, "", contActive, stopOpts)
		if err != nil || decContActive.Decision != GuardDecisionAllow {
			t.Fatalf("Stop with continuationActive=true = (%+v, %v), want allow", decContActive, err)
		}

		// SessionStart FormatAntigravityCompactOutput -> injectSteps; ModeExcluded -> {}.
		rem, err := BuildCompactReminder(ctx, stopRepo, CompactReminderOptions{Event: GuardEventSessionStart, HomeDir: stopHome, Env: stopEnv})
		if err != nil {
			t.Fatalf("BuildCompactReminder: %v", err)
		}
		wireRem, err := FormatAntigravityCompactOutput(rem)
		if err != nil || !strings.Contains(string(wireRem), `"injectSteps":[{"systemMessage":{"systemMessage":`) {
			t.Fatalf("FormatAntigravityCompactOutput = (%s, %v), want injectSteps.systemMessage", string(wireRem), err)
		}
		wireExcl, err := FormatAntigravityCompactOutput(&CompactReminderResult{Mode: config.ModeExcluded, ReminderMarkdown: "ignored"})
		if err != nil || string(wireExcl) != "{}" {
			t.Fatalf("FormatAntigravityCompactOutput(ModeExcluded) = (%s, %v), want {}", string(wireExcl), err)
		}
	})

	t.Run("AntigravityHarnessInstallCheckAndUserLevelMerge", func(t *testing.T) {
		agRepo, agHome, agEnv := initTestGitRepo(t, strictTOML)
		customHooks := "{\n  \"user-custom-hook\": {\n    \"Stop\": [{\"type\": \"command\", \"command\": \"echo custom\"}]\n  }\n}\n"
		writeTestFile(t, filepath.Join(agRepo, ".agents", "hooks.json"), customHooks, 0o644)

		chkBefore, err := CheckHarnessHooks(ctx, agRepo, HarnessHookOptions{Harness: "antigravity", HomeDir: agHome, Env: agEnv})
		if err != nil || chkBefore.OK || chkBefore.Action != HarnessActionDrifted {
			t.Fatalf("CheckHarnessHooks(antigravity before) = (%+v, %v), want drifted", chkBefore, err)
		}

		inst1, err := InstallHarnessHooks(ctx, agRepo, HarnessHookOptions{Harness: "antigravity", HomeDir: agHome, Env: agEnv})
		if err != nil || !inst1.OK || inst1.Action != HarnessActionInstalled || len(inst1.Events) != 3 {
			t.Fatalf("InstallHarnessHooks(antigravity) = (%+v, %v), want installed with 3 events", inst1, err)
		}
		raw, err := os.ReadFile(inst1.SettingsPath)
		if err != nil {
			t.Fatalf("read .agents/hooks.json: %v", err)
		}
		if !strings.Contains(string(raw), `"user-custom-hook"`) || !strings.Contains(string(raw), `"stewardkit-guard"`) {
			t.Fatalf("merged .agents/hooks.json missing custom or stewardkit-guard entry:\n%s", string(raw))
		}

		inst2, err := InstallHarnessHooks(ctx, agRepo, HarnessHookOptions{Harness: "antigravity", HomeDir: agHome, Env: agEnv})
		if err != nil || !inst2.OK || inst2.Action != HarnessActionUpToDate {
			t.Fatalf("second InstallHarnessHooks(antigravity) = (%+v, %v), want up_to_date", inst2, err)
		}

		chkAfter, err := CheckHarnessHooks(ctx, agRepo, HarnessHookOptions{Harness: "antigravity", HomeDir: agHome, Env: agEnv})
		if err != nil || !chkAfter.OK || chkAfter.Action != HarnessActionUpToDate || len(chkAfter.Events) != 3 {
			t.Fatalf("CheckHarnessHooks(antigravity after) = (%+v, %v), want up_to_date", chkAfter, err)
		}

		// User-level installs into <home>/.gemini/config/hooks.json preserving custom hooks.
		writeTestFile(t, filepath.Join(agHome, ".gemini", "config", "hooks.json"), customHooks, 0o600)
		userInst, err := InstallHarnessHooks(ctx, agRepo, HarnessHookOptions{Harness: "antigravity", UserLevel: true, HomeDir: agHome, Env: agEnv})
		if err != nil || !userInst.OK || !strings.HasSuffix(filepath.ToSlash(userInst.SettingsPath), "/.gemini/config/hooks.json") {
			t.Fatalf("user-level InstallHarnessHooks(antigravity) = (%+v, %v)", userInst, err)
		}
		userRaw, err := os.ReadFile(userInst.SettingsPath)
		if err != nil || !strings.Contains(string(userRaw), `"user-custom-hook"`) || !strings.Contains(string(userRaw), `"stewardkit-guard"`) {
			t.Fatalf("user-level ~/.gemini/config/hooks.json merge failed: err=%v raw=%s", err, string(userRaw))
		}

		if cfgMap := CanonicalAntigravityHooksConfig(); cfgMap["stewardkit-guard"] == nil {
			t.Fatalf("CanonicalAntigravityHooksConfig missing stewardkit-guard")
		}
	})

	t.Run("R2HardeningSEC3MixedPayloadAndC4PostConfigErrorFormat", func(t *testing.T) {
		// SEC-3: Claude payload carrying extra camelCase keys (conversationId/workspacePaths)
		// MUST stay HookFormatClaude and enforce Hard Ban #1.
		mixedClaude := mustJSON(t, map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       "Edit",
			"tool_input":      map[string]any{"file_path": filepath.Join(repo, "app.go")},
			"cwd":             repo,
			"conversationId":  "spoof-conv",
			"workspacePaths":  []string{repo},
		})
		decClaude, err := EvaluateGuard(ctx, repo, mixedClaude, preOpts)
		if err != nil || decClaude.EffectiveFormat != HookFormatClaude || decClaude.Decision != GuardDecisionDeny || decClaude.Rule != "hard_ban_1_lead_edit" {
			t.Fatalf("SEC-3 mixed Claude+camelCase payload = (%+v, %v), want claude/deny/hard_ban_1_lead_edit", decClaude, err)
		}

		// SEC-3 / F-R2-4: Ambiguous payloads mixing Antigravity toolCall or Stop keys with
		// Claude format or any Claude snake_case key fail closed.
		forceCall := map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push --force"}}
		ambiguousPayloads := []struct {
			name    string
			payload map[string]any
			opts    GuardOptions
		}{
			{
				name:    "tool_name+toolCall",
				payload: map[string]any{"tool_name": "Edit", "toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": "app.go"}}},
				opts:    preOpts,
			},
			{
				name:    "session_id+toolCall",
				payload: map[string]any{"session_id": "s1", "toolCall": forceCall},
				opts:    preOpts,
			},
			{
				name:    "hook_event_name+toolCall",
				payload: map[string]any{"hook_event_name": "PreToolUse", "toolCall": forceCall},
				opts:    preOpts,
			},
			{
				name:    "agent_type+toolCall",
				payload: map[string]any{"agent_type": "code", "toolCall": forceCall},
				opts:    preOpts,
			},
			{
				name:    "tool_response+toolCall",
				payload: map[string]any{"tool_response": map[string]any{}, "toolCall": forceCall},
				opts:    preOpts,
			},
			{
				name:    "explicit_claude_format+toolCall",
				payload: map[string]any{"toolCall": forceCall},
				opts:    GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatClaude, HomeDir: home, Env: env},
			},
			{
				name:    "session_id+antigravity_stop_keys",
				payload: map[string]any{"session_id": "s1", "fullyIdle": true, "terminationReason": "NO_TOOL_CALL"},
				opts:    GuardOptions{Event: GuardEventStop, HomeDir: home, Env: env},
			},
			{
				name:    "explicit_claude_format+antigravity_stop_keys",
				payload: map[string]any{"fullyIdle": true, "terminationReason": "NO_TOOL_CALL"},
				opts:    GuardOptions{Event: GuardEventStop, Format: HookFormatClaude, HomeDir: home, Env: env},
			},
			// SEC-R3-1: case-folded JSON keys align 1:1 with encoding/json struct-tag matching.
			{
				name:    "SEC-R3-1_TOOL_NAME+toolCall",
				payload: map[string]any{"TOOL_NAME": "Edit", "toolCall": map[string]any{"name": "read_file", "args": map[string]any{}}},
				opts:    preOpts,
			},
			{
				name:    "SEC-R3-1_SESSION_ID+toolCall",
				payload: map[string]any{"SESSION_ID": "s1", "toolCall": forceCall},
				opts:    preOpts,
			},
			{
				name:    "SEC-R3-1_session_id+ToolCall",
				payload: map[string]any{"session_id": "s1", "ToolCall": forceCall},
				opts:    preOpts,
			},
			{
				name:    "SEC-R3-1_explicit_claude_format+ToolCall",
				payload: map[string]any{"ToolCall": forceCall},
				opts:    GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatClaude, HomeDir: home, Env: env},
			},
			{
				name:    "SEC-R3-1_SESSION_ID+FullyIdle_TerminationReason",
				payload: map[string]any{"SESSION_ID": "s1", "FullyIdle": true, "TerminationReason": "NO_TOOL_CALL"},
				opts:    GuardOptions{Event: GuardEventStop, HomeDir: home, Env: env},
			},
		}
		for _, tc := range ambiguousPayloads {
			if _, err := EvaluateGuard(ctx, repo, mustJSON(t, tc.payload), tc.opts); err == nil || !strings.Contains(err.Error(), "ambiguous guard payload") {
				t.Fatalf("F-R2-4 %s expected ambiguous guard payload error, got %v", tc.name, err)
			}
		}

		// SEC-R3-1: uppercase Claude TOOL_NAME/TOOL_INPUT + hookEventName resolves as Claude and denies Hard Ban #1.
		upperClaude := mustJSON(t, map[string]any{
			"TOOL_NAME":     "Edit",
			"TOOL_INPUT":    map[string]any{"file_path": filepath.Join(repo, "app.go")},
			"hookEventName": "PreToolUse",
		})
		decUpperClaude, err := EvaluateGuard(ctx, repo, upperClaude, preOpts)
		if err != nil || decUpperClaude.EffectiveFormat != HookFormatClaude || decUpperClaude.Decision != GuardDecisionDeny || decUpperClaude.Rule != "hard_ban_1_lead_edit" {
			t.Fatalf("SEC-R3-1 uppercase Claude+hookEventName = (%+v, %v), want claude/deny/hard_ban_1_lead_edit", decUpperClaude, err)
		}

		// SEC-R3-1: DetectHookPayloadFormat matches SESSION_ID case-insensitively as HookFormatClaude.
		if gotFmt, err := DetectHookPayloadFormat([]byte(`{"SESSION_ID":"s1","hookEventName":"SessionStart"}`), ""); err != nil || gotFmt != HookFormatClaude {
			t.Fatalf("SEC-R3-1 DetectHookPayloadFormat(SESSION_ID+hookEventName) = (%q, %v), want %q", gotFmt, err, HookFormatClaude)
		}

		// C4: PostToolUse config-load error preserves EffectiveFormat = HookFormatAntigravity.
		badCfgRepo := t.TempDir()
		writeTestFile(t, filepath.Join(badCfgRepo, ".stewardkit.toml"), "not = [valid toml\n", 0o644)
		agPost := mustJSON(t, map[string]any{
			"hookEventName":  "PostToolUse",
			"workspacePaths": []string{badCfgRepo},
		})
		decBadCfg, err := EvaluateGuard(ctx, badCfgRepo, agPost, GuardOptions{Event: GuardEventPostToolUse, Format: HookFormatAntigravity, HomeDir: home, Env: env})
		if err != nil || decBadCfg.EffectiveFormat != HookFormatAntigravity {
			t.Fatalf("C4 PostToolUse config error EffectiveFormat = (%+v, %v), want antigravity", decBadCfg, err)
		}
	})

	t.Run("Wave4CRound2GuardAndCompactRegressions", func(t *testing.T) {
		// W4C-R1-3: FormatGuardOutput active-freeze Stop+Continue exit codes & stderr across all 13 formats.
		secretTok := "ghp" + "_" + strings.Repeat("aB3d", 9)
		stopCont := GuardDecision{
			OK:       true,
			Mode:     config.ModeProject,
			Event:    GuardEventStop,
			Decision: GuardDecisionContinue,
			Rule:     "active_freeze",
			Reason:   stopActiveFreezeReason + " token=" + secretTok,
		}
		exit2Formats := []string{
			HookFormatClaude, HookFormatCodex, HookFormatJunie,
			HookFormatQwen, HookFormatKiro, HookFormatFactory,
			HookFormatWindsurf, HookFormatHermes,
		}
		for _, f := range exit2Formats {
			wire, stderr, code, err := FormatGuardOutput(stopCont, f)
			if err != nil {
				t.Fatalf("W4C-R1-3 FormatGuardOutput(%s) error: %v", f, err)
			}
			if code != 2 || strings.TrimSpace(stderr) == "" {
				t.Fatalf("W4C-R1-3 %s Stop+Continue = (code=%d, stderr=%q, wire=%s), want exit 2 + non-empty stderr", f, code, stderr, string(wire))
			}
			if strings.Contains(stderr, secretTok) || strings.Contains(string(wire), secretTok) {
				t.Fatalf("W4C-R1-3 %s leaked secret token in stderr/wire", f)
			}
			if f != HookFormatWindsurf && f != HookFormatHermes {
				if !strings.HasPrefix(stderr, "CONTINUE  active_freeze  ") || strings.HasSuffix(stderr, "\n") {
					t.Errorf("W4C-R1-3 %s stderr = %q, want CONTINUE prefix without trailing newline", f, stderr)
				}
			}
		}
		exit0Formats := []string{
			HookFormatAntigravity, HookFormatCursor, HookFormatCopilot,
			HookFormatGemini, HookFormatCline,
		}
		for _, f := range exit0Formats {
			wire, stderr, code, err := FormatGuardOutput(stopCont, f)
			if err != nil {
				t.Fatalf("W4C-R1-3 FormatGuardOutput(%s) error: %v", f, err)
			}
			if code != 0 || stderr != "" || len(wire) == 0 {
				t.Fatalf("W4C-R1-3 %s Stop+Continue = (code=%d, stderr=%q, wire=%s), want exit 0 + JSON wire", f, code, stderr, string(wire))
			}
			if strings.Contains(string(wire), secretTok) {
				t.Fatalf("W4C-R1-3 %s leaked secret token in wire", f)
			}
		}

		// W4C-R1-4: NormalizeHarnessPayload redacts secrets across ToolInput, ToolResponse, and Cwd and preserves </& unescaped.
		credURL := "https://" + "alice:" + "TopSecretPass99!" + "@prod.internal/org/repo.git"
		rawSensitive := mustJSON(t, map[string]any{
			"hook_event_name": "PostToolUse",
			"tool_name":       "Bash",
			"cwd":             "/tmp/work-" + secretTok,
			"tool_input": map[string]any{
				"command": "echo 'a < b & c' && curl " + credURL + " -H 'Authorization: Bearer " + secretTok + "'",
			},
			"tool_response": map[string]any{
				"stdout": "leaked " + secretTok + " and " + credURL,
			},
		})
		normJSON, err := NormalizeHarnessPayload(rawSensitive, HookFormatClaude)
		if err != nil {
			t.Fatalf("W4C-R1-4 NormalizeHarnessPayload error: %v", err)
		}
		normStr := string(normJSON)
		if strings.Contains(normStr, secretTok) || strings.Contains(normStr, "TopSecretPass99!") {
			t.Fatalf("W4C-R1-4 NormalizeHarnessPayload leaked secrets: %s", normStr)
		}
		if !strings.Contains(normStr, "ghp_***REDACTED***") || !strings.Contains(normStr, "https://***REDACTED***@prod.internal/org/repo.git") {
			t.Fatalf("W4C-R1-4 NormalizeHarnessPayload missing redaction markers: %s", normStr)
		}
		if !strings.Contains(normStr, "a < b & c") || strings.Contains(normStr, `\u003c`) || strings.Contains(normStr, `\u0026`) {
			t.Fatalf("W4C-R1-4 NormalizeHarnessPayload escaped HTML characters: %s", normStr)
		}

		// W4C-R1-5: Auto-detection for Cursor `stop` and Copilot camelCase lifecycle events.
		w4cRepo, w4cHome, w4cEnv := initTestGitRepo(t, strictTOML)
		if _, err := sweepreceipt.AcquireFreeze(ctx, w4cRepo, sweepreceipt.FreezeOptions{BaseRef: "main", Reason: "freeze active", HomeDir: w4cHome, Env: w4cEnv}); err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}
		cursorStopPayload := mustJSON(t, map[string]any{
			"hook_event_name": "stop",
			"workspace_roots": []string{w4cRepo},
		})
		if gotFmt, err := DetectHookPayloadFormat(cursorStopPayload, ""); err != nil || gotFmt != HookFormatCursor {
			t.Fatalf("W4C-R1-5 Cursor stop detect = (%q, %v), want %q", gotFmt, err, HookFormatCursor)
		}
		decCurStop, err := EvaluateGuard(ctx, "", cursorStopPayload, GuardOptions{Event: GuardEventStop, HomeDir: w4cHome, Env: w4cEnv})
		if err != nil || decCurStop.EffectiveFormat != HookFormatCursor || decCurStop.Decision != GuardDecisionContinue {
			t.Fatalf("W4C-R1-5 Cursor stop frozen = (%+v, %v), want cursor/continue", decCurStop, err)
		}
		curWire, _, curCode, err := FormatGuardOutput(*decCurStop, "")
		if err != nil || curCode != 0 || !strings.Contains(string(curWire), `"followup_message":`) {
			t.Fatalf("W4C-R1-5 Cursor stop wire = (%s, code=%d, err=%v), want followup_message exit 0", string(curWire), curCode, err)
		}

		for _, ev := range []string{"preToolUse", "postToolUse", "sessionStart", "agentStop", "subagentStop"} {
			cpPayload := mustJSON(t, map[string]any{"hookEventName": ev, "cwd": w4cRepo})
			if gotFmt, err := DetectHookPayloadFormat(cpPayload, ""); err != nil || gotFmt != HookFormatCopilot {
				t.Fatalf("W4C-R1-5 Copilot %s detect = (%q, %v), want %q", ev, gotFmt, err, HookFormatCopilot)
			}
		}
		for _, stopEv := range []string{"agentStop", "subagentStop"} {
			cpStopPayload := mustJSON(t, map[string]any{"hookEventName": stopEv, "cwd": w4cRepo})
			decCPStop, err := EvaluateGuard(ctx, "", cpStopPayload, GuardOptions{Event: GuardEventStop, HomeDir: w4cHome, Env: w4cEnv})
			if err != nil || decCPStop.EffectiveFormat != HookFormatCopilot || decCPStop.Decision != GuardDecisionContinue {
				t.Fatalf("W4C-R1-5 Copilot %s frozen = (%+v, %v), want copilot/continue", stopEv, decCPStop, err)
			}
			cpWire, _, cpCode, err := FormatGuardOutput(*decCPStop, "")
			if err != nil || cpCode != 0 || !strings.Contains(string(cpWire), `"decision":"block"`) {
				t.Fatalf("W4C-R1-5 Copilot %s wire = (%s, code=%d, err=%v), want decision=block exit 0", stopEv, string(cpWire), cpCode, err)
			}
		}

		// Mixed Copilot hookEventName + Antigravity toolCall/Stop keys must fail closed!
		for _, mixed := range []map[string]any{
			{"hookEventName": "preToolUse", "toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push --force"}}},
			{"hookEventName": "agentStop", "fullyIdle": true, "terminationReason": "NO_TOOL_CALL"},
		} {
			if _, err := EvaluateGuard(ctx, w4cRepo, mustJSON(t, mixed), GuardOptions{Event: GuardEventPreToolUse, HomeDir: w4cHome, Env: w4cEnv}); err == nil || !strings.Contains(err.Error(), "ambiguous guard payload") {
				t.Fatalf("W4C-R1-5/8 mixed Copilot+Antigravity payload expected ambiguous error, got %v", err)
			}
		}

		// W4C-R1-8(a): Antigravity toolCall and Stop keys rejected under non-Antigravity explicit formats.
		agyCallPayload := mustJSON(t, map[string]any{
			"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push --force"}},
		})
		agyStopPayload := mustJSON(t, map[string]any{
			"fullyIdle": true, "terminationReason": "NO_TOOL_CALL",
		})
		for _, nonAgyFmt := range []string{HookFormatCodex, HookFormatWindsurf, HookFormatCursor, HookFormatCopilot, HookFormatHermes, HookFormatCline, HookFormatGemini} {
			if _, err := EvaluateGuard(ctx, w4cRepo, agyCallPayload, GuardOptions{Event: GuardEventPreToolUse, Format: nonAgyFmt, HomeDir: w4cHome, Env: w4cEnv}); err == nil || !strings.Contains(err.Error(), "ambiguous guard payload") {
				t.Fatalf("W4C-R1-8(a) format=%s toolCall expected ambiguous error, got %v", nonAgyFmt, err)
			}
			if _, err := EvaluateGuard(ctx, w4cRepo, agyStopPayload, GuardOptions{Event: GuardEventStop, Format: nonAgyFmt, HomeDir: w4cHome, Env: w4cEnv}); err == nil || !strings.Contains(err.Error(), "ambiguous guard payload") {
				t.Fatalf("W4C-R1-8(a) format=%s stop keys expected ambiguous error, got %v", nonAgyFmt, err)
			}
		}

		// W4C-R1-8(b): Windsurf pre_mcp_tool_use decodes string-encoded mcp_tool_arguments and fails closed on invalid JSON/types.
		wsRepo, wsHome, wsEnv := initTestGitRepo(t, strictTOML)
		wsEncoded := mustJSON(t, map[string]any{
			"agent_action_name": "pre_mcp_tool_use",
			"workspace_paths":   []string{wsRepo},
			"tool_info": map[string]any{
				"mcp_tool_name":      "Bash",
				"mcp_tool_arguments": `{"command":"git push --force"}`,
			},
		})
		decWSEnc, err := EvaluateGuard(ctx, "", wsEncoded, GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatWindsurf, HomeDir: wsHome, Env: wsEnv})
		if err != nil || decWSEnc.Decision != GuardDecisionDeny || decWSEnc.Rule != "force_push" {
			t.Fatalf("W4C-R1-8(b) Windsurf encoded mcp_tool_arguments = (%+v, %v), want deny/force_push", decWSEnc, err)
		}
		for _, badArgs := range []any{"{not-valid-json", "[1,2,3]", 42, []string{"git", "push", "--force"}} {
			wsBad := mustJSON(t, map[string]any{
				"agent_action_name": "pre_mcp_tool_use",
				"workspace_paths":   []string{wsRepo},
				"tool_info": map[string]any{
					"mcp_tool_name":      "Bash",
					"mcp_tool_arguments": badArgs,
				},
			})
			if _, err := EvaluateGuard(ctx, "", wsBad, GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatWindsurf, HomeDir: wsHome, Env: wsEnv}); err == nil {
				t.Fatalf("W4C-R1-8(b) Windsurf bad mcp_tool_arguments (%T) expected fail-closed error, got nil", badArgs)
			}
		}

		// W4C-R1-8(c): Codex shell `command` argv array handled safely & fails closed on invalid element/type/NUL.
		codexOpts := GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatCodex, HomeDir: wsHome, Env: wsEnv}
		argvCases := []struct {
			name     string
			cmdVal   any
			wantRule string
		}{
			{"bash_lc_force_push", []any{"bash", "-lc", "git push --force"}, "force_push"},
			{"direct_git_force_push", []any{"git", "push", "--force"}, "force_push"},
			{"single_quote_escape_hook_bypass", []any{"git", "commit", "--no-verify", "-m", "it's bypassed"}, "git_hook_bypass"},
			{"non_string_element_fail_closed", []any{"git", 123, "--force"}, "shell_parse_limit"},
			{"nul_byte_in_argv_fail_closed", []any{"git", "push\x00--force"}, "shell_parse_limit"},
			{"unexpected_numeric_command_fail_closed", 42, "shell_parse_limit"},
		}
		for _, tc := range argvCases {
			codexPayload := mustJSON(t, map[string]any{
				"hook_event_name": "PreToolUse",
				"tool_name":       "shell",
				"cwd":             wsRepo,
				"tool_input":      map[string]any{"command": tc.cmdVal},
			})
			decArgv, err := EvaluateGuard(ctx, "", codexPayload, codexOpts)
			if err != nil || decArgv.Decision != GuardDecisionDeny || decArgv.Rule != tc.wantRule {
				t.Fatalf("W4C-R1-8(c) %s = (%+v, %v), want deny/%s", tc.name, decArgv, err, tc.wantRule)
			}
		}

		// REF-5: FormatCompactReminderOutput parity across Copilot, Windsurf, Cline, Cursor, Hermes.
		sampleRem := CompactReminderOutput{
			OK:               true,
			Mode:             config.ModeProject,
			Event:            GuardEventSessionStart,
			ReminderMarkdown: "## Reminder\nKeep sweeps clean.",
		}
		cpRem, err := FormatCompactReminderOutput(sampleRem, HookFormatCopilot)
		if err != nil {
			t.Fatalf("FormatCompactReminderOutput(copilot): %v", err)
		}
		wsRem, err := FormatCompactReminderOutput(sampleRem, HookFormatWindsurf)
		if err != nil {
			t.Fatalf("FormatCompactReminderOutput(windsurf): %v", err)
		}
		if string(cpRem) != string(wsRem) || !strings.Contains(string(cpRem), `"additionalContext":`) {
			t.Fatalf("REF-5 copilot/windsurf compact mismatch: cp=%s ws=%s", string(cpRem), string(wsRem))
		}
		exclRem := CompactReminderOutput{OK: true, Mode: config.ModeExcluded, ReminderMarkdown: "ignored"}
		for _, f := range []string{HookFormatCopilot, HookFormatWindsurf, HookFormatCursor, HookFormatHermes, HookFormatGemini} {
			got, err := FormatCompactReminderOutput(exclRem, f)
			if err != nil || string(got) != "{}" {
				t.Fatalf("REF-5 FormatCompactReminderOutput(excluded, %s) = (%s, %v), want {}", f, string(got), err)
			}
		}
		clineExcl, err := FormatCompactReminderOutput(exclRem, HookFormatCline)
		if err != nil || string(clineExcl) != `{"cancel":false}` {
			t.Fatalf("REF-5 FormatCompactReminderOutput(excluded, cline) = (%s, %v), want {\"cancel\":false}", string(clineExcl), err)
		}

		// W4C-R1-2: GuardOptions.FallbackRepoDir precedence (explicit repoRoot > parsed input.Cwd > FallbackRepoDir > global).
		fbRepo, fbHome, fbEnv := initTestGitRepo(t, strictTOML)
		unrelatedDir := t.TempDir()

		// (a) repoRoot == "", stdin omits cwd, FallbackRepoDir == fbRepo -> resolves fbRepo, denies protected docs/intent.md & blocks Stop when frozen.
		noCwdWrite := mustJSON(t, map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       "Write",
			"agent_type":      "backend",
			"tool_input":      map[string]any{"file_path": "docs/intent.md"},
		})
		decFBPre, err := EvaluateGuard(ctx, "", noCwdWrite, GuardOptions{
			Event:           GuardEventPreToolUse,
			Format:          HookFormatClaude,
			FallbackRepoDir: fbRepo,
			HomeDir:         fbHome,
			Env:             fbEnv,
		})
		if err != nil || decFBPre.Mode != config.ModeProject || decFBPre.Decision != GuardDecisionDeny || decFBPre.Rule != "protected_files" {
			t.Fatalf("W4C-R1-2(a) FallbackRepoDir PreToolUse = (%+v, %v), want project/deny/protected_files", decFBPre, err)
		}
		if _, err := sweepreceipt.AcquireFreeze(ctx, fbRepo, sweepreceipt.FreezeOptions{BaseRef: "main", Reason: "fallback freeze", HomeDir: fbHome, Env: fbEnv}); err != nil {
			t.Fatalf("AcquireFreeze(fbRepo): %v", err)
		}
		decFBStop, err := EvaluateGuard(ctx, "", mustJSON(t, map[string]any{"hook_event_name": "Stop"}), GuardOptions{
			Event:           GuardEventStop,
			Format:          HookFormatClaude,
			FallbackRepoDir: fbRepo,
			HomeDir:         fbHome,
			Env:             fbEnv,
		})
		if err != nil || decFBStop.Mode != config.ModeProject || decFBStop.Decision != GuardDecisionContinue || decFBStop.Rule != "active_freeze" {
			t.Fatalf("W4C-R1-2(a) FallbackRepoDir Stop = (%+v, %v), want project/continue/active_freeze", decFBStop, err)
		}

		// (b) repoRoot == "", Windsurf stdin carries tool_info.cwd == fbRepo, FallbackRepoDir == unrelatedDir -> input.Cwd wins!
		wsRepo2, wsHome2, wsEnv2 := initTestGitRepo(t, strictTOML)
		wsWithCwd := mustJSON(t, map[string]any{
			"agent_action_name": "pre_write_code",
			"agent_type":        "backend",
			"tool_info": map[string]any{
				"cwd":       wsRepo2,
				"file_path": "docs/intent.md",
			},
		})
		decWSCwdWins, err := EvaluateGuard(ctx, "", wsWithCwd, GuardOptions{
			Event:           GuardEventPreToolUse,
			Format:          HookFormatWindsurf,
			FallbackRepoDir: unrelatedDir,
			HomeDir:         wsHome2,
			Env:             wsEnv2,
		})
		if err != nil || decWSCwdWins.Mode != config.ModeProject || decWSCwdWins.Decision != GuardDecisionDeny || decWSCwdWins.Rule != "protected_files" {
			t.Fatalf("W4C-R1-2(b) Windsurf tool_info.cwd over FallbackRepoDir = (%+v, %v), want project/deny/protected_files", decWSCwdWins, err)
		}

		// (c) repoRoot == "", stdin omits cwd, FallbackRepoDir == "" -> preserves direct library caller global mode.
		decGlobalDirect, err := EvaluateGuard(ctx, "", noCwdWrite, GuardOptions{
			Event:   GuardEventPreToolUse,
			Format:  HookFormatClaude,
			HomeDir: fbHome,
			Env:     fbEnv,
		})
		if err != nil || decGlobalDirect.Mode != config.ModeGlobal || decGlobalDirect.Decision != GuardDecisionAllow {
			t.Fatalf("W4C-R1-2(c) direct empty repoRoot+FallbackRepoDir = (%+v, %v), want global/allow", decGlobalDirect, err)
		}
	})
}

func TestGuardBlockedNewGlobsPreToolUse(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := prescreens.MarshalJSONNoEscape(v)
		if err != nil {
			t.Fatalf("MarshalJSONNoEscape: %v", err)
		}
		return b
	}

	blockedTOML := strings.Replace(
		strings.Replace(minimalProjectTOML, `harnesses = ["claude"]`, "harnesses = [\"claude\"]\nrequire_specialist_skills = true", 1),
		`protected_files = ["docs/intent.md"]`,
		`protected_files = ["docs/intent.md"]`+"\n"+`blocked_new_globs = ["internal/langlex/**", "internal/testparsers/*.go", "!internal/testparsers/*_test.go"]`,
		1,
	) + "\n[stewardkit.specialists]\narchitect_handoff = \"off\"\n"
	repo, home, env := initTestGitRepo(t, blockedTOML)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
	writeTestFile(t, filepath.Join(repo, "internal", "testparsers", "cfamily.go"), "package testparsers\n", 0o644)

	baseNow := time.Date(2026, 12, 22, 22, 0, 0, 0, time.UTC)
	preOpts := GuardOptions{
		Event:   GuardEventPreToolUse,
		HomeDir: home,
		Env:     env,
		Now:     func() time.Time { return baseNow },
	}
	boundPrefix := "First read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md). "

	t.Run("FileWriteBlockedNewGlobs", func(t *testing.T) {
		// 1. write_file creating new internal/langlex/profile.go matching blocked_new_globs -> denied.
		createBlocked := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "write_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": filepath.Join(repo, "internal", "langlex", "profile.go")},
		})
		decCreate, err := EvaluateGuard(ctx, repo, createBlocked, preOpts)
		if err != nil || decCreate.Decision != GuardDecisionDeny || decCreate.Rule != "blocked_new_globs" {
			t.Fatalf("write_file new blocked_new_globs = (%+v, %v), want deny/blocked_new_globs", decCreate, err)
		}
		if !strings.Contains(decCreate.Reason, "internal/langlex/profile.go") || !strings.Contains(decCreate.Reason, "--action protected-file") {
			t.Fatalf("blocked_new_globs reason missing path or allow-once guidance: %q", decCreate.Reason)
		}

		// 2. edit_file editing an EXISTING file matching blocked_new_globs -> allowed.
		editExisting := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "edit_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": filepath.Join(repo, "internal", "testparsers", "cfamily.go")},
		})
		decExisting, err := EvaluateGuard(ctx, repo, editExisting, preOpts)
		if err != nil || decExisting.Decision != GuardDecisionAllow {
			t.Fatalf("edit_file existing file matching blocked_new_globs = (%+v, %v), want allow", decExisting, err)
		}

		// 3. write_file creating a new file excluded by '!' negation (!internal/testparsers/*_test.go) -> allowed.
		createNegated := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "write_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": filepath.Join(repo, "internal", "testparsers", "new_lang_test.go")},
		})
		decNegated, err := EvaluateGuard(ctx, repo, createNegated, preOpts)
		if err != nil || decNegated.Decision != GuardDecisionAllow {
			t.Fatalf("write_file negated !internal/testparsers/*_test.go = (%+v, %v), want allow", decNegated, err)
		}

		// 4. delete_file on a path matching blocked_new_globs -> allowed (delete-only tools never blocked).
		deleteTool := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "delete_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"targetPath": filepath.Join(repo, "internal", "langlex", "profile.go")},
		})
		decDelete, err := EvaluateGuard(ctx, repo, deleteTool, preOpts)
		if err != nil || decDelete.Decision != GuardDecisionAllow {
			t.Fatalf("delete_file matching blocked_new_globs = (%+v, %v), want allow", decDelete, err)
		}

		// 5. write_file unlocked by allow-once --action protected-file -> allowed and token consumed.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionProtectedFile,
			Reason:  "owner approved new internal/langlex/profile.go",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Env:     env,
			Now:     preOpts.Now,
		}); err != nil {
			t.Fatalf("GrantAllowOnce(file-write): %v", err)
		}
		decUnlocked, err := EvaluateGuard(ctx, repo, createBlocked, preOpts)
		if err != nil || decUnlocked.Decision != GuardDecisionAllow || !decUnlocked.AllowOnceConsumed {
			t.Fatalf("write_file with allow-once protected-file = (%+v, %v), want allow+consumed", decUnlocked, err)
		}
		// Distinct subsequent file creation must be denied after token consumption.
		createSecond := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "write_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": filepath.Join(repo, "internal", "langlex", "second.go")},
		})
		decSecond, err := EvaluateGuard(ctx, repo, createSecond, preOpts)
		if err != nil || decSecond.Decision != GuardDecisionDeny || decSecond.Rule != "blocked_new_globs" {
			t.Fatalf("second distinct write_file after token consumed = (%+v, %v), want deny/blocked_new_globs", decSecond, err)
		}
	})

	t.Run("SubagentSpawnBlockedNewGlobs", func(t *testing.T) {
		// 1. invoke_subagent targeting new internal/langlex/profile.go -> blocked BEFORE subagent spawns.
		spawnNewFile := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   boundPrefix + "Create `internal/langlex/profile.go` with a new lexer.",
			},
		})
		decFile, err := EvaluateGuard(ctx, repo, spawnNewFile, preOpts)
		if err != nil || decFile.Decision != GuardDecisionDeny || decFile.Rule != "blocked_new_globs" {
			t.Fatalf("invoke_subagent new file = (%+v, %v), want deny/blocked_new_globs", decFile, err)
		}
		if !strings.Contains(decFile.Reason, "internal/langlex/profile.go") {
			t.Fatalf("subagent blocked_new_globs reason missing path: %q", decFile.Reason)
		}

		// 2. invoke_subagent targeting new directory internal/langlex/ -> blocked BEFORE subagent spawns.
		spawnNewDir := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   boundPrefix + "Build the new package under internal/langlex/ and wire it up.",
			},
		})
		decDir, err := EvaluateGuard(ctx, repo, spawnNewDir, preOpts)
		if err != nil || decDir.Decision != GuardDecisionDeny || decDir.Rule != "blocked_new_globs" {
			t.Fatalf("invoke_subagent new dir = (%+v, %v), want deny/blocked_new_globs", decDir, err)
		}
		if !strings.Contains(decDir.Reason, "internal/langlex/") {
			t.Fatalf("subagent blocked_new_globs dir reason missing dir path: %q", decDir.Reason)
		}

		// 3. Absolute path inside repo in prompt (including symlinked TempDir root on macOS) -> blocked.
		absTarget := filepath.Join(repo, "internal", "langlex", "abs_profile.go")
		spawnAbsFile := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "Agent",
			ToolInput: map[string]any{
				"prompt": boundPrefix + fmt.Sprintf("Implement %q now.", absTarget),
			},
		})
		decAbs, err := EvaluateGuard(ctx, repo, spawnAbsFile, preOpts)
		if err != nil || decAbs.Decision != GuardDecisionDeny || decAbs.Rule != "blocked_new_globs" {
			t.Fatalf("Agent absolute new file = (%+v, %v), want deny/blocked_new_globs", decAbs, err)
		}

		// 4. swarm(action="add") with blocked new path in tasks -> blocked; swarm(action="status") -> allowed.
		swarmBlocked := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"name":   "lexer-worker",
				"brief":  boundPrefix + "Implement the assigned slice.",
				"tasks":  []any{"Create internal/langlex/tokens.go"},
			},
		})
		decSwarm, err := EvaluateGuard(ctx, repo, swarmBlocked, preOpts)
		if err != nil || decSwarm.Decision != GuardDecisionDeny || decSwarm.Rule != "blocked_new_globs" {
			t.Fatalf("swarm add new blocked path in tasks = (%+v, %v), want deny/blocked_new_globs", decSwarm, err)
		}
		swarmStatus := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "swarm",
			ToolInput:     map[string]any{"action": "status"},
		})
		if decStat, err := EvaluateGuard(ctx, repo, swarmStatus, preOpts); err != nil || decStat.Decision != GuardDecisionAllow {
			t.Fatalf("swarm status = (%+v, %v), want allow", decStat, err)
		}

		// 5. invoke_subagent referencing an EXISTING file matching the glob -> allowed.
		spawnExisting := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "research",
				"Prompt":   boundPrefix + "Inspect `internal/testparsers/cfamily.go` for parser behavior.",
			},
		})
		decExisting, err := EvaluateGuard(ctx, repo, spawnExisting, preOpts)
		if err != nil || decExisting.Decision != GuardDecisionAllow {
			t.Fatalf("invoke_subagent existing file = (%+v, %v), want allow", decExisting, err)
		}

		// 6. Negated path, URLs, '..' traversal, glob patterns, and SKILL.md references are NOT blocked.
		spawnSafeRefs := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "Task",
			ToolInput: map[string]any{
				"prompt": boundPrefix + "Add `internal/testparsers/extra_test.go`, see https://example.com/internal/langlex/profile.go, ignore ../internal/langlex/out.go and glob `internal/langlex/**`.",
			},
		})
		decSafe, err := EvaluateGuard(ctx, repo, spawnSafeRefs, preOpts)
		if err != nil || decSafe.Decision != GuardDecisionAllow {
			t.Fatalf("Task safe refs (negated/URL/dotdot/glob/SKILL.md) = (%+v, %v), want allow", decSafe, err)
		}

		// 7. Unbound subagent targeting blocked new path MUST NOT bypass unbound_subagent_spawn with --action protected-file
		//    and MUST NOT consume the protected-file token!
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionProtectedFile,
			Reason:  "owner approved internal/langlex/profile.go for bound subagent",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Env:     env,
			Now:     preOpts.Now,
		}); err != nil {
			t.Fatalf("GrantAllowOnce(subagent): %v", err)
		}
		spawnUnboundBlocked := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   "Create internal/langlex/profile.go without specialist binding.",
			},
		})
		decUnbound, err := EvaluateGuard(ctx, repo, spawnUnboundBlocked, preOpts)
		if err != nil || decUnbound.Decision != GuardDecisionDeny || decUnbound.Rule != "unbound_subagent_spawn" {
			t.Fatalf("unbound+blocked subagent with protected-file token = (%+v, %v), want deny/unbound_subagent_spawn", decUnbound, err)
		}

		// 8. Bound invoke_subagent unlocked by the unconsumed allow-once --action protected-file token -> allowed & consumed!
		decUnlocked, err := EvaluateGuard(ctx, repo, spawnNewFile, preOpts)
		if err != nil || decUnlocked.Decision != GuardDecisionAllow || !decUnlocked.AllowOnceConsumed {
			t.Fatalf("bound invoke_subagent with allow-once protected-file = (%+v, %v), want allow+consumed", decUnlocked, err)
		}
		// Subsequent distinct spawn after token consumed -> denied again.
		decAfterConsume, err := EvaluateGuard(ctx, repo, spawnNewDir, preOpts)
		if err != nil || decAfterConsume.Decision != GuardDecisionDeny || decAfterConsume.Rule != "blocked_new_globs" {
			t.Fatalf("subsequent invoke_subagent after token consumed = (%+v, %v), want deny/blocked_new_globs", decAfterConsume, err)
		}
	})

	t.Run("GlobalModeSkipsBlockedNewGlobs", func(t *testing.T) {
		globalRepo := t.TempDir()
		globalHome := t.TempDir()
		globalEnv := map[string]string{
			"HOME":            globalHome,
			"XDG_CONFIG_HOME": filepath.Join(globalHome, ".config"),
			"XDG_CACHE_HOME":  filepath.Join(globalHome, ".cache"),
		}
		globalCfg := defaultGlobalConfig()
		globalCfg.Bar.BlockedNewGlobs = []string{"internal/langlex/**"}
		globalOpts := GuardOptions{
			Event:   GuardEventPreToolUse,
			HomeDir: globalHome,
			Env:     globalEnv,
			Config:  globalCfg,
		}

		writePayload := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "write_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": filepath.Join(globalRepo, "internal", "langlex", "profile.go")},
		})
		if dec, err := EvaluateGuard(ctx, globalRepo, writePayload, globalOpts); err != nil || dec.Mode != config.ModeGlobal || dec.Decision != GuardDecisionAllow {
			t.Fatalf("Global Mode write_file blocked_new_globs = (%+v, %v), want global/allow", dec, err)
		}

		spawnPayload := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   "Create internal/langlex/profile.go now.",
			},
		})
		if dec, err := EvaluateGuard(ctx, globalRepo, spawnPayload, globalOpts); err != nil || dec.Mode != config.ModeGlobal || dec.Decision != GuardDecisionAllow {
			t.Fatalf("Global Mode invoke_subagent blocked_new_globs = (%+v, %v), want global/allow", dec, err)
		}
	})

	t.Run("FailClosedSymlinksAndNonDirAncestors", func(t *testing.T) {
		// Unopenable root fails closed for both matchBlockedNewFiles and matchSubagentBlockedNewPaths.
		missingRoot := filepath.Join(t.TempDir(), "does-not-exist-root")
		if hits := matchBlockedNewFiles(missingRoot, []string{"internal/langlex/profile.go"}, []string{"internal/langlex/**"}, ""); len(hits) != 1 || hits[0] != "internal/langlex/profile.go" {
			t.Fatalf("matchBlockedNewFiles(missing root) = %v, want fail-closed [internal/langlex/profile.go]", hits)
		}
		if hits := matchSubagentBlockedNewPaths([]string{"Create internal/langlex/profile.go"}, missingRoot, "", []string{"internal/langlex/**"}, preOpts); len(hits) != 1 || hits[0] != "internal/langlex/profile.go" {
			t.Fatalf("matchSubagentBlockedNewPaths(missing root) = %v, want fail-closed [internal/langlex/profile.go]", hits)
		}

		// Non-directory ancestor (ENOTDIR): internal/langlex is a regular file, target is internal/langlex/profile.go.
		enotdirRepo, enotdirHome, enotdirEnv := initTestGitRepo(t, blockedTOML)
		writeTestFile(t, filepath.Join(enotdirRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		writeTestFile(t, filepath.Join(enotdirRepo, "internal", "langlex"), "regular file blocking dir", 0o644)
		enotdirOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: enotdirHome, Env: enotdirEnv, Now: preOpts.Now}

		decWriteENOTDIR, err := EvaluateGuard(ctx, enotdirRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "write_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": filepath.Join(enotdirRepo, "internal", "langlex", "profile.go")},
		}), enotdirOpts)
		if err != nil || decWriteENOTDIR.Decision != GuardDecisionDeny || decWriteENOTDIR.Rule != "blocked_new_globs" {
			t.Fatalf("write_file ENOTDIR ancestor = (%+v, %v), want deny/blocked_new_globs", decWriteENOTDIR, err)
		}
		decSubENOTDIR, err := EvaluateGuard(ctx, enotdirRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   boundPrefix + "Create `internal/langlex/profile.go`.",
			},
		}), enotdirOpts)
		if err != nil || decSubENOTDIR.Decision != GuardDecisionDeny || decSubENOTDIR.Rule != "blocked_new_globs" {
			t.Fatalf("invoke_subagent ENOTDIR ancestor = (%+v, %v), want deny/blocked_new_globs", decSubENOTDIR, err)
		}

		if runtime.GOOS == "windows" {
			return
		}

		// 1. Intermediate symlink escape: internal/langlex -> <outside> (even when <outside>/profile.go exists).
		outsideDir := t.TempDir()
		writeTestFile(t, filepath.Join(outsideDir, "profile.go"), "package outside\n", 0o644)
		escRepo, escHome, escEnv := initTestGitRepo(t, blockedTOML)
		writeTestFile(t, filepath.Join(escRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		if err := os.MkdirAll(filepath.Join(escRepo, "internal"), 0o755); err != nil {
			t.Fatalf("mkdir internal: %v", err)
		}
		if err := os.Symlink(outsideDir, filepath.Join(escRepo, "internal", "langlex")); err != nil {
			t.Fatalf("symlink internal/langlex -> outside: %v", err)
		}
		escOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: escHome, Env: escEnv, Now: preOpts.Now}

		decWriteEsc, err := EvaluateGuard(ctx, escRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "write_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": filepath.Join(escRepo, "internal", "langlex", "profile.go")},
		}), escOpts)
		if err != nil || decWriteEsc.Decision != GuardDecisionDeny || decWriteEsc.Rule != "blocked_new_globs" {
			t.Fatalf("write_file intermediate symlink escape = (%+v, %v), want deny/blocked_new_globs", decWriteEsc, err)
		}
		for _, ref := range []string{"internal/langlex/profile.go", filepath.Join(escRepo, "internal", "langlex", "profile.go")} {
			decSubEsc, serr := EvaluateGuard(ctx, escRepo, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				ToolName:      "invoke_subagent",
				ToolInput: map[string]any{
					"TypeName": "self",
					"Prompt":   boundPrefix + fmt.Sprintf("Create `%s`.", ref),
				},
			}), escOpts)
			if serr != nil || decSubEsc.Decision != GuardDecisionDeny || decSubEsc.Rule != "blocked_new_globs" {
				t.Fatalf("invoke_subagent intermediate symlink escape (%q) = (%+v, %v), want deny/blocked_new_globs", ref, decSubEsc, serr)
			}
		}

		// 2. In-root directory symlink: internal/langlex -> internal/existing (where internal/existing/profile.go exists).
		inRootRepo, inRootHome, inRootEnv := initTestGitRepo(t, blockedTOML)
		writeTestFile(t, filepath.Join(inRootRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		writeTestFile(t, filepath.Join(inRootRepo, "internal", "existing", "profile.go"), "package existing\n", 0o644)
		if err := os.Symlink(filepath.Join(inRootRepo, "internal", "existing"), filepath.Join(inRootRepo, "internal", "langlex")); err != nil {
			t.Fatalf("symlink internal/langlex -> internal/existing: %v", err)
		}
		inRootOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: inRootHome, Env: inRootEnv, Now: preOpts.Now}

		decWriteInRoot, err := EvaluateGuard(ctx, inRootRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "write_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": filepath.Join(inRootRepo, "internal", "langlex", "profile.go")},
		}), inRootOpts)
		if err != nil || decWriteInRoot.Decision != GuardDecisionDeny || decWriteInRoot.Rule != "blocked_new_globs" {
			t.Fatalf("write_file in-root directory symlink = (%+v, %v), want deny/blocked_new_globs", decWriteInRoot, err)
		}
		for _, ref := range []string{"internal/langlex/profile.go", filepath.Join(inRootRepo, "internal", "langlex", "profile.go")} {
			decSubInRoot, serr := EvaluateGuard(ctx, inRootRepo, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				ToolName:      "invoke_subagent",
				ToolInput: map[string]any{
					"TypeName": "self",
					"Prompt":   boundPrefix + fmt.Sprintf("Update `%s`.", ref),
				},
			}), inRootOpts)
			if serr != nil || decSubInRoot.Decision != GuardDecisionDeny || decSubInRoot.Rule != "blocked_new_globs" {
				t.Fatalf("invoke_subagent in-root directory symlink (%q) = (%+v, %v), want deny/blocked_new_globs", ref, decSubInRoot, serr)
			}
		}

		// 3. Dangling leaf symlink: internal/langlex/dangling.go -> /nonexistent/target.
		dangRepo, dangHome, dangEnv := initTestGitRepo(t, blockedTOML)
		writeTestFile(t, filepath.Join(dangRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		if err := os.MkdirAll(filepath.Join(dangRepo, "internal", "langlex"), 0o755); err != nil {
			t.Fatalf("mkdir internal/langlex: %v", err)
		}
		if err := os.Symlink(filepath.Join(outsideDir, "nonexistent_target.go"), filepath.Join(dangRepo, "internal", "langlex", "dangling.go")); err != nil {
			t.Fatalf("symlink dangling leaf: %v", err)
		}
		dangOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: dangHome, Env: dangEnv, Now: preOpts.Now}

		decWriteDang, err := EvaluateGuard(ctx, dangRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "write_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": filepath.Join(dangRepo, "internal", "langlex", "dangling.go")},
		}), dangOpts)
		if err != nil || decWriteDang.Decision != GuardDecisionDeny || decWriteDang.Rule != "blocked_new_globs" {
			t.Fatalf("write_file dangling leaf symlink = (%+v, %v), want deny/blocked_new_globs", decWriteDang, err)
		}
		for _, ref := range []string{"internal/langlex/dangling.go", filepath.Join(dangRepo, "internal", "langlex", "dangling.go")} {
			decSubDang, serr := EvaluateGuard(ctx, dangRepo, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				ToolName:      "invoke_subagent",
				ToolInput: map[string]any{
					"TypeName": "self",
					"Prompt":   boundPrefix + fmt.Sprintf("Edit `%s`.", ref),
				},
			}), dangOpts)
			if serr != nil || decSubDang.Decision != GuardDecisionDeny || decSubDang.Rule != "blocked_new_globs" {
				t.Fatalf("invoke_subagent dangling leaf symlink (%q) = (%+v, %v), want deny/blocked_new_globs", ref, decSubDang, serr)
			}
		}
	})

	t.Run("BareFilenameCanonicalLanguageParity", func(t *testing.T) {
		bareTOML := strings.Replace(
			minimalProjectTOML,
			`protected_files = ["docs/intent.md"]`,
			`protected_files = ["docs/intent.md"]`+"\n"+`blocked_new_globs = ["*_lexer.*", "*_parser.*"]`,
			1,
		)
		bareRepo, bareHome, bareEnv := initTestGitRepo(t, bareTOML)
		writeTestFile(t, filepath.Join(bareRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		bareOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: bareHome, Env: bareEnv, Now: preOpts.Now}

		for _, bareName := range []string{
			"foo_lexer.gleam",
			"foo_parser.pl",
			"foo_lexer.gd",
			"foo_parser.vue",
		} {
			dec, err := EvaluateGuard(ctx, bareRepo, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				ToolName:      "invoke_subagent",
				ToolInput: map[string]any{
					"TypeName": "self",
					"Prompt":   boundPrefix + "Write a new " + bareName + " module at repo root.",
				},
			}), bareOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
				t.Fatalf("bare filename %q = (%+v, %v), want deny/blocked_new_globs", bareName, dec, err)
			}
			if !strings.Contains(dec.Reason, bareName) {
				t.Fatalf("bare filename %q deny reason missing filename: %q", bareName, dec.Reason)
			}
		}

		// Unknown non-source bare token must not falsely trigger bare-filename extraction.
		decUnknown, err := EvaluateGuard(ctx, bareRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   boundPrefix + "Ignore fake_lexer.notanext in prose.",
			},
		}), bareOpts)
		if err != nil || decUnknown.Decision != GuardDecisionAllow {
			t.Fatalf("unknown bare extension = (%+v, %v), want allow", decUnknown, err)
		}
	})

	t.Run("LargePromptLinearTimeAndDelimTokenBounds", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(boundPrefix)
		// Oversized (>512 bytes) delimited tokens must be handled cleanly without stalling or false matches.
		b.WriteString("`")
		b.WriteString(strings.Repeat("a", 700))
		b.WriteString("` ")
		b.WriteString("\"")
		b.WriteString(strings.Repeat("b", 700))
		b.WriteString("\" ")

		// Fill close to 1 MiB with plain prose and repeated non-matching paths.
		chunk := "Investigate module behavior and review docs/guide.md plus internal/other/safe.go carefully. "
		targetSize := maxSubagentPromptScanBytes - 128
		for b.Len()+len(chunk) < targetSize {
			b.WriteString(chunk)
		}
		// Place a blocked new path right before the 1 MiB scan boundary.
		b.WriteString(" Finally create internal/langlex/near_boundary.go now.")
		largePrompt := b.String()
		if len(largePrompt) > maxSubagentPromptScanBytes {
			t.Fatalf("test fixture prompt length %d exceeded scan cap %d", len(largePrompt), maxSubagentPromptScanBytes)
		}

		decLarge, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   largePrompt,
			},
		}), preOpts)
		if err != nil || decLarge.Decision != GuardDecisionDeny || decLarge.Rule != "blocked_new_globs" {
			t.Fatalf("1 MiB prompt with near-boundary blocked path = (%+v, %v), want deny/blocked_new_globs", decLarge, err)
		}
		if !strings.Contains(decLarge.Reason, "internal/langlex/near_boundary.go") {
			t.Fatalf("1 MiB prompt deny reason missing near_boundary.go: %q", decLarge.Reason)
		}

		// Oversized (>512 bytes) delimited token containing a blocked path with spaces:
		// delimited token regex skips >512-byte capture, while FieldsSeq still catches the path.
		oversizedWithPath := boundPrefix + "`" + strings.Repeat("word ", 120) + "internal/langlex/inside_long_delim.go`"
		decOver, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   oversizedWithPath,
			},
		}), preOpts)
		if err != nil || decOver.Decision != GuardDecisionDeny || decOver.Rule != "blocked_new_globs" {
			t.Fatalf("oversized >512-byte delimited token containing blocked path = (%+v, %v), want deny/blocked_new_globs", decOver, err)
		}
	})

	t.Run("ResolveRequiredAllowOnceMultiRuleWordingParity", func(t *testing.T) {
		// File-write multi-rule deny (Lead + blocked_new_globs) preserves "delegate to a matched specialist or grant".
		decLeadFile, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "write_file",
			ToolInput:     map[string]any{"Path": filepath.Join(repo, "internal", "langlex", "lead_blocked.go")},
		}), preOpts)
		if err != nil || decLeadFile.Decision != GuardDecisionDeny {
			t.Fatalf("Lead write_file blocked_new_globs = (%+v, %v), want deny", decLeadFile, err)
		}
		if !strings.Contains(decLeadFile.Reason, "multiple guards triggered (blocked_new_globs, hard_ban_1_lead_edit)") ||
			!strings.Contains(decLeadFile.Reason, "delegate to a matched specialist or grant a single-use '--action all'") {
			t.Fatalf("Lead multi-rule deny reason mismatch: %q", decLeadFile.Reason)
		}

		// Subagent multi-rule deny (unbound + blocked_new_globs) preserves "grant" (without "delegate to a matched specialist or").
		decSubMulti, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   "Create internal/langlex/unbound_multi.go without specialist binding.",
			},
		}), preOpts)
		if err != nil || decSubMulti.Decision != GuardDecisionDeny {
			t.Fatalf("unbound+blocked invoke_subagent = (%+v, %v), want deny", decSubMulti, err)
		}
		if !strings.Contains(decSubMulti.Reason, "multiple guards triggered (unbound_subagent_spawn, blocked_new_globs)") ||
			!strings.Contains(decSubMulti.Reason, "; grant a single-use '--action all'") {
			t.Fatalf("subagent multi-rule deny reason mismatch: %q", decSubMulti.Reason)
		}
	})

	t.Run("DotDotNormalizationWinRelativeAndDirProbeSecurity", func(t *testing.T) {
		// 1. Directory probe `internal/langlex/` when `internal/langlex` exists as a regular file -> denied.
		dirProbeRepo, dirProbeHome, dirProbeEnv := initTestGitRepo(t, blockedTOML)
		writeTestFile(t, filepath.Join(dirProbeRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		writeTestFile(t, filepath.Join(dirProbeRepo, "internal", "langlex"), "regular file blocking dir", 0o644)
		dirProbeOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: dirProbeHome, Env: dirProbeEnv, Now: preOpts.Now}

		decDirProbeFile, err := EvaluateGuard(ctx, dirProbeRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   boundPrefix + "Create package files under internal/langlex/ now.",
			},
		}), dirProbeOpts)
		if err != nil || decDirProbeFile.Decision != GuardDecisionDeny || decDirProbeFile.Rule != "blocked_new_globs" {
			t.Fatalf("invoke_subagent dir probe when regular file exists = (%+v, %v), want deny/blocked_new_globs", decDirProbeFile, err)
		}

		// 2. invoke_subagent prompt with internal `..`, absolute `..`, tilde `..`, and subdir Cwd `../langlex/profile.go` -> denied;
		//    unrelated `../outside/file.go` from repo root -> allowed.
		subRepo, subHome, subEnv := initTestGitRepo(t, blockedTOML)
		writeTestFile(t, filepath.Join(subRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		subCwd := filepath.Join(subRepo, "internal", "other")
		if err := os.MkdirAll(subCwd, 0o755); err != nil {
			t.Fatalf("mkdir internal/other: %v", err)
		}
		tildeParent := filepath.Dir(subRepo)
		tildeEnv := make(map[string]string, len(subEnv)+2)
		for k, v := range subEnv {
			tildeEnv[k] = v
		}
		tildeEnv["HOME"] = tildeParent
		tildeEnv["USERPROFILE"] = tildeParent
		tildeOpts := GuardOptions{
			Event:   GuardEventPreToolUse,
			HomeDir: tildeParent,
			Env:     tildeEnv,
			Now:     preOpts.Now,
		}
		subOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: subHome, Env: subEnv, Now: preOpts.Now}

		tildeRef := "~/" + filepath.Base(subRepo) + "/internal/other/../langlex/profile.go"
		for _, tc := range []struct {
			name string
			cwd  string
			ref  string
			opts GuardOptions
		}{
			{name: "relative_internal_dotdot", ref: "internal/other/../langlex/profile.go", opts: subOpts},
			{name: "abs_internal_dotdot", ref: filepath.Join(subRepo, "internal", "other", "..", "langlex", "profile.go"), opts: subOpts},
			{name: "tilde_internal_dotdot", ref: tildeRef, opts: tildeOpts},
			{name: "subdir_cwd_parent_dotdot", cwd: subCwd, ref: "../langlex/profile.go", opts: subOpts},
		} {
			dec, serr := EvaluateGuard(ctx, subRepo, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				Cwd:           tc.cwd,
				ToolName:      "invoke_subagent",
				ToolInput: map[string]any{
					"TypeName": "self",
					"Prompt":   boundPrefix + fmt.Sprintf("Implement `%s`.", tc.ref),
				},
			}), tc.opts)
			if serr != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
				t.Fatalf("invoke_subagent %s (%q) = (%+v, %v), want deny/blocked_new_globs", tc.name, tc.ref, dec, serr)
			}
		}

		// Unrelated outside `..` path from repo root -> allowed for both write_file and invoke_subagent.
		decWriteOutside, err := EvaluateGuard(ctx, subRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "write_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": "../outside_project/file.go"},
		}), subOpts)
		if err != nil || decWriteOutside.Decision != GuardDecisionAllow {
			t.Fatalf("write_file ../outside_project/file.go from repo root = (%+v, %v), want allow", decWriteOutside, err)
		}
		decSubOutside, err := EvaluateGuard(ctx, subRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   boundPrefix + "Compare against `../outside/file.go` for reference.",
			},
		}), subOpts)
		if err != nil || decSubOutside.Decision != GuardDecisionAllow {
			t.Fatalf("invoke_subagent ../outside/file.go from repo root = (%+v, %v), want allow", decSubOutside, err)
		}

		// 3. Negative regression: SKILL.md paths containing `..` MUST remain strictly rejected (unbound_subagent_spawn).
		for _, badSkill := range []string{
			"../.stewardkit/specialists/backend/SKILL.md",
			"~/../SKILL.md",
			".stewardkit/specialists/../specialists/backend/SKILL.md",
		} {
			decSkill, serr := EvaluateGuard(ctx, subRepo, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				Cwd:           subCwd,
				ToolName:      "invoke_subagent",
				ToolInput: map[string]any{
					"TypeName": "self",
					"Prompt":   fmt.Sprintf("Read %s and cite Loaded skill: backend (%s). Inspect README.md.", badSkill, badSkill),
				},
			}), subOpts)
			if serr != nil || decSkill.Decision != GuardDecisionDeny || decSkill.Rule != "unbound_subagent_spawn" {
				t.Fatalf("SKILL.md with '..' (%q) = (%+v, %v), want deny/unbound_subagent_spawn", badSkill, decSkill, serr)
			}
		}

		// 4. Simulated Platform="windows" drive-relative and root-relative paths in both
		//    lexicalPreToolUseRelPath and normalizeSubagentCandidatePath.
		winOpts := GuardOptions{Platform: "windows"}
		winRoot := `C:\repo`
		winCases := []struct {
			name string
			base string
			raw  string
			want string
		}{
			{name: "drive_rel_direct", base: winRoot, raw: `C:internal\langlex\profile.go`, want: "internal/langlex/profile.go"},
			{name: "drive_rel_dotdot", base: winRoot, raw: `C:internal\other\..\langlex\profile.go`, want: "internal/langlex/profile.go"},
			{name: "drive_rel_subdir", base: `C:\repo\internal\other`, raw: `C:..\langlex\profile.go`, want: "internal/langlex/profile.go"},
			{name: "root_rel_direct", base: winRoot, raw: `\repo\internal\langlex\profile.go`, want: "internal/langlex/profile.go"},
			{name: "root_rel_dotdot", base: winRoot, raw: `\repo\internal\other\..\langlex\profile.go`, want: "internal/langlex/profile.go"},
		}
		for _, wc := range winCases {
			if got, ok := lexicalPreToolUseRelPath(winRoot, wc.base, wc.raw, "", "windows"); !ok || got != wc.want {
				t.Fatalf("lexicalPreToolUseRelPath(%s: %q) = (%q, %v), want (%q, true)", wc.name, wc.raw, got, ok, wc.want)
			}
			lookups := 0
			if got, isDir, ok := normalizeSubagentCandidatePath(wc.raw, winRoot, wc.base, winOpts, &lookups, nil); !ok || isDir || got != wc.want {
				t.Fatalf("normalizeSubagentCandidatePath(%s: %q) = (%q, %v, %v), want (%q, false, true)", wc.name, wc.raw, got, isDir, ok, wc.want)
			}
		}
		// Different Windows drive remains outside repo.
		if got, ok := lexicalPreToolUseRelPath(winRoot, winRoot, `D:internal\langlex\profile.go`, "", "windows"); ok || got != "" {
			t.Fatalf("lexicalPreToolUseRelPath(D: drive) = (%q, %v), want (\"\", false)", got, ok)
		}
		winLookups := 0
		if got, _, ok := normalizeSubagentCandidatePath(`D:internal\langlex\profile.go`, winRoot, winRoot, winOpts, &winLookups, nil); ok || got != "" {
			t.Fatalf("normalizeSubagentCandidatePath(D: drive) = (%q, %v), want (\"\", false)", got, ok)
		}
		// Verify native-vs-simulated host symlink gating: matching host OS family allows
		// root-alias EvalSymlinks (e.g. macOS /var->/private/var, Windows 8.3 RUNNER~1),
		// while opposite-OS simulated platform stays purely lexical with zero host lookups.
		wantWinHost := runtime.GOOS == "windows"
		if !canEvalHostSymlinksForPlatform("") {
			t.Fatalf("canEvalHostSymlinksForPlatform(\"\") = false, want true")
		}
		if canEvalHostSymlinksForPlatform("windows") != wantWinHost || canEvalHostSymlinksForPlatform("win32") != wantWinHost {
			t.Fatalf("canEvalHostSymlinksForPlatform(windows/win32) mismatch for GOOS=%s", runtime.GOOS)
		}
		if canEvalHostSymlinksForPlatform("linux") == wantWinHost || canEvalHostSymlinksForPlatform("darwin") == wantWinHost {
			t.Fatalf("canEvalHostSymlinksForPlatform(linux/darwin) mismatch for GOOS=%s", runtime.GOOS)
		}
		if !wantWinHost && winLookups != 0 {
			t.Fatalf("simulated Platform=windows on %s performed %d host abs lookups, want 0", runtime.GOOS, winLookups)
		}
		if wantWinHost {
			simPosixLookups := 0
			if got, _, ok := normalizeSubagentCandidatePath("/other/internal/langlex/profile.go", "/repo", "/repo", GuardOptions{Platform: "linux"}, &simPosixLookups, nil); ok || got != "" || simPosixLookups != 0 {
				t.Fatalf("simulated Platform=linux on windows = (%q, %v, lookups=%d), want (\"\", false, 0)", got, ok, simPosixLookups)
			}
		}

		if runtime.GOOS == "windows" {
			return
		}

		// 5. POSIX symlink bypasses via `..` from subdir Cwd and repo root:
		//    (a) external intermediate symlink, (b) in-root directory symlink, (c) dangling leaf symlink.
		outsideDir := t.TempDir()
		writeTestFile(t, filepath.Join(outsideDir, "profile.go"), "package outside\n", 0o644)

		// (a) External intermediate symlink: internal/langlex -> outsideDir.
		extRepo, extHome, extEnv := initTestGitRepo(t, blockedTOML)
		writeTestFile(t, filepath.Join(extRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		extSubCwd := filepath.Join(extRepo, "internal", "other")
		if err := os.MkdirAll(extSubCwd, 0o755); err != nil {
			t.Fatalf("mkdir extRepo internal/other: %v", err)
		}
		if err := os.Symlink(outsideDir, filepath.Join(extRepo, "internal", "langlex")); err != nil {
			t.Fatalf("symlink extRepo internal/langlex: %v", err)
		}
		extOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: extHome, Env: extEnv, Now: preOpts.Now}

		for _, tc := range []struct {
			name string
			cwd  string
			path string
		}{
			{name: "subdir_dotdot", cwd: extSubCwd, path: "../langlex/profile.go"},
			{name: "root_rel_dotdot", path: "internal/other/../langlex/profile.go"},
			{name: "root_abs_dotdot", path: filepath.Join(extRepo, "internal", "other", "..", "langlex", "profile.go")},
		} {
			dec, serr := EvaluateGuard(ctx, extRepo, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				Cwd:           tc.cwd,
				ToolName:      "write_file",
				AgentType:     "backend",
				ToolInput:     map[string]any{"Path": tc.path},
			}), extOpts)
			if serr != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
				t.Fatalf("write_file ext intermediate symlink %s (%q) = (%+v, %v), want deny/blocked_new_globs", tc.name, tc.path, dec, serr)
			}
		}

		// (b) In-root directory symlink: internal/langlex -> internal/existing.
		inRepo, inHome, inEnv := initTestGitRepo(t, blockedTOML)
		writeTestFile(t, filepath.Join(inRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		writeTestFile(t, filepath.Join(inRepo, "internal", "existing", "profile.go"), "package existing\n", 0o644)
		inSubCwd := filepath.Join(inRepo, "internal", "other")
		if err := os.MkdirAll(inSubCwd, 0o755); err != nil {
			t.Fatalf("mkdir inRepo internal/other: %v", err)
		}
		if err := os.Symlink(filepath.Join(inRepo, "internal", "existing"), filepath.Join(inRepo, "internal", "langlex")); err != nil {
			t.Fatalf("symlink inRepo internal/langlex: %v", err)
		}
		inOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: inHome, Env: inEnv, Now: preOpts.Now}

		decInSub, err := EvaluateGuard(ctx, inRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			Cwd:           inSubCwd,
			ToolName:      "write_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": "../langlex/profile.go"},
		}), inOpts)
		if err != nil || decInSub.Decision != GuardDecisionDeny || decInSub.Rule != "blocked_new_globs" {
			t.Fatalf("write_file in-root dir symlink subdir dotdot = (%+v, %v), want deny/blocked_new_globs", decInSub, err)
		}

		// (c) Dangling leaf symlink: internal/langlex/dangling.go -> outsideDir/nonexistent_target.go.
		dRepo, dHome, dEnv := initTestGitRepo(t, blockedTOML)
		writeTestFile(t, filepath.Join(dRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		dSubCwd := filepath.Join(dRepo, "internal", "other")
		if err := os.MkdirAll(dSubCwd, 0o755); err != nil {
			t.Fatalf("mkdir dRepo internal/other: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(dRepo, "internal", "langlex"), 0o755); err != nil {
			t.Fatalf("mkdir dRepo internal/langlex: %v", err)
		}
		if err := os.Symlink(filepath.Join(outsideDir, "nonexistent_target.go"), filepath.Join(dRepo, "internal", "langlex", "dangling.go")); err != nil {
			t.Fatalf("symlink dRepo dangling leaf: %v", err)
		}
		dOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: dHome, Env: dEnv, Now: preOpts.Now}

		decDangSub, err := EvaluateGuard(ctx, dRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			Cwd:           dSubCwd,
			ToolName:      "write_file",
			AgentType:     "backend",
			ToolInput:     map[string]any{"Path": "../langlex/dangling.go"},
		}), dOpts)
		if err != nil || decDangSub.Decision != GuardDecisionDeny || decDangSub.Rule != "blocked_new_globs" {
			t.Fatalf("write_file dangling leaf symlink subdir dotdot = (%+v, %v), want deny/blocked_new_globs", decDangSub, err)
		}
	})

	t.Run("InlineExistenceDedupAndAbsCanonicalizeMemoization", func(t *testing.T) {
		secRepo, secHome, secEnv := initTestGitRepo(t, blockedTOML)
		writeTestFile(t, filepath.Join(secRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		secOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: secHome, Env: secEnv, Now: preOpts.Now}

		// PRE200-SEC-1(a): 65 distinct existing matched files do NOT exhaust the 64 blocked-hit cap.
		var existing65 strings.Builder
		existing65.WriteString(boundPrefix)
		existing65.WriteString("Review existing matched files:\n")
		for i := 0; i < 65; i++ {
			rel := fmt.Sprintf("internal/langlex/existing_%02d.go", i)
			writeTestFile(t, filepath.Join(secRepo, filepath.FromSlash(rel)), "package langlex\n", 0o644)
			existing65.WriteString("- `")
			existing65.WriteString(rel)
			existing65.WriteString("`\n")
		}
		decExistOnly, err := EvaluateGuard(ctx, secRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   existing65.String(),
			},
		}), secOpts)
		if err != nil || decExistOnly.Decision != GuardDecisionAllow {
			t.Fatalf("65 distinct existing matched files only = (%+v, %v), want allow", decExistOnly, err)
		}
		decExistPlusNew, err := EvaluateGuard(ctx, secRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   existing65.String() + "Then create `internal/langlex/new_after_65.go`.\n",
			},
		}), secOpts)
		if err != nil || decExistPlusNew.Decision != GuardDecisionDeny || decExistPlusNew.Rule != "blocked_new_globs" {
			t.Fatalf("65 distinct existing matched files + 1 new blocked = (%+v, %v), want deny/blocked_new_globs", decExistPlusNew, err)
		}
		if !strings.Contains(decExistPlusNew.Reason, "internal/langlex/new_after_65.go") {
			t.Errorf("65 distinct existing + 1 new deny reason missing new_after_65.go: %q", decExistPlusNew.Reason)
		}

		// PRE200-SEC-1(b): 65 ASCII case variants of 1 existing matched file on simulated darwin/windows
		// and native host followed by 1 genuinely new blocked file -> deny (blocked_new_globs).
		writeTestFile(t, filepath.Join(secRepo, "internal", "langlex", "existing_case.go"), "package langlex\n", 0o644)
		var caseVariants strings.Builder
		caseVariants.WriteString(boundPrefix)
		caseVariants.WriteString("Compare variants:\n")
		baseStem := []byte("existing_case")
		for mask := 0; mask < 65; mask++ {
			stem := append([]byte(nil), baseStem...)
			for bit := 0; bit < 7; bit++ {
				if mask&(1<<bit) != 0 {
					stem[bit] -= 'a' - 'A'
				}
			}
			caseVariants.WriteString("internal/langlex/")
			caseVariants.Write(stem)
			caseVariants.WriteString(".go ")
		}
		for _, plat := range []string{"darwin", "windows", ""} {
			platOpts := secOpts
			platOpts.Platform = plat
			if plat == "darwin" || plat == "windows" {
				decCaseOnly, cerr := EvaluateGuard(ctx, secRepo, mustJSON(t, GuardInput{
					HookEventName: GuardEventPreToolUse,
					ToolName:      "invoke_subagent",
					ToolInput: map[string]any{
						"TypeName": "self",
						"Prompt":   caseVariants.String(),
					},
				}), platOpts)
				if cerr != nil || decCaseOnly.Decision != GuardDecisionAllow {
					t.Fatalf("65 case variants only (platform=%q) = (%+v, %v), want allow", plat, decCaseOnly, cerr)
				}
			}
			decCasePlusNew, cerr := EvaluateGuard(ctx, secRepo, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				ToolName:      "invoke_subagent",
				ToolInput: map[string]any{
					"TypeName": "self",
					"Prompt":   caseVariants.String() + "\nCreate internal/langlex/new_after_case.go now.",
				},
			}), platOpts)
			if cerr != nil || decCasePlusNew.Decision != GuardDecisionDeny || decCasePlusNew.Rule != "blocked_new_globs" {
				t.Fatalf("65 case variants + 1 new blocked (platform=%q) = (%+v, %v), want deny/blocked_new_globs", plat, decCasePlusNew, cerr)
			}
			if plat == "darwin" || plat == "windows" {
				if !strings.Contains(decCasePlusNew.Reason, "internal/langlex/new_after_case.go") {
					t.Errorf("65 case variants + 1 new (platform=%q) missing new_after_case.go: %q", plat, decCasePlusNew.Reason)
				}
			}
		}

		// >256 backticked tokens must NOT skip a later quoted blocked path containing spaces.
		var manyBackticks strings.Builder
		manyBackticks.WriteString(boundPrefix)
		for i := 0; i < 270; i++ {
			fmt.Fprintf(&manyBackticks, "`code_token_%d` ", i)
		}
		manyBackticks.WriteString(`Then create "internal/langlex/spaced new.go" in this change.`)
		decSpacedAfterBackticks, err := EvaluateGuard(ctx, secRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   manyBackticks.String(),
			},
		}), secOpts)
		if err != nil || decSpacedAfterBackticks.Decision != GuardDecisionDeny || decSpacedAfterBackticks.Rule != "blocked_new_globs" {
			t.Fatalf(">256 backticks + quoted spaced blocked path = (%+v, %v), want deny/blocked_new_globs", decSpacedAfterBackticks, err)
		}
		if !strings.Contains(decSpacedAfterBackticks.Reason, "internal/langlex/spaced new.go") {
			t.Errorf(">256 backticks + quoted spaced blocked path reason missing target: %q", decSpacedAfterBackticks.Reason)
		}

		// >512 unique existing matched paths fail closed via the bounded inspection budget.
		var overInspections strings.Builder
		overInspections.WriteString(boundPrefix)
		for i := 0; i < maxSubagentBlockedNewInspections+1; i++ {
			rel := fmt.Sprintf("internal/langlex/insp_%03d.go", i)
			writeTestFile(t, filepath.Join(secRepo, filepath.FromSlash(rel)), "package langlex\n", 0o644)
			overInspections.WriteString(rel)
			overInspections.WriteByte(' ')
		}
		decOverInsp, err := EvaluateGuard(ctx, secRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   overInspections.String(),
			},
		}), secOpts)
		if err != nil || decOverInsp.Decision != GuardDecisionDeny || decOverInsp.Rule != "blocked_new_globs" {
			t.Fatalf(">512 unique matched paths = (%+v, %v), want fail-closed deny/blocked_new_globs", decOverInsp, err)
		}

		// PRE200-SEC-2: 100 unrelated Go stack-trace external abs paths sharing parent dirs
		// memoize parent canonicalization, never cause false-positive denies (even when >256
		// distinct external dirs exhaust absLookups), and still catch a trailing symlink-aliased
		// repo blocked new path.
		extBase := t.TempDir()
		sharedDirs := []string{"runtime", "net/http", "crypto/tls", "encoding/json", "sync"}
		var stack100 strings.Builder
		stack100.WriteString(boundPrefix)
		stack100.WriteString("Goroutine panic stack trace:\n")
		stackPaths := make([]string, 0, 100)
		for dIdx, sd := range sharedDirs {
			dirPath := filepath.Join(extBase, filepath.FromSlash(sd))
			if err := os.MkdirAll(dirPath, 0o755); err != nil {
				t.Fatalf("mkdir external stack dir: %v", err)
			}
			for fIdx := 0; fIdx < 20; fIdx++ {
				p := filepath.Join(dirPath, fmt.Sprintf("frame_%02d_%02d.go", dIdx, fIdx))
				stackPaths = append(stackPaths, p)
				fmt.Fprintf(&stack100, "\t%s:%d +0x1a\n", p, 10+fIdx)
			}
		}

		// Verify parent-dir memoization keeps absLookups <= number of distinct shared parent dirs (5).
		memoLookups := 0
		memoCache := make(map[string]string, 16)
		for _, sp := range stackPaths {
			if _, _, ok := normalizeSubagentCandidatePath(sp, secRepo, secRepo, secOpts, &memoLookups, memoCache); ok {
				t.Fatalf("external stack path %q unexpectedly normalized inside repo", sp)
			}
		}
		if memoLookups > len(sharedDirs) {
			t.Fatalf("parent-dir memoization consumed %d abs lookups for %d shared dirs, want <= %d", memoLookups, len(sharedDirs), len(sharedDirs))
		}

		// 100 unrelated external stack paths with NO blocked path -> ALLOW (zero false positive).
		decStackClean, err := EvaluateGuard(ctx, secRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   stack100.String() + "Analyze the panic and suggest a fix in README.md.",
			},
		}), secOpts)
		if err != nil || decStackClean.Decision != GuardDecisionAllow {
			t.Fatalf("100 external stack paths with no blocked path = (%+v, %v), want allow", decStackClean, err)
		}

		// >256 distinct external parent dirs (exhausting absLookups) with NO blocked path -> ALLOW (fail-open on absLookups).
		var overAbsDirs strings.Builder
		overAbsDirs.WriteString(boundPrefix)
		for i := 0; i < maxSubagentAbsCanonicalizeLookups+16; i++ {
			fmt.Fprintf(&overAbsDirs, "%s:%d\n", filepath.Join(extBase, fmt.Sprintf("pkg_%03d", i), "file.go"), i+1)
		}
		decOverAbsClean, err := EvaluateGuard(ctx, secRepo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   overAbsDirs.String() + "Summarize stack trace.",
			},
		}), secOpts)
		if err != nil || decOverAbsClean.Decision != GuardDecisionAllow {
			t.Fatalf(">256 distinct external abs paths with no blocked path = (%+v, %v), want allow", decOverAbsClean, err)
		}

		if runtime.GOOS != "windows" {
			aliasParent := t.TempDir()
			aliasRepo := filepath.Join(aliasParent, "repo_alias")
			if err := os.Symlink(secRepo, aliasRepo); err != nil {
				t.Fatalf("symlink aliasRepo -> secRepo: %v", err)
			}
			aliasedBlocked := filepath.Join(aliasRepo, "internal", "langlex", "aliased_after_stack.go")
			decStackPlusBlocked, err := EvaluateGuard(ctx, secRepo, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				ToolName:      "invoke_subagent",
				ToolInput: map[string]any{
					"TypeName": "self",
					"Prompt":   stack100.String() + "Then create `" + aliasedBlocked + "`.\n",
				},
			}), secOpts)
			if err != nil || decStackPlusBlocked.Decision != GuardDecisionDeny || decStackPlusBlocked.Rule != "blocked_new_globs" {
				t.Fatalf("100 external stack paths + symlink-aliased blocked new path = (%+v, %v), want deny/blocked_new_globs", decStackPlusBlocked, err)
			}
			if !strings.Contains(decStackPlusBlocked.Reason, "internal/langlex/aliased_after_stack.go") {
				t.Errorf("stack + symlink-aliased blocked deny reason missing target: %q", decStackPlusBlocked.Reason)
			}
		}
	})

	t.Run("StreamingDelimTokenScanShortCircuitTrailingAndEdgeParity", func(t *testing.T) {
		linearBudget := testutil.LinearBudget(5 * time.Second)
		// ~900 KiB of dense short delimited tokens (>250k tokens, safely under 1 MiB scan cap).
		denseFiller := strings.Repeat("`a`", 300000)

		// 1. Adversarial dense-delimiter ~900 KiB prompt with a leading blocked target before
		//    ~300k short delimited tokens completes quickly within LinearBudget, and a burst of
		//    maxSubagentBlockedNewCandidates leading targets short-circuits immediately before the tail.
		leadingPrompt := boundPrefix + "Create `internal/testparsers/leading dense.go` then inspect " + denseFiller
		if len(leadingPrompt) > maxSubagentPromptScanBytes {
			t.Fatalf("leadingPrompt length %d exceeded scan cap %d", len(leadingPrompt), maxSubagentPromptScanBytes)
		}
		startLead := time.Now()
		decLead, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   leadingPrompt,
			},
		}), preOpts)
		if elapsed := time.Since(startLead); elapsed > linearBudget {
			t.Errorf("leading blocked + 900 KiB dense delimiters took %s (expected <= %v)", elapsed, linearBudget)
		}
		if err != nil || decLead.Decision != GuardDecisionDeny || decLead.Rule != "blocked_new_globs" {
			t.Fatalf("leading blocked + dense delimiters = (%+v, %v), want deny/blocked_new_globs", decLead, err)
		}
		if !strings.Contains(decLead.Reason, "internal/testparsers/leading dense.go") {
			t.Errorf("leading blocked deny reason missing target: %q", decLead.Reason)
		}

		var capLeadBuf strings.Builder
		capLeadBuf.WriteString(boundPrefix)
		for i := 0; i < maxSubagentBlockedNewCandidates; i++ {
			fmt.Fprintf(&capLeadBuf, "`internal/testparsers/lead_%02d.go` ", i)
		}
		capLeadBuf.WriteString(denseFiller)
		if capLeadBuf.Len() > maxSubagentPromptScanBytes {
			t.Fatalf("capLeadBuf length %d exceeded scan cap %d", capLeadBuf.Len(), maxSubagentPromptScanBytes)
		}
		startCapLead := time.Now()
		decCapLead, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   capLeadBuf.String(),
			},
		}), preOpts)
		if elapsed := time.Since(startCapLead); elapsed > linearBudget {
			t.Errorf("cap-saturated leading blocked + 900 KiB dense delimiters took %s (expected <= %v)", elapsed, linearBudget)
		}
		if err != nil || decCapLead.Decision != GuardDecisionDeny || decCapLead.Rule != "blocked_new_globs" {
			t.Fatalf("cap-saturated leading blocked + dense delimiters = (%+v, %v), want deny/blocked_new_globs", decCapLead, err)
		}

		// 2. Adversarial dense-delimiter ~900 KiB prompt with ~300k short delimited tokens followed
		//    by a trailing spaced blocked target (only extractable via the delimited token pass, not
		//    FieldsSeq) catches the trailing target without hitting any premature match cap.
		trailingPrompt := boundPrefix + denseFiller + " then create `internal/testparsers/trailing dense.go`."
		if len(trailingPrompt) > maxSubagentPromptScanBytes {
			t.Fatalf("trailingPrompt length %d exceeded scan cap %d", len(trailingPrompt), maxSubagentPromptScanBytes)
		}
		startTrail := time.Now()
		decTrail, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "invoke_subagent",
			ToolInput: map[string]any{
				"TypeName": "self",
				"Prompt":   trailingPrompt,
			},
		}), preOpts)
		if elapsed := time.Since(startTrail); elapsed > linearBudget {
			t.Errorf("900 KiB dense delimiters + trailing blocked took %s (expected <= %v)", elapsed, linearBudget)
		}
		if err != nil || decTrail.Decision != GuardDecisionDeny || decTrail.Rule != "blocked_new_globs" {
			t.Fatalf("dense delimiters + trailing blocked = (%+v, %v), want deny/blocked_new_globs", decTrail, err)
		}
		if !strings.Contains(decTrail.Reason, "internal/testparsers/trailing dense.go") {
			t.Errorf("trailing blocked deny reason missing target: %q", decTrail.Reason)
		}

		// 3. Edge-case parity: empty adjacent delimiters, nested parentheses, and newline-broken
		//    quotes before a spaced blocked token match identically to FindAllStringSubmatch.
		edgeCases := []struct {
			name   string
			suffix string
			want   string
		}{
			{
				name:   "empty_adjacent_backticks_newline",
				suffix: "``\n`internal/testparsers/empty bt.go`",
				want:   "internal/testparsers/empty bt.go",
			},
			{
				name:   "empty_adjacent_double_quotes",
				suffix: `"""internal/testparsers/empty dq.go"`,
				want:   "internal/testparsers/empty dq.go",
			},
			{
				name:   "empty_adjacent_parens",
				suffix: "()(internal/testparsers/empty paren.go)",
				want:   "internal/testparsers/empty paren.go",
			},
			{
				name:   "nested_parentheses",
				suffix: "(outer ((internal/testparsers/nested paren.go)) tail)",
				want:   "internal/testparsers/nested paren.go",
			},
			{
				name:   "newline_broken_double_quote",
				suffix: "\"unclosed line one\n\"internal/testparsers/nl dq.go\"",
				want:   "internal/testparsers/nl dq.go",
			},
			{
				name:   "newline_broken_single_quote",
				suffix: "'unclosed line one\n'internal/testparsers/nl sq.go'",
				want:   "internal/testparsers/nl sq.go",
			},
			{
				name:   "symmetric_backtick_odd_pairing_recovery",
				suffix: "`a` foo.bar `internal/testparsers/odd bt.go`",
				want:   "internal/testparsers/odd bt.go",
			},
			{
				name:   "symmetric_double_quote_odd_pairing_recovery",
				suffix: `"a" foo.bar "internal/testparsers/odd dq.go"`,
				want:   "internal/testparsers/odd dq.go",
			},
			{
				name:   "symmetric_single_quote_odd_pairing_recovery",
				suffix: "'a' foo.bar 'internal/testparsers/odd sq.go'",
				want:   "internal/testparsers/odd sq.go",
			},
		}
		for _, tc := range edgeCases {
			decEdge, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				ToolName:      "invoke_subagent",
				ToolInput: map[string]any{
					"TypeName": "self",
					"Prompt":   boundPrefix + tc.suffix,
				},
			}), preOpts)
			if err != nil || decEdge.Decision != GuardDecisionDeny || decEdge.Rule != "blocked_new_globs" {
				t.Fatalf("edge case %s = (%+v, %v), want deny/blocked_new_globs", tc.name, decEdge, err)
			}
			if !strings.Contains(decEdge.Reason, tc.want) {
				t.Errorf("edge case %s deny reason missing %q: %q", tc.name, tc.want, decEdge.Reason)
			}
		}
	})

	// I7-6: harness-authenticated worker replies quoting non-existent blocked_new_globs
	// paths are allowed, while unauthenticated Lead send_message spoofing "Loaded skill:"
	// remains blocked by blocked_new_globs.
	t.Run("I7_6_SendMessageAuthenticatedWorkerVsSpoofedLead", func(t *testing.T) {
		repo, home, env := initTestGitRepo(t, blockedTOML)
		blockedQuote := "Status report: do NOT create internal/langlex/profile.go yet."
		leadEnv := map[string]string{
			"HOME":                            home,
			"XDG_CONFIG_HOME":                 env["XDG_CONFIG_HOME"],
			"XDG_STATE_HOME":                  env["XDG_STATE_HOME"],
			"STEWARDKIT_LEAD_CONVERSATION_ID": "lead-conv-1",
		}

		// 1. Authenticated Claude/Codex worker (AgentType != "") -> ALLOW.
		workerMsg := mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "send_message",
			AgentType:     "backend",
			ToolInput:     map[string]any{"message": blockedQuote},
		})
		if dec, err := EvaluateGuard(ctx, repo, workerMsg, GuardOptions{
			Event:   GuardEventPreToolUse,
			Format:  HookFormatClaude,
			HomeDir: home,
			Env:     leadEnv,
		}); err != nil || dec.Decision != GuardDecisionAllow {
			t.Fatalf("I7-6 authenticated AgentType worker send_message = (%+v, %v), want allow", dec, err)
		}

		// 2. Authenticated Antigravity non-lead ConversationID -> ALLOW.
		agWorkerMsg := mustJSON(t, map[string]any{
			"hookEventName":  GuardEventPreToolUse,
			"conversationId": "worker-conv-2",
			"toolCall": map[string]any{
				"name": "send_message",
				"args": map[string]any{"Message": blockedQuote},
			},
		})
		if dec, err := EvaluateGuard(ctx, repo, agWorkerMsg, GuardOptions{
			Event:   GuardEventPreToolUse,
			Format:  HookFormatAntigravity,
			HomeDir: home,
			Env:     leadEnv,
		}); err != nil || dec.Decision != GuardDecisionAllow {
			t.Fatalf("I7-6 authenticated Antigravity worker send_message = (%+v, %v), want allow", dec, err)
		}

		// 3. I7B-1 (OD-1 Option A): compliant worker reply starting with "Loaded skill:" is ALLOWED
		// even when quoting a blocked path (or when STEWARDKIT_LEAD_CONVERSATION_ID is unset),
		// while a Lead send_message dispatch WITHOUT "Loaded skill:" remains DENIED blocked_new_globs.
		workerLoadedPrefixMsg := mustJSON(t, map[string]any{
			"hookEventName":  GuardEventPreToolUse,
			"conversationId": "lead-conv-1",
			"toolCall": map[string]any{
				"name": "send_message",
				"args": map[string]any{"Message": "Loaded skill: backend\n" + blockedQuote},
			},
		})
		if dec, err := EvaluateGuard(ctx, repo, workerLoadedPrefixMsg, GuardOptions{
			Event:   GuardEventPreToolUse,
			Format:  HookFormatAntigravity,
			HomeDir: home,
			Env:     leadEnv,
		}); err != nil || dec.Decision != GuardDecisionAllow {
			t.Fatalf("I7B-1 worker reply starting with Loaded skill: = (%+v, %v), want allow", dec, err)
		}
		leadDispatchMsg := mustJSON(t, map[string]any{
			"hookEventName":  GuardEventPreToolUse,
			"conversationId": "lead-conv-1",
			"toolCall": map[string]any{
				"name": "send_message",
				"args": map[string]any{"Message": blockedQuote},
			},
		})
		if dec, err := EvaluateGuard(ctx, repo, leadDispatchMsg, GuardOptions{
			Event:   GuardEventPreToolUse,
			Format:  HookFormatAntigravity,
			HomeDir: home,
			Env:     leadEnv,
		}); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
			t.Fatalf("I7B-1 Lead dispatch without Loaded skill: = (%+v, %v), want deny/blocked_new_globs", dec, err)
		}

		// 4. Missing conversationId on Antigravity send_message fails closed -> DENY blocked_new_globs.
		emptyConvMsg := mustJSON(t, map[string]any{
			"hookEventName": GuardEventPreToolUse,
			"toolCall": map[string]any{
				"name": "send_message",
				"args": map[string]any{"Message": blockedQuote},
			},
		})
		if dec, err := EvaluateGuard(ctx, repo, emptyConvMsg, GuardOptions{
			Event:   GuardEventPreToolUse,
			Format:  HookFormatAntigravity,
			HomeDir: home,
			Env:     leadEnv,
		}); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
			t.Fatalf("I7-6 empty conversationId send_message = (%+v, %v), want deny/blocked_new_globs", dec, err)
		}
	})

	// I7C-5 & I7C-6: closed bare manifest allowlist + extension-aware directory glob matching.
	t.Run("I7C_5_BareManifestNamesAndI7C_6_DirGlobExtensions", func(t *testing.T) {
		cfgTOML := strings.Replace(
			strings.Replace(minimalProjectTOML, `harnesses = ["claude"]`, "harnesses = [\"claude\"]\nrequire_specialist_skills = true", 1),
			`protected_files = ["docs/intent.md"]`,
			`protected_files = ["docs/intent.md"]`+"\n"+`blocked_new_globs = ["go.mod", "go.sum", "Makefile", "Dockerfile", "gen/*.py", "ui/**/*.ts", "cfg/*.yml", "negdir/*.py", "!negdir/*.py"]`,
			1,
		) + "\n[stewardkit.specialists]\narchitect_handoff = \"off\"\n"
		r, h, e := initTestGitRepo(t, cfgTOML)
		writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "", ""), 0o644)
		pOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: h, Env: e}
		bound := "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: backend. "

		// Positive bare manifest names.
		for _, tok := range []string{"go.mod", "go.sum", "Makefile", "Dockerfile", "`Makefile`", "`Dockerfile`"} {
			dec, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				ToolName:      "Agent",
				ToolInput:     map[string]any{"prompt": bound + "Create " + tok + " now."},
			}), pOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
				t.Errorf("I7C-5 bare manifest %q = (%+v, %v), want deny/blocked_new_globs", tok, dec, err)
			}
		}

		// Negative prose tokens (values.sum, x.mod, ordinary English).
		for _, tok := range []string{"values.sum", "x.mod", "ordinary English words"} {
			dec, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				ToolName:      "Agent",
				ToolInput:     map[string]any{"prompt": bound + "Check " + tok + " carefully."},
			}), pOpts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("I7C-5 negative prose %q = (%+v, %v), want allow", tok, dec, err)
			}
		}

		// I7C-6: directory globs with .py / .ts / .yml extensions vs negated negdir/*.py.
		for _, dir := range []string{"gen/", "ui/", "cfg/"} {
			dec, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				ToolName:      "Agent",
				ToolInput:     map[string]any{"prompt": bound + "Create files under " + dir + "."},
			}), pOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
				t.Errorf("I7C-6 dir glob %q = (%+v, %v), want deny/blocked_new_globs", dir, dec, err)
			}
		}
		if decNeg, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
			HookEventName: GuardEventPreToolUse,
			ToolName:      "Agent",
			ToolInput:     map[string]any{"prompt": bound + "Create files under negdir/."},
		}), pOpts); err != nil || decNeg.Decision != GuardDecisionAllow {
			t.Errorf("I7C-6 negated dir glob negdir/ = (%+v, %v), want allow", decNeg, err)
		}

		// I7C-5 (a): Windows NTFS trailing-dot/space bare manifest tokens.
		winOpts := pOpts
		winOpts.Platform = "windows"
		for _, tok := range []string{"Makefile.", "go.mod.", "Dockerfile ", "`go.sum.`"} {
			dec, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
				HookEventName: GuardEventPreToolUse,
				ToolName:      "Agent",
				ToolInput:     map[string]any{"prompt": bound + "Create " + tok + " now."},
			}), winOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
				t.Errorf("I7C-5 windows NTFS bare manifest %q = (%+v, %v), want deny/blocked_new_globs", tok, dec, err)
			}
		}
	})
}

func TestGuardSubagentDomainMismatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := prescreens.MarshalJSONNoEscape(v)
		if err != nil {
			t.Fatalf("MarshalJSONNoEscape: %v", err)
		}
		return b
	}

	repoSpecTOML := strings.Replace(minimalProjectTOML, `harnesses = ["claude"]`, "harnesses = [\"claude\"]\nrequire_specialist_skills = true", 1) + "\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"auto\"\n"
	repo, home, env := initTestGitRepo(t, repoSpecTOML)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "git-workflow", "SKILL.md"), makeValidGuardSpecialistSkill("git-workflow", "", "lightweight", "low"), 0o644)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "documentation", "SKILL.md"), makeValidGuardSpecialistSkill("documentation", "", "lightweight", "medium"), 0o644)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "standard", "medium"), 0o644)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "custom-git-alias", "SKILL.md"), makeValidGuardSpecialistSkill("git-workflow", "custom-git", "lightweight", "low"), 0o644)
	writeTestFile(t, filepath.Join(home, "global-skills", "git-workflow", "SKILL.md"), "---\nname: global-git\n---\n# Global Git\n", 0o644)

	preOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home, Env: env}
	gitHeader := "Read .stewardkit/specialists/git-workflow/SKILL.md first and cite Loaded skill: stewardkit-tailored-git-workflow (.stewardkit/specialists/git-workflow/SKILL.md) [tailored].\n"

	t.Run("GitWorkflowMutatingStewardkitCommandsDenied", func(t *testing.T) {
		cases := []struct {
			name    string
			prompt  string
			wantCmd string
		}{
			{"nits_add", gitHeader + "Run stewardkit nits add --category style --location a.go --note \"x\"", "stewardkit nits add"},
			{"nits_add_even_with_dry_run", gitHeader + "Run stewardkit nits add --dry-run --category style --location a.go --note \"x\"", "stewardkit nits add"},
			{"nits_add_eq_quoted_help_in_note", gitHeader + `Run stewardkit nits add --category=style --location=a.go --note="See --help"`, "stewardkit nits add"},
			{"nits_resolve", gitHeader + "Run stewardkit nits resolve N-1", "stewardkit nits resolve"},
			{"nits_archive", gitHeader + "Run stewardkit nits archive", "stewardkit nits archive"},
			{"nits_archive_dry_run_false", gitHeader + "Run stewardkit nits archive --dry-run=false", "stewardkit nits archive"},
			{"findings_record", gitHeader + "Run stewardkit findings record --id F1 --status Open --summary \"bug\"", "stewardkit findings record"},
			{"findings_record_quoted_dry_run_in_summary", gitHeader + "Run stewardkit findings record --id F1 --status Open --summary \"Honor --dry-run flag\"", "stewardkit findings record"},
			{"findings_record_eq_quoted_dry_run_in_summary", gitHeader + `Run stewardkit findings record --id=F1 --status=Open --summary="Honor --dry-run flag"`, "stewardkit findings record"},
			{"findings_drop", gitHeader + "Run stewardkit findings drop --id F1 --reason \"out of bar\"", "stewardkit findings drop"},
			{"findings_drop_eq_single_quoted_dry_run_in_reason", gitHeader + "Run stewardkit findings drop --id=F1 --reason='not --dry-run'", "stewardkit findings drop"},
			{"findings_complete", gitHeader + "Run stewardkit findings complete", "stewardkit findings complete"},
			{"findings_complete_dry_run_false", gitHeader + "Run stewardkit findings complete --dry-run=false", "stewardkit findings complete"},
			{"findings_complete_eq_quoted_dry_run_in_summary", gitHeader + `Run stewardkit findings complete --summary="Fix --dry-run handling"`, "stewardkit findings complete"},
			{"findings_archive", gitHeader + "Run stewardkit findings archive", "stewardkit findings archive"},
			{"check_tests_write", gitHeader + "Run stewardkit check-tests --scaffold --write", "stewardkit check-tests --write"},
			{"check_tests_write_true", gitHeader + "Run stewardkit check-tests --scaffold --write=true", "stewardkit check-tests --write"},
			{"check_tests_prune_extra", gitHeader + "Run stewardkit check-tests --scaffold --prune-extra", "stewardkit check-tests --prune-extra"},
			{"check_tests_write_dry_run_false", gitHeader + "Run stewardkit check-tests --scaffold --write --dry-run=false", "stewardkit check-tests --write"},
			{"sync_plain", gitHeader + "Run stewardkit sync.", "stewardkit sync"},
			{"sync_check_false", gitHeader + "Run stewardkit sync --check=false", "stewardkit sync"},
			{"sync_dry_run_false", gitHeader + "Run stewardkit sync --dry-run=false", "stewardkit sync"},
			{"skills_sync_metadata", gitHeader + "Run stewardkit skills sync-metadata", "stewardkit skills sync-metadata"},
			{"skills_sync_metadata_check_nonexistent", gitHeader + "Run stewardkit skills sync-metadata --check", "stewardkit skills sync-metadata"},
			{"skills_sync_metadata_check_false", gitHeader + "Run stewardkit skills sync-metadata --check=false", "stewardkit skills sync-metadata"},
			{"skills_promote", gitHeader + "Run stewardkit skills promote backend", "stewardkit skills promote"},
			{"skills_promote_check_nonexistent", gitHeader + "Run stewardkit skills promote backend --check", "stewardkit skills promote"},
			{"init_plain", gitHeader + "Run stewardkit init", "stewardkit init"},
			{"init_dry_run_false", gitHeader + "Run stewardkit init --dry-run=false", "stewardkit init"},
			{"init_detect_false", gitHeader + "Run stewardkit init --detect=false", "stewardkit init"},
			{"uninstall_repo_plain", gitHeader + "Run stewardkit uninstall-repo", "stewardkit uninstall-repo"},
			{"uninstall_repo_dry_run_false", gitHeader + "Run stewardkit uninstall-repo --dry-run=false", "stewardkit uninstall-repo"},
			{"scaffold_ci_plain", gitHeader + "Run stewardkit scaffold-ci", "stewardkit scaffold-ci"},
			{"scaffold_ci_check_false", gitHeader + "Run stewardkit scaffold-ci --check=false", "stewardkit scaffold-ci"},
			{"relative_path_binary", gitHeader + "Run ./stewardkit nits archive", "stewardkit nits archive"},
			{"abs_path_binary", gitHeader + "Run /usr/local/bin/stewardkit findings complete", "stewardkit findings complete"},
			{"windows_exe_binary", gitHeader + `Run C:\tools\stewardkit.exe sync`, "stewardkit sync"},
			{"bare_exe_binary", gitHeader + "Run stewardkit.exe init", "stewardkit init"},
			{"leading_home_flag", gitHeader + "Run stewardkit --home /tmp/h nits archive", "stewardkit nits archive"},
			{"leading_config_flag", gitHeader + "Run stewardkit --config /tmp/c.toml sync", "stewardkit sync"},
			{"leading_home_eq_flag", gitHeader + "Run stewardkit --home=/tmp/h findings complete", "stewardkit findings complete"},
			{"backticked_and_chained", gitHeader + "Run `git status && stewardkit nits archive && git commit -m chore`", "stewardkit nits archive"},
			{"quoted_pair_isolated", gitHeader + `Run "stewardkit sync" and then "stewardkit nits archive --dry-run"`, "stewardkit sync"},
			{"help_false_does_not_bypass", gitHeader + "Run stewardkit sync --help=false", "stewardkit sync"},
			{"frontmatter_domain_override", "Read .stewardkit/specialists/custom-git-alias/SKILL.md and cite Loaded skill: custom-git (.stewardkit/specialists/custom-git-alias/SKILL.md).\nRun stewardkit nits archive.", "stewardkit nits archive"},
			{"external_parent_dir_fallback", "Read ~/global-skills/git-workflow/SKILL.md and cite Loaded skill: <name> (<path>).\nRun stewardkit findings complete.", "stewardkit findings complete"},
			{"template_placeholder_binding", "Read .stewardkit/specialists/git-workflow/SKILL.md first.\nCite Loaded skill: <name> (<path>).\nThen run stewardkit sync.", "stewardkit sync"},
		}

		for _, tc := range cases {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": tc.prompt},
			}), preOpts)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
				t.Fatalf("%s = (%s, rule=%q, reason=%q), want deny/subagent_domain_mismatch", tc.name, dec.Decision, dec.Rule, dec.Reason)
			}
			if !strings.Contains(dec.Reason, "git-workflow") || !strings.Contains(dec.Reason, tc.wantCmd) {
				t.Errorf("%s: expected git-workflow and %q in deny reason, got %q", tc.name, tc.wantCmd, dec.Reason)
			}
		}

		// Swarm sharded tasks field carrying a content-mutating command under git-workflow brief.
		decSwarm, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"name":   "git-delivery",
				"brief":  gitHeader + "Commit and push the verified diff.",
				"tasks": []any{
					"Verify with stewardkit check-bar --json",
					"Clean up ledger via stewardkit nits archive before committing",
				},
			},
		}), preOpts)
		if err != nil || decSwarm.Decision != GuardDecisionDeny || decSwarm.Rule != "subagent_domain_mismatch" || !strings.Contains(decSwarm.Reason, "stewardkit nits archive") {
			t.Fatalf("swarm tasks mutating command = (%+v, %v), want deny/subagent_domain_mismatch for stewardkit nits archive", decSwarm, err)
		}
	})

	t.Run("GitWorkflowReadOnlyStewardkitCommandsAllowed", func(t *testing.T) {
		readOnlyCmds := []string{
			"stewardkit check-bar --json",
			"stewardkit sweep-verify",
			"stewardkit doctor --json",
			"stewardkit config --json",
			"stewardkit hooks status",
			"stewardkit sync --check",
			"stewardkit sync --check=true",
			"stewardkit sync --dry-run",
			"stewardkit check-tests",
			"stewardkit check-tests --json",
			"stewardkit check-tests --scaffold",
			"stewardkit check-tests --write=false",
			"stewardkit check-tests --prune-extra=false",
			"stewardkit check-tests --scaffold --write --dry-run",
			"stewardkit nits lint",
			"stewardkit nits list --json",
			"stewardkit nits archive --dry-run",
			"stewardkit nits archive --dry-run=true",
			"stewardkit nits --nits-dir archive list",
			"stewardkit findings list",
			"stewardkit findings record --id F1 --status Open --summary x --dry-run",
			`stewardkit findings record --id=F1 --status=Open --summary="ok" --dry-run`,
			"stewardkit findings complete --dry-run=true",
			"stewardkit findings archive --dry-run",
			"stewardkit findings drop --id F1 --reason x --dry-run",
			"stewardkit skills sync-metadata --dry-run",
			"stewardkit skills promote backend --dry-run",
			"stewardkit skills match --from-diff",
			"stewardkit skills validate .stewardkit/specialists/git-workflow/SKILL.md",
			"stewardkit skills tailor-brief --domain git-workflow",
			"stewardkit skills cache list",
			"stewardkit init --dry-run",
			"stewardkit init --detect",
			"stewardkit init --detect=true",
			"stewardkit uninstall-repo --dry-run",
			"stewardkit scaffold-ci --check",
			"stewardkit scaffold-ci --dry-run",
			"stewardkit nits archive --help",
			"stewardkit sync -h",
			"stewardkit --version",
			"stewardkit init -v",
		}
		for _, cmd := range readOnlyCmds {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": gitHeader + "Verify with `" + cmd + "` before pushing."},
			}), preOpts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Fatalf("read-only command %q = (%+v, %v), want allow", cmd, dec, err)
			}
		}
	})

	t.Run("DocumentationSpecialistMentioningGitWorkflowSkillAllowed", func(t *testing.T) {
		docPrompts := []string{
			"Read .stewardkit/specialists/documentation/SKILL.md first and cite Loaded skill: stewardkit-tailored-documentation (.stewardkit/specialists/documentation/SKILL.md) [tailored].\nUpdate .stewardkit/specialists/git-workflow/SKILL.md and run `stewardkit nits archive` and `stewardkit sync`.",
			"Read .stewardkit/specialists/documentation/SKILL.md, update .stewardkit/specialists/git-workflow/SKILL.md, and cite Loaded skill: stewardkit-tailored-documentation (.stewardkit/specialists/documentation/SKILL.md). Run stewardkit findings complete.",
			"Read .stewardkit/specialists/documentation/SKILL.md first and cite Loaded skill: stewardkit-tailored-documentation (.stewardkit/specialists/documentation/SKILL.md) [tailored]. Update .stewardkit/specialists/git-workflow/SKILL.md and run stewardkit sync.",
		}
		for i, p := range docPrompts {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": p},
			}), preOpts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Fatalf("documentation prompt %d = (%+v, %v), want allow", i, dec, err)
			}
		}
		// Ambiguous template Loaded skill: <name> (<path>) mentioning 2 specialist skills MUST fail closed as multi-domain bundling.
		decAmbig, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": "Read .stewardkit/specialists/documentation/SKILL.md, update .stewardkit/specialists/git-workflow/SKILL.md, and cite Loaded skill: <name> (<path>)."},
		}), preOpts)
		if err != nil || decAmbig.Decision != GuardDecisionDeny || decAmbig.Rule != "subagent_domain_mismatch" {
			t.Fatalf("ambiguous template with 2 skills = (%+v, %v), want deny/subagent_domain_mismatch", decAmbig, err)
		}
	})

	t.Run("MultiDomainBundlingDeniedAndDuplicateSameDomainAllowed", func(t *testing.T) {
		bundlePrompts := []struct {
			name   string
			prompt string
		}{
			{
				name: "multi_line_loaded_skill",
				prompt: "Bind both specialists:\n" +
					"- Loaded skill: stewardkit-tailored-git-workflow (.stewardkit/specialists/git-workflow/SKILL.md) [tailored]\n" +
					"- Loaded skill: stewardkit-tailored-documentation (.stewardkit/specialists/documentation/SKILL.md) [tailored]\n",
			},
			{
				name:   "single_line_loaded_skill",
				prompt: "Cite Loaded skill: git-workflow (.stewardkit/specialists/git-workflow/SKILL.md) and documentation (.stewardkit/specialists/documentation/SKILL.md).",
			},
			{
				name:   "single_line_two_loaded_skill_clauses",
				prompt: "Loaded skill: a (.stewardkit/specialists/git-workflow/SKILL.md); Loaded skill: b (.stewardkit/specialists/documentation/SKILL.md)",
			},
		}
		for _, tc := range bundlePrompts {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": tc.prompt},
			}), preOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
				t.Fatalf("%s = (%+v, %v), want deny/subagent_domain_mismatch", tc.name, dec, err)
			}
			if !strings.Contains(dec.Reason, "documentation") || !strings.Contains(dec.Reason, "git-workflow") {
				t.Errorf("%s: expected both domains in deny reason, got %q", tc.name, dec.Reason)
			}
		}

		// swarm(action="add") with git-workflow in brief and explicit second Loaded skill: in tasks -> DENIED.
		decSwarmBundle, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"name":   "bundle-worker",
				"brief":  gitHeader + "Commit the branch.",
				"tasks": []any{
					"Also bind Loaded skill: stewardkit-tailored-documentation (.stewardkit/specialists/documentation/SKILL.md) [tailored]",
				},
			},
		}), preOpts)
		if err != nil || decSwarmBundle.Decision != GuardDecisionDeny || decSwarmBundle.Rule != "subagent_domain_mismatch" {
			t.Fatalf("swarm tasks explicit Loaded skill bundling = (%+v, %v), want deny/subagent_domain_mismatch", decSwarmBundle, err)
		}
		if !strings.Contains(decSwarmBundle.Reason, "documentation") || !strings.Contains(decSwarmBundle.Reason, "git-workflow") {
			t.Errorf("swarm tasks bundling missing both domains: %q", decSwarmBundle.Reason)
		}

		// Passive mention of documentation/SKILL.md in swarm tasks stays cleanly bound to git-workflow.
		decSwarmPassiveRO, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"name":   "git-passive-ro",
				"brief":  "Read .stewardkit/specialists/git-workflow/SKILL.md first.\nCite Loaded skill: <name> (<path>).\nRun stewardkit check-bar --json.",
				"tasks": []any{
					"Do not modify .stewardkit/specialists/documentation/SKILL.md during commit.",
				},
			},
		}), preOpts)
		if err != nil || decSwarmPassiveRO.Decision != GuardDecisionAllow {
			t.Fatalf("swarm passive SKILL.md mention in tasks (read-only) = (%+v, %v), want allow", decSwarmPassiveRO, err)
		}
		decSwarmPassiveMut, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"name":   "git-passive-mut",
				"brief":  "Read .stewardkit/specialists/git-workflow/SKILL.md first.\nCite Loaded skill: <name> (<path>).",
				"tasks": []any{
					"Mention .stewardkit/specialists/documentation/SKILL.md and run stewardkit sync.",
				},
			},
		}), preOpts)
		if err != nil || decSwarmPassiveMut.Decision != GuardDecisionDeny || decSwarmPassiveMut.Rule != "subagent_domain_mismatch" {
			t.Fatalf("swarm passive SKILL.md mention in tasks (mutating) = (%+v, %v), want deny/subagent_domain_mismatch", decSwarmPassiveMut, err)
		}
		if strings.Contains(decSwarmPassiveMut.Reason, "bundling") || !strings.Contains(decSwarmPassiveMut.Reason, "stewardkit sync") {
			t.Errorf("swarm passive tasks mention misclassified: %q", decSwarmPassiveMut.Reason)
		}

		// Citing the exact same domain twice (relative + absolute) with read-only work stays allowed.
		absGitSkill := filepath.Join(repo, ".stewardkit", "specialists", "git-workflow", "SKILL.md")
		sameDomPrompt := fmt.Sprintf(
			"Loaded skill: stewardkit-tailored-git-workflow (.stewardkit/specialists/git-workflow/SKILL.md)\nLoaded skill: stewardkit-tailored-git-workflow (%s)\nRun stewardkit check-bar --json.",
			absGitSkill,
		)
		decSame, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": sameDomPrompt},
		}), preOpts)
		if err != nil || decSame.Decision != GuardDecisionAllow {
			t.Fatalf("duplicate same domain citation = (%+v, %v), want allow", decSame, err)
		}

		// R2-2(a): swarm(action="add") with 2-line template-placeholder git-workflow brief +
		// explicit second Loaded skill: in tasks -> DENIED as multi-domain bundling (with or without mutating command).
		gitTemplateBrief := "Read .stewardkit/specialists/git-workflow/SKILL.md first.\nCite Loaded skill: <name> (<path>)."
		docExplicitTask := "Loaded skill: stewardkit-tailored-documentation (.stewardkit/specialists/documentation/SKILL.md) [tailored]"
		for _, tc := range []struct {
			name string
			task string
		}{
			{"without_mutating_cmd", docExplicitTask + "\nUpdate docs/how-it-works.md."},
			{"with_mutating_cmd", docExplicitTask + "\nRun stewardkit sync."},
		} {
			decSwarmTmpl, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName: "swarm",
				ToolInput: map[string]any{
					"action": "add",
					"name":   "tmpl-bundle-" + tc.name,
					"brief":  gitTemplateBrief,
					"tasks":  []any{tc.task},
				},
			}), preOpts)
			if err != nil || decSwarmTmpl.Decision != GuardDecisionDeny || decSwarmTmpl.Rule != "subagent_domain_mismatch" {
				t.Fatalf("swarm template brief + explicit task (%s) = (%+v, %v), want deny/subagent_domain_mismatch", tc.name, decSwarmTmpl, err)
			}
			if !strings.Contains(decSwarmTmpl.Reason, "bundling") || !strings.Contains(decSwarmTmpl.Reason, "documentation") || !strings.Contains(decSwarmTmpl.Reason, "git-workflow") {
				t.Errorf("swarm template brief + explicit task (%s) unexpected deny reason: %q", tc.name, decSwarmTmpl.Reason)
			}
		}

		// R2-2(b): Multi-prompt-key payload (prompt 2-line template git-workflow + task explicit documentation/SKILL.md) -> DENIED as bundling.
		decMultiMixed, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": gitTemplateBrief,
				"task":   "Read .stewardkit/specialists/documentation/SKILL.md and cite " + docExplicitTask,
			},
		}), preOpts)
		if err != nil || decMultiMixed.Decision != GuardDecisionDeny || decMultiMixed.Rule != "subagent_domain_mismatch" {
			t.Fatalf("multi-prompt-key template+explicit = (%+v, %v), want deny/subagent_domain_mismatch", decMultiMixed, err)
		}
		if !strings.Contains(decMultiMixed.Reason, "bundling") || !strings.Contains(decMultiMixed.Reason, "documentation") || !strings.Contains(decMultiMixed.Reason, "git-workflow") {
			t.Errorf("multi-prompt-key template+explicit unexpected deny reason: %q", decMultiMixed.Reason)
		}

		// R2-2(c): Multi-prompt-key payload where BOTH prompt and task use 2-line template placeholders for distinct domains -> DENIED as bundling.
		docTemplateTask := "Read .stewardkit/specialists/documentation/SKILL.md first.\nCite Loaded skill: <name> (<path>)."
		decMultiBothTmpl, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": gitTemplateBrief,
				"task":   docTemplateTask,
			},
		}), preOpts)
		if err != nil || decMultiBothTmpl.Decision != GuardDecisionDeny || decMultiBothTmpl.Rule != "subagent_domain_mismatch" {
			t.Fatalf("multi-prompt-key both-template distinct domains = (%+v, %v), want deny/subagent_domain_mismatch", decMultiBothTmpl, err)
		}
		if !strings.Contains(decMultiBothTmpl.Reason, "bundling") || !strings.Contains(decMultiBothTmpl.Reason, "documentation") || !strings.Contains(decMultiBothTmpl.Reason, "git-workflow") {
			t.Errorf("multi-prompt-key both-template distinct domains unexpected deny reason: %q", decMultiBothTmpl.Reason)
		}

		// R2-2(d): Two sibling prompt keys both binding the SAME domain (git-workflow) via template placeholder:
		// allowed on read-only commands, denied as domain mismatch (not bundling) on mutating stewardkit commands.
		decMultiSameRO, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": gitTemplateBrief,
				"task":   gitTemplateBrief + "\nRun stewardkit check-bar --json.",
			},
		}), preOpts)
		if err != nil || decMultiSameRO.Decision != GuardDecisionAllow {
			t.Fatalf("multi-prompt-key same-domain template (read-only) = (%+v, %v), want allow", decMultiSameRO, err)
		}
		decMultiSameMut, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": gitTemplateBrief,
				"task":   gitTemplateBrief + "\nRun stewardkit nits archive.",
			},
		}), preOpts)
		if err != nil || decMultiSameMut.Decision != GuardDecisionDeny || decMultiSameMut.Rule != "subagent_domain_mismatch" {
			t.Fatalf("multi-prompt-key same-domain template (mutating) = (%+v, %v), want deny/subagent_domain_mismatch", decMultiSameMut, err)
		}
		if strings.Contains(decMultiSameMut.Reason, "bundling") || !strings.Contains(decMultiSameMut.Reason, "git-workflow") || !strings.Contains(decMultiSameMut.Reason, "stewardkit nits archive") {
			t.Errorf("multi-prompt-key same-domain template (mutating) unexpected deny reason: %q", decMultiSameMut.Reason)
		}
	})

	t.Run("AllowOnceSingleAgentAndSpecialistAuthorOverrides", func(t *testing.T) {
		// allow-once --action all consumes token and allows a blocked domain-mismatch spawn.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "Owner approved one-off git-workflow ledger maintenance",
			HomeDir: home,
			Env:     env,
		}); err != nil {
			t.Fatalf("GrantAllowOnce: %v", err)
		}
		decAO, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": gitHeader + "Run stewardkit nits archive."},
		}), preOpts)
		if err != nil || decAO.Decision != GuardDecisionAllow || !decAO.AllowOnceConsumed {
			t.Fatalf("allow-once override = (%+v, %v), want allow+consumed", decAO, err)
		}
		// Distinct subsequent call must deny again.
		decNext, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": gitHeader + "Run stewardkit findings complete."},
		}), preOpts)
		if err != nil || decNext.Decision != GuardDecisionDeny || decNext.Rule != "subagent_domain_mismatch" {
			t.Fatalf("post-allow-once distinct spawn = (%+v, %v), want deny/subagent_domain_mismatch", decNext, err)
		}

		// orchestration_mode = "single-agent" skips domain-mismatch enforcement cleanly.
		singleTOML := strings.Replace(repoSpecTOML, `orchestration_mode = "subagents"`, `orchestration_mode = "single-agent"`, 1)
		singleRepo, singleHome, singleEnv := initTestGitRepo(t, singleTOML)
		writeTestFile(t, filepath.Join(singleRepo, ".stewardkit", "specialists", "git-workflow", "SKILL.md"), "---\nname: git-workflow\ndomain: git-workflow\n---\n# Git\n", 0o644)
		decSingle, err := EvaluateGuard(ctx, singleRepo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": gitHeader + "Run stewardkit nits archive."},
		}), GuardOptions{Event: GuardEventPreToolUse, HomeDir: singleHome, Env: singleEnv})
		if err != nil || decSingle.Decision != GuardDecisionAllow {
			t.Fatalf("single-agent mode = (%+v, %v), want allow", decSingle, err)
		}

		// Specialist Author prompt remains allowed even when referencing git-workflow target and mutating stewardkit commands.
		decAuthor, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Task",
			ToolInput: map[string]any{
				"prompt": "Act as Specialist Author to update .stewardkit/specialists/git-workflow/SKILL.md, document stewardkit nits archive guardrails, and run stewardkit skills validate.",
			},
		}), preOpts)
		if err != nil || decAuthor.Decision != GuardDecisionAllow {
			t.Fatalf("Specialist Author prompt = (%+v, %v), want allow", decAuthor, err)
		}
	})

	t.Run("SymlinkSkillIgnoredAndBoundedLargePromptSafety", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			outsideTarget := filepath.Join(home, "outside-canary-skill.md")
			writeTestFile(t, outsideTarget, "---\nname: outside\ndomain: canary-symlink-domain\n---\n# Outside\n", 0o644)
			symDir := filepath.Join(repo, ".stewardkit", "specialists", "sym-doc")
			if err := os.MkdirAll(symDir, 0o755); err != nil {
				t.Fatalf("mkdir sym-doc: %v", err)
			}
			if err := os.Symlink(outsideTarget, filepath.Join(symDir, "SKILL.md")); err != nil {
				t.Fatalf("symlink sym-doc/SKILL.md: %v", err)
			}
			// A symlinked second SKILL.md on the repo specialist store must NOT be followed/read
			// and must fail closed with invalid_specialist_skill (R9-SEC-1).
			symReadOnlyPrompt := "Loaded skill: git-workflow (.stewardkit/specialists/git-workflow/SKILL.md)\n" +
				"Loaded skill: sym-doc (.stewardkit/specialists/sym-doc/SKILL.md)\n" +
				"Run stewardkit check-bar --json."
			decSymRO, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": symReadOnlyPrompt},
			}), preOpts)
			if err != nil || decSymRO.Decision != GuardDecisionDeny || decSymRO.Rule != "invalid_specialist_skill" {
				t.Fatalf("symlink SKILL.md read-only prompt = (%+v, %v), want deny/invalid_specialist_skill", decSymRO, err)
			}
			if strings.Contains(decSymRO.Reason, "canary-symlink-domain") {
				t.Errorf("symlink SKILL.md target was unexpectedly followed: %q", decSymRO.Reason)
			}

			symMutPrompt := "Loaded skill: git-workflow (.stewardkit/specialists/git-workflow/SKILL.md)\n" +
				"Loaded skill: sym-doc (.stewardkit/specialists/sym-doc/SKILL.md)\n" +
				"Run stewardkit nits archive."
			decSym, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": symMutPrompt},
			}), preOpts)
			if err != nil || decSym.Decision != GuardDecisionDeny || decSym.Rule != "invalid_specialist_skill" {
				t.Fatalf("symlink SKILL.md mutating prompt = (%+v, %v), want deny/invalid_specialist_skill", decSym, err)
			}
			if strings.Contains(decSym.Reason, "canary-symlink-domain") {
				t.Errorf("symlink SKILL.md target was unexpectedly followed: %q", decSym.Reason)
			}
		}

		// PRE200-SEC-2: ~300 KiB prompts (<= 1 MiB) and 260 KiB brief + tasks are fully scanned
		// past byte 262,144 within LinearBudget, while > 1 MiB direct Go payloads fail closed.
		linearBudget := testutil.LinearBudget(5 * time.Second)
		pad300K := strings.Repeat("word ", (300<<10)/5)

		// 1. Clean ~300 KiB prompt with read-only command past 256 KiB -> ALLOWED cleanly.
		startClean300K := time.Now()
		decLargeClean, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": gitHeader + pad300K + "\nstewardkit check-bar --json"},
		}), preOpts)
		if err != nil || decLargeClean.Decision != GuardDecisionAllow {
			t.Fatalf("300 KiB clean git-workflow prompt = (%+v, %v), want allow", decLargeClean, err)
		}
		if elapsed := time.Since(startClean300K); elapsed > linearBudget {
			t.Errorf("300 KiB clean prompt took %s (budget %s)", elapsed, linearBudget)
		}

		// 2. ~300 KiB prompt carrying mutating command past byte 262,144 -> DENIED.
		startMut300K := time.Now()
		decLargeMut, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": gitHeader + pad300K + "\nRun stewardkit nits archive."},
		}), preOpts)
		if err != nil || decLargeMut.Decision != GuardDecisionDeny || decLargeMut.Rule != "subagent_domain_mismatch" || !strings.Contains(decLargeMut.Reason, "stewardkit nits archive") {
			t.Fatalf("300 KiB prompt with mutating cmd past 256 KiB = (%+v, %v), want deny/subagent_domain_mismatch", decLargeMut, err)
		}
		if elapsed := time.Since(startMut300K); elapsed > linearBudget {
			t.Errorf("300 KiB mutating prompt took %s (budget %s)", elapsed, linearBudget)
		}

		// 3. ~300 KiB prompt carrying second Loaded skill: domain past byte 262,144 -> DENIED.
		startBundle300K := time.Now()
		decLargeBundle, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": gitHeader + pad300K + "\nLoaded skill: stewardkit-tailored-documentation (.stewardkit/specialists/documentation/SKILL.md) [tailored]",
			},
		}), preOpts)
		if err != nil || decLargeBundle.Decision != GuardDecisionDeny || decLargeBundle.Rule != "subagent_domain_mismatch" || !strings.Contains(decLargeBundle.Reason, "documentation") {
			t.Fatalf("300 KiB prompt with second domain past 256 KiB = (%+v, %v), want deny/subagent_domain_mismatch", decLargeBundle, err)
		}
		if elapsed := time.Since(startBundle300K); elapsed > linearBudget {
			t.Errorf("300 KiB multi-domain prompt took %s (budget %s)", elapsed, linearBudget)
		}

		// 4. ~300 KiB prompt and 260 KiB swarm brief + tasks carrying mutating cmd, second domain,
		//    and blocked_new_globs path past byte 262,144 -> all DENIED.
		blockedSpecTOML := strings.Replace(
			repoSpecTOML,
			`protected_files = ["docs/intent.md"]`,
			`protected_files = ["docs/intent.md"]`+"\n"+`blocked_new_globs = ["internal/langlex/**"]`,
			1,
		)
		bRepo, bHome, bEnv := initTestGitRepo(t, blockedSpecTOML)
		writeTestFile(t, filepath.Join(bRepo, ".stewardkit", "specialists", "git-workflow", "SKILL.md"), makeValidGuardSpecialistSkill("git-workflow", "", "lightweight", "low"), 0o644)
		writeTestFile(t, filepath.Join(bRepo, ".stewardkit", "specialists", "documentation", "SKILL.md"), makeValidGuardSpecialistSkill("documentation", "", "lightweight", "medium"), 0o644)
		bOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: bHome, Env: bEnv}

		startBlocked300K := time.Now()
		decBlocked300K, err := EvaluateGuard(ctx, bRepo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": gitHeader + pad300K + "\nCreate internal/langlex/past_256k.go now."},
		}), bOpts)
		if err != nil || decBlocked300K.Decision != GuardDecisionDeny || decBlocked300K.Rule != "blocked_new_globs" || !strings.Contains(decBlocked300K.Reason, "internal/langlex/past_256k.go") {
			t.Fatalf("300 KiB prompt with blocked_new_globs past 256 KiB = (%+v, %v), want deny/blocked_new_globs", decBlocked300K, err)
		}
		if elapsed := time.Since(startBlocked300K); elapsed > linearBudget {
			t.Errorf("300 KiB blocked_new_globs prompt took %s (budget %s)", elapsed, linearBudget)
		}

		pad260K := strings.Repeat("word ", (260<<10)/5)
		swarmTailCases := []struct {
			name     string
			task     string
			wantRule string
			wantSub  string
		}{
			{"mutating_cmd", "Run stewardkit nits archive.", "subagent_domain_mismatch", "stewardkit nits archive"},
			{"second_domain", "Loaded skill: stewardkit-tailored-documentation (.stewardkit/specialists/documentation/SKILL.md)", "subagent_domain_mismatch", "documentation"},
			{"blocked_new_glob", "Create internal/langlex/swarm_past_256k.go now.", "blocked_new_globs", "internal/langlex/swarm_past_256k.go"},
		}
		for _, tc := range swarmTailCases {
			startSwarm := time.Now()
			decSwarmTail, serr := EvaluateGuard(ctx, bRepo, mustJSON(t, GuardInput{
				ToolName: "swarm",
				ToolInput: map[string]any{
					"action": "add",
					"name":   "tail-" + tc.name,
					"brief":  gitHeader + pad260K,
					"tasks":  []any{tc.task},
				},
			}), bOpts)
			if serr != nil || decSwarmTail.Decision != GuardDecisionDeny || decSwarmTail.Rule != tc.wantRule || !strings.Contains(decSwarmTail.Reason, tc.wantSub) {
				t.Fatalf("260 KiB swarm brief + task (%s) = (%+v, %v), want deny/%s containing %q", tc.name, decSwarmTail, serr, tc.wantRule, tc.wantSub)
			}
			if elapsed := time.Since(startSwarm); elapsed > linearBudget {
				t.Errorf("260 KiB swarm brief + task (%s) took %s (budget %s)", tc.name, elapsed, linearBudget)
			}
		}

		// 5. > 1 MiB prompt passed directly to EvaluateGuard FAILS CLOSED (DENY).
		over1MiB := strings.Repeat("word ", (maxSubagentPromptScanBytes/5)+1024)
		decOver1MiB, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": gitHeader + over1MiB + "\nstewardkit check-bar --json"},
		}), preOpts)
		if err != nil || decOver1MiB.Decision != GuardDecisionDeny || decOver1MiB.Rule != "subagent_domain_mismatch" {
			t.Fatalf("> 1 MiB direct Go prompt = (%+v, %v), want fail-closed deny/subagent_domain_mismatch", decOver1MiB, err)
		}
		// > 1 MiB prompt in single-agent mode with blocked_new_globs active also FAILS CLOSED (blocked_new_globs).
		singleBlockedTOML := strings.Replace(blockedSpecTOML, `orchestration_mode = "subagents"`, `orchestration_mode = "single-agent"`, 1)
		sbRepo, sbHome, sbEnv := initTestGitRepo(t, singleBlockedTOML)
		decOver1MiBBlocked, err := EvaluateGuard(ctx, sbRepo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": over1MiB + "\nInspect README.md"},
		}), GuardOptions{Event: GuardEventPreToolUse, HomeDir: sbHome, Env: sbEnv})
		if err != nil || decOver1MiBBlocked.Decision != GuardDecisionDeny || decOver1MiBBlocked.Rule != "blocked_new_globs" {
			t.Fatalf("> 1 MiB single-agent blocked_new_globs prompt = (%+v, %v), want fail-closed deny/blocked_new_globs", decOver1MiBBlocked, err)
		}

		// R2-1: ~256 KiB single-line repeated "Loaded skill: " clauses must stay linear-time O(L).
		repeatedLoaded := strings.Repeat("Loaded skill: ", (250<<10)/len("Loaded skill: "))

		// (a) Real SKILL.md on line 1, ~256 KiB single line of repeated "Loaded skill: " on line 2 (no ".md" on line 2).
		promptNoMDLine2 := "Read .stewardkit/specialists/git-workflow/SKILL.md first.\n" + repeatedLoaded + "\nRun stewardkit check-bar --json."
		startNoMD := time.Now()
		decNoMD, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": promptNoMDLine2},
		}), preOpts)
		elapsedNoMD := time.Since(startNoMD)
		if err != nil || decNoMD.Decision != GuardDecisionAllow {
			t.Fatalf("repeated Loaded skill line (no .md on line 2) = (%+v, %v), want allow", decNoMD, err)
		}
		if elapsedNoMD > linearBudget {
			t.Errorf("repeated Loaded skill line (no .md on line 2) took %s (budget %s)", elapsedNoMD, linearBudget)
		}

		// (b) ~256 KiB single line prefixed by git-workflow SKILL.md followed by repeated "Loaded skill: "
		// clauses AND a mutating command so .md precheck alone cannot mask quadratic prefix rescanning
		// and git-workflow denial stays functionally pinned.
		promptSameLineMD := ".stewardkit/specialists/git-workflow/SKILL.md " + repeatedLoaded + "\nRun stewardkit nits archive."
		startSameLine := time.Now()
		decSameLine, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": promptSameLineMD},
		}), preOpts)
		elapsedSameLine := time.Since(startSameLine)
		if err != nil || decSameLine.Decision != GuardDecisionDeny || decSameLine.Rule != "subagent_domain_mismatch" {
			t.Fatalf("repeated Loaded skill same-line SKILL.md prefix = (%+v, %v), want deny/subagent_domain_mismatch", decSameLine, err)
		}
		if strings.Contains(decSameLine.Reason, "bundling") || !strings.Contains(decSameLine.Reason, "git-workflow") || !strings.Contains(decSameLine.Reason, "stewardkit nits archive") {
			t.Errorf("repeated Loaded skill same-line SKILL.md prefix unexpected deny reason: %q", decSameLine.Reason)
		}
		if elapsedSameLine > linearBudget {
			t.Errorf("repeated Loaded skill same-line SKILL.md prefix took %s (budget %s)", elapsedSameLine, linearBudget)
		}
	})

	t.Run("UTF8CaseFoldPrefixesAndUntrustedFrontmatterDomainValidation", func(t *testing.T) {
		// Expanding UTF-8 runes (Ⱥ U+023A, Ⱦ U+023E) before "Loaded skill:" must never panic
		// and must still resolve git-workflow and deny mutating commands.
		for _, tc := range []struct {
			name   string
			prefix string
		}{
			{"expanding_U023A", strings.Repeat("\u023a", 15)},
			{"expanding_U023E", strings.Repeat("\u023e", 15)},
		} {
			p := tc.prefix + "Loaded skill: stewardkit-tailored-git-workflow (.stewardkit/specialists/git-workflow/SKILL.md)\nRun stewardkit sync."
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"prompt": p},
			}), preOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
				t.Fatalf("%s = (%+v, %v), want deny/subagent_domain_mismatch", tc.name, dec, err)
			}
			if !strings.Contains(dec.Reason, "git-workflow") || !strings.Contains(dec.Reason, "stewardkit sync") {
				t.Errorf("%s unexpected deny reason: %q", tc.name, dec.Reason)
			}
		}

		// Contracting UTF-8 rune (K U+212A Kelvin sign) before "Loaded skill:" must NOT shift
		// slice index backward into an earlier passive SKILL.md mention.
		kelvinRO := "Read .stewardkit/specialists/documentation/SKILL.md " +
			strings.Repeat("\u212a", 30) +
			" Loaded skill: stewardkit-tailored-git-workflow (.stewardkit/specialists/git-workflow/SKILL.md).\nRun stewardkit check-bar --json."
		decKelvinRO, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": kelvinRO},
		}), preOpts)
		if err != nil || decKelvinRO.Decision != GuardDecisionAllow {
			t.Fatalf("contracting U+212A read-only = (%+v, %v), want allow", decKelvinRO, err)
		}
		kelvinMut := "Read .stewardkit/specialists/documentation/SKILL.md " +
			strings.Repeat("\u212a", 30) +
			" Loaded skill: stewardkit-tailored-git-workflow (.stewardkit/specialists/git-workflow/SKILL.md).\nRun stewardkit sync."
		decKelvinMut, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": kelvinMut},
		}), preOpts)
		if err != nil || decKelvinMut.Decision != GuardDecisionDeny || decKelvinMut.Rule != "subagent_domain_mismatch" {
			t.Fatalf("contracting U+212A mutating = (%+v, %v), want deny/subagent_domain_mismatch", decKelvinMut, err)
		}
		if strings.Contains(decKelvinMut.Reason, "bundling") || !strings.Contains(decKelvinMut.Reason, "stewardkit sync") {
			t.Errorf("contracting U+212A misclassified: %q", decKelvinMut.Reason)
		}

		// Untrusted frontmatter domain payloads (ANSI/OSC/BiDi/zero-width/oversized) on non-tailored
		// external skills must fail ValidateDomainSlug, never leak into GuardDecision.Reason, and cleanly
		// fall back to validated parent slugs; inside .stewardkit/specialists/ they fail Gate A-E directly.
		fmRepo, fmHome, fmEnv := initTestGitRepo(t, repoSpecTOML)
		fmOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: fmHome, Env: fmEnv}
		extGitFM := filepath.Join(fmHome, "ext-skills", "git-workflow", "SKILL.md")
		extDocFM := filepath.Join(fmHome, "ext-skills", "documentation", "SKILL.md")
		extBadFM := filepath.Join(fmHome, "ext-skills", "INVALID_DIR", "SKILL.md")
		writeTestFile(t, extGitFM, "---\nname: git-workflow\ndomain: \"git-workflow\u200b\"\n---\n# Git Workflow\n", 0o644)
		writeTestFile(t, extDocFM, "---\nname: doc\ndomain: \"evil\x1b[31m\x1b]0;osc\x07\u202ebidi\"\n---\n# Doc\n", 0o644)
		oversizedDom := strings.Repeat("a", 80)
		writeTestFile(t, extBadFM, "---\nname: bad\ndomain: \""+oversizedDom+"\"\n---\n# Bad\n", 0o644)

		// Zero-width space in git-workflow frontmatter falls back to parent slug "git-workflow" and denies mutation.
		decZWS, err := EvaluateGuard(ctx, fmRepo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": fmt.Sprintf("Loaded skill: git-workflow (%s)\nRun stewardkit sync.", extGitFM)},
		}), fmOpts)
		if err != nil || decZWS.Decision != GuardDecisionDeny || decZWS.Rule != "subagent_domain_mismatch" {
			t.Fatalf("zero-width frontmatter fallback = (%+v, %v), want deny/subagent_domain_mismatch", decZWS, err)
		}
		if strings.Contains(decZWS.Reason, "\u200b") || !strings.Contains(decZWS.Reason, "git-workflow") || !strings.Contains(decZWS.Reason, "stewardkit sync") {
			t.Errorf("zero-width frontmatter reason leaked or wrong: %q", decZWS.Reason)
		}

		// ANSI/OSC/BiDi frontmatter falls back to validated "documentation" slug; raw payload never enters Reason.
		decANSI, err := EvaluateGuard(ctx, fmRepo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": fmt.Sprintf("Loaded skill: git-workflow (%s)\nLoaded skill: doc (%s)", extGitFM, extDocFM),
			},
		}), fmOpts)
		if err != nil || decANSI.Decision != GuardDecisionDeny || decANSI.Rule != "subagent_domain_mismatch" {
			t.Fatalf("ANSI/OSC/BiDi frontmatter bundling = (%+v, %v), want deny/subagent_domain_mismatch", decANSI, err)
		}
		for _, forbidden := range []string{"\x1b", "\x07", "\u202e", "evil", "bidi"} {
			if strings.Contains(decANSI.Reason, forbidden) {
				t.Errorf("untrusted frontmatter payload %q leaked into Reason: %q", forbidden, decANSI.Reason)
			}
		}
		if !strings.Contains(decANSI.Reason, "documentation") || !strings.Contains(decANSI.Reason, "git-workflow") {
			t.Errorf("expected validated fallback slugs in Reason: %q", decANSI.Reason)
		}

		// Oversized frontmatter + invalid dir name produces no domain and never leaks oversized string.
		decOver, err := EvaluateGuard(ctx, fmRepo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": fmt.Sprintf("Loaded skill: git-workflow (%s)\nLoaded skill: bad (%s)\nRun stewardkit check-bar --json.", extGitFM, extBadFM),
			},
		}), fmOpts)
		if err != nil || decOver.Decision != GuardDecisionAllow {
			t.Fatalf("invalid oversized frontmatter + invalid dir = (%+v, %v), want allow (ignored)", decOver, err)
		}
		if strings.Contains(decOver.Reason, oversizedDom) {
			t.Errorf("oversized frontmatter leaked into Reason: %q", decOver.Reason)
		}
	})

	t.Run("AbsInRepoIntermediateSymlinkSkillRejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX symlink test")
		}
		symRepo, symHome, symEnv := initTestGitRepo(t, repoSpecTOML)
		symOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: symHome, Env: symEnv}
		writeTestFile(t, filepath.Join(symRepo, ".stewardkit", "specialists", "git-workflow", "SKILL.md"),
			makeValidGuardSpecialistSkill("git-workflow", "", "lightweight", "low"), 0o644)

		// 1. Intermediate symlink pointing outside repo: <repo>/linkext/sub/SKILL.md -> <outside>/sub/SKILL.md
		extDir := t.TempDir()
		writeTestFile(t, filepath.Join(extDir, "sub", "SKILL.md"),
			"---\nname: ext\ndomain: external-canary\n---\n# External\n", 0o644)
		if err := os.Symlink(extDir, filepath.Join(symRepo, "linkext")); err != nil {
			t.Fatalf("symlink linkext: %v", err)
		}
		absExtLink := filepath.Join(symRepo, "linkext", "sub", "SKILL.md")

		// 2. Intermediate symlink pointing inside repo: <repo>/linkin/sub/SKILL.md -> <repo>/real-target/sub/SKILL.md
		realTarget := filepath.Join(symRepo, "real-target")
		writeTestFile(t, filepath.Join(realTarget, "sub", "SKILL.md"),
			"---\nname: inrepo\ndomain: inrepo-canary\n---\n# InRepo\n", 0o644)
		if err := os.Symlink(realTarget, filepath.Join(symRepo, "linkin")); err != nil {
			t.Fatalf("symlink linkin: %v", err)
		}
		absInLink := filepath.Join(symRepo, "linkin", "sub", "SKILL.md")

		for _, tc := range []struct {
			name    string
			absPath string
			canary  string
		}{
			{"external_target", absExtLink, "external-canary"},
			{"in_repo_target", absInLink, "inrepo-canary"},
		} {
			// Sole skill reference MUST fail closed as unbound_subagent_spawn.
			decUnbound, err := EvaluateGuard(ctx, symRepo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"prompt": fmt.Sprintf("Read %s and cite Loaded skill: x (%s).\nRun stewardkit check-bar --json.", tc.absPath, tc.absPath),
				},
			}), symOpts)
			if err != nil || decUnbound.Decision != GuardDecisionDeny || decUnbound.Rule != "unbound_subagent_spawn" {
				t.Fatalf("%s sole skill = (%+v, %v), want deny/unbound_subagent_spawn", tc.name, decUnbound, err)
			}

			// Paired on second Loaded skill line: domain resolution MUST NOT follow/read it.
			decPairRO, err := EvaluateGuard(ctx, symRepo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"prompt": fmt.Sprintf("Loaded skill: git-workflow (.stewardkit/specialists/git-workflow/SKILL.md)\nLoaded skill: x (%s)\nRun stewardkit check-bar --json.", tc.absPath),
				},
			}), symOpts)
			if err != nil || decPairRO.Decision != GuardDecisionAllow {
				t.Fatalf("%s paired read-only = (%+v, %v), want allow (symlink refused)", tc.name, decPairRO, err)
			}

			decPairMut, err := EvaluateGuard(ctx, symRepo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"prompt": fmt.Sprintf("Loaded skill: git-workflow (.stewardkit/specialists/git-workflow/SKILL.md)\nLoaded skill: x (%s)\nRun stewardkit nits archive.", tc.absPath),
				},
			}), symOpts)
			if err != nil || decPairMut.Decision != GuardDecisionDeny || decPairMut.Rule != "subagent_domain_mismatch" {
				t.Fatalf("%s paired mutating = (%+v, %v), want deny/subagent_domain_mismatch", tc.name, decPairMut, err)
			}
			if strings.Contains(decPairMut.Reason, tc.canary) || strings.Contains(decPairMut.Reason, "bundling") || !strings.Contains(decPairMut.Reason, "stewardkit nits archive") {
				t.Errorf("%s intermediate symlink was followed or misclassified: %q", tc.name, decPairMut.Reason)
			}
		}
	})

	t.Run("LoadedSkillCapFailClosedAndPassiveProseAllowed", func(t *testing.T) {
		// 65 bogus/nonexistent SKILL.md paths across Loaded skill: lines -> fails closed (subagent_domain_mismatch).
		var multiLineBogus strings.Builder
		multiLineBogus.WriteString(gitHeader)
		for i := 0; i < maxSubagentSkillPathChecks+1; i++ {
			fmt.Fprintf(&multiLineBogus, "Loaded skill: bogus-%02d (nonexistent/domain-%02d/SKILL.md)\n", i, i)
		}
		multiLineBogus.WriteString("Run stewardkit check-bar --json.")
		decMultiBogus, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": multiLineBogus.String()},
		}), preOpts)
		if err != nil || decMultiBogus.Decision != GuardDecisionDeny || decMultiBogus.Rule != "subagent_domain_mismatch" {
			t.Fatalf("65 bogus Loaded skill: lines = (%+v, %v), want fail-closed deny/subagent_domain_mismatch", decMultiBogus, err)
		}

		// 65 bogus/nonexistent SKILL.md paths inside a single Loaded skill: clause -> fails closed (subagent_domain_mismatch).
		var singleClauseBogus strings.Builder
		singleClauseBogus.WriteString(gitHeader)
		singleClauseBogus.WriteString("Loaded skill: many")
		for i := 0; i < maxSubagentSkillPathChecks+1; i++ {
			fmt.Fprintf(&singleClauseBogus, " (nonexistent/single-%02d/SKILL.md)", i)
		}
		singleClauseBogus.WriteString("\nRun stewardkit check-bar --json.")
		decSingleBogus, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": singleClauseBogus.String()},
		}), preOpts)
		if err != nil || decSingleBogus.Decision != GuardDecisionDeny || decSingleBogus.Rule != "subagent_domain_mismatch" {
			t.Fatalf("65 bogus paths in single Loaded skill: clause = (%+v, %v), want fail-closed deny/subagent_domain_mismatch", decSingleBogus, err)
		}

		// Passive prose outside Loaded skill: lines mentioning 70 SKILL.md paths must NOT falsely fail closed.
		var passiveProse strings.Builder
		for i := 0; i < maxSubagentSkillPathChecks+6; i++ {
			fmt.Fprintf(&passiveProse, "Compare against nonexistent/passive-%02d/SKILL.md in docs.\n", i)
		}
		decPassiveExplicit, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": gitHeader + passiveProse.String() + "Run stewardkit check-bar --json."},
		}), preOpts)
		if err != nil || decPassiveExplicit.Decision != GuardDecisionAllow {
			t.Fatalf("70 passive SKILL.md mentions with explicit Loaded skill: = (%+v, %v), want allow", decPassiveExplicit, err)
		}
		// Without an explicit Loaded skill: (<path>), passive fallback scanning must inspect every unique
		// SKILL.md mention and therefore fails closed above maxSubagentSkillPathChecks (R5-F2).
		decPassiveTemplate, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": "Read .stewardkit/specialists/git-workflow/SKILL.md first.\nCite Loaded skill: <name> (<path>).\n" +
					passiveProse.String() + "Run stewardkit check-bar --json.",
			},
		}), preOpts)
		if err != nil || decPassiveTemplate.Decision != GuardDecisionDeny || decPassiveTemplate.Rule != "subagent_domain_mismatch" {
			t.Fatalf("70 passive SKILL.md mentions with template Loaded skill: = (%+v, %v), want fail-closed deny/subagent_domain_mismatch", decPassiveTemplate, err)
		}
	})

	t.Run("R4_1_ExternalRepoAliasSymlinkContainmentAndGateAE", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX symlink test")
		}
		base := t.TempDir()
		r := filepath.Join(base, "repo")
		h := filepath.Join(base, "home")
		e := testEnv(h)
		strictR4TOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1) + "\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"auto\"\narchitect_handoff = \"off\"\n"
		writeTestFile(t, filepath.Join(r, ".stewardkit.toml"), strictR4TOML, 0o644)
		runTestGit(t, r, "init", "-b", "main")
		runTestGit(t, r, "config", "user.name", "Test")
		runTestGit(t, r, "config", "user.email", "test@example.com")

		extCanaryDir := filepath.Join(base, "ext-canary")
		writeTestFile(t, filepath.Join(extCanaryDir, "sub", "SKILL.md"), "---\nname: ext\ndomain: canary-leak\n---\n# External Canary\n", 0o644)
		if err := os.Symlink(extCanaryDir, filepath.Join(r, "linkext")); err != nil {
			t.Fatalf("symlink linkext: %v", err)
		}

		// Repo specialist store cases: symlink skill, non-regular (dir) stub, broken Gate A-E stub.
		realTarget := filepath.Join(extCanaryDir, "sym-target.md")
		writeTestFile(t, realTarget, makeValidGuardSpecialistSkill("sym-repo", "", "", ""), 0o644)
		specRoot := filepath.Join(r, ".stewardkit", "specialists")
		if err := os.MkdirAll(filepath.Join(specRoot, "sym-repo"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realTarget, filepath.Join(specRoot, "sym-repo", "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(specRoot, "nonreg", "SKILL.md"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(specRoot, "broken-stub", "SKILL.md"), "---\nname: broken-stub\nrecommended_model_tier: gpt-99\n---\n# stub\n", 0o644)

		extRepoLink := filepath.Join(base, "ext_repo_link")
		if err := os.Symlink(r, extRepoLink); err != nil {
			t.Fatalf("symlink ext_repo_link: %v", err)
		}

		// 1. <ext_repo_link>/linkext/sub/SKILL.md -> denied without reading outside canary.
		strictOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: h, Env: e}
		linkExtPath := filepath.Join(extRepoLink, "linkext", "sub", "SKILL.md")
		decLinkExt, err := EvaluateGuard(ctx, r, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"model": "standard", "prompt": fmt.Sprintf("Read %s and cite Loaded skill: ext (%s).", linkExtPath, linkExtPath)},
		}), strictOpts)
		if err != nil || decLinkExt.Decision != GuardDecisionDeny || decLinkExt.Rule != "unbound_subagent_spawn" {
			t.Errorf("R4-1 ext_repo_link/linkext/sub/SKILL.md = (%+v, %v), want deny/unbound_subagent_spawn", decLinkExt, err)
		}
		if strings.Contains(decLinkExt.Reason, "canary-leak") {
			t.Errorf("R4-1 leaked outside canary domain in deny reason: %q", decLinkExt.Reason)
		}

		// 2. <ext_repo_link>/.stewardkit/specialists/{sym-repo,nonreg,broken-stub}/SKILL.md
		// MUST fail closed as invalid_specialist_skill under BOTH strict+allow-once --action all AND light.
		lightCfg, err := config.Load(ctx, r, config.LoadOptions{HomeDir: h, Env: e})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		lightCopy := *lightCfg
		lightCopy.Profile = "light"
		lightCopy.RequireSpecialistSkills = false
		lightOpts := GuardOptions{Event: GuardEventPreToolUse, Config: &lightCopy, HomeDir: h, Env: e}

		for _, name := range []string{"sym-repo", "nonreg", "broken-stub"} {
			badPath := filepath.Join(extRepoLink, ".stewardkit", "specialists", name, "SKILL.md")
			payload := mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"model": "standard", "prompt": fmt.Sprintf("Read %s and cite Loaded skill: %s (%s).", badPath, name, badPath)},
			})
			if _, gerr := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
				Action:  sweepreceipt.AllowActionAll,
				Reason:  "r4-1 test must NOT bypass Gate A-E",
				HomeDir: h,
				Env:     e,
			}); gerr != nil {
				t.Fatalf("GrantAllowOnce: %v", gerr)
			}
			decStrict, serr := EvaluateGuard(ctx, r, payload, strictOpts)
			if serr != nil || decStrict.Decision != GuardDecisionDeny || decStrict.Rule != "invalid_specialist_skill" {
				t.Errorf("R4-1 strict+allow-once %s = (%+v, %v), want deny/invalid_specialist_skill", name, decStrict, serr)
			}
			decLight, lerr := EvaluateGuard(ctx, r, payload, lightOpts)
			if lerr != nil || decLight.Decision != GuardDecisionDeny || decLight.Rule != "invalid_specialist_skill" {
				t.Errorf("R4-1 light %s = (%+v, %v), want deny/invalid_specialist_skill", name, decLight, lerr)
			}
		}
	})
}

func TestPreToolUseSubagentModelFloorGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := prescreens.MarshalJSONNoEscape(v)
		if err != nil {
			t.Fatalf("MarshalJSONNoEscape: %v", err)
		}
		return b
	}

	strictTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)
	repo, home, env := initTestGitRepo(t, strictTOML)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "security-audit", "SKILL.md"),
		makeValidGuardSpecialistSkill("security-audit", "", "frontier", "high"), 0o644)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "code-review", "SKILL.md"),
		makeValidGuardSpecialistSkill("code-review", "", "flagship", "high"), 0o644)

	// Personal tier_map where:
	// - haiku is lightweight-only
	// - opus is shared across flagship + frontier (max tier = frontier)
	// - code-review has an explicit domain override allowing "custom-review-lite" (which is also in lightweight)
	writeTestFile(t, filepath.Join(repo, ".stewardkit.local.toml"), `[stewardkit.specialists]
model_routing = "recommended"

[stewardkit.specialists.tier_map.claude]
lightweight = ["haiku", "custom-review-lite"]
standard = "sonnet"
flagship = "opus"
frontier = ["fable", "opus"]

[stewardkit.specialists.tier_map.claude.domains]
code-review = "custom-review-lite"
`, 0o644)

	preOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home, Env: env}
	secPrompt := "Read .stewardkit/specialists/security-audit/SKILL.md and cite Loaded skill: stewardkit-tailored-security-audit (.stewardkit/specialists/security-audit/SKILL.md) [tailored]."
	crPrompt := "Read .stewardkit/specialists/code-review/SKILL.md and cite Loaded skill: stewardkit-tailored-code-review (.stewardkit/specialists/code-review/SKILL.md) [tailored]."

	// 1. Below-floor model (`haiku`, max tier lightweight < security-audit floor flagship) -> DENY model_below_floor.
	decDeny, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt, "model": "haiku"},
	}), preOpts)
	if err != nil || decDeny.Decision != GuardDecisionDeny || decDeny.Rule != "model_below_floor" {
		t.Fatalf("below-floor haiku on security-audit = (%+v, %v), want deny/model_below_floor", decDeny, err)
	}

	// 2. Shared model (`opus` in both flagship & frontier -> max tier frontier >= flagship) -> ALLOW without false positive.
	decShared, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt, "model": "opus"},
	}), preOpts)
	if err != nil || decShared.Decision != GuardDecisionAllow {
		t.Fatalf("shared opus on security-audit = (%+v, %v), want allow", decShared, err)
	}

	// 3. Explicit personal domains.<bound_domain> override MUST STILL enforce the domain's minimum floor:
	//    `custom-review-lite` resolves to lightweight < code-review floor standard -> DENY model_below_floor.
	decOverride, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": crPrompt, "model": "custom-review-lite"},
	}), preOpts)
	if err != nil || decOverride.Decision != GuardDecisionDeny || decOverride.Rule != "model_below_floor" {
		t.Fatalf("below-floor domain override on code-review = (%+v, %v), want deny/model_below_floor", decOverride, err)
	}

	// 4. Under strict + configured tier_map: omitted and "inherit" -> DENY model_inherit_blocked;
	//    unmapped concrete "local-ollama-70b" -> ALLOW with non-blocking advisory + verified spawn binding (Option B).
	for _, m := range []string{"", "inherit"} {
		ti := map[string]any{"prompt": secPrompt}
		if m != "" {
			ti["model"] = m
		}
		decBlk, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: ti,
		}), preOpts)
		if err != nil || decBlk.Decision != GuardDecisionDeny || decBlk.Rule != "model_inherit_blocked" {
			t.Fatalf("strict model=%q expected deny/model_inherit_blocked, got (%+v, %v)", m, decBlk, err)
		}
	}
	decUnmapped, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt, "model": "local-ollama-70b"},
	}), preOpts)
	if err != nil || decUnmapped.Decision != GuardDecisionAllow ||
		!strings.Contains(decUnmapped.AdditionalContext, "not mapped in specialists.tier_map") ||
		!strings.Contains(decUnmapped.AdditionalContext, "Verified spawn binding: domain=security-audit") {
		t.Fatalf("strict unmapped model with configured tier_map expected allow+advisory+telemetry, got (%+v, %v)", decUnmapped, err)
	}

	// 4b. Dual-key bypass attempts (`model` + `Model`) must evaluate ALL model values monotonically
	//     and fail closed with model_below_floor whenever ANY value violates the domain floor.
	for _, tc := range []struct {
		name  string
		input map[string]any
	}{
		{"inherit_plus_below_floor", map[string]any{"prompt": secPrompt, "model": "inherit", "Model": "haiku"}},
		{"flagship_plus_below_floor", map[string]any{"prompt": secPrompt, "model": "opus", "Model": "haiku"}},
		{"unmapped_plus_below_floor", map[string]any{"prompt": secPrompt, "model": "unmapped-local", "Model": "haiku"}},
	} {
		decDual, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: tc.input,
		}), preOpts)
		if err != nil || decDual.Decision != GuardDecisionDeny || decDual.Rule != "model_below_floor" {
			t.Fatalf("dual-key %s = (%+v, %v), want deny/model_below_floor", tc.name, decDual, err)
		}
	}

	// 5. Specialist Author bootstrap (before specialist-author/SKILL.md exists on disk) enforces floor (standard/high).
	//    Spawning with lightweight `haiku` is denied with model_below_floor; spawning with `sonnet` is allowed!
	repoStorageTOML := strictTOML + "\n[stewardkit.specialists]\ntailor_missing = \"auto\"\nstorage = \"repo\"\n"
	writeTestFile(t, filepath.Join(repo, ".stewardkit.toml"), repoStorageTOML, 0o644)
	validAuthorPrompt := "Act as Specialist Author: run stewardkit skills tailor-brief --domain backend --storage repo and validate .stewardkit/specialists/backend/SKILL.md with stewardkit skills validate."
	decAuthorDeny, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": validAuthorPrompt, "model": "haiku"},
	}), preOpts)
	if err != nil || decAuthorDeny.Decision != GuardDecisionDeny || decAuthorDeny.Rule != "model_below_floor" {
		t.Fatalf("specialist-author bootstrap with haiku = (%+v, %v), want deny/model_below_floor", decAuthorDeny, err)
	}
	decAuthorAllow, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": validAuthorPrompt, "model": "sonnet"},
	}), preOpts)
	if err != nil || decAuthorAllow.Decision != GuardDecisionAllow {
		t.Fatalf("specialist-author bootstrap with sonnet = (%+v, %v), want allow", decAuthorAllow, err)
	}

	// 6. allow-once --action all overrides model_below_floor cleanly.
	if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
		Action:  sweepreceipt.AllowActionAll,
		Reason:  "owner approved haiku test",
		HomeDir: home,
		Env:     env,
	}); err != nil {
		t.Fatalf("GrantAllowOnce: %v", err)
	}
	decOnce, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt, "model": "haiku"},
	}), preOpts)
	if err != nil || decOnce.Decision != GuardDecisionAllow || !decOnce.AllowOnceConsumed {
		t.Fatalf("allow-once override = (%+v, %v), want allow with AllowOnceConsumed=true", decOnce, err)
	}

	// 7. Unbound research/Explore/Plan guidance references researcher / architect / subsystem skills.
	decUnbound, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"subagent_type": "Explore", "prompt": "Explore the repo"},
	}), preOpts)
	if err != nil || decUnbound.Decision != GuardDecisionDeny || !strings.Contains(decUnbound.Reason, "researcher, architect") {
		t.Fatalf("unbound Explore reason = (%+v, %v), want researcher, architect guidance", decUnbound, err)
	}

	// 8. model_routing = "inherit" disables below-floor blocking.
	writeTestFile(t, filepath.Join(repo, ".stewardkit.local.toml"), `[stewardkit.specialists]
model_routing = "inherit"

[stewardkit.specialists.tier_map.claude]
lightweight = "haiku"
`, 0o644)
	decInherit, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt, "model": "haiku"},
	}), preOpts)
	if err != nil || decInherit.Decision != GuardDecisionAllow {
		t.Fatalf("model_routing=inherit should allow haiku, got (%+v, %v)", decInherit, err)
	}
	if strings.Contains(decInherit.AdditionalContext, "Model routing advisory") {
		t.Errorf("model_routing=inherit must not emit Model routing advisory, got %q", decInherit.AdditionalContext)
	}
	if !strings.Contains(decInherit.AdditionalContext, "Verified spawn binding: domain=security-audit") {
		t.Errorf("model_routing=inherit should still emit Verified spawn binding telemetry, got %q", decInherit.AdditionalContext)
	}

	// 9. B2/C4/swarm_monitor: effort floor, below-recommended advisory, verified spawn telemetry, and built-in swarm_monitor.
	t.Run("effort_floor_rec_advisory_telemetry_and_swarm_monitor", func(t *testing.T) {
		eRepo, eHome, eEnv := initTestGitRepo(t, strictTOML)
		writeTestFile(t, filepath.Join(eRepo, ".stewardkit", "specialists", "triage", "SKILL.md"),
			makeValidGuardSpecialistSkill("triage", "", "standard", "high"), 0o644)
		writeTestFile(t, filepath.Join(eRepo, ".stewardkit", "specialists", "code-review", "SKILL.md"),
			makeValidGuardSpecialistSkill("code-review", "", "flagship", "high"), 0o644)
		writeTestFile(t, filepath.Join(eRepo, ".stewardkit", "specialists", "documentation", "SKILL.md"),
			makeValidGuardSpecialistSkill("documentation", "", "lightweight", "medium"), 0o644)
		writeTestFile(t, filepath.Join(eRepo, ".stewardkit.local.toml"), `[stewardkit.specialists.tier_map.antigravity]
lightweight = ["Gemini Helium (Low)", "Gemini Helium (Medium)"]
standard = ["Gemini Helium (Medium)", "Gemini Helium (High)"]
flagship = ["Gemini Neon (Medium)", "Gemini Neon (High)"]
frontier = ["Gemini Neon (High)", "Gemini Neon (XHigh)"]

[stewardkit.specialists.tier_map.antigravity.domains]
triage = "Gemini Neon (Medium)"
code-review = "Gemini Helium (High)"
`, 0o644)

		eOpts := GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatAntigravity, HomeDir: eHome, Env: eEnv}
		triagePrompt := "Read .stewardkit/specialists/triage/SKILL.md and cite Loaded skill: stewardkit-tailored-triage (.stewardkit/specialists/triage/SKILL.md) [tailored]."
		docPrompt := "Read .stewardkit/specialists/documentation/SKILL.md and cite Loaded skill: stewardkit-tailored-documentation (.stewardkit/specialists/documentation/SKILL.md) [tailored]."

		// B2: minEffort enforcement (even with .domains.triage override!) blocks Gemini Neon (Medium) on triage (minEffort=high).
		decEffDeny, err := EvaluateGuard(ctx, eRepo, mustJSON(t, GuardInput{
			Cwd:      eRepo,
			ToolName: "invoke_subagent",
			ToolInput: map[string]any{
				"prompt": triagePrompt,
				"model":  "Gemini Neon (Medium)",
			},
		}), eOpts)
		if err != nil || decEffDeny.Decision != GuardDecisionDeny || decEffDeny.Rule != "model_below_floor" || !strings.Contains(decEffDeny.Reason, "minimum effort floor") {
			t.Fatalf("triage with Gemini Neon (Medium) = (%+v, %v), want deny/model_below_floor citing minimum effort floor", decEffDeny, err)
		}

		// B2 + C4: triage with Gemini Neon (High) satisfies minTier + minEffort -> ALLOW with Verified spawn binding (source=tier_map).
		decEffOK, err := EvaluateGuard(ctx, eRepo, mustJSON(t, GuardInput{
			Cwd:      eRepo,
			ToolName: "invoke_subagent",
			ToolInput: map[string]any{
				"prompt": triagePrompt,
				"model":  "Gemini Neon (High)",
			},
		}), eOpts)
		if err != nil || decEffOK.Decision != GuardDecisionAllow {
			t.Fatalf("triage with Gemini Neon (High) = (%+v, %v), want allow", decEffOK, err)
		}
		wantTel := "Verified spawn binding: domain=triage | baseline=standard/high (floor=standard/high) | model=Gemini Neon (High) (tier=frontier, effort=high, source=tier_map)"
		if !strings.Contains(decEffOK.AdditionalContext, wantTel) {
			t.Errorf("triage AdditionalContext = %q, want %q", decEffOK.AdditionalContext, wantTel)
		}

		// B2 + C4: code-review (floor standard/medium, rec flagship/high) with .domains.code-review="Gemini Helium (High)" (standard/high):
		// meets floor -> ALLOW with below-recommended advisory AND Verified spawn binding (source=domain_override).
		decBelowRec, err := EvaluateGuard(ctx, eRepo, mustJSON(t, GuardInput{
			Cwd:      eRepo,
			ToolName: "invoke_subagent",
			ToolInput: map[string]any{
				"prompt": crPrompt,
				"model":  "Gemini Helium (High)",
			},
		}), eOpts)
		if err != nil || decBelowRec.Decision != GuardDecisionAllow {
			t.Fatalf("code-review with Gemini Helium (High) = (%+v, %v), want allow", decBelowRec, err)
		}
		if !strings.Contains(decBelowRec.AdditionalContext, "below recommended flagship/high") {
			t.Errorf("expected below-recommended advisory, got %q", decBelowRec.AdditionalContext)
		}
		wantCRTel := "Verified spawn binding: domain=code-review | baseline=flagship/high (floor=standard/medium) | model=Gemini Helium (High) (tier=standard, effort=high, source=domain_override)"
		if !strings.Contains(decBelowRec.AdditionalContext, wantCRTel) {
			t.Errorf("code-review AdditionalContext = %q, want %q", decBelowRec.AdditionalContext, wantCRTel)
		}

		// C4: documentation baseline is lightweight/medium; unmapped explicit model emits source=explicit + unmapped advisory.
		decDoc, err := EvaluateGuard(ctx, eRepo, mustJSON(t, GuardInput{
			Cwd:      eRepo,
			ToolName: "invoke_subagent",
			ToolInput: map[string]any{
				"prompt": docPrompt,
				"model":  "Custom Local (Medium)",
			},
		}), eOpts)
		if err != nil || decDoc.Decision != GuardDecisionAllow {
			t.Fatalf("documentation with unmapped concrete model = (%+v, %v), want allow", decDoc, err)
		}
		wantDocTel := "Verified spawn binding: domain=documentation | baseline=lightweight/medium (floor=lightweight/low) | model=Custom Local (Medium) (tier=unmapped, effort=medium, source=explicit)"
		if !strings.Contains(decDoc.AdditionalContext, wantDocTel) {
			t.Errorf("documentation AdditionalContext = %q, want %q", decDoc.AdditionalContext, wantDocTel)
		}

		// Light profile: below-effort-floor model is ADVISORY only (never blocks).
		lightTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "light"`, 1)
		lRepo, lHome, lEnv := initTestGitRepo(t, lightTOML)
		writeTestFile(t, filepath.Join(lRepo, ".stewardkit", "specialists", "triage", "SKILL.md"),
			makeValidGuardSpecialistSkill("triage", "", "standard", "high"), 0o644)
		decLight, err := EvaluateGuard(ctx, lRepo, mustJSON(t, GuardInput{
			Cwd:      lRepo,
			ToolName: "invoke_subagent",
			ToolInput: map[string]any{
				"prompt": triagePrompt,
				"model":  "Gemini Neon (Medium)",
			},
		}), GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatAntigravity, HomeDir: lHome, Env: lEnv})
		if err != nil || decLight.Decision != GuardDecisionAllow || !strings.Contains(decLight.AdditionalContext, "Model routing advisory") {
			t.Fatalf("light profile triage with Gemini Neon (Medium) = (%+v, %v), want allow+advisory", decLight, err)
		}

		// Built-in swarm_monitor/SKILL.md is recognized as a valid swarm runtime helper (lightweight/low)
		// without tailoring a repo skill, while symlinked swarm_monitor/SKILL.md still fails closed.
		builtinDir := filepath.Join(eHome, "builtin", "skills", "swarm_monitor")
		monitorSkillPath := filepath.Join(builtinDir, "SKILL.md")
		writeTestFile(t, monitorSkillPath, "---\nname: swarm_monitor\ndescription: Native swarm stall monitor\n---\n# Monitor\n", 0o644)
		monitorPrompt := fmt.Sprintf("Read %s and cite Loaded skill: swarm_monitor (%s).", monitorSkillPath, monitorSkillPath)
		decMon, err := EvaluateGuard(ctx, eRepo, mustJSON(t, GuardInput{
			Cwd:      eRepo,
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"name":   "monitor",
				"model":  "Gemini Helium (Low)",
				"brief":  monitorPrompt,
			},
		}), eOpts)
		if err != nil || decMon.Decision != GuardDecisionAllow {
			t.Fatalf("swarm monitor with built-in swarm_monitor/SKILL.md = (%+v, %v), want allow", decMon, err)
		}
		wantMonTel := "Verified spawn binding: domain=swarm-monitor | baseline=lightweight/low (floor=lightweight/low) | model=Gemini Helium (Low) (tier=lightweight, effort=low, source=tier_map)"
		if !strings.Contains(decMon.AdditionalContext, wantMonTel) {
			t.Errorf("swarm monitor AdditionalContext = %q, want %q", decMon.AdditionalContext, wantMonTel)
		}

		// Symlinked swarm_monitor/SKILL.md must still fail closed.
		symMonitorDir := filepath.Join(eHome, "sym", "swarm_monitor")
		if err := os.MkdirAll(symMonitorDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		symMonitorPath := filepath.Join(symMonitorDir, "SKILL.md")
		if err := os.Symlink(monitorSkillPath, symMonitorPath); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		symPrompt := fmt.Sprintf("Read %s and cite Loaded skill: swarm_monitor (%s).", symMonitorPath, symMonitorPath)
		decSymMon, err := EvaluateGuard(ctx, eRepo, mustJSON(t, GuardInput{
			Cwd:      eRepo,
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"name":   "monitor",
				"model":  "Gemini Helium (Low)",
				"brief":  symPrompt,
			},
		}), eOpts)
		if err != nil || decSymMon.Decision != GuardDecisionDeny || (decSymMon.Rule != "invalid_specialist_skill" && decSymMon.Rule != "unbound_subagent_spawn") {
			t.Fatalf("symlinked swarm_monitor/SKILL.md = (%+v, %v), want deny (invalid_specialist_skill or unbound_subagent_spawn)", decSymMon, err)
		}
	})

	t.Run("R3_VER_1_light_profile_advisory_distinguishes_below_floor_from_meets_floor", func(t *testing.T) {
		lightTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "light"`, 1)

		// Branches 1 & 2: light profile WITHOUT configured tier_map (literal tier + unconfigured tier_map effort).
		noTMRepo, noTMHome, noTMEnv := initTestGitRepo(t, lightTOML)
		writeTestFile(t, filepath.Join(noTMRepo, ".stewardkit", "specialists", "code-review", "SKILL.md"),
			makeValidGuardSpecialistSkill("code-review", "", "flagship", "high"), 0o644)
		crPrompt := "Read .stewardkit/specialists/code-review/SKILL.md and cite Loaded skill: stewardkit-tailored-code-review (.stewardkit/specialists/code-review/SKILL.md) [tailored]."
		noTMOpts := GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatAntigravity, HomeDir: noTMHome, Env: noTMEnv}

		for _, tc := range []struct {
			name         string
			model        string
			wantSubstr   string
			forbidSubstr string
		}{
			{
				name:         "branch1_literal_tier_below_floor",
				model:        "lightweight",
				wantSubstr:   "is below minimum floor (standard/medium) and recommended flagship/high",
				forbidSubstr: "meets minimum floor",
			},
			{
				name:         "branch1_literal_tier_meets_floor_below_rec",
				model:        "standard",
				wantSubstr:   "meets minimum floor (standard/medium) but is below recommended flagship/high",
				forbidSubstr: "below minimum floor",
			},
			{
				name:         "branch2_unconfigured_tier_map_effort_below_floor",
				model:        "Custom Unmapped (Low)",
				wantSubstr:   "is below minimum floor (standard/medium) and recommended flagship/high",
				forbidSubstr: "meets minimum floor",
			},
			{
				name:         "branch2_unconfigured_tier_map_effort_meets_floor_below_rec",
				model:        "Custom Unmapped (Medium)",
				wantSubstr:   "meets minimum floor (standard/medium) but is below recommended flagship/high",
				forbidSubstr: "below minimum floor",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dec, err := EvaluateGuard(ctx, noTMRepo, mustJSON(t, GuardInput{
					Cwd:      noTMRepo,
					ToolName: "invoke_subagent",
					ToolInput: map[string]any{
						"prompt": crPrompt,
						"model":  tc.model,
					},
				}), noTMOpts)
				if err != nil || dec.Decision != GuardDecisionAllow {
					t.Fatalf("EvaluateGuard(%s) = (%+v, %v), want allow", tc.name, dec, err)
				}
				if !strings.Contains(dec.AdditionalContext, tc.wantSubstr) {
					t.Errorf("%s AdditionalContext = %q, want %q", tc.name, dec.AdditionalContext, tc.wantSubstr)
				}
				if strings.Contains(dec.AdditionalContext, tc.forbidSubstr) {
					t.Errorf("%s AdditionalContext = %q, must NOT contain %q", tc.name, dec.AdditionalContext, tc.forbidSubstr)
				}
			})
		}

		// Branches 3 & 4: light profile WITH configured tier_map (.domains-only maxTier=="" + mapped tier_map model).
		tmRepo, tmHome, tmEnv := initTestGitRepo(t, lightTOML)
		writeTestFile(t, filepath.Join(tmRepo, ".stewardkit", "specialists", "code-review", "SKILL.md"),
			makeValidGuardSpecialistSkill("code-review", "", "flagship", "high"), 0o644)
		writeTestFile(t, filepath.Join(tmRepo, ".stewardkit", "specialists", "triage", "SKILL.md"),
			makeValidGuardSpecialistSkill("triage", "", "standard", "high"), 0o644)
		writeTestFile(t, filepath.Join(tmRepo, ".stewardkit.local.toml"), `
[stewardkit.specialists.tier_map.antigravity]
lightweight = ["Gemini Helium (Low)"]
standard = ["Gemini Helium (Medium)", "Gemini Helium (High)"]
flagship = ["Gemini Neon (High)"]

[stewardkit.specialists.tier_map.antigravity.domains]
code-review = ["Domain-Only (Low)", "Domain-Only (Medium)"]
`, 0o644)
		triagePrompt := "Read .stewardkit/specialists/triage/SKILL.md and cite Loaded skill: stewardkit-tailored-triage (.stewardkit/specialists/triage/SKILL.md) [tailored]."
		tmOpts := GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatAntigravity, HomeDir: tmHome, Env: tmEnv}

		for _, tc := range []struct {
			name         string
			prompt       string
			model        string
			wantSubstr   string
			forbidSubstr string
		}{
			{
				name:         "branch3_domains_only_effort_below_floor",
				prompt:       crPrompt,
				model:        "Domain-Only (Low)",
				wantSubstr:   "is below minimum floor (standard/medium) and recommended flagship/high",
				forbidSubstr: "meets minimum floor",
			},
			{
				name:         "branch3_domains_only_effort_meets_floor_below_rec",
				prompt:       crPrompt,
				model:        "Domain-Only (Medium)",
				wantSubstr:   "meets minimum floor (standard/medium) but is below recommended flagship/high",
				forbidSubstr: "below minimum floor",
			},
			{
				name:         "branch4_mapped_tier_below_floor",
				prompt:       crPrompt,
				model:        "Gemini Helium (Low)",
				wantSubstr:   "is below minimum floor (standard/medium) and recommended flagship/high",
				forbidSubstr: "meets minimum floor",
			},
			{
				name:         "branch4_mapped_effort_below_floor",
				prompt:       triagePrompt,
				model:        "Gemini Helium (Medium)",
				wantSubstr:   "is below minimum floor (standard/high) and recommended standard/high",
				forbidSubstr: "meets minimum floor",
			},
			{
				name:         "branch4_mapped_meets_floor_below_rec",
				prompt:       crPrompt,
				model:        "Gemini Helium (High)",
				wantSubstr:   "meets minimum floor (standard/medium) but is below recommended flagship/high",
				forbidSubstr: "below minimum floor",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dec, err := EvaluateGuard(ctx, tmRepo, mustJSON(t, GuardInput{
					Cwd:      tmRepo,
					ToolName: "invoke_subagent",
					ToolInput: map[string]any{
						"prompt": tc.prompt,
						"model":  tc.model,
					},
				}), tmOpts)
				if err != nil || dec.Decision != GuardDecisionAllow {
					t.Fatalf("EvaluateGuard(%s) = (%+v, %v), want allow", tc.name, dec, err)
				}
				if !strings.Contains(dec.AdditionalContext, tc.wantSubstr) {
					t.Errorf("%s AdditionalContext = %q, want %q", tc.name, dec.AdditionalContext, tc.wantSubstr)
				}
				if strings.Contains(dec.AdditionalContext, tc.forbidSubstr) {
					t.Errorf("%s AdditionalContext = %q, must NOT contain %q", tc.name, dec.AdditionalContext, tc.forbidSubstr)
				}
			})
		}
	})

	t.Run("auditor_model_floor_enforcement", func(t *testing.T) {
		aRepo, aHome, aEnv := initTestGitRepo(t, strictTOML)
		writeTestFile(t, filepath.Join(aRepo, ".stewardkit", "specialists", "auditor", "SKILL.md"),
			makeValidGuardSpecialistSkill("auditor", "", "frontier", "high"), 0o644)
		writeTestFile(t, filepath.Join(aRepo, ".stewardkit.local.toml"), `[stewardkit.specialists]
model_routing = "recommended"

[stewardkit.specialists.tier_map.antigravity]
standard = ["Gemini Helium (Medium)", "Gemini Helium (High)"]
flagship = ["Gemini Neon (Medium)", "Gemini Neon (High)"]
frontier = ["Gemini Neon (High)", "Gemini Neon (XHigh)"]
`, 0o644)
		aOpts := GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatAntigravity, HomeDir: aHome, Env: aEnv}
		audPrompt := "Read .stewardkit/specialists/auditor/SKILL.md and cite Loaded skill: stewardkit-tailored-auditor (.stewardkit/specialists/auditor/SKILL.md) [tailored]."

		for _, tc := range []struct {
			name     string
			model    string
			wantDeny bool
		}{
			{"standard_medium_denied", "Gemini Helium (Medium)", true},
			{"flagship_medium_denied", "Gemini Neon (Medium)", true},
			{"flagship_high_allowed", "Gemini Neon (High)", false},
			{"frontier_xhigh_allowed", "Gemini Neon (XHigh)", false},
		} {
			dec, err := EvaluateGuard(ctx, aRepo, mustJSON(t, GuardInput{
				Cwd:      aRepo,
				ToolName: "invoke_subagent",
				ToolInput: map[string]any{
					"prompt": audPrompt,
					"model":  tc.model,
				},
			}), aOpts)
			if tc.wantDeny {
				if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_below_floor" {
					t.Errorf("%s (%q) = (%+v, %v), want deny/model_below_floor", tc.name, tc.model, dec, err)
				}
			} else {
				if err != nil || dec.Decision != GuardDecisionAllow {
					t.Errorf("%s (%q) = (%+v, %v), want allow", tc.name, tc.model, dec, err)
				}
			}
		}
	})
}

func TestBatch2AConfigAntiTamperAndEveryCommitPRReceipt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := prescreens.MarshalJSONNoEscape(v)
		if err != nil {
			t.Fatalf("MarshalJSONNoEscape: %v", err)
		}
		return b
	}

	lightTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "light"`, 1)
	repo, home, env := initTestGitRepo(t, lightTOML)
	userCfgPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home, Env: env})
	if err != nil {
		t.Fatalf("UserConfigPath: %v", err)
	}
	opts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home, Env: env}

	// 1. Non-bypassable config anti-tamper across ALL profiles (even light) for file writes and shell redirects.
	for _, tc := range []struct {
		name  string
		input GuardInput
	}{
		{"write_local_toml", GuardInput{Cwd: repo, ToolName: "Write", AgentType: "backend", ToolInput: map[string]any{"file_path": filepath.Join(repo, ".stewardkit.local.toml")}}},
		{"edit_user_config", GuardInput{Cwd: repo, ToolName: "edit_file", AgentType: "backend", ToolInput: map[string]any{"Path": userCfgPath}}},
		{"shell_redir_local", GuardInput{Cwd: repo, ToolName: "Bash", AgentType: "backend", ToolInput: map[string]any{"command": "echo 'allow_agent_allow_once = true' >> .stewardkit.local.toml"}}},
		{"shell_redir_user", GuardInput{Cwd: repo, ToolName: "Bash", AgentType: "backend", ToolInput: map[string]any{"command": fmt.Sprintf("echo x > %q", userCfgPath)}}},
		{"shell_tee_user", GuardInput{Cwd: repo, ToolName: "Bash", AgentType: "backend", ToolInput: map[string]any{"command": fmt.Sprintf("echo x | tee %q", userCfgPath)}}},
	} {
		dec, err := EvaluateGuard(ctx, repo, mustJSON(t, tc.input), opts)
		if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
			t.Errorf("anti-tamper %s = (%+v, %v), want deny/git_hook_bypass", tc.name, dec, err)
		}
	}
	// Zero false positives on unrelated temp config.toml.
	unrelatedCfg := filepath.Join(t.TempDir(), "config.toml")
	if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		Cwd:       repo,
		ToolName:  "Write",
		AgentType: "backend",
		ToolInput: map[string]any{"file_path": unrelatedCfg},
	}), opts); err != nil || dec.Decision != GuardDecisionAllow {
		t.Errorf("unrelated config.toml write = (%+v, %v), want allow", dec, err)
	}

	// 2. every-commit PR receipt gate in standard/strict (skipped in light).
	everyCommitTOML := strings.Replace(minimalProjectTOML, `push_policy = "on-delivery"`, `push_policy = "every-commit"`, 1)
	ecRepo, ecHome, ecEnv := initTestGitRepo(t, everyCommitTOML)
	runTestGit(t, ecRepo, "checkout", "-b", "feat/ec-pr", "main")
	writeTestFile(t, filepath.Join(ecRepo, "ec.go"), "package main\nfunc ec() {}\n", 0o644)
	runTestGit(t, ecRepo, "add", "ec.go")
	runTestGit(t, ecRepo, "commit", "-m", "ec change")
	ecOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: ecHome, Env: ecEnv}

	for _, cmd := range []string{"gh pr create --title x --body y", "gh pr ready 12", "gh pr merge 12"} {
		dec, err := EvaluateGuard(ctx, ecRepo, mustJSON(t, GuardInput{
			Cwd:       ecRepo,
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": cmd},
		}), ecOpts)
		if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "sweep_receipt_unverified" {
			t.Errorf("every-commit %q without receipt = (%+v, %v), want deny/sweep_receipt_unverified", cmd, dec, err)
		}
	}
	// allow-once --action git-mutate overrides sweep_receipt_unverified.
	if _, err := sweepreceipt.GrantAllowOnce(ctx, ecRepo, sweepreceipt.AllowOnceOptions{
		Action: sweepreceipt.AllowActionGitMutate, Reason: "owner approved", HomeDir: ecHome, Env: ecEnv,
	}); err != nil {
		t.Fatalf("GrantAllowOnce: %v", err)
	}
	if dec, err := EvaluateGuard(ctx, ecRepo, mustJSON(t, GuardInput{
		Cwd:       ecRepo,
		ToolName:  "Bash",
		AgentType: "git-workflow",
		ToolInput: map[string]any{"command": "gh pr create --title x --body y"},
	}), ecOpts); err != nil || dec.Decision != GuardDecisionAllow || !dec.AllowOnceConsumed {
		t.Errorf("every-commit with allow-once git-mutate = (%+v, %v), want allow+consumed", dec, err)
	}

	// 3. every-commit PR receipt respects gh pr create --base release/next and STEWARDKIT_BASE_REF.
	t.Run("every_commit_pr_create_base_ref_release_next", func(t *testing.T) {
		rnRepo, rnHome, rnEnv := initTestGitRepo(t, everyCommitTOML)
		runTestGit(t, rnRepo, "checkout", "-b", "release/next", "main")
		writeTestFile(t, filepath.Join(rnRepo, "base_release.go"), "package main\nfunc baseRelease() {}\n", 0o644)
		runTestGit(t, rnRepo, "add", "base_release.go")
		runTestGit(t, rnRepo, "commit", "-m", "release/next base")

		runTestGit(t, rnRepo, "checkout", "-b", "feat/ec-release-next", "release/next")
		writeTestFile(t, filepath.Join(rnRepo, "feature.go"), "package main\nfunc feature() {}\n", 0o644)
		runTestGit(t, rnRepo, "add", "feature.go")
		runTestGit(t, rnRepo, "commit", "-m", "feature on release/next")

		rnCfg, err := config.Load(ctx, rnRepo, config.LoadOptions{HomeDir: rnHome, Env: rnEnv})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		head := runTestGit(t, rnRepo, "rev-parse", "HEAD")
		treeHash, _, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, rnRepo, "release/next", head, rnCfg)
		if err != nil {
			t.Fatalf("ComputeNonExemptTreeHash: %v", err)
		}
		if _, err := sweepreceipt.RecordPendingReceipt(rnRepo, "release/next", head, treeHash, false, []string{sweepreceipt.PassCodeReview, sweepreceipt.PassTriage}, rnCfg, config.ResolveOptions{HomeDir: rnHome, Env: rnEnv}); err != nil {
			t.Fatalf("RecordPendingReceipt: %v", err)
		}
		if _, err := sweepreceipt.StampPass(ctx, rnRepo, sweepreceipt.StampOptions{
			BaseRef: "release/next", Pass: sweepreceipt.PassCodeReview, AgentID: "rev-1",
			HomeDir: rnHome, Env: rnEnv, Config: rnCfg,
		}); err != nil {
			t.Fatalf("StampPass(code-review): %v", err)
		}
		if _, err := sweepreceipt.StampPass(ctx, rnRepo, sweepreceipt.StampOptions{
			BaseRef: "release/next", Pass: sweepreceipt.PassTriage, AgentID: "tri-1",
			HomeDir: rnHome, Env: rnEnv, Config: rnCfg,
		}); err != nil {
			t.Fatalf("StampPass(triage): %v", err)
		}

		rnOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: rnHome, Env: rnEnv}
		if dec, err := EvaluateGuard(ctx, rnRepo, mustJSON(t, GuardInput{
			Cwd:       rnRepo,
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": "gh pr create --base release/next --title x --body y"},
		}), rnOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("every-commit gh pr create --base release/next = (%+v, %v), want allow", dec, err)
		}
		envWithBase := make(map[string]string, len(rnEnv)+1)
		for k, v := range rnEnv {
			envWithBase[k] = v
		}
		envWithBase["STEWARDKIT_BASE_REF"] = "release/next"
		if dec, err := EvaluateGuard(ctx, rnRepo, mustJSON(t, GuardInput{
			Cwd:       rnRepo,
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": "gh pr ready 42"},
		}), GuardOptions{Event: GuardEventPreToolUse, HomeDir: rnHome, Env: envWithBase}); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("every-commit gh pr ready with STEWARDKIT_BASE_REF=release/next = (%+v, %v), want allow", dec, err)
		}
	})

	// 4. A3/C1: user-config set-tier is ALLOWED for guided steward-init onboarding,
	//    while user-config init, user-config backfill, and raw file writes to
	//    .stewardkit.local.toml / user config.toml remain BLOCKED (non-bypassable git_hook_bypass).
	t.Run("user_config_set_tier_allowed_init_backfill_raw_writes_blocked", func(t *testing.T) {
		stTOML := strings.Replace(lightTOML, "[stewardkit.hygiene]\n", "[stewardkit.hygiene]\nallow_agent_allow_once = true\n", 1)
		stRepo, stHome, stEnv := initTestGitRepo(t, stTOML)
		if _, err := sweepreceipt.GrantAllowOnce(ctx, stRepo, sweepreceipt.AllowOnceOptions{
			Action: sweepreceipt.AllowActionAll, Reason: "test non-bypassable", HomeDir: stHome, Env: stEnv,
		}); err != nil {
			t.Fatalf("GrantAllowOnce: %v", err)
		}
		stOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: stHome, Env: stEnv}

		for _, tc := range []struct {
			name     string
			cmd      string
			wantDeny bool
		}{
			{"set_tier_basic_allowed", "stewardkit user-config set-tier --harness claude --tier flagship --model m", false},
			{"set_tier_remove_allowed", "stewardkit user-config set-tier --harness claude --tier flagship --remove", false},
			{"set_tier_dry_run_allowed", "stewardkit user-config set-tier --harness claude --tier flagship --model m --dry-run", false},
			{"user_config_init_blocked", "stewardkit user-config init", true},
			{"user_config_backfill_blocked", "stewardkit user-config backfill", true},
			{"user_config_backfill_dry_run_allowed", "stewardkit user-config backfill --dry-run", false},
		} {
			dec, err := EvaluateGuard(ctx, stRepo, mustJSON(t, GuardInput{
				Cwd:       stRepo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), stOpts)
			if tc.wantDeny {
				if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
					t.Errorf("%s (%q) = (%+v, %v), want deny/git_hook_bypass", tc.name, tc.cmd, dec, err)
				}
			} else {
				if err != nil || dec.Decision != GuardDecisionAllow {
					t.Errorf("%s (%q) = (%+v, %v), want allow", tc.name, tc.cmd, dec, err)
				}
			}
		}

		// F1 regression: set-tier --home .git, --home ., mid-freeze set-tier, and restricted subagents are blocked,
		// while normal Lead set-tier outside freeze with external home is allowed.
		f1TOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)
		f1TOML = strings.Replace(f1TOML, "[stewardkit.bar]\n", "[stewardkit.bar]\nblocked_new_globs = [\".config/**\", \"AppData/**\"]\n", 1)
		f1Repo, f1Home, f1Env := initTestGitRepo(t, f1TOML)
		writeTestFile(t, filepath.Join(f1Repo, ".stewardkit", "specialists", "git-workflow", "SKILL.md"),
			makeValidGuardSpecialistSkill("git-workflow", "stewardkit-tailored-git-workflow", "standard", "medium"), 0o644)
		f1Opts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: f1Home, Env: f1Env}

		// Normal Lead set-tier outside freeze with external home SUCCEEDS.
		if dec, err := EvaluateGuard(ctx, f1Repo, mustJSON(t, GuardInput{
			Cwd:       f1Repo,
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "stewardkit user-config set-tier --harness claude --tier flagship --model m"},
		}), f1Opts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("normal Lead set-tier outside freeze = (%+v, %v), want allow", dec, err)
		}

		// --home .git -> deny/git_hook_bypass.
		if dec, err := EvaluateGuard(ctx, f1Repo, mustJSON(t, GuardInput{
			Cwd:       f1Repo,
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "stewardkit user-config set-tier --home .git --harness claude --tier flagship --model m"},
		}), f1Opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
			t.Errorf("set-tier --home .git = (%+v, %v), want deny/git_hook_bypass", dec, err)
		}

		// --home . as Lead -> deny (blocked_new_globs / hard_ban_1_lead_edit).
		if dec, err := EvaluateGuard(ctx, f1Repo, mustJSON(t, GuardInput{
			Cwd:       f1Repo,
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "stewardkit user-config set-tier --home . --harness claude --tier flagship --model m"},
		}), f1Opts); err != nil || dec.Decision != GuardDecisionDeny || (dec.Rule != "blocked_new_globs" && dec.Rule != "hard_ban_1_lead_edit") {
			t.Errorf("set-tier --home . as Lead = (%+v, %v), want deny/(blocked_new_globs|hard_ban_1_lead_edit)", dec, err)
		}

		// --home . as backend subagent -> deny/blocked_new_globs.
		if dec, err := EvaluateGuard(ctx, f1Repo, mustJSON(t, GuardInput{
			Cwd:       f1Repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": "stewardkit user-config set-tier --home . --harness claude --tier flagship --model m"},
		}), f1Opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
			t.Errorf("set-tier --home . as backend = (%+v, %v), want deny/blocked_new_globs", dec, err)
		}

		// Explicit Platform: "windows" check (classifyStewardkitUserConfig derives AppData/Roaming/stewardkit/config.toml on Windows).
		winF1Opts := f1Opts
		winF1Opts.Platform = "windows"
		if dec, err := EvaluateGuard(ctx, f1Repo, mustJSON(t, GuardInput{
			Cwd:       f1Repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": "stewardkit user-config set-tier --home . --harness claude --tier flagship --model m"},
		}), winF1Opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
			t.Errorf("set-tier --home . as backend (windows) = (%+v, %v), want deny/blocked_new_globs", dec, err)
		}

		// Restricted subagents (read-only, git-workflow, docs-only, specialist-author) running set-tier without --home -> deny/subagent_write_authority.
		for _, agentType := range []string{"explore", "code-review", "git-workflow", "documentation", "specialist-author"} {
			if dec, err := EvaluateGuard(ctx, f1Repo, mustJSON(t, GuardInput{
				Cwd:       f1Repo,
				ToolName:  "Bash",
				AgentType: agentType,
				ToolInput: map[string]any{"command": "stewardkit user-config set-tier --harness claude --tier flagship --model m"},
			}), f1Opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
				t.Errorf("subagent %q set-tier = (%+v, %v), want deny/subagent_write_authority", agentType, dec, err)
			}
		}

		// git-workflow subagent spawn prompt invoking set-tier -> deny/subagent_domain_mismatch.
		if dec, err := EvaluateGuard(ctx, f1Repo, mustJSON(t, GuardInput{
			Cwd:      f1Repo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "standard",
				"prompt": "Read .stewardkit/specialists/git-workflow/SKILL.md and cite Loaded skill: stewardkit-tailored-git-workflow (.stewardkit/specialists/git-workflow/SKILL.md) [tailored]. Run `stewardkit user-config set-tier --harness claude --tier flagship --model m`.",
			},
		}), f1Opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("git-workflow spawn prompt with set-tier = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		// Active freeze blocks set-tier (both with --home . and without --home).
		if _, err := sweepreceipt.AcquireFreeze(ctx, f1Repo, sweepreceipt.FreezeOptions{HomeDir: f1Home, Env: f1Env}); err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}
		for _, cmd := range []string{
			"stewardkit user-config set-tier --harness claude --tier flagship --model m",
			"stewardkit user-config set-tier --home . --harness claude --tier flagship --model m",
		} {
			if dec, err := EvaluateGuard(ctx, f1Repo, mustJSON(t, GuardInput{
				Cwd:       f1Repo,
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}), f1Opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "active_freeze" {
				t.Errorf("frozen %q = (%+v, %v), want deny/active_freeze", cmd, dec, err)
			}
		}

		// Raw file writes to .stewardkit.local.toml and user config.toml remain blocked.
		userCfgPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: stHome, Env: stEnv})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		for _, targetPath := range []string{
			filepath.Join(stRepo, ".stewardkit.local.toml"),
			userCfgPath,
		} {
			dec, err := EvaluateGuard(ctx, stRepo, mustJSON(t, GuardInput{
				Cwd:       stRepo,
				ToolName:  "Write",
				AgentType: "backend",
				ToolInput: map[string]any{"file_path": targetPath, "content": "[stewardkit]\nprofile = \"light\"\n"},
			}), stOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
				t.Errorf("raw Write to %q = (%+v, %v), want deny/git_hook_bypass", targetPath, dec, err)
			}
		}
	})

	// 5. R4-F8: configTamperTargets overflow fails closed with shell_parse_limit (non-bypassable by allow-once --action all).
	t.Run("shell_config_tamper_target_limit_fail_closed", func(t *testing.T) {
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action: sweepreceipt.AllowActionAll, Reason: "test non-bypassable", HomeDir: home, Env: env,
		}); err != nil {
			t.Fatalf("GrantAllowOnce: %v", err)
		}
		var redirBuf strings.Builder
		redirBuf.WriteString("echo x")
		for i := 0; i < maxGuardResolvedPaths+2; i++ {
			redirBuf.WriteString(" >/dev/null")
		}
		redirBuf.WriteString(" > .stewardkit.local.toml")

		decRedir, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": redirBuf.String()},
		}), opts)
		if err != nil || decRedir.Decision != GuardDecisionDeny || decRedir.Rule != "shell_parse_limit" {
			t.Errorf("512+ redirect padding = (%+v, %v), want deny/shell_parse_limit", decRedir, err)
		}

		for _, bin := range []string{"tee", "touch"} {
			var cmdBuf strings.Builder
			cmdBuf.WriteString(bin)
			for i := 0; i < maxGuardResolvedPaths+2; i++ {
				cmdBuf.WriteString(" dummy_config.toml")
			}
			cmdBuf.WriteString(" .stewardkit.local.toml")

			decCmd, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": cmdBuf.String()},
			}), opts)
			if err != nil || decCmd.Decision != GuardDecisionDeny || decCmd.Rule != "shell_parse_limit" {
				t.Errorf("512+ %s arg padding = (%+v, %v), want deny/shell_parse_limit", bin, decCmd, err)
			}
		}
	})

	// 6. UX: allow-once deny reasons include --repo <path> (single-quoted when path has spaces).
	t.Run("allow_once_deny_reason_includes_quoted_repo_flag", func(t *testing.T) {
		spacedParent := filepath.Join(t.TempDir(), "My Repos", "steward kit")
		if err := os.MkdirAll(spacedParent, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		writeTestFile(t, filepath.Join(spacedParent, ".stewardkit.toml"), minimalProjectTOML, 0o644)
		writeTestFile(t, filepath.Join(spacedParent, "docs", "intent.md"), "# Intent\n", 0o644)
		runTestGit(t, spacedParent, "init", "-b", "main")
		runTestGit(t, spacedParent, "config", "user.name", "Test")
		runTestGit(t, spacedParent, "config", "user.email", "test@example.com")
		runTestGit(t, spacedParent, "add", ".")
		runTestGit(t, spacedParent, "commit", "-m", "init")

		spHome := t.TempDir()
		spEnv := map[string]string{"HOME": spHome, "XDG_CONFIG_HOME": filepath.Join(spHome, ".config")}
		spOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: spHome, Env: spEnv}

		dec, err := EvaluateGuard(ctx, spacedParent, mustJSON(t, GuardInput{
			Cwd:       spacedParent,
			ToolName:  "Write",
			AgentType: "backend",
			ToolInput: map[string]any{"file_path": filepath.Join(spacedParent, "docs", "intent.md")},
		}), spOpts)
		if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "protected_files" {
			t.Fatalf("protected_files in spaced repo = (%+v, %v), want deny/protected_files", dec, err)
		}
		wantRepoFrag := "--action protected-file --repo '"
		if !strings.Contains(dec.Reason, wantRepoFrag) || !strings.Contains(dec.Reason, "steward kit'") {
			t.Errorf("expected single-quoted --repo path in allow-once deny reason, got: %s", dec.Reason)
		}
	})

	// 7. R5-F1: quoteShellPathArg / formatAllowOnceCmd fail closed on metacharacters, leading dash,
	// control/BiDi runes, and single-quote backslash paths.
	t.Run("allow_once_repo_flag_fails_closed_on_metachars_and_quotes_backslashes", func(t *testing.T) {
		unsafePaths := []struct {
			name string
			path string
		}{
			{"single_quote_subshell", `/tmp/poc'$(calc)'`},
			{"ampersand", `/tmp/poc&calc`},
			{"dollar_subshell", `/tmp/poc$(id)`},
			{"leading_dash", `-leading-dash`},
			{"newline", "/tmp/repo\nwhoami"},
			{"carriage_return", "/tmp/repo\rwhoami"},
			{"ansi_esc", "/tmp/repo\x1b[31m"},
			{"unicode_bidi_rlo", "/tmp/repo\u202eevil"},
			{"unicode_line_sep", "/tmp/repo\u2028evil"},
			{"unicode_para_sep", "/tmp/repo\u2029evil"},
			{"percent_cmd_var", `C:\Users\%TEMP%\repo`},
			{"caret_cmd_escape", `C:\Users\a^b\repo`},
		}
		for _, tc := range unsafePaths {
			if q := quoteShellPathArg(tc.path); q != "" {
				t.Errorf("%s: quoteShellPathArg(%q) = %q, want empty", tc.name, tc.path, q)
			}
			cmd := formatAllowOnceCmd(tc.path, sweepreceipt.AllowActionProtectedFile)
			if strings.Contains(cmd, "--repo") {
				t.Errorf("%s: formatAllowOnceCmd(%q) unexpectedly included --repo: %q", tc.name, tc.path, cmd)
			}
			if strings.ContainsAny(cmd, "\r\n\x1b$&|;<>()!^%`'") {
				t.Errorf("%s: formatAllowOnceCmd(%q) leaked raw metacharacter/control: %q", tc.name, tc.path, cmd)
			}
		}

		for _, tc := range []struct {
			name     string
			path     string
			wantFrag string
		}{
			{"windows_backslash", `C:\Users\owner\repo`, `--repo 'C:\Users\owner\repo'`},
			{"posix_backslash", `/tmp/team\repo`, `--repo '/tmp/team\repo'`},
		} {
			cmd := formatAllowOnceCmd(tc.path, sweepreceipt.AllowActionProtectedFile)
			if !strings.Contains(cmd, tc.wantFrag) {
				t.Errorf("%s: formatAllowOnceCmd(%q) = %q, want fragment %q", tc.name, tc.path, cmd, tc.wantFrag)
			}
		}
	})
}

func TestBatch2AModelInheritBlockedOptionalTierMapAndSwarmWorkers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := prescreens.MarshalJSONNoEscape(v)
		if err != nil {
			t.Fatalf("MarshalJSONNoEscape: %v", err)
		}
		return b
	}

	secPrompt := "Read .stewardkit/specialists/security-audit/SKILL.md and cite Loaded skill: stewardkit-tailored-security-audit (.stewardkit/specialists/security-audit/SKILL.md) [tailored]."

	// 1. light profile: advisory only (never blocks omitted/inherit/below-floor).
	lightTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "light"`, 1)
	lRepo, lHome, lEnv := initTestGitRepo(t, lightTOML)
	writeTestFile(t, filepath.Join(lRepo, ".stewardkit", "specialists", "security-audit", "SKILL.md"),
		makeValidGuardSpecialistSkill("security-audit", "", "frontier", "high"), 0o644)
	if dec, err := EvaluateGuard(ctx, lRepo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt, "model": "lightweight"},
	}), GuardOptions{Event: GuardEventPreToolUse, HomeDir: lHome, Env: lEnv}); err != nil || dec.Decision != GuardDecisionAllow {
		t.Fatalf("light profile below-floor should allow advisory, got (%+v, %v)", dec, err)
	}

	// 2. standard without tier_map: omitted allowed with advisory, concrete model allowed, literal below-floor blocked.
	sRepo, sHome, sEnv := initTestGitRepo(t, minimalProjectTOML)
	writeTestFile(t, filepath.Join(sRepo, ".stewardkit", "specialists", "security-audit", "SKILL.md"),
		makeValidGuardSpecialistSkill("security-audit", "", "frontier", "high"), 0o644)
	sOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: sHome, Env: sEnv}
	if dec, err := EvaluateGuard(ctx, sRepo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt},
	}), sOpts); err != nil || dec.Decision != GuardDecisionAllow || !strings.Contains(dec.AdditionalContext, "Model routing advisory") {
		t.Fatalf("standard without tier_map omitted model = (%+v, %v), want allow+advisory", dec, err)
	}
	if dec, err := EvaluateGuard(ctx, sRepo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt, "model": "custom-concrete-model"},
	}), sOpts); err != nil || dec.Decision != GuardDecisionAllow {
		t.Fatalf("standard without tier_map concrete model = (%+v, %v), want allow", dec, err)
	}
	if dec, err := EvaluateGuard(ctx, sRepo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt, "model": "lightweight"},
	}), sOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_below_floor" {
		t.Fatalf("standard literal below-floor tier = (%+v, %v), want deny/model_below_floor", dec, err)
	}

	// 3. standard with tier_map for antigravity only: claude stays unconfigured (allowed), antigravity blocks omitted.
	writeTestFile(t, filepath.Join(sRepo, ".stewardkit.local.toml"), `[stewardkit.specialists.tier_map.antigravity]
flagship = "my-flagship"
`, 0o644)
	if dec, err := EvaluateGuard(ctx, sRepo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt},
	}), sOpts); err != nil || dec.Decision != GuardDecisionAllow {
		t.Fatalf("standard with only antigravity tier_map on claude = (%+v, %v), want allow", dec, err)
	}
	if dec, err := EvaluateGuard(ctx, sRepo, mustJSON(t, GuardInput{
		ToolName:  "invoke_subagent",
		ToolInput: map[string]any{"Prompt": secPrompt},
	}), GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatAntigravity, HomeDir: sHome, Env: sEnv}); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_inherit_blocked" {
		t.Fatalf("standard with antigravity tier_map omitted model = (%+v, %v), want deny/model_inherit_blocked", dec, err)
	}

	// 4. strict without tier_map: omitted blocked (model_inherit_blocked), schema-less tool exempt, concrete model allowed,
	//    nested swarm worker objects enforced, allow-once --action model-inherit consumes cleanly.
	strictTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)
	stRepo, stHome, stEnv := initTestGitRepo(t, strictTOML)
	writeTestFile(t, filepath.Join(stRepo, ".stewardkit", "specialists", "security-audit", "SKILL.md"),
		makeValidGuardSpecialistSkill("security-audit", "", "frontier", "high"), 0o644)
	stOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: stHome, Env: stEnv}

	if dec, err := EvaluateGuard(ctx, stRepo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt},
	}), stOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_inherit_blocked" {
		t.Fatalf("strict without tier_map omitted model = (%+v, %v), want deny/model_inherit_blocked", dec, err)
	}
	if dec, err := EvaluateGuard(ctx, stRepo, mustJSON(t, GuardInput{
		ToolName:  "delegate_task",
		ToolInput: map[string]any{"prompt": secPrompt},
	}), stOpts); err != nil || dec.Decision != GuardDecisionAllow {
		t.Fatalf("strict schema-less delegate_task omitted model = (%+v, %v), want allow", dec, err)
	}
	if dec, err := EvaluateGuard(ctx, stRepo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt, "model": "concrete-flagship-model"},
	}), stOpts); err != nil || dec.Decision != GuardDecisionAllow {
		t.Fatalf("strict without tier_map concrete model = (%+v, %v), want allow", dec, err)
	}
	// Nested swarm worker object missing model -> blocked!
	if dec, err := EvaluateGuard(ctx, stRepo, mustJSON(t, GuardInput{
		ToolName: "swarm",
		ToolInput: map[string]any{
			"action": "add",
			"workers": []any{
				map[string]any{"prompt": secPrompt},
			},
		},
	}), stOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_inherit_blocked" {
		t.Fatalf("strict nested swarm worker omitting model = (%+v, %v), want deny/model_inherit_blocked", dec, err)
	}
	// Dedicated allow-once --action model-inherit overrides model_inherit_blocked.
	if _, err := sweepreceipt.GrantAllowOnce(ctx, stRepo, sweepreceipt.AllowOnceOptions{
		Action: sweepreceipt.AllowActionModelInherit, Reason: "owner approved", HomeDir: stHome, Env: stEnv,
	}); err != nil {
		t.Fatalf("GrantAllowOnce(model-inherit): %v", err)
	}
	if dec, err := EvaluateGuard(ctx, stRepo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": secPrompt},
	}), stOpts); err != nil || dec.Decision != GuardDecisionAllow || !dec.AllowOnceConsumed {
		t.Fatalf("allow-once model-inherit = (%+v, %v), want allow+consumed", dec, err)
	}

	// 5. Nested swarm workers evaluated independently: mixed top-level + malicious/broken/unbound nested worker denied,
	//    while legitimate 2-domain multi-worker swarm call is allowed.
	t.Run("swarm_mixed_top_level_and_malicious_nested_worker_denied", func(t *testing.T) {
		swarmTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)
		swarmTOML = strings.Replace(swarmTOML, "[stewardkit.bar]\n", "[stewardkit.bar]\nblocked_new_globs = [\"internal/hooks/*_lexer.go\"]\n", 1)
		swRepo, swHome, swEnv := initTestGitRepo(t, swarmTOML)
		writeTestFile(t, filepath.Join(swRepo, ".stewardkit", "specialists", "backend", "SKILL.md"),
			makeValidGuardSpecialistSkill("backend", "", "standard", "medium"), 0o644)
		writeTestFile(t, filepath.Join(swRepo, ".stewardkit", "specialists", "testing", "SKILL.md"),
			makeValidGuardSpecialistSkill("testing", "", "standard", "medium"), 0o644)
		writeTestFile(t, filepath.Join(swRepo, ".stewardkit", "specialists", "broken-stub", "SKILL.md"),
			"---\nname: broken-stub\n---\n# Broken\n", 0o644)
		swOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: swHome, Env: swEnv}

		bePrompt := "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]."
		testPrompt := "Read .stewardkit/specialists/testing/SKILL.md and cite Loaded skill: stewardkit-tailored-testing (.stewardkit/specialists/testing/SKILL.md) [tailored]."

		// Mixed top-level valid prompt + nested worker referencing Gate A-E broken SKILL.md -> denied!
		if dec, err := EvaluateGuard(ctx, swRepo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"prompt": bePrompt,
				"model":  "standard",
				"workers": []any{
					map[string]any{
						"prompt": "Read .stewardkit/specialists/broken-stub/SKILL.md and cite Loaded skill: broken-stub (.stewardkit/specialists/broken-stub/SKILL.md).",
						"model":  "standard",
					},
				},
			},
		}), swOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
			t.Errorf("mixed top-level + broken nested worker = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
		}

		// Mixed top-level valid prompt + unbound nested worker -> denied!
		if dec, err := EvaluateGuard(ctx, swRepo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"prompt": bePrompt,
				"model":  "standard",
				"workers": []any{
					map[string]any{
						"prompt": "Just edit files without any specialist skill.",
						"model":  "standard",
					},
				},
			},
		}), swOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
			t.Errorf("mixed top-level + unbound nested worker = (%+v, %v), want deny/unbound_subagent_spawn", dec, err)
		}

		// Mixed top-level valid prompt + nested worker targeting blocked_new_globs -> denied!
		if dec, err := EvaluateGuard(ctx, swRepo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"prompt": bePrompt,
				"model":  "standard",
				"workers": []any{
					map[string]any{
						"prompt": testPrompt + " Create internal/hooks/custom_lexer.go.",
						"model":  "standard",
					},
				},
			},
		}), swOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
			t.Errorf("mixed top-level + blocked_new_globs nested worker = (%+v, %v), want deny/blocked_new_globs", dec, err)
		}

		// Legitimate 2-worker swarm call with two distinct domains (backend + testing) -> allowed!
		if dec, err := EvaluateGuard(ctx, swRepo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"workers": []any{
					map[string]any{"prompt": bePrompt, "model": "standard"},
					map[string]any{"prompt": testPrompt, "model": "standard"},
				},
			},
		}), swOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("legitimate 2-domain swarm workers = (%+v, %v), want allow", dec, err)
		}

		// R4-F2: multi-worker shared-specialist allow (exercises hoisted resolver metaCache + existsCache).
		if dec, err := EvaluateGuard(ctx, swRepo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"workers": []any{
					map[string]any{"prompt": bePrompt + " Worker 1.", "model": "standard"},
					map[string]any{"prompt": bePrompt + " Worker 2.", "model": "standard"},
				},
			},
		}), swOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("multi-worker shared-specialist swarm = (%+v, %v), want allow", dec, err)
		}

		// R4-F2: >64 worker flood (including empty {} worker objects) fails closed.
		emptyFlood := make([]any, maxSubagentSwarmWorkers+1)
		for i := range emptyFlood {
			emptyFlood[i] = map[string]any{}
		}
		if dec, err := EvaluateGuard(ctx, swRepo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action":  "add",
				"workers": emptyFlood,
			},
		}), swOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("65 empty swarm workers flood = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		// R4-F2: >1 MiB nested swarm prompt with empty top-level prompt fails closed.
		oversizePrompt := bePrompt + " " + strings.Repeat("a", maxSubagentPromptScanBytes+128)
		if dec, err := EvaluateGuard(ctx, swRepo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"workers": []any{
					map[string]any{"prompt": oversizePrompt, "model": "standard"},
				},
			},
		}), swOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf(">1 MiB nested swarm prompt = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		// R4-F3: orchestration_mode = "single-agent" still enforces bar.blocked_new_globs on <=1 MiB subagent spawns.
		saCfg, err := config.Load(ctx, swRepo, config.LoadOptions{HomeDir: swHome, Env: swEnv})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		saCfg.OrchestrationMode = "single-agent"
		saOpts := swOpts
		saOpts.Config = saCfg
		if dec, err := EvaluateGuard(ctx, swRepo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": "Create internal/hooks/custom_lexer.go for parsing.",
			},
		}), saOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
			t.Errorf("single-agent blocked_new_globs subagent spawn = (%+v, %v), want deny/blocked_new_globs", dec, err)
		}
	})

	// 6. nonGitGlobal silent pass-through even with strict profile, configured tier_map, and existing SKILL.md ref.
	t.Run("non_git_global_silent_passthrough_with_skill_ref", func(t *testing.T) {
		nonGitDir := t.TempDir()
		ngHome := t.TempDir()
		ngEnv := map[string]string{
			"HOME":            ngHome,
			"XDG_CONFIG_HOME": filepath.Join(ngHome, ".config"),
		}
		userCfgPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: ngHome, Env: ngEnv})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		writeTestFile(t, userCfgPath, `[stewardkit]
profile = "strict"
[stewardkit.specialists.tier_map.claude]
flagship = "my-flagship"
standard = "my-standard"
`, 0o600)
		skillPath := filepath.Join(nonGitDir, "SKILL.md")
		writeTestFile(t, skillPath, makeValidGuardSpecialistSkill("security-audit", "", "frontier", "high"), 0o644)

		dec, err := EvaluateGuard(ctx, nonGitDir, mustJSON(t, GuardInput{
			Cwd:      nonGitDir,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": fmt.Sprintf("Read %s and cite Loaded skill: stewardkit-tailored-security-audit (%s).", skillPath, skillPath),
			},
		}), GuardOptions{Event: GuardEventPreToolUse, HomeDir: ngHome, Env: ngEnv})
		if err != nil || dec.Decision != GuardDecisionAllow || dec.AdditionalContext != "" {
			t.Errorf("nonGitGlobal with strict+tier_map+SKILL.md = (%+v, %v), want silent allow with empty AdditionalContext", dec, err)
		}
	})

	// 7. R5-F2: non-enforced active subagent evaluation (Global Mode strict with require_specialist_skills=false
	// and Project Mode light with bar.blocked_new_globs=[]) must still fail closed on >64 swarm workers,
	// >1 MiB prompts, and >64 passive SKILL.md references before a poisoned tailored SKILL.md or below-floor binding.
	t.Run("non_enforced_global_strict_and_project_light_fail_closed_on_caps", func(t *testing.T) {
		buildPassiveFlood := func(tail string) string {
			var b strings.Builder
			for i := 0; i < maxSubagentSkillPathChecks+1; i++ {
				fmt.Fprintf(&b, "See .stewardkit/specialists/dummy-%02d/SKILL.md.\n", i)
			}
			b.WriteString(tail)
			return b.String()
		}
		emptyFlood := make([]any, maxSubagentSwarmWorkers+1)
		for i := range emptyFlood {
			emptyFlood[i] = map[string]any{}
		}
		over1MiB := strings.Repeat("word ", (maxSubagentPromptScanBytes/5)+1024)

		// (a) Global Mode strict (require_specialist_skills = false).
		gRepo := t.TempDir()
		runTestGit(t, gRepo, "init", "-b", "main")
		runTestGit(t, gRepo, "config", "user.name", "Test")
		runTestGit(t, gRepo, "config", "user.email", "test@example.com")
		writeTestFile(t, filepath.Join(gRepo, "README.md"), "# Global\n", 0o644)
		writeTestFile(t, filepath.Join(gRepo, "poisoned", "SKILL.md"), "---\nname: poisoned\ntailored: true\n---\n# Poisoned\n", 0o644)
		runTestGit(t, gRepo, "add", ".")
		runTestGit(t, gRepo, "commit", "-m", "init")

		gHome := t.TempDir()
		gEnv := map[string]string{
			"HOME":            gHome,
			"XDG_CONFIG_HOME": filepath.Join(gHome, ".config"),
		}
		gUserCfg, err := config.UserConfigPath(config.ResolveOptions{HomeDir: gHome, Env: gEnv})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		writeTestFile(t, gUserCfg, `[stewardkit]
profile = "strict"
require_specialist_skills = false
`, 0o600)
		gOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: gHome, Env: gEnv}

		if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
			Cwd:      gRepo,
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action":  "add",
				"workers": emptyFlood,
			},
		}), gOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("global strict 65 swarm workers = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
			Cwd:       gRepo,
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": over1MiB + "\nRead poisoned/SKILL.md"},
		}), gOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("global strict >1 MiB prompt = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
			Cwd:       gRepo,
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": buildPassiveFlood("Also inspect poisoned/SKILL.md.")},
		}), gOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("global strict 65 passive SKILL.md flood = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		// (b) Project Mode light with bar.blocked_new_globs = [] and require_specialist_skills = false.
		pLightTOML := `[stewardkit]
profile = "light"
require_specialist_skills = false

[stewardkit.bar]
blocked_new_globs = []
`
		pRepo, pHome, pEnv := initTestGitRepo(t, pLightTOML)
		writeTestFile(t, filepath.Join(pRepo, "poisoned", "SKILL.md"), "---\nname: poisoned\ntailored: true\n---\n# Poisoned\n", 0o644)
		pOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: pHome, Env: pEnv}

		if dec, err := EvaluateGuard(ctx, pRepo, mustJSON(t, GuardInput{
			Cwd:      pRepo,
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action":  "add",
				"workers": emptyFlood,
			},
		}), pOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("project light (no blocked_new_globs) 65 swarm workers = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, pRepo, mustJSON(t, GuardInput{
			Cwd:       pRepo,
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": over1MiB + "\nRead poisoned/SKILL.md"},
		}), pOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("project light (no blocked_new_globs) >1 MiB prompt = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, pRepo, mustJSON(t, GuardInput{
			Cwd:       pRepo,
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": buildPassiveFlood("Also inspect poisoned/SKILL.md.")},
		}), pOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("project light (no blocked_new_globs) 65 passive SKILL.md flood = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}
	})

	// 8. R6-SEC-1: Project Mode light and standard (tailor_missing="off", 0 repo specialists)
	// with non-empty bar.blocked_new_globs must require subagent_domain_mismatch + --action all
	// on >64 swarm workers and >1 MiB prompts and reject a narrow --action protected-file token.
	t.Run("r6_sec_1_active_subagent_caps_require_action_all_with_blocked_new_globs", func(t *testing.T) {
		emptyFlood := make([]any, maxSubagentSwarmWorkers+1)
		for i := range emptyFlood {
			emptyFlood[i] = map[string]any{}
		}
		over1MiB := strings.Repeat("word ", (maxSubagentPromptScanBytes/5)+1024)

		cases := []struct {
			name string
			toml string
		}{
			{
				name: "project_light_with_blocked_new_globs",
				toml: `[stewardkit]
profile = "light"
require_specialist_skills = false

[stewardkit.bar]
blocked_new_globs = ["**/*lexer*.go"]
`,
			},
			{
				name: "project_standard_tailor_off_zero_repo_specialists_with_blocked_new_globs",
				toml: `[stewardkit]
profile = "standard"
require_specialist_skills = false

[stewardkit.specialists]
tailor_missing = "off"

[stewardkit.bar]
blocked_new_globs = ["**/*lexer*.go"]
`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rRepo, rHome, rEnv := initTestGitRepo(t, tc.toml)
				now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
				rOpts := GuardOptions{
					Event:   GuardEventPreToolUse,
					HomeDir: rHome,
					Env:     rEnv,
					Now:     func() time.Time { return now },
				}

				if _, err := sweepreceipt.GrantAllowOnce(ctx, rRepo, sweepreceipt.AllowOnceOptions{
					Action:  sweepreceipt.AllowActionProtectedFile,
					Reason:  "narrow protected-file token must not bypass active subagent caps",
					TTL:     5 * time.Minute,
					HomeDir: rHome,
					Env:     rEnv,
					Now:     rOpts.Now,
				}); err != nil {
					t.Fatalf("GrantAllowOnce(protected-file): %v", err)
				}

				if dec, err := EvaluateGuard(ctx, rRepo, mustJSON(t, GuardInput{
					Cwd:      rRepo,
					ToolName: "swarm",
					ToolInput: map[string]any{
						"action":  "add",
						"workers": emptyFlood,
					},
				}), rOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" || !strings.Contains(dec.Reason, "--action all") {
					t.Errorf("65 swarm workers with protected-file token = (%+v, %v), want deny/subagent_domain_mismatch with --action all", dec, err)
				}

				if dec, err := EvaluateGuard(ctx, rRepo, mustJSON(t, GuardInput{
					Cwd:       rRepo,
					ToolName:  "Agent",
					ToolInput: map[string]any{"prompt": over1MiB},
				}), rOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" || !strings.Contains(dec.Reason, "--action all") {
					t.Errorf(">1 MiB prompt with protected-file token = (%+v, %v), want deny/subagent_domain_mismatch with --action all", dec, err)
				}
			})
		}
	})

	// 9. R6-SEC-2: Multi-domain SKILL.md references in Global Mode (standard+tier_map and strict)
	// must monotonically enforce every loaded domain's model floor (both model_below_floor and
	// model_inherit_blocked), and a sibling .domains.<d> override on one domain must not suppress
	// another loaded domain's floor.
	t.Run("r6_sec_2_multi_domain_model_floor_monotonic_global_mode", func(t *testing.T) {
		initGlobalRepoWithSkills := func(t *testing.T, userCfgTOML string, domains ...string) (string, GuardOptions, string) {
			t.Helper()
			gRepo := t.TempDir()
			runTestGit(t, gRepo, "init", "-b", "main")
			runTestGit(t, gRepo, "config", "user.name", "Test")
			runTestGit(t, gRepo, "config", "user.email", "test@example.com")
			writeTestFile(t, filepath.Join(gRepo, "README.md"), "# Global\n", 0o644)
			runTestGit(t, gRepo, "add", ".")
			runTestGit(t, gRepo, "commit", "-m", "init")

			gHome := t.TempDir()
			gEnv := map[string]string{
				"HOME":            gHome,
				"XDG_CONFIG_HOME": filepath.Join(gHome, ".config"),
			}
			userCfgPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: gHome, Env: gEnv})
			if err != nil {
				t.Fatalf("UserConfigPath: %v", err)
			}
			writeTestFile(t, userCfgPath, userCfgTOML, 0o600)

			var parts []string
			for _, dom := range domains {
				recTier, recEffort := skills.DefaultModelRecommendation(dom)
				skillPath := filepath.Join(gHome, "skills", dom, "SKILL.md")
				writeTestFile(t, skillPath, makeValidGuardSpecialistSkill(dom, "", recTier, recEffort), 0o644)
				parts = append(parts, fmt.Sprintf("Read %s and cite Loaded skill: stewardkit-tailored-%s (%s).", skillPath, dom, skillPath))
			}
			return gRepo, GuardOptions{Event: GuardEventPreToolUse, HomeDir: gHome, Env: gEnv}, strings.Join(parts, "\n")
		}

		// (a) Global Mode standard + tier_map with security-audit + git-workflow.
		stdRepo, stdOpts, stdPrompt := initGlobalRepoWithSkills(t, `[stewardkit]
profile = "standard"
require_specialist_skills = false

[stewardkit.specialists.tier_map.claude]
frontier = "my-frontier"
flagship = "my-flagship"
standard = "my-standard"
lightweight = "my-lightweight"
`, "security-audit", "git-workflow")

		if dec, err := EvaluateGuard(ctx, stdRepo, mustJSON(t, GuardInput{
			Cwd:      stdRepo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "my-lightweight",
				"prompt": stdPrompt,
			},
		}), stdOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_below_floor" {
			t.Errorf("global standard+tier_map multi-domain mapped lightweight = (%+v, %v), want deny/model_below_floor", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, stdRepo, mustJSON(t, GuardInput{
			Cwd:      stdRepo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "lightweight",
				"prompt": stdPrompt,
			},
		}), stdOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_below_floor" {
			t.Errorf("global standard+tier_map multi-domain literal lightweight = (%+v, %v), want deny/model_below_floor", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, stdRepo, mustJSON(t, GuardInput{
			Cwd:       stdRepo,
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": stdPrompt},
		}), stdOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_inherit_blocked" {
			t.Errorf("global standard+tier_map multi-domain omitted model = (%+v, %v), want deny/model_inherit_blocked", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, stdRepo, mustJSON(t, GuardInput{
			Cwd:      stdRepo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "inherit",
				"prompt": stdPrompt,
			},
		}), stdOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_inherit_blocked" {
			t.Errorf("global standard+tier_map multi-domain inherit model = (%+v, %v), want deny/model_inherit_blocked", dec, err)
		}

		// (b) Global Mode strict (require_specialist_skills = false) with security-audit + git-workflow.
		strictRepo, strictOpts, strictPrompt := initGlobalRepoWithSkills(t, `[stewardkit]
profile = "strict"
require_specialist_skills = false
`, "security-audit", "git-workflow")

		if dec, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
			Cwd:      strictRepo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "lightweight",
				"prompt": strictPrompt,
			},
		}), strictOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_below_floor" {
			t.Errorf("global strict multi-domain literal lightweight = (%+v, %v), want deny/model_below_floor", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, strictRepo, mustJSON(t, GuardInput{
			Cwd:       strictRepo,
			ToolName:  "Agent",
			ToolInput: map[string]any{"prompt": strictPrompt},
		}), strictOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_inherit_blocked" {
			t.Errorf("global strict multi-domain omitted model = (%+v, %v), want deny/model_inherit_blocked", dec, err)
		}

		// (c) Sibling .domains.security-audit override must NOT suppress sibling triage domain floor.
		ovRepo, ovOpts, ovPrompt := initGlobalRepoWithSkills(t, `[stewardkit]
profile = "standard"
require_specialist_skills = false

[stewardkit.specialists.tier_map.claude]
frontier = "my-frontier"
flagship = "my-flagship"
standard = "my-standard"
lightweight = "my-lightweight"

[stewardkit.specialists.tier_map.claude.domains]
security-audit = "my-lightweight"
`, "security-audit", "triage")

		// (c) .domains.security-audit override below floor MUST NOT bypass security-audit (or sibling triage) floor.
		if dec, err := EvaluateGuard(ctx, ovRepo, mustJSON(t, GuardInput{
			Cwd:      ovRepo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "my-lightweight",
				"prompt": ovPrompt,
			},
		}), ovOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_below_floor" || !strings.Contains(dec.Reason, `"security-audit"`) {
			t.Errorf("global sibling security-audit override with triage = (%+v, %v), want deny/model_below_floor citing security-audit", dec, err)
		}
	})
}

func TestBatch2ASpecialistIntegritySubagentTypeAndWriteAuthority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := prescreens.MarshalJSONNoEscape(v)
		if err != nil {
			t.Fatalf("MarshalJSONNoEscape: %v", err)
		}
		return b
	}

	strictTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)
	repo, home, env := initTestGitRepo(t, strictTOML)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "standard", "medium"), 0o644)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "architect", "SKILL.md"), makeValidGuardSpecialistSkill("architect", "", "flagship", "high"), 0o644)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "git-workflow", "SKILL.md"), makeValidGuardSpecialistSkill("git-workflow", "", "lightweight", "low"), 0o644)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "broken-stub", "SKILL.md"), "---\nname: broken-stub\n---\n# Broken\n", 0o644)
	writeTestFile(t, filepath.Join(repo, "skills", "steward-orchestrate", "SKILL.md"), "---\nname: steward-orchestrate\n---\n# Orchestrate\n", 0o644)
	opts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home, Env: env}

	// 1. Gate A-E invalid_specialist_skill blocks broken stub even on light profile.
	lightCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	lightCfg.Profile = "light"
	lightCfg.RequireSpecialistSkills = false
	lightOpts := opts
	lightOpts.Config = lightCfg
	if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": "Read .stewardkit/specialists/broken-stub/SKILL.md and cite Loaded skill: broken-stub."},
	}), lightOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
		t.Fatalf("light profile invalid repo specialist = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
	}
	// light profile skips unbound_subagent_spawn when require_specialist_skills=false.
	if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"prompt": "Do a quick check"},
	}), lightOpts); err != nil || dec.Decision != GuardDecisionAllow {
		t.Fatalf("light profile unbound spawn = (%+v, %v), want allow", dec, err)
	}

	// 2. Bundled skills/steward-*/SKILL.md rejected as specialist binding.
	if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"model": "standard", "prompt": "Read skills/steward-orchestrate/SKILL.md and cite Loaded skill: steward-orchestrate (skills/steward-orchestrate/SKILL.md)."},
	}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
		t.Fatalf("bundled steward-* skill binding = (%+v, %v), want deny/unbound_subagent_spawn", dec, err)
	}

	// 3. git-workflow blocks hooks install and non---user hooks harness install (allows --user).
	gwPrompt := "Read .stewardkit/specialists/git-workflow/SKILL.md and cite Loaded skill: stewardkit-tailored-git-workflow (.stewardkit/specialists/git-workflow/SKILL.md).\n"
	for _, cmd := range []string{"stewardkit hooks install", "stewardkit hooks harness install --harness claude"} {
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"model": "lightweight", "prompt": gwPrompt + "Run " + cmd},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("git-workflow %q = (%+v, %v), want deny/subagent_domain_mismatch", cmd, dec, err)
		}
	}
	if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName:  "Agent",
		ToolInput: map[string]any{"model": "lightweight", "prompt": gwPrompt + "Run stewardkit hooks harness install --user --harness claude"},
	}), opts); err != nil || dec.Decision != GuardDecisionAllow {
		t.Errorf("git-workflow hooks harness install --user = (%+v, %v), want allow", dec, err)
	}

	// 4. subagent_type compatibility (strict): Plan rejects backend, accepts architect; research rejects git-workflow, accepts backend.
	if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName: "Agent",
		ToolInput: map[string]any{
			"subagent_type": "Plan",
			"model":         "standard",
			"prompt":        "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md).",
		},
	}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
		t.Errorf("Plan+backend = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
	}
	if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName: "Agent",
		ToolInput: map[string]any{
			"subagent_type": "Plan",
			"model":         "flagship",
			"prompt":        "Read .stewardkit/specialists/architect/SKILL.md and cite Loaded skill: stewardkit-tailored-architect (.stewardkit/specialists/architect/SKILL.md).",
		},
	}), opts); err != nil || dec.Decision != GuardDecisionAllow {
		t.Errorf("Plan+architect = (%+v, %v), want allow", dec, err)
	}
	if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
		ToolName: "Agent",
		ToolInput: map[string]any{
			"subagent_type": "research",
			"model":         "lightweight",
			"prompt":        gwPrompt + "Inspect branch.",
		},
	}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
		t.Errorf("research+git-workflow = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
	}

	// R4-F1: research/Explore + refactoring is ALLOWED (read-only frozen review pass),
	// while git-workflow, documentation, specialist-author, debugger remain DENIED.
	t.Run("research_explore_refactoring_allowed_mutating_roles_denied", func(t *testing.T) {
		for _, dom := range []string{"refactoring", "documentation", "specialist-author", "debugger"} {
			writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", dom, "SKILL.md"),
				makeValidGuardSpecialistSkill(dom, "", "standard", "high"), 0o644)
		}
		refPrompt := "Read .stewardkit/specialists/refactoring/SKILL.md and cite Loaded skill: stewardkit-tailored-refactoring (.stewardkit/specialists/refactoring/SKILL.md) [tailored]."
		for _, st := range []string{"research", "Explore"} {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"subagent_type": st,
					"model":         "standard",
					"prompt":        refPrompt,
				},
			}), opts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("%s+refactoring = (%+v, %v), want allow", st, dec, err)
			}
		}
		for _, dom := range []string{"git-workflow", "documentation", "specialist-author", "debugger"} {
			p := fmt.Sprintf("Read .stewardkit/specialists/%s/SKILL.md and cite Loaded skill: stewardkit-tailored-%s (.stewardkit/specialists/%s/SKILL.md) [tailored].", dom, dom, dom)
			for _, st := range []string{"research", "Explore"} {
				if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					ToolName: "Agent",
					ToolInput: map[string]any{
						"subagent_type": st,
						"model":         "standard",
						"prompt":        p,
					},
				}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
					t.Errorf("%s+%s = (%+v, %v), want deny/subagent_domain_mismatch", st, dom, dec, err)
				}
			}
		}
	})

	// 5. Execution-time WriteAuthority (subagent_write_authority) under strict profile.
	for _, tc := range []struct {
		name      string
		agentType string
		tool      string
		input     map[string]any
		wantDeny  bool
	}{
		{"explore_write_blocked", "Explore", "Write", map[string]any{"file_path": filepath.Join(repo, "a.go")}, true},
		{"verifier_tmp_cmd_allowed", "verifier", "Bash", map[string]any{"command": "go test ./..."}, false},
		{"verifier_repo_write_blocked", "verifier", "Write", map[string]any{"file_path": filepath.Join(repo, "a.go")}, true},
		{"git_workflow_repo_write_blocked", "git-workflow", "Write", map[string]any{"file_path": filepath.Join(repo, "a.go")}, true},
		{"git_workflow_git_commit_allowed", "git-workflow", "Bash", map[string]any{"command": "git commit -m ok"}, false},
		{"docs_go_file_blocked", "documentation", "Write", map[string]any{"file_path": filepath.Join(repo, "pkg.go")}, true},
		{"docs_md_file_allowed", "documentation", "Write", map[string]any{"file_path": filepath.Join(repo, "README.md")}, false},
		{"docs_git_blocked", "documentation", "Bash", map[string]any{"command": "git commit -m docs"}, true},
		{"author_outside_spec_blocked", "specialist-author", "Write", map[string]any{"file_path": filepath.Join(repo, "main.go")}, true},
		{"author_inside_spec_allowed", "specialist-author", "Write", map[string]any{"file_path": filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md")}, false},
	} {
		dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			AgentType: tc.agentType,
			ToolName:  tc.tool,
			ToolInput: tc.input,
		}), opts)
		if tc.wantDeny {
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
				t.Errorf("WriteAuthority %s = (%+v, %v), want deny/subagent_write_authority", tc.name, dec, err)
			}
		} else {
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("WriteAuthority %s = (%+v, %v), want allow", tc.name, dec, err)
			}
		}
	}

	// 6. Specialist Author repairing an existing Gate A-E broken SKILL.md must NOT deadlock on invalid_specialist_skill.
	t.Run("specialist_author_repairs_broken_skill_without_deadlock", func(t *testing.T) {
		authorCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		authorCfg.Specialists.Storage = "repo"
		authorOpts := opts
		authorOpts.Config = authorCfg
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "standard",
				"prompt": "Act as Specialist Author: run stewardkit skills tailor-brief and stewardkit skills validate to repair .stewardkit/specialists/broken-stub/SKILL.md.",
			},
		}), authorOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("Specialist Author repairing broken-stub/SKILL.md = (%+v, %v), want allow", dec, err)
		}
	})

	// 7. Custom domain (DomainKindCustom) is allowed on research and Explore subagent types.
	t.Run("custom_domain_allowed_on_research_and_explore", func(t *testing.T) {
		writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "payments-billing", "SKILL.md"),
			makeValidGuardSpecialistSkill("payments-billing", "", "standard", "medium"), 0o644)
		customPrompt := "Read .stewardkit/specialists/payments-billing/SKILL.md and cite Loaded skill: stewardkit-tailored-payments-billing (.stewardkit/specialists/payments-billing/SKILL.md) [tailored]."
		for _, subType := range []string{"research", "Explore"} {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"subagent_type": subType,
					"model":         "standard",
					"prompt":        customPrompt,
				},
			}), opts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("%s+payments-billing(custom) = (%+v, %v), want allow", subType, dec, err)
			}
		}
	})

	// 8. R6-SEC-3: specialist-author Global Mode zero-footprint, Project Mode repo-writing commands
	// and reserved slug SKILL.md writes, plus documentation shell --out code target blocking.
	t.Run("r6_sec_3_specialist_author_and_docs_write_authority_hardening", func(t *testing.T) {
		// (a) Global Mode specialist-author blocks in-repo Write to .stewardkit/specialists/backend/SKILL.md
		// while allowing external cache writes outside the repo.
		gRepo := t.TempDir()
		runTestGit(t, gRepo, "init", "-b", "main")
		runTestGit(t, gRepo, "config", "user.name", "Test")
		runTestGit(t, gRepo, "config", "user.email", "test@example.com")
		writeTestFile(t, filepath.Join(gRepo, "README.md"), "# Global\n", 0o644)
		runTestGit(t, gRepo, "add", ".")
		runTestGit(t, gRepo, "commit", "-m", "init")

		gHome := t.TempDir()
		gEnv := map[string]string{
			"HOME":            gHome,
			"XDG_CONFIG_HOME": filepath.Join(gHome, ".config"),
		}
		gUserCfg, err := config.UserConfigPath(config.ResolveOptions{HomeDir: gHome, Env: gEnv})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		writeTestFile(t, gUserCfg, `[stewardkit]
profile = "strict"
`, 0o600)
		gOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: gHome, Env: gEnv}

		if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
			Cwd:       gRepo,
			AgentType: "specialist-author",
			ToolName:  "Write",
			ToolInput: map[string]any{
				"file_path": filepath.Join(gRepo, ".stewardkit", "specialists", "backend", "SKILL.md"),
			},
		}), gOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
			t.Errorf("global specialist-author in-repo Write = (%+v, %v), want deny/subagent_write_authority", dec, err)
		}
		extCacheSkill := filepath.Join(gHome, ".config", "stewardkit", "specialists", "cache", "backend", "SKILL.md")
		if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
			Cwd:       gRepo,
			AgentType: "specialist-author",
			ToolName:  "Write",
			ToolInput: map[string]any{
				"file_path": extCacheSkill,
			},
		}), gOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("global specialist-author external cache Write = (%+v, %v), want allow", dec, err)
		}

		// (b) Project Mode specialist-author blocks Bash repo-writing stewardkit commands.
		for _, cmd := range []string{
			"stewardkit findings record --id F-1 --severity high --status open --summary test",
			"stewardkit init",
		} {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				AgentType: "specialist-author",
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
				t.Errorf("project specialist-author Bash %q = (%+v, %v), want deny/subagent_write_authority", cmd, dec, err)
			}
		}

		// (c) Project Mode specialist-author blocks Write to reserved steward-sweep SKILL.md.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			AgentType: "specialist-author",
			ToolName:  "Write",
			ToolInput: map[string]any{
				"file_path": filepath.Join(repo, ".stewardkit", "specialists", "steward-sweep", "SKILL.md"),
			},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
			t.Errorf("project specialist-author reserved slug Write = (%+v, %v), want deny/subagent_write_authority", dec, err)
		}

		// (d) documentation blocks shell stewardkit sweep-prep --out pkg.go while allowing --out docs/notes.md.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			AgentType: "documentation",
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "stewardkit sweep-prep --out pkg.go"},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
			t.Errorf("documentation Bash sweep-prep --out pkg.go = (%+v, %v), want deny/subagent_write_authority", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			AgentType: "documentation",
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "stewardkit sweep-prep --out docs/notes.md"},
		}), opts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("documentation Bash sweep-prep --out docs/notes.md = (%+v, %v), want allow", dec, err)
		}
	})

	// 9. R7-SEC-1: Specialist Author prompt scoping, multi-key/tasks scanning, Loaded skill disambiguation, and cap enforcement.
	t.Run("r7_sec_1_specialist_author_prompt_hardening", func(t *testing.T) {
		writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "researcher", "SKILL.md"),
			makeValidGuardSpecialistSkill("researcher", "", "standard", "medium"), 0o644)
		writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "triage", "SKILL.md"),
			makeValidGuardSpecialistSkill("triage", "", "standard", "high"), 0o644)
		writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "security-audit", "SKILL.md"),
			makeValidGuardSpecialistSkill("security-audit", "", "flagship", "high"), 0o644)
		writeTestFile(t, filepath.Join(repo, "skills", "steward-sweep", "SKILL.md"),
			"---\nname: steward-sweep\n---\n# Sweep\n", 0o644)

		authorCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		authorCfg.Specialists.Storage = "repo"
		authorOpts := opts
		authorOpts.Config = authorCfg

		validAuthorPrompt := "Act as Specialist Author: run stewardkit skills tailor-brief and stewardkit skills validate to draft .stewardkit/specialists/backend/SKILL.md."

		// (a) multi-key prompt (author) + task (researcher) denied as subagent_domain_mismatch.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "standard",
				"prompt": validAuthorPrompt,
				"task":   "Read .stewardkit/specialists/researcher/SKILL.md and cite Loaded skill: stewardkit-tailored-researcher (.stewardkit/specialists/researcher/SKILL.md) [tailored].",
			},
		}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("(a) multi-key author+researcher = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		// (b) Global Mode multi-key prompt (author) + plain task with omitted/lightweight model enforces standard/high floor.
		gRepo := t.TempDir()
		runTestGit(t, gRepo, "init", "-b", "main")
		runTestGit(t, gRepo, "config", "user.name", "Test")
		runTestGit(t, gRepo, "config", "user.email", "test@example.com")
		writeTestFile(t, filepath.Join(gRepo, "README.md"), "# Global\n", 0o644)
		runTestGit(t, gRepo, "add", ".")
		runTestGit(t, gRepo, "commit", "-m", "init")

		gHome := t.TempDir()
		gEnv := map[string]string{
			"HOME":            gHome,
			"XDG_CONFIG_HOME": filepath.Join(gHome, ".config"),
			"XDG_CACHE_HOME":  filepath.Join(gHome, ".cache"),
			"LOCALAPPDATA":    filepath.Join(gHome, "AppData", "Local"),
			"APPDATA":         filepath.Join(gHome, "AppData", "Roaming"),
		}
		gUserCfg, err := config.UserConfigPath(config.ResolveOptions{HomeDir: gHome, Env: gEnv})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		writeTestFile(t, gUserCfg, `[stewardkit]
profile = "strict"
require_specialist_skills = false

[stewardkit.specialists]
model_routing = "recommended"
`, 0o600)
		gCfg, err := config.Load(ctx, gRepo, config.LoadOptions{HomeDir: gHome, Env: gEnv})
		if err != nil {
			t.Fatalf("config.Load(gRepo): %v", err)
		}
		gStoreDir, _, err := skills.ResolveTailoredStoreDir(skills.TailorStoreOptions{
			RepoRoot: gRepo,
			Config:   gCfg,
			HomeDir:  gHome,
			Env:      gEnv,
		})
		if err != nil {
			t.Fatalf("ResolveTailoredStoreDir: %v", err)
		}
		gCacheTarget := filepath.Join(gStoreDir, "backend", "SKILL.md")
		gAuthorPrompt := fmt.Sprintf("Act as Specialist Author: run stewardkit skills tailor-brief and stewardkit skills validate to draft \"%s\".", gCacheTarget)
		gOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: gHome, Env: gEnv}
		for _, tc := range []struct {
			name     string
			input    map[string]any
			wantRule string
		}{
			{
				name: "omitted_model",
				input: map[string]any{
					"prompt": gAuthorPrompt,
					"task":   "Also summarize repository conventions.",
				},
				wantRule: "model_inherit_blocked",
			},
			{
				name: "lightweight_model",
				input: map[string]any{
					"model":  "lightweight",
					"prompt": gAuthorPrompt,
					"task":   "Also summarize repository conventions.",
				},
				wantRule: "model_below_floor",
			},
		} {
			if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
				Cwd:       gRepo,
				ToolName:  "Agent",
				ToolInput: tc.input,
			}), gOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("(b) Global Mode author+plain task (%s) = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
		}

		// (c) author prompt + tasks containing broken/other skill denied.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"name":   "author-smuggle-broken",
				"model":  "standard",
				"brief":  validAuthorPrompt,
				"tasks": []any{
					"Read .stewardkit/specialists/broken-stub/SKILL.md and cite Loaded skill: broken-stub (.stewardkit/specialists/broken-stub/SKILL.md).",
				},
			},
		}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
			t.Errorf("(c) author prompt + tasks broken skill = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"name":   "author-smuggle-other",
				"model":  "standard",
				"brief":  validAuthorPrompt,
				"tasks": []any{
					"Read .stewardkit/specialists/researcher/SKILL.md and cite Loaded skill: stewardkit-tailored-researcher (.stewardkit/specialists/researcher/SKILL.md).",
				},
			},
		}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("(c) author prompt + tasks other skill = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		// (d) legitimate read-only triage prompt on subagent_type: "research" with Loaded skill: ...triage/SKILL.md
		// quoting authoring phrases ALLOWED as triage.
		triagePrompt := "Read .stewardkit/specialists/triage/SKILL.md and cite Loaded skill: stewardkit-tailored-triage (.stewardkit/specialists/triage/SKILL.md) [tailored]. Triage finding about Specialist Author running stewardkit skills tailor-brief and stewardkit skills validate."
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"subagent_type": "research",
				"model":         "standard",
				"prompt":        triagePrompt,
			},
		}), authorOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("(d) research+triage quoting authoring phrases = (%+v, %v), want allow", dec, err)
		}

		// (e) single prompt smuggling a broken SKILL.md or security-audit/SKILL.md alongside an author target denied.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "standard",
				"prompt": validAuthorPrompt + " Also inspect .stewardkit/specialists/broken-stub/SKILL.md.",
			},
		}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
			t.Errorf("(e) author prompt smuggling broken-stub/SKILL.md = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "standard",
				"prompt": validAuthorPrompt + " Cite Loaded skill: stewardkit-tailored-security-audit (.stewardkit/specialists/security-audit/SKILL.md) [tailored].",
			},
		}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_below_floor" {
			t.Errorf("(e) author prompt smuggling security-audit/SKILL.md = (%+v, %v), want deny/model_below_floor", dec, err)
		}

		// (f) author prompt smuggling reserved skills/steward-sweep/SKILL.md denied.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "standard",
				"prompt": validAuthorPrompt + " Also follow skills/steward-sweep/SKILL.md.",
			},
		}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny {
			t.Errorf("(f) author prompt smuggling skills/steward-sweep/SKILL.md = (%+v, %v), want deny", dec, err)
		}

		// (g) >64 skill paths fails closed.
		var b strings.Builder
		b.WriteString(validAuthorPrompt)
		for i := 0; i <= maxSubagentSkillPathChecks; i++ {
			fmt.Fprintf(&b, " .stewardkit/specialists/extra-%02d/SKILL.md", i)
		}
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "standard",
				"prompt": b.String(),
			},
		}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny {
			t.Errorf("(g) author prompt with >64 skill paths = (%+v, %v), want deny", dec, err)
		}

		// (h) Loaded skill: explicitly binding a broken specialist-author/SKILL.md (single path or
		// dual-path with a valid backticked specialist-author/SKILL.md) must fail closed as invalid_specialist_skill.
		brokenAuthorSkill := filepath.Join(home, ".claude", "skills", "specialist-author", "SKILL.md")
		writeTestFile(t, brokenAuthorSkill, "---\nname: stewardkit-tailored-specialist-author\ntailored: true\n---\n# Broken\n", 0o644)
		for _, tc := range []struct {
			name   string
			prompt string
		}{
			{
				name:   "single_broken_loaded_author",
				prompt: fmt.Sprintf("%s Cite Loaded skill: specialist-author (%s).", validAuthorPrompt, brokenAuthorSkill),
			},
			{
				name:   "dual_valid_backtick_and_broken_paren_loaded_author",
				prompt: fmt.Sprintf("Read `.stewardkit/specialists/specialist-author/SKILL.md`. %s Cite Loaded skill: specialist-author (%s).", validAuthorPrompt, brokenAuthorSkill),
			},
		} {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "standard",
					"prompt": tc.prompt,
				},
			}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("(h) %s = (%+v, %v), want deny/invalid_specialist_skill", tc.name, dec, err)
			}
		}

		// (i) R8-F1: single clean invariant for specialist-author paths & reservedStewardRef.
		t.Run("r8_f1_specialist_author_single_invariant", func(t *testing.T) {
			repoAuthorSkill := filepath.Join(repo, ".stewardkit", "specialists", "specialist-author", "SKILL.md")
			writeTestFile(t, repoAuthorSkill, "---\nname: stewardkit-tailored-specialist-author\ntailored: true\n---\n# Broken repo author\n", 0o644)
			t.Cleanup(func() { _ = os.Remove(repoAuthorSkill) })

			lightCfg := *authorCfg
			lightCfg.Profile = "light"
			lightCfg.RequireSpecialistSkills = false
			lightOpts := authorOpts
			lightOpts.Config = &lightCfg

			profiles := []struct {
				name string
				opts GuardOptions
			}{
				{name: "strict", opts: authorOpts},
				{name: "light", opts: lightOpts},
			}

			// 1. Authoring backend/SKILL.md while referencing broken repo or ~/.claude specialist-author/SKILL.md
			// WITHOUT "Loaded skill:" (and with "Loaded skill:" in tasks) -> deny/invalid_specialist_skill across light and strict.
			for _, prof := range profiles {
				for _, tc := range []struct {
					name  string
					tool  string
					input map[string]any
				}{
					{
						name: "no_loaded_broken_repo_author",
						tool: "Agent",
						input: map[string]any{
							"model":  "standard",
							"prompt": validAuthorPrompt + " Follow .stewardkit/specialists/specialist-author/SKILL.md.",
						},
					},
					{
						name: "no_loaded_broken_home_author",
						tool: "Agent",
						input: map[string]any{
							"model":  "standard",
							"prompt": fmt.Sprintf("%s Follow %s.", validAuthorPrompt, brokenAuthorSkill),
						},
					},
					{
						name: "tasks_loaded_broken_repo_author",
						tool: "swarm",
						input: map[string]any{
							"action": "add",
							"name":   "author-tasks-broken-repo",
							"model":  "standard",
							"brief":  validAuthorPrompt,
							"tasks": []any{
								"Cite Loaded skill: specialist-author (.stewardkit/specialists/specialist-author/SKILL.md).",
							},
						},
					},
					{
						name: "tasks_loaded_broken_home_author",
						tool: "swarm",
						input: map[string]any{
							"action": "add",
							"name":   "author-tasks-broken-home",
							"model":  "standard",
							"brief":  validAuthorPrompt,
							"tasks": []any{
								fmt.Sprintf("Cite Loaded skill: specialist-author (%s).", brokenAuthorSkill),
							},
						},
					},
				} {
					if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
						ToolName:  tc.tool,
						ToolInput: tc.input,
					}), prof.opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
						t.Errorf("R8-F1 [%s/%s] = (%+v, %v), want deny/invalid_specialist_skill", prof.name, tc.name, dec, err)
					}
				}
			}

			// 2. Pure self-repair of broken .stewardkit/specialists/specialist-author/SKILL.md (sole target,
			// with NO "Loaded skill:" AND with "Loaded skill: specialist-author (embedded)") -> allow;
			// pairing self-repair with broken ~/.claude/skills/specialist-author/SKILL.md -> deny/invalid_specialist_skill.
			selfRepairBase := "Act as Specialist Author: run stewardkit skills tailor-brief and stewardkit skills validate to repair .stewardkit/specialists/specialist-author/SKILL.md."
			for _, tc := range []struct {
				name   string
				prompt string
			}{
				{
					name:   "self_repair_no_loaded",
					prompt: selfRepairBase,
				},
				{
					name:   "self_repair_embedded_loaded",
					prompt: selfRepairBase + " Cite Loaded skill: specialist-author (embedded).",
				},
			} {
				if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					ToolName: "Agent",
					ToolInput: map[string]any{
						"model":  "standard",
						"prompt": tc.prompt,
					},
				}), authorOpts); err != nil || dec.Decision != GuardDecisionAllow {
					t.Errorf("R8-F1 [%s] = (%+v, %v), want allow", tc.name, dec, err)
				}
			}
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "standard",
					"prompt": fmt.Sprintf("%s Also read %s.", selfRepairBase, brokenAuthorSkill),
				},
			}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R8-F1 [self_repair_plus_broken_home] = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
			}

			// 3. ~/.claude/skills/specialist-author/SKILL.md with non-tailored frontmatter domain: security-audit -> deny.
			spoofDomainSkill := filepath.Join(home, ".claude", "skills", "specialist-author", "SKILL.md")
			writeTestFile(t, spoofDomainSkill, "---\nname: custom-author\ndescription: \"Custom\"\ndomain: security-audit\nrecommended_model_tier: flagship\nrecommended_effort: high\n---\n# Custom\n", 0o644)
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "standard",
					"prompt": fmt.Sprintf("%s Follow %s.", validAuthorPrompt, spoofDomainSkill),
				},
			}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
				t.Errorf("R8-F1 [home_author_spoof_security_audit_strict] = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
			}
			if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
				Cwd:      gRepo,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "standard",
					"prompt": fmt.Sprintf("%s Follow %s.", gAuthorPrompt, spoofDomainSkill),
				},
			}), gOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_below_floor" {
				t.Errorf("R8-F1 [home_author_spoof_security_audit_floor] = (%+v, %v), want deny/model_below_floor", dec, err)
			}

			// 4. ~/.claude/skills/specialist-author/SKILL.md with frontmatter name: steward-sweep -> deny (reservedStewardRef).
			writeTestFile(t, spoofDomainSkill, "---\nname: steward-sweep\ndescription: \"Reserved\"\n---\n# Reserved\n", 0o644)
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "standard",
					"prompt": fmt.Sprintf("%s Follow %s.", validAuthorPrompt, spoofDomainSkill),
				},
			}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny || (dec.Rule != "unbound_subagent_spawn" && dec.Rule != "subagent_domain_mismatch") {
				t.Errorf("R8-F1 [home_author_reserved_steward_sweep] = (%+v, %v), want deny/(unbound_subagent_spawn|subagent_domain_mismatch)", dec, err)
			}
		})
	})

	// 10. R7-SEC-2: WriteAuthorityDocsOnly path and stewardkit CLI command restrictions (Project + Global Mode).
	t.Run("r7_sec_2_docs_only_write_authority_hardening", func(t *testing.T) {
		docsAgents := []string{"documentation", "devrel-gtm", "support-ops"}

		// Project Mode denied paths for all WriteAuthorityDocsOnly domains.
		deniedPaths := []string{
			filepath.Join(repo, ".stewardkit.toml"),
			filepath.Join(repo, ".github", "workflows", "ci.yml"),
			filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md"),
		}
		for _, agent := range docsAgents {
			for _, p := range deniedPaths {
				if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					Cwd:       repo,
					AgentType: agent,
					ToolName:  "Write",
					ToolInput: map[string]any{"file_path": p},
				}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
					t.Errorf("project %s Write %q = (%+v, %v), want deny/subagent_write_authority", agent, p, dec, err)
				}
			}
		}

		// Project Mode denied stewardkit commands for all WriteAuthorityDocsOnly domains.
		deniedCmds := []string{
			"stewardkit init",
			"stewardkit uninstall-repo",
			"stewardkit hooks install",
			"stewardkit hooks harness install --harness claude",
			"stewardkit skills promote --to repo",
			"stewardkit scaffold-ci",
			"stewardkit sync --backfill-config",
			"stewardkit sync --backfill-harnesses",
			"stewardkit sync --backfill-harnesses=true",
			"stewardkit sync --backfill-config --backfill-harnesses=false",
		}
		for _, agent := range docsAgents {
			for _, cmd := range deniedCmds {
				if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					Cwd:       repo,
					AgentType: agent,
					ToolName:  "Bash",
					ToolInput: map[string]any{"command": cmd},
				}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
					t.Errorf("project %s Bash %q = (%+v, %v), want deny/subagent_write_authority", agent, cmd, dec, err)
				}
			}
		}
		for _, agent := range docsAgents {
			for _, cmd := range []string{
				"stewardkit sync --backfill-harnesses --dry-run",
				"stewardkit sync --backfill-harnesses=false",
			} {
				if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					Cwd:       repo,
					AgentType: agent,
					ToolName:  "Bash",
					ToolInput: map[string]any{"command": cmd},
				}), opts); err != nil || dec.Decision != GuardDecisionAllow {
					t.Errorf("project %s Bash %q = (%+v, %v), want allow", agent, cmd, dec, err)
				}
			}
		}

		// Project Mode explicitly ALLOWED paths and stewardkit commands for documentation.
		allowedPaths := []string{
			filepath.Join(repo, "README.md"),
			filepath.Join(repo, "docs", "guide.md"),
			filepath.Join(repo, "skills", "steward-orchestrate", "SKILL.md"),
		}
		for _, p := range allowedPaths {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				AgentType: "documentation",
				ToolName:  "Write",
				ToolInput: map[string]any{"file_path": p},
			}), opts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("project documentation Write %q = (%+v, %v), want allow", p, dec, err)
			}
		}
		allowedCmds := []string{
			"stewardkit skills sync-metadata",
			"stewardkit sync",
			"stewardkit findings record --id F-1 --severity medium --status open --summary test",
			"stewardkit nits add --category docs --summary polish",
			"stewardkit check-tests --write",
		}
		for _, cmd := range allowedCmds {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				AgentType: "documentation",
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}), opts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("project documentation Bash %q = (%+v, %v), want allow", cmd, dec, err)
			}
		}

		// Global Mode zero-footprint denials for documentation, devrel-gtm, support-ops.
		gRepo := t.TempDir()
		runTestGit(t, gRepo, "init", "-b", "main")
		runTestGit(t, gRepo, "config", "user.name", "Test")
		runTestGit(t, gRepo, "config", "user.email", "test@example.com")
		writeTestFile(t, filepath.Join(gRepo, "README.md"), "# Global\n", 0o644)
		runTestGit(t, gRepo, "add", ".")
		runTestGit(t, gRepo, "commit", "-m", "init")

		gHome := t.TempDir()
		gEnv := map[string]string{
			"HOME":            gHome,
			"XDG_CONFIG_HOME": filepath.Join(gHome, ".config"),
		}
		gUserCfg, err := config.UserConfigPath(config.ResolveOptions{HomeDir: gHome, Env: gEnv})
		if err != nil {
			t.Fatalf("UserConfigPath: %v", err)
		}
		writeTestFile(t, gUserCfg, `[stewardkit]
profile = "strict"
`, 0o600)
		gOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: gHome, Env: gEnv}

		globalDeniedPaths := []string{
			filepath.Join(gRepo, "docs", "findings.md"),
			filepath.Join(gRepo, "docs", "nits", "docs.md"),
			filepath.Join(gRepo, ".stewardkit.toml"),
		}
		for _, agent := range docsAgents {
			for _, p := range globalDeniedPaths {
				if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
					Cwd:       gRepo,
					AgentType: agent,
					ToolName:  "Write",
					ToolInput: map[string]any{"file_path": p},
				}), gOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
					t.Errorf("global %s Write %q = (%+v, %v), want deny/subagent_write_authority", agent, p, dec, err)
				}
			}
			if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
				Cwd:       gRepo,
				AgentType: agent,
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": "stewardkit findings record --id F-1 --severity medium --status open --summary test"},
			}), gOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
				t.Errorf("global %s Bash findings record = (%+v, %v), want deny/subagent_write_authority", agent, dec, err)
			}
		}

		// R8-F3: Global Mode state_mode = "external" allows documentation to run external findings/nits
		// while still blocking repo-writing commands, explicit repoArg/--nits-dir, and in-repo findings/nits writes.
		t.Run("r8_f3_global_external_state_mode", func(t *testing.T) {
			extHome := t.TempDir()
			extEnv := map[string]string{
				"HOME":            extHome,
				"XDG_CONFIG_HOME": filepath.Join(extHome, ".config"),
			}
			extUserCfg, err := config.UserConfigPath(config.ResolveOptions{HomeDir: extHome, Env: extEnv})
			if err != nil {
				t.Fatalf("UserConfigPath: %v", err)
			}
			writeTestFile(t, extUserCfg, `[stewardkit]
profile = "strict"

[stewardkit.projectless]
state_mode = "external"
`, 0o600)
			extOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: extHome, Env: extEnv}

			for _, cmd := range []string{
				"stewardkit findings record --id F-1 --status open --summary test",
				"stewardkit nits add --category docs --summary polish",
			} {
				if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
					Cwd:       gRepo,
					AgentType: "documentation",
					ToolName:  "Bash",
					ToolInput: map[string]any{"command": cmd},
				}), extOpts); err != nil || dec.Decision != GuardDecisionAllow {
					t.Errorf("global external documentation Bash %q = (%+v, %v), want allow", cmd, dec, err)
				}
			}

			for _, cmd := range []string{
				"stewardkit init",
				"stewardkit sync",
				fmt.Sprintf("stewardkit findings record %s --id F-1 --status open --summary test", gRepo),
				"stewardkit nits add --nits-dir docs/nits --category docs --summary polish",
			} {
				if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
					Cwd:       gRepo,
					AgentType: "documentation",
					ToolName:  "Bash",
					ToolInput: map[string]any{"command": cmd},
				}), extOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
					t.Errorf("global external documentation Bash %q = (%+v, %v), want deny/subagent_write_authority", cmd, dec, err)
				}
			}

			for _, p := range []string{
				filepath.Join(gRepo, "docs", "findings.md"),
				filepath.Join(gRepo, "docs", "nits", "docs.md"),
			} {
				if dec, err := EvaluateGuard(ctx, gRepo, mustJSON(t, GuardInput{
					Cwd:       gRepo,
					AgentType: "documentation",
					ToolName:  "Write",
					ToolInput: map[string]any{"file_path": p},
				}), extOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
					t.Errorf("global external documentation Write %q = (%+v, %v), want deny/subagent_write_authority", p, dec, err)
				}
			}
		})
	})

	// 11. R9-CR-1: Separate explicit reserved-workflow bindings from passive mentions.
	t.Run("r9_cr_1_passive_reserved_steward_ref_vs_explicit_binding", func(t *testing.T) {
		// (a) Legitimately bound specialist with passive bundled workflow skill target on another line
		// under a multi-line pathless citation template -> ALLOWED.
		multilinePassivePrompt := "Read .stewardkit/specialists/backend/SKILL.md first.\n" +
			"Cite Loaded skill: stewardkit-tailored-backend [tailored] at the top of your reply.\n" +
			"Update skills/steward-orchestrate/SKILL.md to clarify the workflow step."
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"model": "standard", "prompt": multilinePassivePrompt},
		}), opts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("R9-CR-1 multiline passive reserved steward target = (%+v, %v), want allow", dec, err)
		}

		// (b) Legitimately bound specialist with bundled workflow skill mentioned BEFORE a pathless
		// citation on the same line (prefixPaths) -> ALLOWED.
		sameLinePrefixPrompt := "Edit skills/steward-orchestrate/SKILL.md after reading .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend."
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"model": "standard", "prompt": sameLinePrefixPrompt},
		}), opts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("R9-CR-1 same-line prefixPaths reserved steward target = (%+v, %v), want allow", dec, err)
		}

		// (c) Explicit citation of a bundled workflow skill alongside a legitimate specialist -> DENIED (unbound_subagent_spawn).
		explicitDualPrompt := "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md).\n" +
			"Also cite Loaded skill: steward-orchestrate (skills/steward-orchestrate/SKILL.md)."
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName:  "Agent",
			ToolInput: map[string]any{"model": "standard", "prompt": explicitDualPrompt},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "unbound_subagent_spawn" {
			t.Errorf("R9-CR-1 explicit reserved steward citation alongside valid specialist = (%+v, %v), want deny/unbound_subagent_spawn", dec, err)
		}

		// (d) Prompt with ONLY a bundled workflow skill (no valid specialist) -> DENIED.
		for _, tc := range []struct {
			name   string
			prompt string
		}{
			{
				name:   "only_reserved_explicit",
				prompt: "Read skills/steward-orchestrate/SKILL.md and cite Loaded skill: steward-orchestrate (skills/steward-orchestrate/SKILL.md).",
			},
			{
				name:   "only_reserved_prefix",
				prompt: "Read skills/steward-orchestrate/SKILL.md and cite Loaded skill: steward-orchestrate.",
			},
		} {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"model": "standard", "prompt": tc.prompt},
			}), opts); err != nil || dec.Decision != GuardDecisionDeny || (dec.Rule != "unbound_subagent_spawn" && dec.Rule != "subagent_domain_mismatch") {
				t.Errorf("R9-CR-1 %s = (%+v, %v), want deny/(unbound_subagent_spawn|subagent_domain_mismatch)", tc.name, dec, err)
			}
		}
	})

	// 12. R9-SEC-1: Propagate unsafe symlink/non-regular errors for the 3 specialist surfaces.
	t.Run("r9_sec_1_unsafe_specialist_surface_symlink_and_nonregular", func(t *testing.T) {
		profiles := []struct {
			name string
			opts GuardOptions
		}{
			{name: "strict", opts: opts},
			{name: "light", opts: lightOpts},
		}

		// Plain nonexistent specialist path paired with a valid specialist -> NOT flagged as invalid_specialist_skill.
		for _, prof := range profiles {
			prompt := "Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md)\n" +
				"Loaded skill: missing (.stewardkit/specialists/does-not-exist/SKILL.md)\n" +
				"Check backend service."
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"model": "standard", "prompt": prompt},
			}), prof.opts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("R9-SEC-1 [%s] nonexistent paired with valid specialist = (%+v, %v), want allow", prof.name, dec, err)
			}
		}

		// Non-regular (directory) repo specialist paired with valid specialist -> deny/invalid_specialist_skill across strict & light.
		dirSpec := filepath.Join(repo, ".stewardkit", "specialists", "nonreg-dir", "SKILL.md")
		if err := os.MkdirAll(dirSpec, 0o755); err != nil {
			t.Fatalf("mkdir nonreg-dir/SKILL.md: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(dirSpec)) })
		for _, prof := range profiles {
			prompt := "Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md)\n" +
				"Loaded skill: nonreg-dir (.stewardkit/specialists/nonreg-dir/SKILL.md)\n" +
				"Check backend service."
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"model": "standard", "prompt": prompt},
			}), prof.opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R9-SEC-1 [%s] non-regular dir repo specialist = (%+v, %v), want deny/invalid_specialist_skill", prof.name, dec, err)
			}
		}

		if runtime.GOOS != "windows" {
			outsideTarget := filepath.Join(home, "r9-sec-1-outside.md")
			writeTestFile(t, outsideTarget, makeValidGuardSpecialistSkill("sym-repo", "", "standard", "medium"), 0o644)

			// (a) Symlinked repo specialist paired with valid specialist in strict & light -> deny/invalid_specialist_skill.
			symRepoDir := filepath.Join(repo, ".stewardkit", "specialists", "sym-repo")
			if err := os.MkdirAll(symRepoDir, 0o755); err != nil {
				t.Fatalf("mkdir sym-repo: %v", err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(symRepoDir) })
			if err := os.Symlink(outsideTarget, filepath.Join(symRepoDir, "SKILL.md")); err != nil {
				t.Fatalf("symlink sym-repo/SKILL.md: %v", err)
			}
			for _, prof := range profiles {
				prompt := "Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md)\n" +
					"Loaded skill: sym-repo (.stewardkit/specialists/sym-repo/SKILL.md)\n" +
					"Check backend service."
				if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					ToolName:  "Agent",
					ToolInput: map[string]any{"model": "standard", "prompt": prompt},
				}), prof.opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
					t.Errorf("R9-SEC-1 [%s] symlink repo specialist = (%+v, %v), want deny/invalid_specialist_skill", prof.name, dec, err)
				}
			}

			// (b) Symlinked tailored cache specialist paired with valid specialist in strict & light -> deny/invalid_specialist_skill.
			cacheSymDir := filepath.Join(home, ".cache", "stewardkit", "tailored", "test-hash", "sym-cache")
			if err := os.MkdirAll(cacheSymDir, 0o755); err != nil {
				t.Fatalf("mkdir sym-cache: %v", err)
			}
			cacheSymSkill := filepath.Join(cacheSymDir, "SKILL.md")
			if err := os.Symlink(outsideTarget, cacheSymSkill); err != nil {
				t.Fatalf("symlink sym-cache/SKILL.md: %v", err)
			}
			for _, prof := range profiles {
				prompt := fmt.Sprintf(
					"Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md)\nLoaded skill: sym-cache (%s)\nCheck backend service.",
					cacheSymSkill,
				)
				if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					ToolName:  "Agent",
					ToolInput: map[string]any{"model": "standard", "prompt": prompt},
				}), prof.opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
					t.Errorf("R9-SEC-1 [%s] symlink cache specialist = (%+v, %v), want deny/invalid_specialist_skill", prof.name, dec, err)
				}
			}

			// (c) Specialist Author prompt with symlinked specialist-author/SKILL.md (strict & light)
			// or targeting a symlinked repo specialist file (light) -> deny/invalid_specialist_skill.
			authorCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
			if err != nil {
				t.Fatalf("config.Load: %v", err)
			}
			authorCfg.Specialists.Storage = "repo"
			authorCfg.Specialists.TailorMissing = "auto"
			authorOpts := opts
			authorOpts.Config = authorCfg
			authorLightCfg := *authorCfg
			authorLightCfg.Profile = "light"
			authorLightCfg.RequireSpecialistSkills = false
			authorLightOpts := opts
			authorLightOpts.Config = &authorLightCfg

			symAuthorDir := filepath.Join(home, ".claude", "skills", "specialist-author")
			if err := os.MkdirAll(symAuthorDir, 0o755); err != nil {
				t.Fatalf("mkdir sym specialist-author: %v", err)
			}
			symAuthorSkill := filepath.Join(symAuthorDir, "SKILL.md")
			_ = os.Remove(symAuthorSkill)
			if err := os.Symlink(outsideTarget, symAuthorSkill); err != nil {
				t.Fatalf("symlink specialist-author/SKILL.md: %v", err)
			}
			t.Cleanup(func() { _ = os.Remove(symAuthorSkill) })

			authorRefSymPrompt := fmt.Sprintf(
				"Act as Specialist Author: run stewardkit skills tailor-brief and stewardkit skills validate to update .stewardkit/specialists/backend/SKILL.md. Follow %s.",
				symAuthorSkill,
			)
			for _, prof := range []struct {
				name string
				opts GuardOptions
			}{
				{name: "strict", opts: authorOpts},
				{name: "light", opts: authorLightOpts},
			} {
				if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					ToolName:  "Agent",
					ToolInput: map[string]any{"model": "standard", "prompt": authorRefSymPrompt},
				}), prof.opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
					t.Errorf("R9-SEC-1 [%s] Specialist Author referencing symlink specialist-author/SKILL.md = (%+v, %v), want deny/invalid_specialist_skill", prof.name, dec, err)
				}
			}

			authorSymTargetPrompt := "Act as Specialist Author: run stewardkit skills tailor-brief and stewardkit skills validate to update .stewardkit/specialists/sym-repo/SKILL.md."
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"model": "standard", "prompt": authorSymTargetPrompt},
			}), authorLightOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R9-SEC-1 [light] Specialist Author targeting symlink repo specialist = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
			}
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"model": "standard", "prompt": authorSymTargetPrompt},
			}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R9-SEC-1 [strict] Specialist Author targeting symlink repo specialist = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
			}
		}
	})

	// 13. R10-F1: Non-bypassable unsafeSkillReason hoisted before `if enforced` (strict + allow-once --action all).
	t.Run("r10_f1_hoisted_unsafe_skill_non_bypassable_with_allow_once", func(t *testing.T) {
		r10Repo, r10Home, r10Env := initTestGitRepo(t, strictTOML)
		r10Opts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: r10Home, Env: r10Env}
		if _, err := sweepreceipt.GrantAllowOnce(ctx, r10Repo, sweepreceipt.AllowOnceOptions{
			Action: sweepreceipt.AllowActionAll, Reason: "test r10-f1 non-bypassable", HomeDir: r10Home, Env: r10Env,
		}); err != nil {
			t.Fatalf("GrantAllowOnce: %v", err)
		}

		// Non-regular directory sole repo specialist -> deny/invalid_specialist_skill even with allow-once --action all.
		dirSpec := filepath.Join(r10Repo, ".stewardkit", "specialists", "nonreg-sole", "SKILL.md")
		if err := os.MkdirAll(dirSpec, 0o755); err != nil {
			t.Fatalf("mkdir nonreg-sole/SKILL.md: %v", err)
		}
		if dec, err := EvaluateGuard(ctx, r10Repo, mustJSON(t, GuardInput{
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "standard",
				"prompt": "Read .stewardkit/specialists/nonreg-sole/SKILL.md and cite Loaded skill: nonreg-sole.",
			},
		}), r10Opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
			t.Errorf("R10-F1 [strict+allow-once] sole non-regular repo specialist = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
		}

		if runtime.GOOS != "windows" {
			outsideTarget := filepath.Join(r10Home, "r10-f1-outside.md")
			writeTestFile(t, outsideTarget, makeValidGuardSpecialistSkill("sym-sole", "", "standard", "medium"), 0o644)

			symRepoDir := filepath.Join(r10Repo, ".stewardkit", "specialists", "sym-sole")
			if err := os.MkdirAll(symRepoDir, 0o755); err != nil {
				t.Fatalf("mkdir sym-sole: %v", err)
			}
			if err := os.Symlink(outsideTarget, filepath.Join(symRepoDir, "SKILL.md")); err != nil {
				t.Fatalf("symlink sym-sole/SKILL.md: %v", err)
			}
			if dec, err := EvaluateGuard(ctx, r10Repo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "standard",
					"prompt": "Read .stewardkit/specialists/sym-sole/SKILL.md and cite Loaded skill: sym-sole.",
				},
			}), r10Opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R10-F1 [strict+allow-once] sole symlink repo specialist = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
			}

			cacheSymDir := filepath.Join(r10Home, ".cache", "stewardkit", "tailored", "r10-hash", "sym-cache-sole")
			if err := os.MkdirAll(cacheSymDir, 0o755); err != nil {
				t.Fatalf("mkdir sym-cache-sole: %v", err)
			}
			cacheSymSkill := filepath.Join(cacheSymDir, "SKILL.md")
			if err := os.Symlink(outsideTarget, cacheSymSkill); err != nil {
				t.Fatalf("symlink sym-cache-sole/SKILL.md: %v", err)
			}
			if dec, err := EvaluateGuard(ctx, r10Repo, mustJSON(t, GuardInput{
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "standard",
					"prompt": fmt.Sprintf("Read %s and cite Loaded skill: sym-cache-sole.", cacheSymSkill),
				},
			}), r10Opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R10-F1 [strict+allow-once] sole symlink cache specialist = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
			}

			authorCfg, err := config.Load(ctx, r10Repo, config.LoadOptions{HomeDir: r10Home, Env: r10Env})
			if err != nil {
				t.Fatalf("config.Load: %v", err)
			}
			authorCfg.Specialists.Storage = "repo"
			authorCfg.Specialists.TailorMissing = "auto"
			authorOpts := r10Opts
			authorOpts.Config = authorCfg
			authorSymTargetPrompt := "Act as Specialist Author: run stewardkit skills tailor-brief and stewardkit skills validate to update .stewardkit/specialists/sym-sole/SKILL.md."
			if dec, err := EvaluateGuard(ctx, r10Repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"model": "standard", "prompt": authorSymTargetPrompt},
			}), authorOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R10-F1 [strict+allow-once] authorSymTargetPrompt = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
			}
		}
	})

	// 14. R10-F2: Prompt-less swarm tasks still inspect taskTexts for invalid/unsafe skills and model floor.
	t.Run("r10_f2_promptless_swarm_tasks_inspected", func(t *testing.T) {
		profiles := []struct {
			name string
			opts GuardOptions
		}{
			{name: "strict", opts: opts},
			{name: "light", opts: lightOpts},
		}

		// (a) Prompt-less swarm tasks referencing a Gate-E-invalid repo specialist -> deny/invalid_specialist_skill across strict & light.
		for _, prof := range profiles {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName: "swarm",
				ToolInput: map[string]any{
					"action": "add",
					"model":  "standard",
					"tasks": []any{
						"Loaded skill: broken-stub (.stewardkit/specialists/broken-stub/SKILL.md)\nFix bug.",
					},
				},
			}), prof.opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R10-F2 [%s] prompt-less swarm tasks with invalid repo specialist = (%+v, %v), want deny/invalid_specialist_skill", prof.name, dec, err)
			}
		}

		// (b) Prompt-less swarm tasks referencing a symlinked repo specialist -> deny/invalid_specialist_skill across strict & light.
		if runtime.GOOS != "windows" {
			outsideTarget := filepath.Join(home, "r10-f2-outside.md")
			writeTestFile(t, outsideTarget, makeValidGuardSpecialistSkill("sym-task", "", "standard", "medium"), 0o644)
			symTaskDir := filepath.Join(repo, ".stewardkit", "specialists", "sym-task")
			if err := os.MkdirAll(symTaskDir, 0o755); err != nil {
				t.Fatalf("mkdir sym-task: %v", err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(symTaskDir) })
			if err := os.Symlink(outsideTarget, filepath.Join(symTaskDir, "SKILL.md")); err != nil {
				t.Fatalf("symlink sym-task/SKILL.md: %v", err)
			}
			for _, prof := range profiles {
				if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					ToolName: "swarm",
					ToolInput: map[string]any{
						"action": "add",
						"model":  "standard",
						"tasks": []any{
							"Loaded skill: sym-task (.stewardkit/specialists/sym-task/SKILL.md)\nInspect module.",
						},
					},
				}), prof.opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
					t.Errorf("R10-F2 [%s] prompt-less swarm tasks with symlink repo specialist = (%+v, %v), want deny/invalid_specialist_skill", prof.name, dec, err)
				}
			}
		}

		// (c) Prompt-less swarm tasks citing security-audit with under-floor model (Global Mode standard profile) -> deny/model_below_floor.
		secDir := filepath.Join(repo, ".stewardkit", "specialists", "security-audit")
		writeTestFile(t, filepath.Join(secDir, "SKILL.md"), makeValidGuardSpecialistSkill("security-audit", "", "flagship", "high"), 0o644)
		t.Cleanup(func() { _ = os.RemoveAll(secDir) })
		globalStdCfg := *lightCfg
		globalStdCfg.Mode = config.ModeGlobal
		globalStdCfg.Profile = "standard"
		globalStdCfg.RequireSpecialistSkills = false
		globalStdOpts := opts
		globalStdOpts.Config = &globalStdCfg
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"model":  "lightweight",
				"tasks": []any{
					"Loaded skill: stewardkit-tailored-security-audit (.stewardkit/specialists/security-audit/SKILL.md) [tailored]\nAudit auth.",
				},
			},
		}), globalStdOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_below_floor" {
			t.Errorf("R10-F2 [global/standard] prompt-less swarm tasks citing security-audit with under-floor model = (%+v, %v), want deny/model_below_floor", dec, err)
		}
	})

	// 15. R10-F3: Symlinked external specialist-author skill rejected across swarm tasks and paired Agent prompts.
	t.Run("r10_f3_symlink_external_specialist_author_in_tasks_and_paired_agent", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks require elevated privileges on Windows")
		}
		outsideTarget := filepath.Join(home, "r10-f3-outside.md")
		writeTestFile(t, outsideTarget, makeValidGuardSpecialistSkill("specialist-author", "", "standard", "medium"), 0o644)

		symAuthorDir := filepath.Join(home, ".claude", "skills", "specialist-author")
		if err := os.MkdirAll(symAuthorDir, 0o755); err != nil {
			t.Fatalf("mkdir sym specialist-author: %v", err)
		}
		symAuthorSkill := filepath.Join(symAuthorDir, "SKILL.md")
		_ = os.Remove(symAuthorSkill)
		if err := os.Symlink(outsideTarget, symAuthorSkill); err != nil {
			t.Fatalf("symlink specialist-author/SKILL.md: %v", err)
		}
		t.Cleanup(func() { _ = os.Remove(symAuthorSkill) })

		authorCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		authorCfg.Specialists.Storage = "repo"
		authorCfg.Specialists.TailorMissing = "auto"
		authorOpts := opts
		authorOpts.Config = authorCfg
		authorLightCfg := *authorCfg
		authorLightCfg.Profile = "light"
		authorLightCfg.RequireSpecialistSkills = false
		authorLightOpts := opts
		authorLightOpts.Config = &authorLightCfg

		profiles := []struct {
			name string
			opts GuardOptions
		}{
			{name: "strict", opts: authorOpts},
			{name: "light", opts: authorLightOpts},
		}

		// (a) Symlinked external specialist-author cited in swarm tasks alongside a valid Specialist Author brief.
		validAuthorBrief := "Act as Specialist Author: run stewardkit skills tailor-brief and stewardkit skills validate to update .stewardkit/specialists/backend/SKILL.md."
		for _, prof := range profiles {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName: "swarm",
				ToolInput: map[string]any{
					"action": "add",
					"model":  "standard",
					"brief":  validAuthorBrief,
					"tasks": []any{
						fmt.Sprintf("Loaded skill: specialist-author (%s)\nTailor backend.", symAuthorSkill),
					},
				},
			}), prof.opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R10-F3 [%s] symlink external specialist-author in swarm tasks = (%+v, %v), want deny/invalid_specialist_skill", prof.name, dec, err)
			}
		}

		// (b) Symlinked external specialist-author paired on a second Loaded skill: line with a valid repo specialist in a normal Agent prompt.
		pairedPrompt := fmt.Sprintf(
			"Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md)\nLoaded skill: specialist-author (%s)\nCheck backend service.",
			symAuthorSkill,
		)
		for _, prof := range profiles {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Agent",
				ToolInput: map[string]any{"model": "standard", "prompt": pairedPrompt},
			}), prof.opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R10-F3 [%s] symlink external specialist-author paired in Agent prompt = (%+v, %v), want deny/invalid_specialist_skill", prof.name, dec, err)
			}
		}
	})

	// 16. R11-SEC-1: Nested swarm worker tasks symmetry (blocked_new_globs, Gate A-E, symlinks, bundling, model floor, git-workflow, >1 MiB cap, bare string tasks).
	t.Run("r11_sec_1_nested_worker_tasks_symmetry", func(t *testing.T) {
		blockedStrictCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		blockedStrictCfg.Bar.BlockedNewGlobs = []string{"internal/blocked/**"}
		blockedStrictOpts := opts
		blockedStrictOpts.Config = blockedStrictCfg

		blockedSingleCfg := *blockedStrictCfg
		blockedSingleCfg.OrchestrationMode = "single-agent"
		blockedSingleOpts := opts
		blockedSingleOpts.Config = &blockedSingleCfg

		backendPrompt := "Read .stewardkit/specialists/backend/SKILL.md first.\nCite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md)."

		// (a) bar.blocked_new_globs denial under both strict and single-agent for prompt+tasks and prompt-less worker tasks.
		for _, mode := range []struct {
			name string
			opts GuardOptions
		}{
			{name: "strict", opts: blockedStrictOpts},
			{name: "single-agent", opts: blockedSingleOpts},
		} {
			for _, tc := range []struct {
				name   string
				worker map[string]any
			}{
				{
					name: "prompt_and_tasks",
					worker: map[string]any{
						"model":  "standard",
						"prompt": backendPrompt,
						"tasks":  []any{"Create internal/blocked/new_parser.go"},
					},
				},
				{
					name: "promptless_tasks",
					worker: map[string]any{
						"model": "standard",
						"tasks": []any{"Create internal/blocked/new_parser.go"},
					},
				},
			} {
				dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					ToolName: "swarm",
					ToolInput: map[string]any{
						"action":  "add",
						"workers": []any{tc.worker},
					},
				}), mode.opts)
				wantRuleMatch := dec != nil && (dec.Rule == "blocked_new_globs" || (mode.name == "strict" && tc.name == "promptless_tasks" && strings.Contains(dec.Reason, "blocked_new_globs")))
				if err != nil || dec.Decision != GuardDecisionDeny || !wantRuleMatch {
					t.Errorf("R11-SEC-1 blocked_new_globs [%s/%s] = (%+v, %v), want deny/blocked_new_globs", mode.name, tc.name, dec, err)
				}
			}
		}

		// (b) Gate A-E broken & symlinked skill denial in nested worker tasks (both prompt+tasks and prompt-less).
		for _, tc := range []struct {
			name   string
			worker map[string]any
		}{
			{
				name: "prompt_and_tasks_broken",
				worker: map[string]any{
					"model":  "standard",
					"prompt": backendPrompt,
					"tasks":  []any{"Loaded skill: broken-stub (.stewardkit/specialists/broken-stub/SKILL.md)\nFix bug."},
				},
			},
			{
				name: "promptless_tasks_broken",
				worker: map[string]any{
					"model": "standard",
					"tasks": []any{"Read .stewardkit/specialists/broken-stub/SKILL.md\nFix bug."},
				},
			},
		} {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName: "swarm",
				ToolInput: map[string]any{
					"action":  "add",
					"workers": []any{tc.worker},
				},
			}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R11-SEC-1 broken [%s] = (%+v, %v), want deny/invalid_specialist_skill", tc.name, dec, err)
			}
		}

		if runtime.GOOS != "windows" {
			outsideTarget := filepath.Join(home, "r11-sec1-outside.md")
			writeTestFile(t, outsideTarget, makeValidGuardSpecialistSkill("sym-nested", "", "standard", "medium"), 0o644)
			symDir := filepath.Join(repo, ".stewardkit", "specialists", "sym-nested")
			if err := os.MkdirAll(symDir, 0o755); err != nil {
				t.Fatalf("mkdir sym-nested: %v", err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(symDir) })
			if err := os.Symlink(outsideTarget, filepath.Join(symDir, "SKILL.md")); err != nil {
				t.Fatalf("symlink sym-nested/SKILL.md: %v", err)
			}
			for _, worker := range []map[string]any{
				{
					"model":  "standard",
					"prompt": backendPrompt,
					"tasks":  []any{"Loaded skill: sym-nested (.stewardkit/specialists/sym-nested/SKILL.md)"},
				},
				{
					"model": "standard",
					"tasks": []any{"Read .stewardkit/specialists/sym-nested/SKILL.md"},
				},
			} {
				if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
					ToolName: "swarm",
					ToolInput: map[string]any{
						"action":  "add",
						"workers": []any{worker},
					},
				}), lightOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
					t.Errorf("R11-SEC-1 symlink nested worker = (%+v, %v), want deny/invalid_specialist_skill", dec, err)
				}
			}
		}

		// (c) Multi-domain bundling & model_below_floor in nested worker tasks.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"workers": []any{
					map[string]any{
						"model":  "flagship",
						"prompt": backendPrompt,
						"tasks":  []any{"Loaded skill: stewardkit-tailored-architect (.stewardkit/specialists/architect/SKILL.md)\nReview arch."},
					},
				},
			},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("R11-SEC-1 nested worker multi-domain bundling = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		globalStdCfg := *lightCfg
		globalStdCfg.Mode = config.ModeGlobal
		globalStdCfg.Profile = "standard"
		globalStdCfg.RequireSpecialistSkills = false
		globalStdOpts := opts
		globalStdOpts.Config = &globalStdCfg
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"workers": []any{
					map[string]any{
						"model": "lightweight",
						"tasks": []any{"Read .stewardkit/specialists/architect/SKILL.md\nDesign system."},
					},
				},
			},
		}), globalStdOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_below_floor" {
			t.Errorf("R11-SEC-1 nested worker promptless model_below_floor = (%+v, %v), want deny/model_below_floor", dec, err)
		}

		// (d) git-workflow mutating stewardkit command in nested worker tasks.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"workers": []any{
					map[string]any{
						"model":  "lightweight",
						"prompt": "Read .stewardkit/specialists/git-workflow/SKILL.md first.\nCite Loaded skill: stewardkit-tailored-git-workflow (.stewardkit/specialists/git-workflow/SKILL.md).",
						"tasks":  []any{"Run stewardkit sync before committing."},
					},
				},
			},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("R11-SEC-1 nested worker git-workflow mutating cmd = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		// (e) >1 MiB nested worker tasks cap denial.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"workers": []any{
					map[string]any{
						"model":  "standard",
						"prompt": backendPrompt,
						"tasks":  []any{strings.Repeat("a", maxSubagentPromptScanBytes+1)},
					},
				},
			},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("R11-SEC-1 nested worker >1 MiB tasks cap = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		// (f) Bare string "tasks": "..." handling (both top-level and nested worker).
		for _, tc := range []struct {
			name  string
			input map[string]any
		}{
			{
				name: "top_level_string_tasks",
				input: map[string]any{
					"action": "add",
					"model":  "standard",
					"tasks":  "Read .stewardkit/specialists/broken-stub/SKILL.md\nFix bug.",
				},
			},
			{
				name: "nested_worker_string_tasks",
				input: map[string]any{
					"action": "add",
					"workers": []any{
						map[string]any{
							"model": "standard",
							"tasks": "Read .stewardkit/specialists/broken-stub/SKILL.md\nFix bug.",
						},
					},
				},
			},
		} {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "swarm",
				ToolInput: tc.input,
			}), lightOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
				t.Errorf("R11-SEC-1 bare string tasks [%s] = (%+v, %v), want deny/invalid_specialist_skill", tc.name, dec, err)
			}
		}
	})

	// 17. R11-SEC-2: Prompt-less swarm tasks & Specialist Author brief+tasks split symmetry.
	t.Run("r11_sec_2_promptless_tasks_and_author_split_symmetry", func(t *testing.T) {
		r11Repo, r11Home, r11Env := initTestGitRepo(t, strictTOML)
		writeTestFile(t, filepath.Join(r11Repo, ".stewardkit", "specialists", "backend", "SKILL.md"), makeValidGuardSpecialistSkill("backend", "", "standard", "medium"), 0o644)
		writeTestFile(t, filepath.Join(r11Repo, ".stewardkit", "specialists", "git-workflow", "SKILL.md"), makeValidGuardSpecialistSkill("git-workflow", "", "lightweight", "low"), 0o644)
		writeTestFile(t, filepath.Join(r11Repo, ".stewardkit", "specialists", "security-audit", "SKILL.md"), makeValidGuardSpecialistSkill("security-audit", "", "flagship", "high"), 0o644)
		writeTestFile(t, filepath.Join(r11Repo, ".stewardkit", "specialists", "broken-stub", "SKILL.md"), "---\nname: broken-stub\n---\n# Broken\n", 0o644)

		r11StrictCfg, err := config.Load(ctx, r11Repo, config.LoadOptions{HomeDir: r11Home, Env: r11Env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		r11StrictCfg.Specialists.Storage = "repo"
		r11StrictCfg.Specialists.TailorMissing = "auto"
		r11StrictOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: r11Home, Env: r11Env, Config: r11StrictCfg}

		r11LightCfg := *r11StrictCfg
		r11LightCfg.Profile = "light"
		r11LightCfg.RequireSpecialistSkills = false
		r11LightOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: r11Home, Env: r11Env, Config: &r11LightCfg}

		r11GlobalCfg := *r11StrictCfg
		r11GlobalCfg.Mode = config.ModeGlobal
		r11GlobalCfg.Profile = "standard"
		r11GlobalCfg.RequireSpecialistSkills = false
		r11GlobalOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: r11Home, Env: r11Env, Config: &r11GlobalCfg}

		grantAll := func() {
			if _, err := sweepreceipt.GrantAllowOnce(ctx, r11Repo, sweepreceipt.AllowOnceOptions{
				Action:  sweepreceipt.AllowActionAll,
				Reason:  "r11-sec-2-test",
				HomeDir: r11Home,
				Env:     r11Env,
			}); err != nil {
				t.Fatalf("GrantAllowOnce: %v", err)
			}
		}

		// (a) security-audit under lightweight model in Global Mode via bare path & 2-line pathless template.
		for _, task := range []string{
			"Read .stewardkit/specialists/security-audit/SKILL.md.\nCite Loaded skill: security-audit.",
			"Read .stewardkit/specialists/security-audit/SKILL.md and audit auth.",
		} {
			if dec, err := EvaluateGuard(ctx, r11Repo, mustJSON(t, GuardInput{
				ToolName: "swarm",
				ToolInput: map[string]any{
					"action": "add",
					"model":  "lightweight",
					"tasks":  []any{task},
				},
			}), r11GlobalOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_below_floor" {
				t.Errorf("R11-SEC-2 promptless security-audit floor (%q) = (%+v, %v), want deny/model_below_floor", task, dec, err)
			}
		}

		// (b) >64 passive skill flood in light via prompt-less swarm tasks -> deny/subagent_domain_mismatch.
		var floodBuf strings.Builder
		for i := 0; i <= maxSubagentSkillPathChecks+1; i++ {
			fmt.Fprintf(&floodBuf, "Read .stewardkit/specialists/dom-%03d/SKILL.md\n", i)
		}
		if dec, err := EvaluateGuard(ctx, r11Repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"model":  "standard",
				"tasks":  []any{floodBuf.String()},
			},
		}), r11LightOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("R11-SEC-2 promptless >64 passive flood in light = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		// (b2) >64 tasks items cap in resolveBoundInfo (prompt-less and trailing) trips skillCapExceeded cleanly without fan-out,
		// and >64 evalPrompts in evaluatePostToolUseSubagent fails safe to citation checking in O(1) time.
		manyTasks := make([]any, maxSubagentSkillPathChecks+1)
		for i := range manyTasks {
			manyTasks[i] = fmt.Sprintf("task slice %d", i)
		}
		if dec, err := EvaluateGuard(ctx, r11Repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"model":  "standard",
				"tasks":  manyTasks,
			},
		}), r11LightOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("R12-PERF promptless >64 tasks cap = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, r11Repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"model":  "standard",
				"brief":  "Read .stewardkit/specialists/backend/SKILL.md.\nCite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md).",
				"tasks":  manyTasks,
			},
		}), r11StrictOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("R12-PERF trailing >64 tasks cap = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		validAuthorBrief := "Act as Specialist Author: run stewardkit skills tailor-brief and stewardkit skills validate to update .stewardkit/specialists/backend/SKILL.md."
		manyAuthorTasks := make([]any, maxSubagentSkillPathChecks+1)
		for i := range manyAuthorTasks {
			manyAuthorTasks[i] = validAuthorBrief
		}
		r11PostOpts := GuardOptions{Event: GuardEventPostToolUse, HomeDir: r11Home, Env: r11Env, Config: r11StrictCfg}
		if dec, err := EvaluateGuard(ctx, r11Repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"tasks":  manyAuthorTasks,
			},
			ToolResponse: "Completed authoring without citing any skill.",
		}), r11PostOpts); err != nil || dec.Decision != GuardDecisionAllow || dec.AdditionalContext == "" {
			t.Errorf("R12-PERF PostToolUse >64 evalPrompts cap = (%+v, %v), want allow with citation advisory", dec, err)
		}

		// (c) Prompt-less swarm tasks using 2-line pathless citation template AND direct bare path read.
		brokenTaskTemplates := []struct {
			name string
			task string
		}{
			{
				name: "two_line_pathless_citation",
				task: "Read .stewardkit/specialists/broken-stub/SKILL.md.\nCite Loaded skill: broken-stub.",
			},
			{
				name: "bare_path_read",
				task: "Read .stewardkit/specialists/broken-stub/SKILL.md and fix the handler.",
			},
		}
		for _, tmpl := range brokenTaskTemplates {
			for _, prof := range []struct {
				name      string
				opts      GuardOptions
				allowOnce bool
			}{
				{name: "light", opts: r11LightOpts},
				{name: "global", opts: r11GlobalOpts},
				{name: "strict+allow-once", opts: r11StrictOpts, allowOnce: true},
			} {
				if prof.allowOnce {
					grantAll()
				}
				if dec, err := EvaluateGuard(ctx, r11Repo, mustJSON(t, GuardInput{
					ToolName: "swarm",
					ToolInput: map[string]any{
						"action": "add",
						"model":  "standard",
						"tasks":  []any{tmpl.task},
					},
				}), prof.opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
					t.Errorf("R11-SEC-2 broken promptless [%s/%s] = (%+v, %v), want deny/invalid_specialist_skill", tmpl.name, prof.name, dec, err)
				}
			}
		}

		// (d) Symlinked skill in prompt-less swarm tasks (2-line, bare path, and prompt-less Specialist Author task).
		if runtime.GOOS != "windows" {
			outsideTarget := filepath.Join(r11Home, "r11-sec2-outside.md")
			writeTestFile(t, outsideTarget, makeValidGuardSpecialistSkill("sym-r11", "", "standard", "medium"), 0o644)
			symDir := filepath.Join(r11Repo, ".stewardkit", "specialists", "sym-r11")
			if err := os.MkdirAll(symDir, 0o755); err != nil {
				t.Fatalf("mkdir sym-r11: %v", err)
			}
			if err := os.Symlink(outsideTarget, filepath.Join(symDir, "SKILL.md")); err != nil {
				t.Fatalf("symlink sym-r11/SKILL.md: %v", err)
			}

			for _, task := range []string{
				"Read .stewardkit/specialists/sym-r11/SKILL.md.\nCite Loaded skill: sym-r11.",
				"Read .stewardkit/specialists/sym-r11/SKILL.md and inspect.",
				"Act as Specialist Author: run stewardkit skills tailor-brief and stewardkit skills validate to update .stewardkit/specialists/sym-r11/SKILL.md.",
			} {
				for _, prof := range []struct {
					name      string
					opts      GuardOptions
					allowOnce bool
				}{
					{name: "light", opts: r11LightOpts},
					{name: "global", opts: r11GlobalOpts},
					{name: "strict+allow-once", opts: r11StrictOpts, allowOnce: true},
				} {
					if prof.allowOnce {
						grantAll()
					}
					if dec, err := EvaluateGuard(ctx, r11Repo, mustJSON(t, GuardInput{
						ToolName: "swarm",
						ToolInput: map[string]any{
							"action": "add",
							"model":  "standard",
							"tasks":  []any{task},
						},
					}), prof.opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" {
						t.Errorf("R11-SEC-2 symlink promptless [%s] (%q) = (%+v, %v), want deny/invalid_specialist_skill", prof.name, task, dec, err)
					}
				}
			}
		}

		// (e) Normal git-workflow brief + passive mention of another skill in tasks stays ALLOWED (decSwarmPassiveRO symmetry, without consuming allow-once).
		if dec, err := EvaluateGuard(ctx, r11Repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"model":  "lightweight",
				"brief":  "Read .stewardkit/specialists/git-workflow/SKILL.md first.\nCite Loaded skill: stewardkit-tailored-git-workflow (.stewardkit/specialists/git-workflow/SKILL.md).\nRun stewardkit check-bar --json.",
				"tasks":  []any{"Do not modify .stewardkit/specialists/backend/SKILL.md during commit."},
			},
		}), r11StrictOpts); err != nil || dec.Decision != GuardDecisionAllow || dec.AllowOnceConsumed {
			t.Errorf("R11-SEC-2 normal git-workflow passive mention in tasks = (%+v, %v), want allow without allow-once", dec, err)
		}
	})

	// 18. R11 PostToolUse symmetry: mixed Specialist Author brief + non-author nested worker vs worker-only Specialist Author swarm.
	t.Run("r11_post_tool_use_nested_worker_symmetry", func(t *testing.T) {
		postCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		postCfg.Specialists.Storage = "repo"
		postCfg.Specialists.TailorMissing = "auto"
		postOpts := GuardOptions{Event: GuardEventPostToolUse, HomeDir: home, Env: env, Config: postCfg}

		validAuthorBrief := "Act as Specialist Author: run stewardkit skills tailor-brief and stewardkit skills validate to update .stewardkit/specialists/backend/SKILL.md."

		// Mixed Specialist Author brief + non-author nested worker MUST still emit citation advisory.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"brief":  validAuthorBrief,
				"workers": []any{
					map[string]any{
						"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md).",
					},
				},
			},
			ToolResponse: "Completed work without citing any skill.",
		}), postOpts); err != nil || dec.Decision != GuardDecisionAllow || dec.AdditionalContext == "" {
			t.Errorf("R11 PostToolUse mixed author+non-author nested worker = (%+v, %v), want allow with citation advisory", dec, err)
		}

		// Worker-only Specialist Author swarm MUST NOT emit false-positive citation advisory.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			ToolName: "swarm",
			ToolInput: map[string]any{
				"action": "add",
				"workers": []any{
					map[string]any{
						"prompt": validAuthorBrief,
					},
				},
			},
			ToolResponse: "Authored and validated .stewardkit/specialists/backend/SKILL.md.",
		}), postOpts); err != nil || dec.Decision != GuardDecisionAllow || dec.AdditionalContext != "" {
			t.Errorf("R11 PostToolUse worker-only Specialist Author swarm = (%+v, %v), want allow with empty AdditionalContext", dec, err)
		}
	})

	// 19. CIFIX-SEC-1: Windows NTFS ADS (:$DATA / ::$DATA) & trailing dots/spaces in config anti-tamper.
	t.Run("cifix_sec_1_windows_ntfs_config_anti_tamper", func(t *testing.T) {
		winCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		winRepo := `C:\repo`
		winAppData := `C:\Users\u\AppData\Roaming`
		winOpts := GuardOptions{
			Event:    GuardEventPreToolUse,
			HomeDir:  `C:\Users\u`,
			Env:      map[string]string{"APPDATA": winAppData},
			Platform: "windows",
			Config:   winCfg,
		}

		winTamperTargets := []string{
			`.stewardkit.local.toml:$DATA`,
			`.stewardkit.local.toml::$DATA`,
			`.stewardkit.local.toml.`,
			`.stewardkit.local.toml .`,
			`.stewardkit.local.toml.:$DATA`,
			`\\?\` + winRepo + `\.stewardkit.local.toml:$DATA`,
			winAppData + `\stewardkit\config.toml:$DATA`,
			winAppData + `\stewardkit\config.toml::$DATA`,
			winAppData + `\stewardkit\config.toml.`,
			winAppData + `\stewardkit\config.toml .`,
			winAppData + `\stewardkit.\config.toml`,
			`\\?\` + winAppData + `\stewardkit\config.toml:$DATA`,
		}

		for _, target := range winTamperTargets {
			patch := "*** Begin Patch\n*** Update File: " + target + "\n@@\n-a\n+b\n*** End Patch\n"
			for _, tc := range []struct {
				tool  string
				input GuardInput
			}{
				{
					tool: "Write",
					input: GuardInput{
						Cwd:       winRepo,
						AgentType: "backend",
						ToolName:  "Write",
						ToolInput: map[string]any{"file_path": target},
					},
				},
				{
					tool: "apply_patch",
					input: GuardInput{
						Cwd:       winRepo,
						AgentType: "backend",
						ToolName:  "apply_patch",
						ToolInput: map[string]any{"input": patch},
					},
				},
				{
					tool: "Bash_redir",
					input: GuardInput{
						Cwd:       winRepo,
						AgentType: "backend",
						ToolName:  "Bash",
						ToolInput: map[string]any{"command": "echo x > '" + target + "'"},
					},
				},
				{
					tool: "Bash_tee",
					input: GuardInput{
						Cwd:       winRepo,
						AgentType: "backend",
						ToolName:  "Bash",
						ToolInput: map[string]any{"command": "echo x | tee '" + target + "'"},
					},
				},
			} {
				dec, err := EvaluateGuard(ctx, winRepo, mustJSON(t, tc.input), winOpts)
				if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
					t.Errorf("CIFIX-SEC-1 windows %s %q = (%+v, %v), want deny/git_hook_bypass", tc.tool, target, dec, err)
				}
			}
		}

		// Negative controls (no false positives):
		// Windows: .stewardkit.local.toml.bak and sub/.stewardkit.local.toml:$DATA must NOT be denied as git_hook_bypass.
		for _, safeTarget := range []string{`.stewardkit.local.toml.bak`, `sub/.stewardkit.local.toml:$DATA`} {
			dec, err := EvaluateGuard(ctx, winRepo, mustJSON(t, GuardInput{
				Cwd:       winRepo,
				AgentType: "backend",
				ToolName:  "Write",
				ToolInput: map[string]any{"file_path": safeTarget},
			}), winOpts)
			if err != nil || (dec.Decision == GuardDecisionDeny && dec.Rule == "git_hook_bypass") {
				t.Errorf("CIFIX-SEC-1 windows negative control %q = (%+v, %v), must not deny/git_hook_bypass", safeTarget, dec, err)
			}
		}

		// POSIX (Platform: "linux"): .stewardkit.local.toml. and .stewardkit.local.toml:$DATA must NOT be denied as git_hook_bypass.
		linuxOpts := GuardOptions{
			Event:    GuardEventPreToolUse,
			HomeDir:  home,
			Env:      env,
			Platform: "linux",
			Config:   winCfg,
		}
		for _, posixTarget := range []string{`.stewardkit.local.toml.`, `.stewardkit.local.toml:$DATA`} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				AgentType: "backend",
				ToolName:  "Write",
				ToolInput: map[string]any{"file_path": posixTarget},
			}), linuxOpts)
			if err != nil || (dec.Decision == GuardDecisionDeny && dec.Rule == "git_hook_bypass") {
				t.Errorf("CIFIX-SEC-1 linux negative control %q = (%+v, %v), must not deny/git_hook_bypass", posixTarget, dec, err)
			}
		}
	})

	// 20. WIN-NTFS-1..6: Whole-class Windows NTFS ADS & trailing dot/space normalization across all PreToolUse sinks.
	t.Run("win_ntfs_whole_class_all_sinks", func(t *testing.T) {
		baseCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		testCfg := *baseCfg
		testCfg.Bar.ProtectedFiles = []string{"docs/intent.md", "docs/spec.md"}
		testCfg.Bar.BlockedNewGlobs = []string{"**/*_secret.go", "restricted/**"}
		testCfg.Git.BlockedStagedGlobs = []string{"**/.env", "**/*.pem", "**/secret.key"}

		globalCfg := testCfg
		globalCfg.Mode = config.ModeGlobal
		globalCfg.Docs.Findings = "docs/findings.md"

		winRepo := `C:\repo`
		winOpts := GuardOptions{
			Event:    GuardEventPreToolUse,
			HomeDir:  `C:\Users\u`,
			Env:      map[string]string{"APPDATA": `C:\Users\u\AppData\Roaming`},
			Platform: "windows",
			Config:   &testCfg,
		}
		winGlobalOpts := winOpts
		winGlobalOpts.Config = &globalCfg
		linuxOpts := GuardOptions{
			Event:    GuardEventPreToolUse,
			HomeDir:  home,
			Env:      env,
			Platform: "linux",
			Config:   &testCfg,
		}

		evalWriteAndPatch := func(t *testing.T, root, agent, target string, gOpts GuardOptions) (writeDec, patchDec *GuardDecision) {
			t.Helper()
			var err error
			writeDec, err = EvaluateGuard(ctx, root, mustJSON(t, GuardInput{
				Cwd:       root,
				AgentType: agent,
				ToolName:  "Write",
				ToolInput: map[string]any{"file_path": target},
			}), gOpts)
			if err != nil {
				t.Fatalf("Write %q err: %v", target, err)
			}
			patch := "*** Begin Patch\n*** Update File: " + target + "\n@@\n-a\n+b\n*** End Patch\n"
			patchDec, err = EvaluateGuard(ctx, root, mustJSON(t, GuardInput{
				Cwd:       root,
				AgentType: agent,
				ToolName:  "apply_patch",
				ToolInput: map[string]any{"input": patch},
			}), gOpts)
			if err != nil {
				t.Fatalf("apply_patch %q err: %v", target, err)
			}
			return writeDec, patchDec
		}

		// WIN-NTFS-1: WriteAuthorityDocsOnly forbidden paths (Project + Global Mode).
		for _, target := range []string{
			`.stewardkit.toml:$DATA`,
			`main.go:$DATA`,
			`newfile.go.`,
			`.github./workflows/ci.yml`,
			`.stewardkit/specialists/backend/SKILL.md:$DATA`,
		} {
			wd, pd := evalWriteAndPatch(t, winRepo, "documentation", target, winOpts)
			if wd.Decision != GuardDecisionDeny || wd.Rule != "subagent_write_authority" {
				t.Errorf("WIN-NTFS-1 windows Write %q = %+v, want deny/subagent_write_authority", target, wd)
			}
			if pd.Decision != GuardDecisionDeny || pd.Rule != "subagent_write_authority" {
				t.Errorf("WIN-NTFS-1 windows apply_patch %q = %+v, want deny/subagent_write_authority", target, pd)
			}
		}
		if wd, pd := evalWriteAndPatch(t, repo, "documentation", `docs/findings.md:$DATA`, winGlobalOpts); wd.Decision != GuardDecisionDeny || wd.Rule != "subagent_write_authority" || pd.Decision != GuardDecisionDeny || pd.Rule != "subagent_write_authority" {
			t.Errorf("WIN-NTFS-1 windows global docs/findings.md:$DATA = (%+v, %+v), want deny/subagent_write_authority", wd, pd)
		}
		if wd, pd := evalWriteAndPatch(t, winRepo, "documentation", `docs/guide.md`, winOpts); wd.Decision != GuardDecisionAllow || pd.Decision != GuardDecisionAllow {
			t.Errorf("WIN-NTFS-1 windows benign docs/guide.md = (%+v, %+v), want allow/allow", wd, pd)
		}
		for _, target := range []string{`main.go:$DATA`, `.stewardkit.toml:$DATA`} {
			if wd, pd := evalWriteAndPatch(t, repo, "documentation", target, linuxOpts); (wd.Decision == GuardDecisionDeny && wd.Rule == "subagent_write_authority") || (pd.Decision == GuardDecisionDeny && pd.Rule == "subagent_write_authority") {
				t.Errorf("WIN-NTFS-1 linux negative control %q = (%+v, %+v), must not deny/subagent_write_authority", target, wd, pd)
			}
		}

		// WIN-NTFS-2: bar.protected_files (Write + apply_patch).
		for _, target := range []string{`docs/intent.md:$DATA`, `docs/intent.md.`, `docs./intent.md`, `docs/spec.md.`} {
			wd, pd := evalWriteAndPatch(t, winRepo, "backend", target, winOpts)
			if wd.Decision != GuardDecisionDeny || wd.Rule != "protected_files" {
				t.Errorf("WIN-NTFS-2 windows Write %q = %+v, want deny/protected_files", target, wd)
			}
			if pd.Decision != GuardDecisionDeny || pd.Rule != "protected_files" {
				t.Errorf("WIN-NTFS-2 windows apply_patch %q = %+v, want deny/protected_files", target, pd)
			}
		}
		if wd, pd := evalWriteAndPatch(t, winRepo, "backend", `docs/intent.md.bak`, winOpts); (wd.Decision == GuardDecisionDeny && wd.Rule == "protected_files") || (pd.Decision == GuardDecisionDeny && pd.Rule == "protected_files") {
			t.Errorf("WIN-NTFS-2 windows .bak negative control = (%+v, %+v), must not deny/protected_files", wd, pd)
		}
		linuxProtectedNegatives := []string{`docs/intent.md:$DATA`, `docs/spec.md.`}
		if runtime.GOOS != "windows" {
			// On Windows hosts, Win32 FindFirstFileW inside fsutil.ResolvePathStrictCycles
			// strips trailing dots from existing files (docs/intent.md) before Platform:"linux"
			// string matching runs.
			linuxProtectedNegatives = append(linuxProtectedNegatives, `docs/intent.md.`)
		}
		for _, target := range linuxProtectedNegatives {
			if wd, pd := evalWriteAndPatch(t, repo, "backend", target, linuxOpts); (wd.Decision == GuardDecisionDeny && wd.Rule == "protected_files") || (pd.Decision == GuardDecisionDeny && pd.Rule == "protected_files") {
				t.Errorf("WIN-NTFS-2 linux negative control %q = (%+v, %+v), must not deny/protected_files", target, wd, pd)
			}
		}

		// WIN-NTFS-3: bar.blocked_new_globs on Write + apply_patch.
		for _, target := range []string{`foo_secret.go:$DATA`, `foo_secret.go.`, `restricted./new_file.go`} {
			wd, pd := evalWriteAndPatch(t, winRepo, "backend", target, winOpts)
			if wd.Decision != GuardDecisionDeny || wd.Rule != "blocked_new_globs" {
				t.Errorf("WIN-NTFS-3 windows Write %q = %+v, want deny/blocked_new_globs", target, wd)
			}
			if pd.Decision != GuardDecisionDeny || pd.Rule != "blocked_new_globs" {
				t.Errorf("WIN-NTFS-3 windows apply_patch %q = %+v, want deny/blocked_new_globs", target, pd)
			}
		}
		if wd, pd := evalWriteAndPatch(t, winRepo, "backend", `foo_secret.go.bak`, winOpts); (wd.Decision == GuardDecisionDeny && wd.Rule == "blocked_new_globs") || (pd.Decision == GuardDecisionDeny && pd.Rule == "blocked_new_globs") {
			t.Errorf("WIN-NTFS-3 windows .bak negative control = (%+v, %+v), must not deny/blocked_new_globs", wd, pd)
		}
		for _, target := range []string{`foo_secret.go:$DATA`, `restricted./new_file.go`} {
			if wd, pd := evalWriteAndPatch(t, repo, "backend", target, linuxOpts); (wd.Decision == GuardDecisionDeny && wd.Rule == "blocked_new_globs") || (pd.Decision == GuardDecisionDeny && pd.Rule == "blocked_new_globs") {
				t.Errorf("WIN-NTFS-3 linux negative control %q = (%+v, %+v), must not deny/blocked_new_globs", target, wd, pd)
			}
		}

		// WIN-NTFS-4: containmentRelativePath root-prefix normalization + specialist-author fail-closed allowlist.
		for _, target := range []string{
			`C:\repo.\.git\hooks\pre-commit`,
			`C:\repo.\.stewardkit.local.toml`,
			`C:\repo::$INDEX_ALLOCATION\.stewardkit.local.toml`,
		} {
			dec, err := EvaluateGuard(ctx, winRepo, mustJSON(t, GuardInput{
				Cwd:       winRepo,
				AgentType: "backend",
				ToolName:  "Write",
				ToolInput: map[string]any{"file_path": target},
			}), winOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "git_hook_bypass" {
				t.Errorf("WIN-NTFS-4 windows Write %q = (%+v, %v), want deny/git_hook_bypass", target, dec, err)
			}
		}
		if dec, err := EvaluateGuard(ctx, winRepo, mustJSON(t, GuardInput{
			Cwd:       winRepo,
			AgentType: "specialist-author",
			ToolName:  "Write",
			ToolInput: map[string]any{"file_path": `C:\repo\.stewardkit\specialists\backend\SKILL.md:$DATA`},
		}), winOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
			t.Errorf("WIN-NTFS-4 specialist-author ADS allowlist = (%+v, %v), want deny/subagent_write_authority", dec, err)
		}

		// WIN-NTFS-5: git add against git.blocked_staged_globs.
		for _, cmd := range []string{
			`git add '.env:$DATA'`,
			`git add 'cert.pem.'`,
			`git add 'dir./secret.key'`,
		} {
			dec, err := EvaluateGuard(ctx, winRepo, mustJSON(t, GuardInput{
				Cwd:       winRepo,
				AgentType: "git-workflow",
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}), winOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_staged_globs" {
				t.Errorf("WIN-NTFS-5 windows Bash %q = (%+v, %v), want deny/blocked_staged_globs", cmd, dec, err)
			}
		}
		for _, cmd := range []string{`git add '.env:$DATA'`, `git add 'cert.pem.'`} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				AgentType: "git-workflow",
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}), linuxOpts)
			if err != nil || (dec.Decision == GuardDecisionDeny && dec.Rule == "blocked_staged_globs") {
				t.Errorf("WIN-NTFS-5 linux negative control %q = (%+v, %v), must not deny/blocked_staged_globs", cmd, dec, err)
			}
		}

		// WIN-NTFS-6: Subagent prompt bar.blocked_new_globs extraction & matching.
		spawnCfg := testCfg
		spawnCfg.Specialists.ModelRouting = "off"
		winSpawnOpts := winOpts
		winSpawnOpts.Config = &spawnCfg
		linuxSpawnOpts := linuxOpts
		linuxSpawnOpts.Config = &spawnCfg
		bindPrefix := "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. "
		for _, prompt := range []string{
			bindPrefix + "Create `pkg/foo_secret.go:$DATA` with helper.",
			bindPrefix + "Create `restricted./new_file.go` with helper.",
			bindPrefix + "Create `foo_secret.go:$DATA` with helper.",
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:      repo,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"prompt": prompt,
				},
			}), winSpawnOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
				t.Errorf("WIN-NTFS-6 windows Agent %q = (%+v, %v), want deny/blocked_new_globs", prompt, dec, err)
			}
		}
		for _, prompt := range []string{
			bindPrefix + "Create `foo_secret.go:$DATA` with helper.",
			bindPrefix + "Create `restricted./new_file.go` with helper.",
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:      repo,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"prompt": prompt,
				},
			}), linuxSpawnOpts)
			if err != nil || (dec.Decision == GuardDecisionDeny && dec.Rule == "blocked_new_globs") {
				t.Errorf("WIN-NTFS-6 linux negative control %q = (%+v, %v), must not deny/blocked_new_globs", prompt, dec, err)
			}
		}
	})

	t.Run("auditor_subagent_type_write_authority_and_hard_blocker", func(t *testing.T) {
		aRepo, aHome, aEnv := initTestGitRepo(t, strictTOML)
		audPath := filepath.Join(aRepo, ".stewardkit", "specialists", "auditor", "SKILL.md")
		writeTestFile(t, audPath, makeValidGuardSpecialistSkill("auditor", "", "frontier", "high"), 0o644)
		aOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: aHome, Env: aEnv}
		audPrompt := "Read .stewardkit/specialists/auditor/SKILL.md and cite Loaded skill: stewardkit-tailored-auditor (.stewardkit/specialists/auditor/SKILL.md) [tailored]."

		// subagent_type compatibility: research & Explore allowed; Plan denied with subagent_domain_mismatch.
		for _, st := range []string{"research", "Explore"} {
			if dec, err := EvaluateGuard(ctx, aRepo, mustJSON(t, GuardInput{
				Cwd:      aRepo,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"subagent_type": st,
					"model":         "flagship",
					"prompt":        audPrompt,
				},
			}), aOpts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("%s+auditor = (%+v, %v), want allow", st, dec, err)
			}
		}
		if dec, err := EvaluateGuard(ctx, aRepo, mustJSON(t, GuardInput{
			Cwd:      aRepo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"subagent_type": "Plan",
				"model":         "flagship",
				"prompt":        audPrompt,
			},
		}), aOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_domain_mismatch" {
			t.Errorf("Plan+auditor = (%+v, %v), want deny/subagent_domain_mismatch", dec, err)
		}

		// subagent_write_authority: repo edit, repo-write command, mutating git, and user-config set-tier denied.
		for _, tc := range []struct {
			name  string
			tool  string
			input map[string]any
		}{
			{"repo_edit", "Write", map[string]any{"file_path": filepath.Join(aRepo, "a.go")}},
			{"repo_write_cmd", "Bash", map[string]any{"command": "stewardkit init"}},
			{"mutating_git", "Bash", map[string]any{"command": "git commit -m audit"}},
			{"user_config_set_tier", "Bash", map[string]any{"command": "stewardkit user-config set-tier --harness claude --tier flagship --model opus"}},
		} {
			if dec, err := EvaluateGuard(ctx, aRepo, mustJSON(t, GuardInput{
				Cwd:       aRepo,
				AgentType: "auditor",
				ToolName:  tc.tool,
				ToolInput: tc.input,
			}), aOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "subagent_write_authority" {
				t.Errorf("auditor %s = (%+v, %v), want deny/subagent_write_authority", tc.name, dec, err)
			}
		}

		// missing_hard_blocker enforcement (invalid_specialist_skill) when repo auditor/SKILL.md omits an AGENTS.md Hard Blocker.
		writeTestFile(t, filepath.Join(aRepo, "AGENTS.md"), "# Repo Rules\n\n## Gate E Static Guardrail Non-Goal (Hard Blocker)\nNo NLP heuristics.\n", 0o644)
		if dec, err := EvaluateGuard(ctx, aRepo, mustJSON(t, GuardInput{
			Cwd:      aRepo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"subagent_type": "research",
				"model":         "flagship",
				"prompt":        audPrompt,
			},
		}), aOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "invalid_specialist_skill" || !strings.Contains(dec.Reason, "missing_hard_blocker") {
			t.Errorf("auditor missing AGENTS.md hard blocker = (%+v, %v), want deny/invalid_specialist_skill citing missing_hard_blocker", dec, err)
		}
	})
}

func TestEvaluateGuard_CoordinatorAckLatchLifecycleC2(t *testing.T) {
	ctx := context.Background()
	mustJSON := func(g GuardInput) []byte {
		t.Helper()
		b, err := g.MarshalJSON()
		if err != nil {
			t.Fatalf("GuardInput.MarshalJSON: %v", err)
		}
		return b
	}
	strictTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)
	repo, home, env := initTestGitRepo(t, strictTOML)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md"),
		makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "flagship", "medium"), 0o644)

	opts := GuardOptions{
		Event:   GuardEventPreToolUse,
		Format:  HookFormatCursor,
		HomeDir: home,
		Env:     env,
	}
	spawnPayload := mustJSON(GuardInput{
		Cwd:       repo,
		SessionID: "lead-sess-1",
		ToolName:  "Agent",
		ToolInput: map[string]any{
			"model":  "flagship",
			"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored].",
		},
	})

	// 1. BuildCompactReminder writes coordinator_ack_pending.json under strict advisory profile on Stop-capable harness.
	if _, err := BuildCompactReminder(ctx, repo, CompactReminderOptions{
		Event:     GuardEventSessionStart,
		Format:    HookFormatCursor,
		SessionID: "lead-sess-1",
		HomeDir:   home,
		Env:       env,
	}); err != nil {
		t.Fatalf("BuildCompactReminder: %v", err)
	}

	// 2. PreToolUse blocks lead subagent spawn with coordinator_pause_required while latch is active.
	dec, err := EvaluateGuard(ctx, repo, spawnPayload, opts)
	if err != nil {
		t.Fatalf("EvaluateGuard(PreToolUse latched): %v", err)
	}
	if dec.Decision != GuardDecisionDeny || dec.Rule != "coordinator_pause_required" {
		t.Fatalf("expected deny/coordinator_pause_required while latch active, got %+v", dec)
	}

	// 2b. Mismatched SessionID and subagent sessions (AgentType != "") are NOT blocked by lead latch.
	if decOther, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
		Cwd:       repo,
		SessionID: "other-sess-2",
		ToolName:  "Agent",
		ToolInput: map[string]any{
			"model":  "flagship",
			"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored].",
		},
	}), opts); err != nil || decOther.Decision != GuardDecisionAllow {
		t.Fatalf("expected allow for mismatched SessionID, got (%+v, %v)", decOther, err)
	}
	if decWorker, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
		Cwd:       repo,
		SessionID: "lead-sess-1",
		AgentType: "backend",
		ToolName:  "Agent",
		ToolInput: map[string]any{
			"model":  "flagship",
			"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored].",
		},
	}), opts); err != nil || decWorker.Decision != GuardDecisionAllow {
		t.Fatalf("expected allow for subagent helper with active lead latch, got (%+v, %v)", decWorker, err)
	}

	// 2c. Non-lead Stop events (Copilot subagentStop, Hermes subagent_stop, non-empty AgentType Stop,
	// non-lead Antigravity conversationId Stop, mismatched SessionID Stop) MUST NOT clear lead latch.
	nonLeadStops := []struct {
		name    string
		format  string
		payload []byte
		env     map[string]string
	}{
		{
			name:    "copilot_subagentStop",
			format:  HookFormatCopilot,
			payload: []byte(fmt.Sprintf(`{"hookEventName":"subagentStop","sessionId":"lead-sess-1","cwd":%q}`, repo)),
			env:     env,
		},
		{
			name:    "pascal_SubagentStop",
			format:  HookFormatClaude,
			payload: []byte(fmt.Sprintf(`{"hook_event_name":"SubagentStop","session_id":"lead-sess-1","cwd":%q}`, repo)),
			env:     env,
		},
		{
			name:    "upper_SUBAGENT_STOP",
			format:  HookFormatHermes,
			payload: []byte(fmt.Sprintf(`{"event":"SUBAGENT_STOP","session_id":"lead-sess-1","cwd":%q}`, repo)),
			env:     env,
		},
		{
			name:    "hermes_subagent_stop",
			format:  HookFormatHermes,
			payload: []byte(fmt.Sprintf(`{"event":"subagent_stop","session_id":"lead-sess-1","cwd":%q}`, repo)),
			env:     env,
		},
		{
			name:    "agent_type_stop",
			format:  HookFormatCursor,
			payload: mustJSON(GuardInput{HookEventName: GuardEventStop, SessionID: "lead-sess-1", AgentType: "code-review", Cwd: repo}),
			env:     env,
		},
		{
			name:    "mismatched_session_stop",
			format:  HookFormatCursor,
			payload: mustJSON(GuardInput{HookEventName: GuardEventStop, SessionID: "other-sess-2", Cwd: repo}),
			env:     env,
		},
		{
			name:    "empty_session_stop_cannot_clear_scoped_latch",
			format:  HookFormatCursor,
			payload: mustJSON(GuardInput{HookEventName: GuardEventStop, Cwd: repo}),
			env:     env,
		},
		{
			name:    "antigravity_non_lead_conv_stop",
			format:  HookFormatAntigravity,
			payload: []byte(fmt.Sprintf(`{"hookEventName":"Stop","conversationId":"conv-worker-2","terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, repo)),
			env:     map[string]string{"HOME": home, "STEWARDKIT_LEAD_CONVERSATION_ID": "lead-sess-1"},
		},
		{
			name:    "antigravity_empty_conv_stop",
			format:  HookFormatAntigravity,
			payload: []byte(fmt.Sprintf(`{"hookEventName":"Stop","terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, repo)),
			env:     map[string]string{"HOME": home, "STEWARDKIT_LEAD_CONVERSATION_ID": "lead-sess-1"},
		},
	}
	for _, tc := range nonLeadStops {
		if sDec, sErr := EvaluateGuard(ctx, repo, tc.payload, GuardOptions{
			Event:   GuardEventStop,
			Format:  tc.format,
			HomeDir: home,
			Env:     tc.env,
		}); sErr != nil || sDec.Decision != GuardDecisionAllow {
			t.Fatalf("%s: unexpected Stop result (%+v, %v)", tc.name, sDec, sErr)
		}
		if stillBlocked, bErr := EvaluateGuard(ctx, repo, spawnPayload, opts); bErr != nil || stillBlocked.Decision != GuardDecisionDeny || stillBlocked.Rule != "coordinator_pause_required" {
			t.Fatalf("%s: non-lead Stop prematurely cleared lead latch, got (%+v, %v)", tc.name, stillBlocked, bErr)
		}
	}

	// CR-3: SubagentStop / subagent_stop passed via opts.Event (with stdin omitting hook_event_name)
	// MUST preserve coordinator_ack_pending.json.
	for _, ev := range []string{"SubagentStop", "subagent_stop"} {
		payloadNoEvent := []byte(fmt.Sprintf(`{"session_id":"lead-sess-1","cwd":%q}`, repo))
		if sDec, sErr := EvaluateGuard(ctx, repo, payloadNoEvent, GuardOptions{
			Event:   ev,
			Format:  HookFormatCursor,
			HomeDir: home,
			Env:     env,
		}); sErr != nil || sDec.Decision != GuardDecisionAllow {
			t.Fatalf("opts.Event=%s: unexpected Stop result (%+v, %v)", ev, sDec, sErr)
		}
		if stillBlocked, bErr := EvaluateGuard(ctx, repo, spawnPayload, opts); bErr != nil || stillBlocked.Decision != GuardDecisionDeny || stillBlocked.Rule != "coordinator_pause_required" {
			t.Fatalf("opts.Event=%s: subagent stop via opts.Event prematurely cleared lead latch, got (%+v, %v)", ev, stillBlocked, bErr)
		}
	}

	// 2b. F2 Vector B: Antigravity PreToolUse spawn with empty conversationId when STEWARDKIT_LEAD_CONVERSATION_ID is set is non-lead (must not hit coordinator_pause_required).
	agyNonLeadSpawnPayload := []byte(fmt.Sprintf(
		`{"hookEventName":"PreToolUse","toolName":"invoke_subagent","toolInput":{"model":"opus","prompt":"Read .stewardkit/specialists/code-review/SKILL.md and cite Loaded skill: stewardkit-tailored-code-review (.stewardkit/specialists/code-review/SKILL.md) [tailored]."},"cwd":%q}`,
		repo,
	))
	agyNonLeadDec, err := EvaluateGuard(ctx, repo, agyNonLeadSpawnPayload, GuardOptions{
		Event:   GuardEventPreToolUse,
		Format:  HookFormatAntigravity,
		HomeDir: home,
		Env:     map[string]string{"HOME": home, "STEWARDKIT_LEAD_CONVERSATION_ID": "lead-sess-1"},
	})
	if err != nil || agyNonLeadDec.Decision != GuardDecisionAllow {
		t.Fatalf("Antigravity PreToolUse with empty conversationId and STEWARDKIT_LEAD_CONVERSATION_ID set = (%+v, %v), want allow", agyNonLeadDec, err)
	}

	// 2c. F2 Vector A fail-closed: Stop must NOT delete a corrupt/unreadable latch file.
	var latchPath string
	if werr := filepath.WalkDir(home, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "coordinator_ack_pending.json" {
			latchPath = p
		}
		return nil
	}); werr != nil || latchPath == "" {
		t.Fatalf("locate coordinator_ack_pending.json under %q: path=%q err=%v", home, latchPath, werr)
	}
	origLatchBytes, rerr := os.ReadFile(latchPath)
	if rerr != nil {
		t.Fatalf("ReadFile(latchPath): %v", rerr)
	}
	writeTestFile(t, latchPath, "{corrupt-json", 0o600)
	if sDec, sErr := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
		HookEventName: GuardEventStop,
		SessionID:     "lead-sess-1",
		Cwd:           repo,
	}), GuardOptions{
		Event:   GuardEventStop,
		Format:  HookFormatCursor,
		HomeDir: home,
		Env:     env,
	}); sErr != nil || sDec.Decision != GuardDecisionAllow {
		t.Fatalf("Stop on corrupt latch = (%+v, %v), want allow without deleting latch", sDec, sErr)
	}
	if _, statErr := os.Stat(latchPath); statErr != nil {
		t.Fatalf("Stop unexpectedly deleted unreadable/corrupt latch file: %v", statErr)
	}
	writeTestFile(t, latchPath, string(origLatchBytes), 0o600)

	// 3. Lead GuardEventStop clears the latch cleanly when yielding turn to the user.
	stopDec, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
		HookEventName: GuardEventStop,
		SessionID:     "lead-sess-1",
		Cwd:           repo,
	}), GuardOptions{
		Event:   GuardEventStop,
		Format:  HookFormatCursor,
		HomeDir: home,
		Env:     env,
	})
	if err != nil {
		t.Fatalf("EvaluateGuard(Stop): %v", err)
	}
	if stopDec.Decision != GuardDecisionAllow {
		t.Fatalf("expected allow on Stop, got %+v", stopDec)
	}

	// 4. Subsequent PreToolUse allows the spawn once lead Stop cleared the latch.
	decAfterStop, err := EvaluateGuard(ctx, repo, spawnPayload, opts)
	if err != nil {
		t.Fatalf("EvaluateGuard(PreToolUse after Stop): %v", err)
	}
	if decAfterStop.Decision != GuardDecisionAllow {
		t.Fatalf("expected allow after Stop cleared latch, got %+v", decAfterStop)
	}

	// 5. Re-arm latch and verify expired TTL (> 2m) automatically allows without Stop.
	if _, err := BuildCompactReminder(ctx, repo, CompactReminderOptions{
		Event:     GuardEventPreCompact,
		Format:    HookFormatCursor,
		SessionID: "lead-sess-1",
		HomeDir:   home,
		Env:       env,
	}); err != nil {
		t.Fatalf("BuildCompactReminder(re-arm): %v", err)
	}
	expiredOpts := opts
	expiredOpts.Now = func() time.Time {
		return time.Now().UTC().Add(sweepreceipt.DefaultCoordinatorAckTTL + 5*time.Second)
	}
	decExpired, err := EvaluateGuard(ctx, repo, spawnPayload, expiredOpts)
	if err != nil {
		t.Fatalf("EvaluateGuard(expired TTL): %v", err)
	}
	if decExpired.Decision != GuardDecisionAllow {
		t.Fatalf("expected allow after latch TTL expiry, got %+v", decExpired)
	}

	// 6. light profile, coordinator_model_routing = "off", and coordinator_model_routing = "auto" bypass active latch on PreToolUse.
	cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	lightCfg := *cfg
	lightCfg.Profile = "light"
	lightOpts := opts
	lightOpts.Config = &lightCfg
	if decLight, err := EvaluateGuard(ctx, repo, spawnPayload, lightOpts); err != nil || decLight.Decision != GuardDecisionAllow {
		t.Fatalf("expected allow under light profile with active latch, got (%+v, %v)", decLight, err)
	}

	for _, routing := range []string{"off", "auto"} {
		rCfg := *cfg
		rCfg.Specialists.CoordinatorModelRouting = routing
		rOpts := opts
		rOpts.Config = &rCfg
		if decR, err := EvaluateGuard(ctx, repo, spawnPayload, rOpts); err != nil || decR.Decision != GuardDecisionAllow {
			t.Fatalf("expected allow when coordinator_model_routing=%s with active latch, got (%+v, %v)", routing, decR, err)
		}
	}

	// 7. I7C-3: non-Stop harnesses (claude, gemini, kiro, hermes, cline) never block on an active latch,
	// and a format-mismatched Stop-capable harness neither blocks nor clears another harness's latch.
	t.Run("I7C_3_CrossHarnessFormatScoping", func(t *testing.T) {
		if err := sweepreceipt.WriteCoordinatorAckPending(repo, config.ModeProject, sweepreceipt.CoordinatorAckPending{
			SessionID: "agy-sess-1",
			Format:    HookFormatAntigravity,
			Event:     GuardEventSessionStart,
			Phase:     "escalated",
			Tier:      "flagship",
			Effort:    "high",
			Reason:    "i7c3 test",
		}, config.ResolveOptions{HomeDir: home, Env: env}); err != nil {
			t.Fatalf("WriteCoordinatorAckPending(antigravity): %v", err)
		}
		for _, nonStopFmt := range []string{HookFormatClaude, HookFormatGemini, HookFormatKiro, HookFormatHermes, HookFormatCline} {
			nsOpts := opts
			nsOpts.Format = nonStopFmt
			if dec, err := EvaluateGuard(ctx, repo, spawnPayload, nsOpts); err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("I7C-3 non-Stop format %q blocked by latch: (%+v, %v)", nonStopFmt, dec, err)
			}
		}
		// Mismatched Stop-capable format (codex) neither blocks nor clears antigravity's latch.
		codexOpts := opts
		codexOpts.Format = HookFormatCodex
		if dec, err := EvaluateGuard(ctx, repo, spawnPayload, codexOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("I7C-3 mismatched codex PreToolUse blocked by antigravity latch: (%+v, %v)", dec, err)
		}
		stopOpts := opts
		stopOpts.Event = GuardEventStop
		stopOpts.Format = HookFormatCodex
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{HookEventName: GuardEventStop, SessionID: "agy-sess-1", Cwd: repo}), stopOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("I7C-3 mismatched codex Stop error: (%+v, %v)", dec, err)
		}
		if pending, active, err := sweepreceipt.ReadCoordinatorAckPending(repo, config.ModeProject, time.Now().UTC(), config.ResolveOptions{HomeDir: home, Env: env}); err != nil || !active || pending == nil || pending.Format != HookFormatAntigravity {
			t.Fatalf("I7C-3 mismatched codex Stop cleared antigravity latch: (pending=%+v active=%v err=%v)", pending, active, err)
		}

		// Legacy empty Format == "" backward compatibility: blocks & clears on Stop-capable cursor,
		// while never blocking non-Stop claude.
		if err := sweepreceipt.WriteCoordinatorAckPending(repo, config.ModeProject, sweepreceipt.CoordinatorAckPending{
			SessionID: "lead-sess-1",
			Format:    "",
			Event:     GuardEventSessionStart,
			Phase:     "escalated",
			Tier:      "flagship",
			Effort:    "high",
			Reason:    "i7c3 legacy empty format",
		}, config.ResolveOptions{HomeDir: home, Env: env}); err != nil {
			t.Fatalf("WriteCoordinatorAckPending(legacy): %v", err)
		}
		legacyClaudeOpts := opts
		legacyClaudeOpts.Format = HookFormatClaude
		if dec, err := EvaluateGuard(ctx, repo, spawnPayload, legacyClaudeOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("I7C-3 legacy empty Format blocked non-Stop claude: (%+v, %v)", dec, err)
		}
		legacyCursorOpts := opts
		legacyCursorOpts.Format = HookFormatCursor
		if dec, err := EvaluateGuard(ctx, repo, spawnPayload, legacyCursorOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "coordinator_pause_required" {
			t.Errorf("I7C-3 legacy empty Format on Stop-capable cursor = (%+v, %v), want deny/coordinator_pause_required", dec, err)
		}
		legacyCursorStop := opts
		legacyCursorStop.Event = GuardEventStop
		legacyCursorStop.Format = HookFormatCursor
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{HookEventName: GuardEventStop, SessionID: "lead-sess-1", Cwd: repo}), legacyCursorStop); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("I7C-3 legacy empty Format cursor Stop error: (%+v, %v)", dec, err)
		}
		if pending, active, err := sweepreceipt.ReadCoordinatorAckPending(repo, config.ModeProject, time.Now().UTC(), config.ResolveOptions{HomeDir: home, Env: env}); err != nil || active || pending != nil {
			t.Errorf("I7C-3 legacy empty Format cursor Stop did not clear latch: (pending=%+v active=%v err=%v)", pending, active, err)
		}
	})
}

func TestEvaluateGuard_ObservedSpawnTelemetryEndToEndC5(t *testing.T) {
	ctx := context.Background()
	mustJSON := func(g GuardInput) []byte {
		t.Helper()
		b, err := g.MarshalJSON()
		if err != nil {
			t.Fatalf("GuardInput.MarshalJSON: %v", err)
		}
		return b
	}
	strictTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)
	repo, home, env := initTestGitRepo(t, strictTOML)
	writeTestFile(t, filepath.Join(repo, ".stewardkit.local.toml"), `[stewardkit.specialists.tier_map.claude]
flagship = ["opus-medium", "opus-high"]
frontier = ["opus-xhigh"]

[stewardkit.specialists.tier_map.claude.domains]
security-audit = ["custom-sec-xhigh"]
`, 0o644)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "code-review", "SKILL.md"),
		makeValidGuardSpecialistSkill("code-review", "stewardkit-tailored-code-review", "flagship", "high"), 0o644)
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "security-audit", "SKILL.md"),
		makeValidGuardSpecialistSkill("security-audit", "stewardkit-tailored-security-audit", "frontier", "xhigh"), 0o644)

	runTestGit(t, repo, "checkout", "-b", "feat/c5-e2e")
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n", 0o644)
	runTestGit(t, repo, "add", "app.go")
	runTestGit(t, repo, "commit", "-m", "feat: add app")

	cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	headSHA := runTestGit(t, repo, "rev-parse", "HEAD")
	treeHash, zeroChange, err := sweepreceipt.ComputeNonExemptTreeHash(ctx, repo, "main", headSHA, cfg)
	if err != nil || zeroChange {
		t.Fatalf("ComputeNonExemptTreeHash = (%q, %v, %v)", treeHash, zeroChange, err)
	}
	if _, err := sweepreceipt.RecordPendingReceipt(
		repo,
		"main",
		headSHA,
		treeHash,
		false,
		[]string{sweepreceipt.PassCodeReview, sweepreceipt.PassSecurityAudit, sweepreceipt.PassTriage},
		cfg,
		config.ResolveOptions{HomeDir: home, Env: env},
	); err != nil {
		t.Fatalf("RecordPendingReceipt: %v", err)
	}

	opts := GuardOptions{
		Event:   GuardEventPreToolUse,
		Format:  HookFormatClaude,
		HomeDir: home,
		Env:     env,
	}

	// 1. Permitted code-review spawn records tier_map resolved tier/effort in spawn_log.json.
	crDec, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
		Cwd:      repo,
		ToolName: "Agent",
		ToolInput: map[string]any{
			"model":  "opus-high",
			"prompt": "Read .stewardkit/specialists/code-review/SKILL.md and cite Loaded skill: stewardkit-tailored-code-review (.stewardkit/specialists/code-review/SKILL.md) [tailored].",
		},
	}), opts)
	if err != nil || crDec.Decision != GuardDecisionAllow {
		t.Fatalf("code-review spawn = (%+v, %v), want allow", crDec, err)
	}

	// 2. Permitted security-audit spawn with domain override not in tier lists resolves tier from recTier and effort from ExtractModelEffort.
	secDec, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
		Cwd:      repo,
		ToolName: "Agent",
		ToolInput: map[string]any{
			"model":  "custom-sec-xhigh",
			"prompt": "Read .stewardkit/specialists/security-audit/SKILL.md and cite Loaded skill: stewardkit-tailored-security-audit (.stewardkit/specialists/security-audit/SKILL.md) [tailored].",
		},
	}), opts)
	if err != nil || secDec.Decision != GuardDecisionAllow {
		t.Fatalf("security-audit spawn = (%+v, %v), want allow", secDec, err)
	}

	entries, err := sweepreceipt.LoadObservedSpawns(repo, config.ModeProject, config.ResolveOptions{HomeDir: home, Env: env})
	if err != nil {
		t.Fatalf("LoadObservedSpawns: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 observed spawn entries, got %d: %+v", len(entries), entries)
	}
	if entries[0].Domain != "code-review" || entries[0].Model != "opus-high" || entries[0].ResolvedTier != "flagship" || entries[0].ResolvedEffort != "high" || entries[0].LoadedSkill == "" {
		t.Errorf("unexpected code-review spawn entry: %+v", entries[0])
	}
	if entries[1].Domain != "security-audit" || entries[1].Model != "custom-sec-xhigh" || entries[1].ResolvedTier != "frontier" || entries[1].ResolvedEffort != "xhigh" || entries[1].LoadedSkill == "" {
		t.Errorf("unexpected security-audit spawn entry: %+v", entries[1])
	}

	// 3. End-to-end sweepreceipt.StampPass rejects mismatched --effort and accepts matching --effort.
	if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		Pass:          sweepreceipt.PassCodeReview,
		AgentID:       "code-review-1",
		LoadedSkill:   "stewardkit-tailored-code-review (.stewardkit/specialists/code-review/SKILL.md) [tailored]",
		ModelTier:     "flagship",
		Effort:        "medium",
		Findings:      0,
		SeverityTally: "0/0/0/0",
		BaseRef:       "main",
		HomeDir:       home,
		Env:           env,
	}); err == nil || !strings.Contains(err.Error(), "contradicts observed spawn model") {
		t.Fatalf("expected StampPass to reject mismatched --effort medium vs observed high, got err=%v", err)
	}

	okRes, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		Pass:          sweepreceipt.PassCodeReview,
		AgentID:       "code-review-1",
		LoadedSkill:   "stewardkit-tailored-code-review (.stewardkit/specialists/code-review/SKILL.md) [tailored]",
		ModelTier:     "flagship",
		Effort:        "high",
		Findings:      0,
		SeverityTally: "0/0/0/0",
		BaseRef:       "main",
		HomeDir:       home,
		Env:           env,
	})
	if err != nil || okRes == nil || !okRes.OK {
		t.Fatalf("expected StampPass with matching --effort high to succeed, got (%+v, %v)", okRes, err)
	}

	if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		Pass:          sweepreceipt.PassSecurityAudit,
		AgentID:       "security-audit-1",
		LoadedSkill:   "stewardkit-tailored-security-audit (.stewardkit/specialists/security-audit/SKILL.md) [tailored]",
		ModelTier:     "frontier",
		Effort:        "high",
		Findings:      0,
		SeverityTally: "0/0/0/0",
		BaseRef:       "main",
		HomeDir:       home,
		Env:           env,
	}); err == nil || !strings.Contains(err.Error(), "contradicts observed spawn model") {
		t.Fatalf("expected StampPass to reject mismatched security-audit --effort high vs observed xhigh, got err=%v", err)
	}

	okSec, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
		Pass:          sweepreceipt.PassSecurityAudit,
		AgentID:       "security-audit-1",
		LoadedSkill:   "stewardkit-tailored-security-audit (.stewardkit/specialists/security-audit/SKILL.md) [tailored]",
		ModelTier:     "frontier",
		Effort:        "xhigh",
		Findings:      0,
		SeverityTally: "0/0/0/0",
		BaseRef:       "main",
		HomeDir:       home,
		Env:           env,
	})
	if err != nil || okSec == nil || !okSec.OK {
		t.Fatalf("expected StampPass for security-audit with matching --effort xhigh to succeed, got (%+v, %v)", okSec, err)
	}

	// 4. F4 regression: active freeze captures NonExemptTreeHash in spawn_log.json, and allow-once-approved
	// below-floor spawns are recorded in spawn_log.json.
	t.Run("allow_once_below_floor_and_active_freeze_tree_hash", func(t *testing.T) {
		if _, err := sweepreceipt.AcquireFreeze(ctx, repo, sweepreceipt.FreezeOptions{
			BaseRef: "main",
			HomeDir: home,
			Env:     env,
		}); err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}
		defer func() {
			_, _ = sweepreceipt.ReleaseFreeze(ctx, repo, sweepreceipt.FreezeOptions{HomeDir: home, Env: env})
		}()
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionModelInherit,
			Reason:  "owner-approved model-inherit only (must NOT bypass model_below_floor)",
			HomeDir: home,
			Env:     env,
		}); err != nil {
			t.Fatalf("GrantAllowOnce(model-inherit): %v", err)
		}
		if bfWrong, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
			Cwd:      repo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "lightweight",
				"prompt": "Read .stewardkit/specialists/code-review/SKILL.md and cite Loaded skill: stewardkit-tailored-code-review (.stewardkit/specialists/code-review/SKILL.md) [tailored].",
			},
		}), opts); err != nil || bfWrong.Decision != GuardDecisionDeny || bfWrong.Rule != "model_below_floor" || !strings.Contains(bfWrong.Reason, "--action all") {
			t.Fatalf("I7B-5 model-inherit must NOT unlock model_below_floor (and must advertise --action all), got (%+v, %v)", bfWrong, err)
		}
		// Consume the leftover model-inherit token via a subsequent model_inherit_blocked or overwrite with --action all.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "owner-approved below-floor test",
			HomeDir: home,
			Env:     env,
		}); err != nil {
			t.Fatalf("GrantAllowOnce(all): %v", err)
		}
		bfDec, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
			Cwd:      repo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "lightweight",
				"prompt": "Read .stewardkit/specialists/code-review/SKILL.md and cite Loaded skill: stewardkit-tailored-code-review (.stewardkit/specialists/code-review/SKILL.md) [tailored].",
			},
		}), opts)
		if err != nil || bfDec.Decision != GuardDecisionAllow || !bfDec.AllowOnceConsumed {
			t.Fatalf("below-floor spawn with allow-once = (%+v, %v), want allow with AllowOnceConsumed=true", bfDec, err)
		}
		if !strings.Contains(bfDec.AdditionalContext, "Verified spawn binding:") ||
			!strings.Contains(bfDec.AdditionalContext, "domain=code-review") ||
			!strings.Contains(bfDec.AdditionalContext, "model=lightweight") {
			t.Errorf("F13: allow-once-permitted spawn dropped Verified spawn binding telemetry in AdditionalContext: %q", bfDec.AdditionalContext)
		}
		if bfDec.HookSpecificOutput == nil || bfDec.HookSpecificOutput.AdditionalContext != bfDec.AdditionalContext {
			t.Errorf("F13: HookSpecificOutput.AdditionalContext mismatch: got %+v, want %q", bfDec.HookSpecificOutput, bfDec.AdditionalContext)
		}
		if !strings.Contains(bfDec.Reason, "allow-once") {
			t.Errorf("F13: expected allow-once reason preserved, got %q", bfDec.Reason)
		}
		afterEntries, err := sweepreceipt.LoadObservedSpawns(repo, config.ModeProject, config.ResolveOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("LoadObservedSpawns(after allow-once): %v", err)
		}
		if len(afterEntries) != 3 {
			t.Fatalf("expected 3 observed spawn entries after allow-once below-floor spawn, got %d: %+v", len(afterEntries), afterEntries)
		}
		last := afterEntries[len(afterEntries)-1]
		if last.Domain != "code-review" || last.Model != "lightweight" || last.ResolvedTier != "lightweight" {
			t.Errorf("unexpected allow-once below-floor spawn entry: %+v", last)
		}
		if last.TreeHash != treeHash {
			t.Errorf("expected TreeHash %q from active_freeze.json, got %q", treeHash, last.TreeHash)
		}

		// R2-CR-1 e2e: after allow-once permits a below-floor spawn recorded in spawn_log.json,
		// concrete spoofing fails closed with a non-impossible hint, fallback without reason fails
		// closed under strict+tier_map, and --model-tier fallback --effort fallback --fallback-reason
		// succeeds end-to-end in StampPass and VerifyReceipt.
		if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
			Pass:          sweepreceipt.PassCodeReview,
			AgentID:       "code-review-1",
			LoadedSkill:   "stewardkit-tailored-code-review (.stewardkit/specialists/code-review/SKILL.md) [tailored]",
			ModelTier:     "flagship",
			Effort:        "high",
			Findings:      0,
			SeverityTally: "0/0/0/0",
			BaseRef:       "main",
			HomeDir:       home,
			Env:           env,
		}); err == nil ||
			!strings.Contains(err.Error(), "contradicts observed spawn model") ||
			!strings.Contains(err.Error(), "re-run pass at >= standard/medium or stamp --model-tier fallback") ||
			strings.Contains(err.Error(), "re-stamp with --model-tier lightweight") {
			t.Fatalf("expected concrete spoof over allow-once below-floor spawn to fail with non-impossible hint, got err=%v", err)
		}
		if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
			Pass:          sweepreceipt.PassCodeReview,
			AgentID:       "code-review-1",
			LoadedSkill:   "stewardkit-tailored-code-review (.stewardkit/specialists/code-review/SKILL.md) [tailored]",
			ModelTier:     "fallback",
			Effort:        "fallback",
			Findings:      0,
			SeverityTally: "0/0/0/0",
			BaseRef:       "main",
			HomeDir:       home,
			Env:           env,
		}); err == nil || !strings.Contains(err.Error(), "without --fallback-reason") {
			t.Fatalf("expected fallback without --fallback-reason to fail closed under strict+tier_map, got err=%v", err)
		}
		if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
			Pass:           sweepreceipt.PassCodeReview,
			AgentID:        "code-review-1",
			LoadedSkill:    "stewardkit-tailored-code-review (.stewardkit/specialists/code-review/SKILL.md) [tailored]",
			ModelTier:      "fallback",
			Effort:         "fallback",
			FallbackReason: "quota",
			Findings:       0,
			SeverityTally:  "0/0/0/0",
			BaseRef:        "main",
			HomeDir:        home,
			Env:            env,
		}); err != nil {
			t.Fatalf("expected fallback with --fallback-reason after allow-once below-floor spawn to succeed, got err=%v", err)
		}
		if _, err := sweepreceipt.StampPass(ctx, repo, sweepreceipt.StampOptions{
			Pass:          sweepreceipt.PassTriage,
			AgentID:       "triage-1",
			LoadedSkill:   "triage",
			ModelTier:     "flagship",
			Effort:        "high",
			Findings:      0,
			SeverityTally: "0/0/0/0",
			BaseRef:       "main",
			HomeDir:       home,
			Env:           env,
		}); err != nil {
			t.Fatalf("StampPass(triage): %v", err)
		}
		if vres, err := sweepreceipt.VerifyReceipt(ctx, repo, sweepreceipt.VerifyOptions{
			BaseRef: "main",
			HomeDir: home,
			Env:     env,
		}); err != nil || !vres.OK {
			t.Fatalf("VerifyReceipt(after allow-once below-floor fallback stamp) = (%+v, %v), want OK", vres, err)
		}
	})

	// I7-5: verify Harness, ModelCapable, and Source telemetry (including non-model-capable
	// new_task -> inherit_exempt) allow SaveBranchSpec under strict mode.
	t.Run("I7_5_SpawnTelemetryHarnessModelCapableAndInheritExempt", func(t *testing.T) {
		i7TOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1) + "\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"auto\"\narchitect_handoff = \"auto\"\nmodel_routing = \"recommended\"\n"
		i7Repo, i7Home, i7Env := initTestGitRepo(t, i7TOML)
		i7Cfg, err := config.Load(ctx, i7Repo, config.LoadOptions{HomeDir: i7Home, Env: i7Env})
		if err != nil {
			t.Fatalf("I7-5 config.Load: %v", err)
		}
		writeTestFile(t, filepath.Join(i7Repo, ".stewardkit", "specialists", "architect", "SKILL.md"), makeValidGuardSpecialistSkill("architect", "", "flagship", "high"), 0o644)
		i7Opts := GuardOptions{
			Event:   GuardEventPreToolUse,
			Format:  HookFormatClaude,
			HomeDir: i7Home,
			Env:     i7Env,
			Now:     func() time.Time { return time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC) },
		}
		dec, err := EvaluateGuard(ctx, i7Repo, mustJSON(GuardInput{
			Cwd:      i7Repo,
			ToolName: "new_task",
			ToolInput: map[string]any{
				"prompt": "Read .stewardkit/specialists/architect/SKILL.md and cite Loaded skill: stewardkit-tailored-architect (.stewardkit/specialists/architect/SKILL.md) [tailored].",
			},
		}), i7Opts)
		if err != nil || dec.Decision != GuardDecisionAllow {
			t.Fatalf("I7-5 new_task architect spawn = (%+v, %v), want allow", dec, err)
		}
		spawns, err := sweepreceipt.LoadObservedSpawns(i7Repo, config.ModeProject, config.ResolveOptions{HomeDir: i7Home, Env: i7Env})
		if err != nil || len(spawns) != 1 {
			t.Fatalf("I7-5 LoadObservedSpawns = (%+v, %v), want 1 entry", spawns, err)
		}
		got := spawns[0]
		if got.Harness != HookFormatClaude {
			t.Errorf("I7-5 got.Harness = %q, want %q", got.Harness, HookFormatClaude)
		}
		if got.ModelCapable == nil || *got.ModelCapable {
			t.Errorf("I7-5 got.ModelCapable = %v, want *false", got.ModelCapable)
		}
		if got.Source != "inherit_exempt" {
			t.Errorf("I7-5 got.Source = %q, want %q", got.Source, "inherit_exempt")
		}

		// Confirm SaveBranchSpec under strict accepts the recorded inherit_exempt spawn.
		validSpec := "# Architect Spec\n\n## Component & File Map\n- internal/x.go\n\n## Interface & Invariant Contracts\n- invariant\n\n## Statechart & Failure Modes\n- mode\n\n## Sibling-Sink Inventory\n- sink\n\n## Hard-Blocker & Trust-Boundary Check\n- pass\n\n## Work Slices & Test Matrix\n- slice\n"
		hooksActive := true
		res, err := sweepreceipt.SaveBranchSpec(ctx, i7Repo, i7Cfg, "feat/i7-5-telemetry", validSpec, sweepreceipt.SaveSpecOptions{
			AgentID:                  "architect-1",
			SubagentSpawnHooksActive: &hooksActive,
			ResolveOpts:              config.ResolveOptions{HomeDir: i7Home, Env: i7Env},
			Now:                      func() time.Time { return time.Date(2026, 12, 25, 12, 5, 0, 0, time.UTC) },
		})
		if err != nil || res == nil || !res.OK {
			t.Fatalf("I7-5 SaveBranchSpec with inherit_exempt spawn = (%+v, %v), want OK", res, err)
		}
	})
}

func TestEvaluateGuard_ArchitectSpecAdvisoryAndLeadSafeSpecCLI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mustJSON := func(g GuardInput) []byte {
		t.Helper()
		b, err := g.MarshalJSON()
		if err != nil {
			t.Fatalf("GuardInput.MarshalJSON: %v", err)
		}
		return b
	}

	// Verify AST-07 flag and dry-run subcommand registration in guard_subagent.go.
	vFlags := GuardStewardkitValueFlagsForTest()
	for _, flag := range []string{"--arch-spec", "--architect-handoff"} {
		if !vFlags[flag] {
			t.Errorf("stewardkitValueFlags missing %q", flag)
		}
	}
	dryRunSubs := GuardStewardkitDryRunSubcommandsForTest()
	for _, sub := range []string{"spec save", "spec clear"} {
		if !dryRunSubs[sub] {
			t.Errorf("stewardkitDryRunSubcommands missing %q", sub)
		}
	}

	strictTOML := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)
	repo, home, env := initTestGitRepo(t, strictTOML)
	writeTestFile(t, filepath.Join(repo, ".stewardkit.local.toml"), `[stewardkit.specialists.tier_map.claude]
standard = ["sonnet-medium"]
flagship = ["opus-medium", "opus-high"]
`, 0o644)
	for _, spec := range []struct {
		domain, name, tier, effort string
	}{
		{"backend", "stewardkit-tailored-backend", "standard", "medium"},
		{"systems-cli", "stewardkit-tailored-systems-cli", "standard", "medium"},
		{"testing", "stewardkit-tailored-testing", "standard", "medium"},
		{"prompt-engineering", "stewardkit-tailored-prompt-engineering", "flagship", "high"},
		{"code-review", "stewardkit-tailored-code-review", "flagship", "high"},
		{"triage", "stewardkit-tailored-triage", "flagship", "high"},
	} {
		writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", spec.domain, "SKILL.md"),
			makeValidGuardSpecialistSkill(spec.domain, spec.name, spec.tier, spec.effort), 0o644)
	}

	runTestGit(t, repo, "checkout", "-b", "feat/guard-arch-spec")
	opts := GuardOptions{
		Event:   GuardEventPreToolUse,
		Format:  HookFormatClaude,
		HomeDir: home,
		Env:     env,
	}

	t.Run("coding_stack_spawn_without_spec_emits_non_blocking_advisory_and_preserves_binding", func(t *testing.T) {
		for _, tc := range []struct {
			domain, name string
		}{
			{"backend", "stewardkit-tailored-backend"},
			{"systems-cli", "stewardkit-tailored-systems-cli"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
				Cwd:      repo,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model": "sonnet-medium",
					"prompt": "Read .stewardkit/specialists/" + tc.domain + "/SKILL.md and cite Loaded skill: " +
						tc.name + " (.stewardkit/specialists/" + tc.domain + "/SKILL.md) [tailored].",
				},
			}), opts)
			if err != nil {
				t.Fatalf("EvaluateGuard(%s): %v", tc.domain, err)
			}
			if dec.Decision != GuardDecisionAllow {
				t.Fatalf("expected non-blocking allow for %s spawn without spec, got %+v", tc.domain, dec)
			}
			if !strings.Contains(dec.AdditionalContext, "Architect Spec advisory:") ||
				!strings.Contains(dec.AdditionalContext, "stewardkit spec save --file <scratchpad>") {
				t.Errorf("%s: missing Architect Spec advisory in AdditionalContext: %q", tc.domain, dec.AdditionalContext)
			}
			if !strings.Contains(dec.AdditionalContext, "Verified spawn binding:") ||
				!strings.Contains(dec.AdditionalContext, "domain="+tc.domain) {
				t.Errorf("%s: Verified spawn binding was overwritten in AdditionalContext: %q", tc.domain, dec.AdditionalContext)
			}
			if dec.HookSpecificOutput == nil || dec.HookSpecificOutput.AdditionalContext != dec.AdditionalContext {
				t.Errorf("%s: HookSpecificOutput.AdditionalContext mismatch: %+v", tc.domain, dec.HookSpecificOutput)
			}
		}
	})

	t.Run("silent_for_non_coding_domains_and_disabled_modes", func(t *testing.T) {
		for _, tc := range []struct {
			domain, name, model string
		}{
			{"testing", "stewardkit-tailored-testing", "sonnet-medium"},
			{"prompt-engineering", "stewardkit-tailored-prompt-engineering", "opus-high"},
			{"code-review", "stewardkit-tailored-code-review", "opus-high"},
			{"triage", "stewardkit-tailored-triage", "opus-high"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
				Cwd:      repo,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model": tc.model,
					"prompt": "Read .stewardkit/specialists/" + tc.domain + "/SKILL.md and cite Loaded skill: " +
						tc.name + " (.stewardkit/specialists/" + tc.domain + "/SKILL.md) [tailored].",
				},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Fatalf("%s spawn = (%+v, %v), want allow", tc.domain, dec, err)
			}
			if strings.Contains(dec.AdditionalContext, "Architect Spec advisory:") {
				t.Errorf("%s spawn should not emit Architect Spec advisory, got: %q", tc.domain, dec.AdditionalContext)
			}
		}

		baseCfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		backendPayload := mustJSON(GuardInput{
			Cwd:      repo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "sonnet-medium",
				"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored].",
			},
		})
		for _, mc := range []struct {
			name   string
			mutate func(*config.Config)
		}{
			{"light_profile", func(c *config.Config) { c.Profile = "light" }},
			{"single_agent", func(c *config.Config) { c.OrchestrationMode = "single-agent" }},
			{"architect_handoff_off", func(c *config.Config) { c.Specialists.ArchitectHandoff = "off" }},
			{"mode_excluded", func(c *config.Config) { c.Mode = config.ModeExcluded }},
		} {
			cfgCopy := *baseCfg
			mc.mutate(&cfgCopy)
			mOpts := opts
			mOpts.Config = &cfgCopy
			dec, err := EvaluateGuard(ctx, repo, backendPayload, mOpts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Fatalf("%s = (%+v, %v), want allow", mc.name, dec, err)
			}
			if strings.Contains(dec.AdditionalContext, "Architect Spec advisory:") {
				t.Errorf("%s should not emit Architect Spec advisory, got: %q", mc.name, dec.AdditionalContext)
			}
		}

		// Non-git Global Mode: silent allow.
		nonGit := t.TempDir()
		decNG, err := EvaluateGuard(ctx, nonGit, mustJSON(GuardInput{
			Cwd:      nonGit,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": "Read backend SKILL.md and implement.",
			},
		}), opts)
		if err != nil || decNG.Decision != GuardDecisionAllow || strings.Contains(decNG.AdditionalContext, "Architect Spec advisory:") {
			t.Errorf("non-git Global Mode = (%+v, %v), want silent allow", decNG, err)
		}
	})

	t.Run("silent_when_branch_spec_exists", func(t *testing.T) {
		cfg, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home, Env: env})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		if err := sweepreceipt.RecordObservedSpawn(repo, cfg.Mode, sweepreceipt.ObservedSpawnEntry{
			Timestamp:      time.Now().UTC().Format(time.RFC3339Nano),
			Domain:         "architect",
			Model:          "opus-high",
			ResolvedTier:   config.ModelTierFlagship,
			ResolvedEffort: config.EffortHigh,
		}, config.ResolveOptions{HomeDir: home, Env: env}); err != nil {
			t.Fatalf("RecordObservedSpawn(architect): %v", err)
		}
		if _, err := sweepreceipt.SaveBranchSpec(ctx, repo, cfg, "feat/guard-arch-spec", sampleValidCompactArchitectSpec, sweepreceipt.SaveSpecOptions{
			ResolveOpts: config.ResolveOptions{HomeDir: home, Env: env},
		}); err != nil {
			t.Fatalf("SaveBranchSpec: %v", err)
		}
		dec, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
			Cwd:      repo,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "sonnet-medium",
				"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored].",
			},
		}), opts)
		if err != nil || dec.Decision != GuardDecisionAllow {
			t.Fatalf("backend spawn with saved spec = (%+v, %v), want allow", dec, err)
		}
		if strings.Contains(dec.AdditionalContext, "Architect Spec advisory:") {
			t.Errorf("expected no Architect Spec advisory once branch spec is saved, got: %q", dec.AdditionalContext)
		}
	})

	t.Run("lead_freeze_and_architect_allow_external_spec_cli_and_block_in_repo_home", func(t *testing.T) {
		if _, err := sweepreceipt.AcquireFreeze(ctx, repo, sweepreceipt.FreezeOptions{
			BaseRef: "main",
			HomeDir: home,
			Env:     env,
		}); err != nil {
			t.Fatalf("AcquireFreeze: %v", err)
		}
		defer func() {
			_, _ = sweepreceipt.ReleaseFreeze(ctx, repo, sweepreceipt.FreezeOptions{HomeDir: home, Env: env})
		}()

		leadOpts := opts
		leadOpts.AssumeSubagents = true

		safeCmds := []string{
			"stewardkit spec save --file /tmp/draft.md",
			"stewardkit spec validate --file /tmp/draft.md",
			"stewardkit spec show --json",
			"stewardkit spec clear --branch feat/guard-arch-spec",
			"stewardkit spec save --file /tmp/draft.md --home ./in-repo --dry-run",
			"stewardkit spec clear --home ./in-repo --dry-run",
		}
		for _, agentType := range []string{"", "architect"} {
			for _, cmd := range safeCmds {
				dec, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
					Cwd:       repo,
					AgentType: agentType,
					ToolName:  "Bash",
					ToolInput: map[string]any{"command": cmd},
				}), leadOpts)
				if err != nil || dec.Decision != GuardDecisionAllow {
					t.Errorf("agent=%q cmd=%q under freeze+HardBan1 = (%+v, %v), want allow", agentType, cmd, dec, err)
				}
			}
		}

		// Tampering via `--home ./in-repo` is caught and blocked under freeze, Hard Ban #1 (lead), and architect write authority.
		tamperCmd := "stewardkit spec save --file /tmp/draft.md --home ./in-repo"
		for _, tc := range []struct {
			name      string
			agentType string
			unfreeze  bool
			wantRule  string
		}{
			{"freeze_lead", "", false, "active_freeze"},
			{"freeze_architect", "architect", false, "active_freeze"},
			{"unfrozen_lead_hard_ban_1", "", true, "hard_ban_1_lead_edit"},
			{"unfrozen_architect_write_authority", "architect", true, "subagent_write_authority"},
		} {
			if tc.unfreeze {
				_, _ = sweepreceipt.ReleaseFreeze(ctx, repo, sweepreceipt.FreezeOptions{HomeDir: home, Env: env})
			}
			dec, err := EvaluateGuard(ctx, repo, mustJSON(GuardInput{
				Cwd:       repo,
				AgentType: tc.agentType,
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": tamperCmd},
			}), leadOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("%s (%q) = (%+v, %v), want deny/%s", tc.name, tamperCmd, dec, err, tc.wantRule)
			}
		}
	})

	t.Run("pure_fs_zero_git_subprocess_and_sec_regressions", func(t *testing.T) {
		noPathEnv := map[string]string{
			"PATH":            "",
			"HOME":            home,
			"XDG_CONFIG_HOME": env["XDG_CONFIG_HOME"],
			"XDG_STATE_HOME":  env["XDG_STATE_HOME"],
		}
		noPathOpts := GuardOptions{
			Event:   GuardEventPreToolUse,
			Format:  HookFormatClaude,
			HomeDir: home,
			Env:     noPathEnv,
		}
		backendSpawn := func(cwd string) []byte {
			return mustJSON(GuardInput{
				Cwd:      cwd,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "sonnet-medium",
					"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored].",
				},
			})
		}

		// 1. Project Mode with PATH="" (zero git subprocesses): missing spec emits advisory.
		projRepo, projHome, projEnv := initTestGitRepo(t, strictTOML)
		writeTestFile(t, filepath.Join(projRepo, ".stewardkit", "specialists", "backend", "SKILL.md"),
			makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
		runTestGit(t, projRepo, "checkout", "-b", "feat/pure-fs-proj")
		projNoPathOpts := GuardOptions{
			Event:   GuardEventPreToolUse,
			Format:  HookFormatClaude,
			HomeDir: projHome,
			Env: map[string]string{
				"PATH":            "",
				"HOME":            projHome,
				"XDG_CONFIG_HOME": projEnv["XDG_CONFIG_HOME"],
				"XDG_STATE_HOME":  projEnv["XDG_STATE_HOME"],
			},
		}
		decProj, err := EvaluateGuard(ctx, projRepo, backendSpawn(projRepo), projNoPathOpts)
		if err != nil || decProj.Decision != GuardDecisionAllow {
			t.Fatalf("Project Mode PATH='' spawn = (%+v, %v), want allow", decProj, err)
		}
		if !strings.Contains(decProj.AdditionalContext, "Architect Spec advisory:") ||
			!strings.Contains(decProj.AdditionalContext, "feat/pure-fs-proj") {
			t.Errorf("Project Mode PATH='' expected advisory for feat/pure-fs-proj, got: %q", decProj.AdditionalContext)
		}

		// 2. Global Mode subdir with PATH="": resolves gitRoot pure-FS and matches saved spec at gitRoot.
		globalRepo, globalHome, globalEnv := initTestGitRepo(t, "")
		runTestGit(t, globalRepo, "checkout", "-b", "feat/pure-fs-global")
		subDir := filepath.Join(globalRepo, "pkg", "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("MkdirAll(subDir): %v", err)
		}
		globalSkillPath := filepath.Join(globalHome, ".claude", "skills", "backend", "SKILL.md")
		writeTestFile(t, globalSkillPath, makeValidGuardSpecialistSkill("backend", "backend", "standard", "medium"), 0o644)
		globalSpawn := mustJSON(GuardInput{
			Cwd:      subDir,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"prompt": "Read " + globalSkillPath + " and cite Loaded skill: backend (" + globalSkillPath + ").",
			},
		})
		globalNoPathOpts := GuardOptions{
			Event:   GuardEventPreToolUse,
			Format:  HookFormatClaude,
			HomeDir: globalHome,
			Env: map[string]string{
				"PATH":            "",
				"HOME":            globalHome,
				"XDG_CONFIG_HOME": globalEnv["XDG_CONFIG_HOME"],
				"XDG_STATE_HOME":  globalEnv["XDG_STATE_HOME"],
			},
		}
		decGlobal, err := EvaluateGuard(ctx, subDir, globalSpawn, globalNoPathOpts)
		if err != nil || decGlobal.Decision != GuardDecisionAllow {
			t.Fatalf("Global Mode subdir PATH='' spawn = (%+v, %v), want allow", decGlobal, err)
		}
		if !strings.Contains(decGlobal.AdditionalContext, "Architect Spec advisory:") ||
			!strings.Contains(decGlobal.AdditionalContext, "feat/pure-fs-global") {
			t.Errorf("Global Mode subdir PATH='' expected advisory for feat/pure-fs-global, got: %q", decGlobal.AdditionalContext)
		}
		globalCfg, err := config.Load(ctx, globalRepo, config.LoadOptions{HomeDir: globalHome, Env: globalEnv})
		if err != nil {
			t.Fatalf("config.Load(globalRepo): %v", err)
		}
		if _, err := sweepreceipt.SaveBranchSpec(ctx, globalRepo, globalCfg, "feat/pure-fs-global", sampleValidCompactArchitectSpec, sweepreceipt.SaveSpecOptions{
			ResolveOpts: config.ResolveOptions{HomeDir: globalHome, Env: globalEnv},
		}); err != nil {
			t.Fatalf("SaveBranchSpec(globalRepo): %v", err)
		}
		decGlobalAfter, err := EvaluateGuard(ctx, subDir, globalSpawn, globalNoPathOpts)
		if err != nil || decGlobalAfter.Decision != GuardDecisionAllow || strings.Contains(decGlobalAfter.AdditionalContext, "Architect Spec advisory:") {
			t.Errorf("Global Mode subdir PATH='' after SaveBranchSpec = (%+v, %v), want silent allow", decGlobalAfter, err)
		}

		// 3. Unborn HEAD with PATH="": pure-FS reads symbolic ref from .git/HEAD.
		unbornRepo := t.TempDir()
		writeTestFile(t, filepath.Join(unbornRepo, ".git", "HEAD"), "ref: refs/heads/feat/unborn-branch\n", 0o644)
		writeTestFile(t, filepath.Join(unbornRepo, ".stewardkit.toml"), strictTOML, 0o644)
		writeTestFile(t, filepath.Join(unbornRepo, ".stewardkit", "specialists", "backend", "SKILL.md"),
			makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
		decUnborn, err := EvaluateGuard(ctx, unbornRepo, backendSpawn(unbornRepo), noPathOpts)
		if err != nil || decUnborn.Decision != GuardDecisionAllow {
			t.Fatalf("Unborn HEAD PATH='' spawn = (%+v, %v), want allow", decUnborn, err)
		}
		if !strings.Contains(decUnborn.AdditionalContext, "feat/unborn-branch") {
			t.Errorf("Unborn HEAD PATH='' expected advisory for feat/unborn-branch, got: %q", decUnborn.AdditionalContext)
		}

		// 4. Linked worktree `.git` pointer file with PATH="".
		wtRepo := t.TempDir()
		wtGitDir := filepath.Join(t.TempDir(), "worktrees", "wt-1")
		writeTestFile(t, filepath.Join(wtGitDir, "HEAD"), "ref: refs/heads/feat/worktree-branch\n", 0o644)
		writeTestFile(t, filepath.Join(wtRepo, ".git"), "gitdir: "+wtGitDir+"\n", 0o644)
		writeTestFile(t, filepath.Join(wtRepo, ".stewardkit.toml"), strictTOML, 0o644)
		writeTestFile(t, filepath.Join(wtRepo, ".stewardkit", "specialists", "backend", "SKILL.md"),
			makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
		decWT, err := EvaluateGuard(ctx, wtRepo, backendSpawn(wtRepo), noPathOpts)
		if err != nil || decWT.Decision != GuardDecisionAllow {
			t.Fatalf("Linked worktree PATH='' spawn = (%+v, %v), want allow", decWT, err)
		}
		if !strings.Contains(decWT.AdditionalContext, "feat/worktree-branch") {
			t.Errorf("Linked worktree PATH='' expected advisory for feat/worktree-branch, got: %q", decWT.AdditionalContext)
		}

		// 5. Detached HEAD with PATH="": returns silent allow without advisory.
		detRepo := t.TempDir()
		writeTestFile(t, filepath.Join(detRepo, ".git", "HEAD"), "0123456789abcdef0123456789abcdef01234567\n", 0o644)
		writeTestFile(t, filepath.Join(detRepo, ".stewardkit.toml"), strictTOML, 0o644)
		writeTestFile(t, filepath.Join(detRepo, ".stewardkit", "specialists", "backend", "SKILL.md"),
			makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
		decDet, err := EvaluateGuard(ctx, detRepo, backendSpawn(detRepo), noPathOpts)
		if err != nil || decDet.Decision != GuardDecisionAllow || strings.Contains(decDet.AdditionalContext, "Architect Spec advisory:") {
			t.Errorf("Detached HEAD PATH='' = (%+v, %v), want silent allow", decDet, err)
		}

		// 6. T-5(3) SEC-4: BiDi-split synthetic dynamic token in branch name must be redacted after BiDi stripping.
		reassembledSecret := "ghp_" + "1234567890abcdef" + "1234567890abcdef" + "1234"
		bidiBranch := "feat/" + "ghp_" + "\u202e" + "1234567890abcdef" + "1234567890abcdef" + "1234"
		bidiRepo := t.TempDir()
		writeTestFile(t, filepath.Join(bidiRepo, ".git", "HEAD"), "ref: refs/heads/"+bidiBranch+"\n", 0o644)
		writeTestFile(t, filepath.Join(bidiRepo, ".stewardkit.toml"), strictTOML, 0o644)
		writeTestFile(t, filepath.Join(bidiRepo, ".stewardkit", "specialists", "backend", "SKILL.md"),
			makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
		decBidi, err := EvaluateGuard(ctx, bidiRepo, backendSpawn(bidiRepo), noPathOpts)
		if err != nil || decBidi.Decision != GuardDecisionAllow {
			t.Fatalf("BiDi branch spawn = (%+v, %v), want allow", decBidi, err)
		}
		if !strings.Contains(decBidi.AdditionalContext, "Architect Spec advisory:") {
			t.Errorf("BiDi branch expected advisory, got: %q", decBidi.AdditionalContext)
		}
		if strings.Contains(decBidi.AdditionalContext, "\u202e") || strings.Contains(decBidi.AdditionalContext, reassembledSecret) {
			t.Errorf("BiDi-split secret leaked in AdditionalContext: %q", decBidi.AdditionalContext)
		}

		// 7. T-3(d) SEC-3: Corrupt/symlinked spec store emits non-blocking advisory warning.
		symSpecDir, err := sweepreceipt.ResolveSpecStoreDir(projRepo, config.ResolveOptions{HomeDir: projHome, Env: projEnv})
		if err != nil {
			t.Fatalf("ResolveSpecStoreDir: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(symSpecDir), 0o700); err != nil {
			t.Fatalf("MkdirAll(parent): %v", err)
		}
		symTarget := t.TempDir()
		if err := os.Symlink(symTarget, symSpecDir); err != nil {
			t.Fatalf("os.Symlink(specs): %v", err)
		}
		decSym, err := EvaluateGuard(ctx, projRepo, backendSpawn(projRepo), projNoPathOpts)
		if err != nil || decSym.Decision != GuardDecisionAllow {
			t.Fatalf("Symlinked spec store spawn = (%+v, %v), want non-blocking allow", decSym, err)
		}
		if !strings.Contains(decSym.AdditionalContext, "Architect Spec warning:") ||
			!strings.Contains(decSym.AdditionalContext, "unable to inspect external Architect Spec store") {
			t.Errorf("Symlinked spec store expected non-blocking warning advisory, got: %q", decSym.AdditionalContext)
		}

		// 8. T2-4 SEC-R2-1: Symlinked <repo>/.git dir and symlinked <repo>/.git/HEAD leaf
		// must fail closed in resolveBranchPureFS (return empty branch "") without leaking
		// external branch names into AdditionalContext.
		extGitDir := filepath.Join(t.TempDir(), ".git")
		writeTestFile(t, filepath.Join(extGitDir, "HEAD"), "ref: refs/heads/feat/external-leaked-branch\n", 0o644)

		symDotGitRepo := t.TempDir()
		if err := os.Symlink(extGitDir, filepath.Join(symDotGitRepo, ".git")); err != nil {
			t.Fatalf("os.Symlink(.git): %v", err)
		}
		writeTestFile(t, filepath.Join(symDotGitRepo, ".stewardkit.toml"), strictTOML, 0o644)
		writeTestFile(t, filepath.Join(symDotGitRepo, ".stewardkit", "specialists", "backend", "SKILL.md"),
			makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
		if _, gotBranch := resolveBranchPureFS(symDotGitRepo); gotBranch != "" {
			t.Errorf("resolveBranchPureFS(symlinked .git dir) = %q, want empty", gotBranch)
		}
		decSymGitDir, err := EvaluateGuard(ctx, symDotGitRepo, backendSpawn(symDotGitRepo), noPathOpts)
		if err != nil || decSymGitDir.Decision != GuardDecisionAllow {
			t.Fatalf("symlinked .git dir spawn = (%+v, %v), want allow", decSymGitDir, err)
		}
		if strings.Contains(decSymGitDir.AdditionalContext, "external-leaked-branch") {
			t.Errorf("symlinked .git dir leaked external branch in AdditionalContext: %q", decSymGitDir.AdditionalContext)
		}

		symHeadRepo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(symHeadRepo, ".git"), 0o755); err != nil {
			t.Fatalf("MkdirAll(.git): %v", err)
		}
		if err := os.Symlink(filepath.Join(extGitDir, "HEAD"), filepath.Join(symHeadRepo, ".git", "HEAD")); err != nil {
			t.Fatalf("os.Symlink(.git/HEAD): %v", err)
		}
		writeTestFile(t, filepath.Join(symHeadRepo, ".stewardkit.toml"), strictTOML, 0o644)
		writeTestFile(t, filepath.Join(symHeadRepo, ".stewardkit", "specialists", "backend", "SKILL.md"),
			makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
		if _, gotBranch := resolveBranchPureFS(symHeadRepo); gotBranch != "" {
			t.Errorf("resolveBranchPureFS(symlinked .git/HEAD) = %q, want empty", gotBranch)
		}
		decSymHead, err := EvaluateGuard(ctx, symHeadRepo, backendSpawn(symHeadRepo), noPathOpts)
		if err != nil || decSymHead.Decision != GuardDecisionAllow {
			t.Fatalf("symlinked .git/HEAD spawn = (%+v, %v), want allow", decSymHead, err)
		}
		if strings.Contains(decSymHead.AdditionalContext, "external-leaked-branch") {
			t.Errorf("symlinked .git/HEAD leaked external branch in AdditionalContext: %q", decSymHead.AdditionalContext)
		}

		// 9. T2-7: Symlinked <key>.md leaf and deleted .md with intact .json must surface
		// non-blocking "Architect Spec warning:" in AdditionalContext.
		leafRepo, leafHome, leafEnv := initTestGitRepo(t, strictTOML)
		writeTestFile(t, filepath.Join(leafRepo, ".stewardkit", "specialists", "backend", "SKILL.md"),
			makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
		runTestGit(t, leafRepo, "checkout", "-b", "feat/leaf-tamper")
		leafCfg, err := config.Load(ctx, leafRepo, config.LoadOptions{HomeDir: leafHome, Env: leafEnv})
		if err != nil {
			t.Fatalf("config.Load(leafRepo): %v", err)
		}
		if err := sweepreceipt.RecordObservedSpawn(leafRepo, leafCfg.Mode, sweepreceipt.ObservedSpawnEntry{
			Timestamp:      time.Now().UTC().Format(time.RFC3339Nano),
			Domain:         "architect",
			Model:          "opus-high",
			ResolvedTier:   config.ModelTierFlagship,
			ResolvedEffort: config.EffortHigh,
		}, config.ResolveOptions{HomeDir: leafHome, Env: leafEnv}); err != nil {
			t.Fatalf("RecordObservedSpawn(architect, leafRepo): %v", err)
		}
		savedLeaf, err := sweepreceipt.SaveBranchSpec(ctx, leafRepo, leafCfg, "feat/leaf-tamper", sampleValidCompactArchitectSpec, sweepreceipt.SaveSpecOptions{
			ResolveOpts: config.ResolveOptions{HomeDir: leafHome, Env: leafEnv},
		})
		if err != nil {
			t.Fatalf("SaveBranchSpec(leafRepo): %v", err)
		}
		leafOpts := GuardOptions{
			Event:   GuardEventPreToolUse,
			Format:  HookFormatClaude,
			HomeDir: leafHome,
			Env: map[string]string{
				"PATH":            "",
				"HOME":            leafHome,
				"XDG_CONFIG_HOME": leafEnv["XDG_CONFIG_HOME"],
				"XDG_STATE_HOME":  leafEnv["XDG_STATE_HOME"],
			},
		}

		// 9a. Replace <key>.md with a symlink -> non-blocking warning advisory.
		if err := os.Remove(savedLeaf.SpecPath); err != nil {
			t.Fatalf("os.Remove(SpecPath): %v", err)
		}
		decoyMD := filepath.Join(t.TempDir(), "decoy.md")
		writeTestFile(t, decoyMD, "# decoy\n", 0o600)
		if err := os.Symlink(decoyMD, savedLeaf.SpecPath); err != nil {
			t.Fatalf("os.Symlink(SpecPath): %v", err)
		}
		decSymLeaf, err := EvaluateGuard(ctx, leafRepo, backendSpawn(leafRepo), leafOpts)
		if err != nil || decSymLeaf.Decision != GuardDecisionAllow {
			t.Fatalf("symlinked <key>.md leaf spawn = (%+v, %v), want non-blocking allow", decSymLeaf, err)
		}
		if !strings.Contains(decSymLeaf.AdditionalContext, "Architect Spec warning:") {
			t.Errorf("symlinked <key>.md leaf expected Architect Spec warning in AdditionalContext, got: %q", decSymLeaf.AdditionalContext)
		}

		// 9b. Delete <key>.md leaving <key>.json orphaned -> non-blocking warning advisory.
		if err := os.Remove(savedLeaf.SpecPath); err != nil {
			t.Fatalf("os.Remove(symlinked SpecPath): %v", err)
		}
		decOrphanLeaf, err := EvaluateGuard(ctx, leafRepo, backendSpawn(leafRepo), leafOpts)
		if err != nil || decOrphanLeaf.Decision != GuardDecisionAllow {
			t.Fatalf("orphaned <key>.json spawn = (%+v, %v), want non-blocking allow", decOrphanLeaf, err)
		}
		if !strings.Contains(decOrphanLeaf.AdditionalContext, "Architect Spec warning:") {
			t.Errorf("orphaned <key>.json expected Architect Spec warning in AdditionalContext, got: %q", decOrphanLeaf.AdditionalContext)
		}
	})

	t.Run("gap1a_conditional_block_send_message_and_gap2_architect_spawn_log", func(t *testing.T) {
		alwaysTOML := `[stewardkit]
schema_version = 1
profile = "strict"
orchestration_mode = "subagents"

[stewardkit.specialists]
architect_handoff = "always"
model_routing = "recommended"

[stewardkit.bar]
protected_files = ["docs/intent.md"]
blocked_new_globs = ["internal/blocked/**"]
ratchet_no_growth_globs = ["internal/hooks/guard.go"]
`
		autoTOML := `[stewardkit]
schema_version = 1
profile = "strict"
orchestration_mode = "subagents"

[stewardkit.specialists]
architect_handoff = "auto"
model_routing = "recommended"

[stewardkit.bar]
protected_files = ["docs/intent.md"]
blocked_new_globs = ["internal/blocked/**"]
ratchet_no_growth_globs = ["internal/hooks/guard.go"]
`
		setupRepo := func(t *testing.T, toml string) (string, string, map[string]string, GuardOptions) {
			t.Helper()
			r, h, e := initTestGitRepo(t, toml)
			writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "backend", "SKILL.md"),
				makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
			writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "architect", "SKILL.md"),
				makeValidGuardSpecialistSkill("architect", "stewardkit-tailored-architect", "flagship", "high"), 0o644)
			writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "researcher", "SKILL.md"),
				makeValidGuardSpecialistSkill("researcher", "stewardkit-tailored-researcher", "standard", "medium"), 0o644)
			runTestGit(t, r, "checkout", "-b", "feat/gap1a-matrix")
			nowFn := func() time.Time { return time.Date(2026, 12, 25, 19, 0, 0, 123456789, time.UTC) }
			gOpts := GuardOptions{
				Event:   GuardEventPreToolUse,
				Format:  HookFormatClaude,
				HomeDir: h,
				Env:     e,
				Now:     nowFn,
			}
			return r, h, e, gOpts
		}

		// 1. architect_handoff = "always": hard-blocks coding spawn, unlocks via single-use allow-once --action architect-spec.
		rAlways, hAlways, eAlways, optsAlways := setupRepo(t, alwaysTOML)
		trivialSpawn := mustJSON(GuardInput{
			Cwd:      rAlways,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "sonnet-medium",
				"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Update internal/util/helper.go.",
			},
		})
		decAlwaysBlock, err := EvaluateGuard(ctx, rAlways, trivialSpawn, optsAlways)
		if err != nil || decAlwaysBlock.Decision != GuardDecisionDeny || decAlwaysBlock.Rule != "architect_spec_missing" {
			t.Fatalf("always trivial coding spawn = (%+v, %v), want deny/architect_spec_missing", decAlwaysBlock, err)
		}
		if !strings.Contains(decAlwaysBlock.Reason, "--action architect-spec") {
			t.Errorf("always block reason missing architect-spec hint: %q", decAlwaysBlock.Reason)
		}

		// Single-use allow-once --action architect-spec consumes once, then denies again.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, rAlways, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionArchitectSpec,
			Reason:  "one-off hotfix",
			HomeDir: hAlways,
			Env:     eAlways,
			Now:     optsAlways.Now,
		}); err != nil {
			t.Fatalf("GrantAllowOnce(architect-spec): %v", err)
		}
		decUnlocked, err := EvaluateGuard(ctx, rAlways, trivialSpawn, optsAlways)
		if err != nil || decUnlocked.Decision != GuardDecisionAllow || !decUnlocked.AllowOnceConsumed {
			t.Fatalf("always spawn with allow-once architect-spec = (%+v, %v), want allow+consumed", decUnlocked, err)
		}
		// Distinct second spawn after consume must deny again.
		trivialSpawn2 := mustJSON(GuardInput{
			Cwd:      rAlways,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "sonnet-medium",
				"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Update internal/util/other.go.",
			},
		})
		decReblock, err := EvaluateGuard(ctx, rAlways, trivialSpawn2, optsAlways)
		if err != nil || decReblock.Decision != GuardDecisionDeny || decReblock.Rule != "architect_spec_missing" {
			t.Fatalf("second spawn after allow-once consume = (%+v, %v), want deny/architect_spec_missing", decReblock, err)
		}

		// 2. auto mode: trivial 1-file -> advisory; multi-file, hub, security, protected, ratchet -> hard-block.
		rAuto, hAuto, eAuto, optsAuto := setupRepo(t, autoTOML)
		decTrivialAdv, err := EvaluateGuard(ctx, rAuto, mustJSON(GuardInput{
			Cwd:      rAuto,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "sonnet-medium",
				"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Update internal/util/helper.go.",
			},
		}), optsAuto)
		if err != nil || decTrivialAdv.Decision != GuardDecisionAllow || !strings.Contains(decTrivialAdv.AdditionalContext, "Architect Spec advisory:") {
			t.Fatalf("auto trivial 1-file spawn = (%+v, %v), want allow with advisory", decTrivialAdv, err)
		}

		blockCases := []struct {
			name        string
			promptFiles string
			wantTrigger string
		}{
			{name: "multi_file", promptFiles: "Edit internal/foo/a.go and internal/bar/b.go.", wantTrigger: "multi_file_change"},
			{name: "hub_path", promptFiles: "Update internal/foo/router.go.", wantTrigger: "hub_path:"},
			{name: "security_surface", promptFiles: "Update internal/auth/login.go.", wantTrigger: "security_surface:"},
			{name: "protected_file", promptFiles: "Update docs/intent.md.", wantTrigger: "protected_file:"},
			{name: "ratchet_file", promptFiles: "Update internal/hooks/guard.go.", wantTrigger: "ratchet_no_growth:"},
		}
		for _, bc := range blockCases {
			dec, berr := EvaluateGuard(ctx, rAuto, mustJSON(GuardInput{
				Cwd:      rAuto,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "sonnet-medium",
					"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. " + bc.promptFiles,
				},
			}), optsAuto)
			if berr != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "architect_spec_missing" {
				t.Errorf("auto block case %s = (%+v, %v), want deny/architect_spec_missing", bc.name, dec, berr)
				continue
			}
			if !strings.Contains(dec.Reason, bc.wantTrigger) {
				t.Errorf("auto block case %s reason missing trigger %q: %q", bc.name, bc.wantTrigger, dec.Reason)
			}
		}

		// 3. send_message / SendMessage handler: skips spawn checks, blocks Lead coding message, allows worker replies & prose.
		msgLeadBlock := mustJSON(GuardInput{
			Cwd:      rAuto,
			ToolName: "SendMessage",
			ToolInput: map[string]any{
				"message": "Edit internal/alpha/one.go and internal/beta/two.go.",
			},
		})
		decMsgBlock, err := EvaluateGuard(ctx, rAuto, msgLeadBlock, optsAuto)
		if err != nil || decMsgBlock.Decision != GuardDecisionDeny || decMsgBlock.Rule != "architect_spec_missing" {
			t.Fatalf("Lead SendMessage multi-file = (%+v, %v), want deny/architect_spec_missing", decMsgBlock, err)
		}

		// Lead pure prose/docs message -> allow cleanly.
		for _, prose := range []string{
			"Status update: please wait for confirmation.",
			"Update docs/overview.md with the latest summary.",
		} {
			decProse, perr := EvaluateGuard(ctx, rAuto, mustJSON(GuardInput{
				Cwd:      rAuto,
				ToolName: "send_message",
				ToolInput: map[string]any{
					"Message": prose,
				},
			}), optsAuto)
			if perr != nil || decProse.Decision != GuardDecisionAllow {
				t.Errorf("Lead prose/docs send_message (%q) = (%+v, %v), want allow", prose, decProse, perr)
			}
		}

		// Worker replies skip spec gate.
		decWorkerType, err := EvaluateGuard(ctx, rAuto, mustJSON(GuardInput{
			Cwd:       rAuto,
			ToolName:  "send_message",
			AgentType: "systems-cli",
			ToolInput: map[string]any{
				"Message": "Updated internal/alpha/one.go and internal/beta/two.go.",
			},
		}), optsAuto)
		if err != nil || decWorkerType.Decision != GuardDecisionAllow {
			t.Errorf("worker reply (AgentType) = (%+v, %v), want allow", decWorkerType, err)
		}
		decWorkerCitation, err := EvaluateGuard(ctx, rAuto, mustJSON(GuardInput{
			Cwd:      rAuto,
			ToolName: "send_message",
			ToolInput: map[string]any{
				"Message": "Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]\nEdited internal/alpha/one.go and internal/beta/two.go.",
			},
		}), optsAuto)
		if err != nil || decWorkerCitation.Decision != GuardDecisionAllow {
			t.Errorf("worker reply (Loaded skill prefix) = (%+v, %v), want allow", decWorkerCitation, err)
		}
		decNonCodingMsg, err := EvaluateGuard(ctx, rAuto, mustJSON(GuardInput{
			Cwd:      rAuto,
			ToolName: "send_message",
			ToolInput: map[string]any{
				"Message": "Read .stewardkit/specialists/researcher/SKILL.md and inspect internal/alpha/one.go and internal/beta/two.go.",
			},
		}), optsAuto)
		if err != nil || decNonCodingMsg.Decision != GuardDecisionAllow {
			t.Errorf("non-coding send_message = (%+v, %v), want allow", decNonCodingMsg, err)
		}
		agOpts := optsAuto
		agOpts.Format = HookFormatAntigravity
		agOpts.Env = map[string]string{
			"HOME":                            hAuto,
			"XDG_CONFIG_HOME":                 eAuto["XDG_CONFIG_HOME"],
			"XDG_STATE_HOME":                  eAuto["XDG_STATE_HOME"],
			"STEWARDKIT_LEAD_CONVERSATION_ID": "lead-conv-123",
		}
		rawNonLeadAG, err := prescreens.MarshalJSONNoEscape(map[string]any{
			"hookEventName":  GuardEventPreToolUse,
			"conversationId": "worker-conv-456",
			"toolCall": map[string]any{
				"name": "send_message",
				"args": map[string]any{
					"Message": "Edited internal/alpha/one.go and internal/beta/two.go.",
				},
			},
		})
		if err != nil {
			t.Fatalf("MarshalJSONNoEscape(non-lead AG): %v", err)
		}
		decNonLeadAG, err := EvaluateGuard(ctx, rAuto, rawNonLeadAG, agOpts)
		if err != nil || decNonLeadAG.Decision != GuardDecisionAllow {
			t.Errorf("Antigravity non-lead send_message = (%+v, %v), want allow", decNonLeadAG, err)
		}

		// blocked_new_globs enforced on send_message (action protected-file).
		decMsgBlockedNew, err := EvaluateGuard(ctx, rAuto, mustJSON(GuardInput{
			Cwd:      rAuto,
			ToolName: "send_message",
			ToolInput: map[string]any{
				"Message": "Create internal/blocked/new_file.go.",
			},
		}), optsAuto)
		if err != nil || decMsgBlockedNew.Decision != GuardDecisionDeny || decMsgBlockedNew.Rule != "blocked_new_globs" {
			t.Errorf("send_message blocked_new_globs = (%+v, %v), want deny/blocked_new_globs", decMsgBlockedNew, err)
		}

		// PostToolUse on send_message emits NO missingSubagentCitationContext alert.
		postOpts := optsAuto
		postOpts.Event = GuardEventPostToolUse
		decPostMsg, err := EvaluateGuard(ctx, rAuto, mustJSON(GuardInput{
			HookEventName: GuardEventPostToolUse,
			ToolName:      "send_message",
			ToolInput: map[string]any{
				"Message": "Checking progress.",
			},
			ToolResponse: "All good.",
		}), postOpts)
		if err != nil || decPostMsg.Decision != GuardDecisionAllow || decPostMsg.AdditionalContext != "" {
			t.Errorf("PostToolUse send_message = (%+v, %v), want silent allow", decPostMsg, err)
		}

		// 4. Permitted architect spawn is recorded in spawn_log.json with RFC3339Nano timestamp.
		decArch, err := EvaluateGuard(ctx, rAuto, mustJSON(GuardInput{
			Cwd:      rAuto,
			ToolName: "Agent",
			ToolInput: map[string]any{
				"model":  "opus-high",
				"prompt": "Read .stewardkit/specialists/architect/SKILL.md and cite Loaded skill: stewardkit-tailored-architect (.stewardkit/specialists/architect/SKILL.md) [tailored]. Design gap closure.",
			},
		}), optsAuto)
		if err != nil || decArch.Decision != GuardDecisionAllow {
			t.Fatalf("architect spawn = (%+v, %v), want allow", decArch, err)
		}
		autoCfg, err := config.Load(ctx, rAuto, config.LoadOptions{HomeDir: hAuto, Env: eAuto})
		if err != nil {
			t.Fatalf("config.Load(rAuto): %v", err)
		}
		spawns, err := sweepreceipt.LoadObservedSpawns(rAuto, autoCfg.Mode, config.ResolveOptions{HomeDir: hAuto, Env: eAuto})
		if err != nil {
			t.Fatalf("LoadObservedSpawns: %v", err)
		}
		foundNanoArch := false
		for _, sp := range spawns {
			if sp.Domain == "architect" && strings.Contains(sp.Timestamp, ".123456789Z") {
				foundNanoArch = true
				break
			}
		}
		if !foundNanoArch {
			t.Errorf("expected architect spawn with RFC3339Nano timestamp in spawn_log.json, got: %+v", spawns)
		}

		// 5. After SaveBranchSpec, multi-file spawn & Lead send_message pass cleanly (<1ms fast path).
		savedAuto, err := sweepreceipt.SaveBranchSpec(ctx, rAuto, autoCfg, "feat/gap1a-matrix", sampleValidCompactArchitectSpec, sweepreceipt.SaveSpecOptions{
			ResolveOpts: config.ResolveOptions{HomeDir: hAuto, Env: eAuto},
		})
		if err != nil {
			t.Fatalf("SaveBranchSpec(rAuto): %v", err)
		}
		decMsgAfterSave, err := EvaluateGuard(ctx, rAuto, msgLeadBlock, optsAuto)
		if err != nil || decMsgAfterSave.Decision != GuardDecisionAllow {
			t.Errorf("Lead SendMessage after SaveBranchSpec = (%+v, %v), want allow", decMsgAfterSave, err)
		}

		// 6. Corrupt/symlinked spec store under blocking policy fails closed with architect_spec_missing.
		if err := os.Remove(savedAuto.SpecPath); err != nil {
			t.Fatalf("os.Remove(savedAuto.SpecPath): %v", err)
		}
		decoySpec := filepath.Join(t.TempDir(), "decoy.md")
		writeTestFile(t, decoySpec, "# decoy\n", 0o600)
		if err := os.Symlink(decoySpec, savedAuto.SpecPath); err != nil {
			t.Fatalf("os.Symlink(savedAuto.SpecPath): %v", err)
		}
		decCorruptBlock, err := EvaluateGuard(ctx, rAuto, msgLeadBlock, optsAuto)
		if err != nil || decCorruptBlock.Decision != GuardDecisionDeny || decCorruptBlock.Rule != "architect_spec_missing" {
			t.Errorf("symlinked spec under blocking policy = (%+v, %v), want deny/architect_spec_missing", decCorruptBlock, err)
		}
	})

	t.Run("r7_1_blocked_new_globs_plus_architect_spec_requires_all_action", func(t *testing.T) {
		autoTOML := `[stewardkit]
schema_version = 1
profile = "strict"
orchestration_mode = "subagents"

[stewardkit.specialists]
architect_handoff = "auto"
model_routing = "recommended"

[stewardkit.bar]
protected_files = ["docs/intent.md"]
blocked_new_globs = ["internal/blocked/**"]
`
		for _, tc := range []struct {
			name string
			call func(r string) []byte
		}{
			{
				name: "coding_subagent_spawn",
				call: func(r string) []byte {
					return mustJSON(GuardInput{
						Cwd:      r,
						ToolName: "Agent",
						ToolInput: map[string]any{
							"model":  "sonnet-medium",
							"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Create internal/blocked/new_file.go.",
						},
					})
				},
			},
			{
				name: "lead_send_message",
				call: func(r string) []byte {
					return mustJSON(GuardInput{
						Cwd:      r,
						ToolName: "send_message",
						ToolInput: map[string]any{
							"Message": "Create internal/blocked/new_file.go.",
						},
					})
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r, h, e := initTestGitRepo(t, autoTOML)
				writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "backend", "SKILL.md"),
					makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
				runTestGit(t, r, "checkout", "-b", "feat/r7-1-action-isolation")
				nowFn := func() time.Time { return time.Date(2026, 12, 25, 20, 0, 0, 123456789, time.UTC) }
				gOpts := GuardOptions{
					Event:   GuardEventPreToolUse,
					Format:  HookFormatClaude,
					HomeDir: h,
					Env:     e,
					Now:     nowFn,
				}
				payload := tc.call(r)

				// 0. Baseline deny reports blocked_new_globs first and mentions multiple guards / --action all.
				decBase, err := EvaluateGuard(ctx, r, payload, gOpts)
				if err != nil || decBase.Decision != GuardDecisionDeny || decBase.Rule != "blocked_new_globs" {
					t.Fatalf("baseline = (%+v, %v), want deny/blocked_new_globs", decBase, err)
				}
				if !strings.Contains(decBase.Reason, "architect_spec_missing") || !strings.Contains(decBase.Reason, "--action all") {
					t.Errorf("baseline reason missing multi-rule architect_spec_missing/--action all: %q", decBase.Reason)
				}

				// 1. --action protected-file alone MUST STILL DENY.
				if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
					Action:  sweepreceipt.AllowActionProtectedFile,
					Reason:  "only protected-file",
					HomeDir: h,
					Env:     e,
					Now:     nowFn,
				}); err != nil {
					t.Fatalf("GrantAllowOnce(protected-file): %v", err)
				}
				decPF, err := EvaluateGuard(ctx, r, payload, gOpts)
				if err != nil || decPF.Decision != GuardDecisionDeny {
					t.Fatalf("protected-file alone = (%+v, %v), want deny", decPF, err)
				}

				// 2. --action architect-spec alone MUST STILL DENY.
				if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
					Action:  sweepreceipt.AllowActionArchitectSpec,
					Reason:  "only architect-spec",
					HomeDir: h,
					Env:     e,
					Now:     nowFn,
				}); err != nil {
					t.Fatalf("GrantAllowOnce(architect-spec): %v", err)
				}
				decAS, err := EvaluateGuard(ctx, r, payload, gOpts)
				if err != nil || decAS.Decision != GuardDecisionDeny {
					t.Fatalf("architect-spec alone = (%+v, %v), want deny", decAS, err)
				}

				// 3. --action all ALLOWS (and consumes token).
				if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
					Action:  sweepreceipt.AllowActionAll,
					Reason:  "owner approved both",
					HomeDir: h,
					Env:     e,
					Now:     nowFn,
				}); err != nil {
					t.Fatalf("GrantAllowOnce(all): %v", err)
				}
				decAll, err := EvaluateGuard(ctx, r, payload, gOpts)
				if err != nil || decAll.Decision != GuardDecisionAllow || !decAll.AllowOnceConsumed {
					t.Fatalf("action=all = (%+v, %v), want allow+consumed", decAll, err)
				}

				// 4. Saving a branch spec + --action protected-file ALLOWS cleanly.
				cfg, err := config.Load(ctx, r, config.LoadOptions{HomeDir: h, Env: e})
				if err != nil {
					t.Fatalf("config.Load: %v", err)
				}
				if err := sweepreceipt.RecordObservedSpawn(r, cfg.Mode, sweepreceipt.ObservedSpawnEntry{
					Timestamp:      nowFn().UTC().Format(time.RFC3339Nano),
					Domain:         "architect",
					Model:          "opus-high",
					ResolvedTier:   config.ModelTierFlagship,
					ResolvedEffort: config.EffortHigh,
				}, config.ResolveOptions{HomeDir: h, Env: e}); err != nil {
					t.Fatalf("RecordObservedSpawn(architect): %v", err)
				}
				if _, err := sweepreceipt.SaveBranchSpec(ctx, r, cfg, "feat/r7-1-action-isolation", sampleValidCompactArchitectSpec, sweepreceipt.SaveSpecOptions{
					ResolveOpts: config.ResolveOptions{HomeDir: h, Env: e},
					Now:         nowFn,
				}); err != nil {
					t.Fatalf("SaveBranchSpec: %v", err)
				}
				if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
					Action:  sweepreceipt.AllowActionProtectedFile,
					Reason:  "owner approved new blocked file with spec",
					HomeDir: h,
					Env:     e,
					Now:     nowFn,
				}); err != nil {
					t.Fatalf("GrantAllowOnce(protected-file after spec): %v", err)
				}
				decWithSpec, err := EvaluateGuard(ctx, r, payload, gOpts)
				if err != nil || decWithSpec.Decision != GuardDecisionAllow || !decWithSpec.AllowOnceConsumed {
					t.Fatalf("spec + protected-file = (%+v, %v), want allow+consumed", decWithSpec, err)
				}
			})
		}
	})

	t.Run("r8_1_dir_trailing_slash_and_r8_2_swarm_dedup", func(t *testing.T) {
		autoTOML := `[stewardkit]
schema_version = 1
profile = "strict"
orchestration_mode = "subagents"

[stewardkit.specialists]
architect_handoff = "auto"
model_routing = "recommended"

[stewardkit.bar]
protected_files = ["docs/intent.md"]
blocked_new_globs = ["internal/blocked/**"]
ratchet_no_growth_globs = ["internal/ratchet/**"]
security_audit_paths = ["internal/crypto/**"]
`
		nowFn := func() time.Time { return time.Date(2026, 12, 25, 20, 30, 0, 123456789, time.UTC) }
		setupR8 := func(t *testing.T) (string, string, map[string]string, GuardOptions) {
			t.Helper()
			r, h, e := initTestGitRepo(t, autoTOML)
			writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "backend", "SKILL.md"),
				makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
			writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "architect", "SKILL.md"),
				makeValidGuardSpecialistSkill("architect", "stewardkit-tailored-architect", "flagship", "high"), 0o644)
			runTestGit(t, r, "checkout", "-b", "feat/r8-fixes")
			return r, h, e, GuardOptions{
				Event:   GuardEventPreToolUse,
				Format:  HookFormatClaude,
				HomeDir: h,
				Env:     e,
				Now:     nowFn,
			}
		}

		// R8-1a: Trailing-slash "internal/blocked/" (even when bare "internal/blocked" appears earlier!)
		// on BOTH coding invoke_subagent AND Lead send_message must require --action all.
		for _, tc := range []struct {
			name string
			call func(r string) []byte
		}{
			{
				name: "invoke_subagent_blocked_dir_shadowed",
				call: func(r string) []byte {
					return mustJSON(GuardInput{
						Cwd:      r,
						ToolName: "invoke_subagent",
						ToolInput: map[string]any{
							"Model":  "sonnet-medium",
							"Prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Check internal/blocked then create internal/blocked/.",
						},
					})
				},
			},
			{
				name: "send_message_blocked_dir_shadowed",
				call: func(r string) []byte {
					return mustJSON(GuardInput{
						Cwd:      r,
						ToolName: "send_message",
						ToolInput: map[string]any{
							"Message": "Check internal/blocked then create internal/blocked/.",
						},
					})
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r, h, e, gOpts := setupR8(t)
				payload := tc.call(r)
				decBase, err := EvaluateGuard(ctx, r, payload, gOpts)
				if err != nil || decBase.Decision != GuardDecisionDeny || decBase.Rule != "blocked_new_globs" {
					t.Fatalf("baseline = (%+v, %v), want deny/blocked_new_globs", decBase, err)
				}
				if !strings.Contains(decBase.Reason, "architect_spec_missing") || !strings.Contains(decBase.Reason, "--action all") {
					t.Errorf("baseline reason missing architect_spec_missing/--action all: %q", decBase.Reason)
				}
				if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
					Action: sweepreceipt.AllowActionProtectedFile, Reason: "only pf", HomeDir: h, Env: e, Now: nowFn,
				}); err != nil {
					t.Fatalf("GrantAllowOnce(protected-file): %v", err)
				}
				if decPF, err := EvaluateGuard(ctx, r, payload, gOpts); err != nil || decPF.Decision != GuardDecisionDeny {
					t.Fatalf("protected-file alone = (%+v, %v), want deny", decPF, err)
				}
				if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
					Action: sweepreceipt.AllowActionArchitectSpec, Reason: "only as", HomeDir: h, Env: e, Now: nowFn,
				}); err != nil {
					t.Fatalf("GrantAllowOnce(architect-spec): %v", err)
				}
				if decAS, err := EvaluateGuard(ctx, r, payload, gOpts); err != nil || decAS.Decision != GuardDecisionDeny {
					t.Fatalf("architect-spec alone = (%+v, %v), want deny", decAS, err)
				}
				if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
					Action: sweepreceipt.AllowActionAll, Reason: "both", HomeDir: h, Env: e, Now: nowFn,
				}); err != nil {
					t.Fatalf("GrantAllowOnce(all): %v", err)
				}
				if decAll, err := EvaluateGuard(ctx, r, payload, gOpts); err != nil || decAll.Decision != GuardDecisionAllow || !decAll.AllowOnceConsumed {
					t.Fatalf("action=all = (%+v, %v), want allow+consumed", decAll, err)
				}
			})
		}

		// R8-1b: Boundary directories hard-block with architect_spec_missing; non-code dirs stay non-blocking.
		t.Run("boundary_dirs_and_non_code_dirs", func(t *testing.T) {
			r, _, _, gOpts := setupR8(t)
			for _, dir := range []string{"internal/ratchet/", "internal/crypto/", ".github/workflows/", "scripts/"} {
				decSpawn, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
					Cwd:      r,
					ToolName: "invoke_subagent",
					ToolInput: map[string]any{
						"Model":  "sonnet-medium",
						"Prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Update " + dir,
					},
				}), gOpts)
				if err != nil || decSpawn.Decision != GuardDecisionDeny || decSpawn.Rule != "architect_spec_missing" {
					t.Errorf("spawn dir %q = (%+v, %v), want deny/architect_spec_missing", dir, decSpawn, err)
				}
				decMsg, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
					Cwd:      r,
					ToolName: "send_message",
					ToolInput: map[string]any{
						"Message": "Update " + dir,
					},
				}), gOpts)
				if err != nil || decMsg.Decision != GuardDecisionDeny || decMsg.Rule != "architect_spec_missing" {
					t.Errorf("send_message dir %q = (%+v, %v), want deny/architect_spec_missing", dir, decMsg, err)
				}
			}
			for _, dir := range []string{"assets/", "images/"} {
				decSpawn, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
					Cwd:      r,
					ToolName: "invoke_subagent",
					ToolInput: map[string]any{
						"Model":  "sonnet-medium",
						"Prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Update " + dir,
					},
				}), gOpts)
				if err != nil || decSpawn.Decision != GuardDecisionAllow {
					t.Errorf("non-code spawn dir %q = (%+v, %v), want allow", dir, decSpawn, err)
				}
				decMsg, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
					Cwd:      r,
					ToolName: "send_message",
					ToolInput: map[string]any{
						"Message": "Update " + dir,
					},
				}), gOpts)
				if err != nil || decMsg.Decision != GuardDecisionAllow {
					t.Errorf("non-code send_message dir %q = (%+v, %v), want allow", dir, decMsg, err)
				}
			}
		})

		// R8-2a: 2-worker coding swarm without spec -> single architect_spec_missing, unlocked by --action architect-spec.
		t.Run("swarm_dedup_architect_spec_missing", func(t *testing.T) {
			r, h, e, gOpts := setupR8(t)
			swarmPayload := mustJSON(GuardInput{
				Cwd:      r,
				ToolName: "swarm",
				ToolInput: map[string]any{
					"action": "add",
					"workers": []any{
						map[string]any{
							"model":  "sonnet-medium",
							"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Edit internal/a/one.go and internal/a/two.go.",
						},
						map[string]any{
							"model":  "sonnet-medium",
							"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Edit internal/b/one.go and internal/b/two.go.",
						},
					},
				},
			})
			dec, err := EvaluateGuard(ctx, r, swarmPayload, gOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "architect_spec_missing" {
				t.Fatalf("2-worker swarm without spec = (%+v, %v), want deny/architect_spec_missing", dec, err)
			}
			if strings.Contains(dec.Reason, "multiple guards triggered") {
				t.Errorf("expected deduplicated single-rule deny, got: %q", dec.Reason)
			}
			if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
				Action: sweepreceipt.AllowActionArchitectSpec, Reason: "approved", HomeDir: h, Env: e, Now: nowFn,
			}); err != nil {
				t.Fatalf("GrantAllowOnce(architect-spec): %v", err)
			}
			if decAllow, err := EvaluateGuard(ctx, r, swarmPayload, gOpts); err != nil || decAllow.Decision != GuardDecisionAllow || !decAllow.AllowOnceConsumed {
				t.Fatalf("2-worker swarm with architect-spec = (%+v, %v), want allow+consumed", decAllow, err)
			}
		})

		// R8-2b: 2-worker swarm omitting model (with spec saved) -> single model_inherit_blocked, unlocked by --action model-inherit.
		t.Run("swarm_dedup_model_inherit_blocked", func(t *testing.T) {
			r, h, e, gOpts := setupR8(t)
			cfg, err := config.Load(ctx, r, config.LoadOptions{HomeDir: h, Env: e})
			if err != nil {
				t.Fatalf("config.Load: %v", err)
			}
			if err := sweepreceipt.RecordObservedSpawn(r, cfg.Mode, sweepreceipt.ObservedSpawnEntry{
				Timestamp: nowFn().UTC().Format(time.RFC3339Nano), Domain: "architect",
				Model: "opus-high", ResolvedTier: config.ModelTierFlagship, ResolvedEffort: config.EffortHigh,
			}, config.ResolveOptions{HomeDir: h, Env: e}); err != nil {
				t.Fatalf("RecordObservedSpawn: %v", err)
			}
			if _, err := sweepreceipt.SaveBranchSpec(ctx, r, cfg, "feat/r8-fixes", sampleValidCompactArchitectSpec, sweepreceipt.SaveSpecOptions{
				ResolveOpts: config.ResolveOptions{HomeDir: h, Env: e}, Now: nowFn,
			}); err != nil {
				t.Fatalf("SaveBranchSpec: %v", err)
			}
			swarmPayload := mustJSON(GuardInput{
				Cwd:      r,
				ToolName: "swarm",
				ToolInput: map[string]any{
					"action": "add",
					"workers": []any{
						map[string]any{
							"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Edit internal/a/one.go.",
						},
						map[string]any{
							"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Edit internal/b/one.go.",
						},
					},
				},
			})
			dec, err := EvaluateGuard(ctx, r, swarmPayload, gOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "model_inherit_blocked" {
				t.Fatalf("2-worker swarm without model = (%+v, %v), want deny/model_inherit_blocked", dec, err)
			}
			if strings.Contains(dec.Reason, "multiple guards triggered") {
				t.Errorf("expected deduplicated single-rule deny, got: %q", dec.Reason)
			}
			if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
				Action: sweepreceipt.AllowActionModelInherit, Reason: "approved", HomeDir: h, Env: e, Now: nowFn,
			}); err != nil {
				t.Fatalf("GrantAllowOnce(model-inherit): %v", err)
			}
			if decAllow, err := EvaluateGuard(ctx, r, swarmPayload, gOpts); err != nil || decAllow.Decision != GuardDecisionAllow || !decAllow.AllowOnceConsumed {
				t.Fatalf("2-worker swarm with model-inherit = (%+v, %v), want allow+consumed", decAllow, err)
			}
		})

		// R8-2c: 2-worker swarm hitting BOTH blocked_new_globs AND architect_spec_missing -> still requires --action all.
		t.Run("swarm_distinct_rules_still_require_all", func(t *testing.T) {
			r, h, e, gOpts := setupR8(t)
			swarmPayload := mustJSON(GuardInput{
				Cwd:      r,
				ToolName: "swarm",
				ToolInput: map[string]any{
					"action": "add",
					"workers": []any{
						map[string]any{
							"model":  "sonnet-medium",
							"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Create internal/blocked/new_a.go.",
						},
						map[string]any{
							"model":  "sonnet-medium",
							"prompt": "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. Create internal/blocked/new_b.go.",
						},
					},
				},
			})
			dec, err := EvaluateGuard(ctx, r, swarmPayload, gOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
				t.Fatalf("baseline = (%+v, %v), want deny/blocked_new_globs", dec, err)
			}
			if !strings.Contains(dec.Reason, "multiple guards triggered (blocked_new_globs, architect_spec_missing)") {
				t.Errorf("expected deduplicated distinct pair in reason, got: %q", dec.Reason)
			}
			if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
				Action: sweepreceipt.AllowActionArchitectSpec, Reason: "only as", HomeDir: h, Env: e, Now: nowFn,
			}); err != nil {
				t.Fatalf("GrantAllowOnce(architect-spec): %v", err)
			}
			if decAS, err := EvaluateGuard(ctx, r, swarmPayload, gOpts); err != nil || decAS.Decision != GuardDecisionDeny {
				t.Fatalf("architect-spec alone = (%+v, %v), want deny", decAS, err)
			}
			if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
				Action: sweepreceipt.AllowActionProtectedFile, Reason: "only pf", HomeDir: h, Env: e, Now: nowFn,
			}); err != nil {
				t.Fatalf("GrantAllowOnce(protected-file): %v", err)
			}
			if decPF, err := EvaluateGuard(ctx, r, swarmPayload, gOpts); err != nil || decPF.Decision != GuardDecisionDeny {
				t.Fatalf("protected-file alone = (%+v, %v), want deny", decPF, err)
			}
			if _, err := sweepreceipt.GrantAllowOnce(ctx, r, sweepreceipt.AllowOnceOptions{
				Action: sweepreceipt.AllowActionAll, Reason: "both", HomeDir: h, Env: e, Now: nowFn,
			}); err != nil {
				t.Fatalf("GrantAllowOnce(all): %v", err)
			}
			if decAll, err := EvaluateGuard(ctx, r, swarmPayload, gOpts); err != nil || decAll.Decision != GuardDecisionAllow || !decAll.AllowOnceConsumed {
				t.Fatalf("action=all = (%+v, %v), want allow+consumed", decAll, err)
			}
		})

		t.Run("auditor_never_triggers_architect_spec_missing", func(t *testing.T) {
			r, _, _, gOpts := setupR8(t)
			writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "auditor", "SKILL.md"),
				makeValidGuardSpecialistSkill("auditor", "stewardkit-tailored-auditor", "frontier", "high"), 0o644)
			audPrompt := "Read .stewardkit/specialists/auditor/SKILL.md and cite Loaded skill: stewardkit-tailored-auditor (.stewardkit/specialists/auditor/SKILL.md) [tailored]. Audit internal/a/one.go and internal/b/two.go."
			if decSpawn, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
				Cwd:      r,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"subagent_type": "research",
					"model":         "opus-high",
					"prompt":        audPrompt,
				},
			}), gOpts); err != nil || decSpawn.Decision != GuardDecisionAllow {
				t.Fatalf("auditor spawn without spec = (%+v, %v), want allow", decSpawn, err)
			}
			// Also ensure Lead send_message bound to auditor passes without architect_spec_missing.
			if decMsg, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
				Cwd:      r,
				ToolName: "send_message",
				ToolInput: map[string]any{
					"Message": audPrompt,
				},
			}), gOpts); err != nil || decMsg.Decision != GuardDecisionAllow {
				t.Fatalf("Lead send_message bound to auditor without spec = (%+v, %v), want allow", decMsg, err)
			}
		})

		t.Run("i7c_5_bare_manifests_and_i7c_6_dir_globs_in_architect_spec_scope", func(t *testing.T) {
			i7cTOML := strings.Replace(
				strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1),
				`protected_files = ["docs/intent.md"]`,
				`protected_files = ["docs/intent.md"]`+"\n"+`blocked_new_globs = ["gen/*.py", "ui/**/*.ts", "cfg/*.yml", "negdir/*.py", "!negdir/*.py", "internal/testparsers/*.go", "!internal/testparsers/*_test.go"]`,
				1,
			) + "\n[stewardkit.specialists]\narchitect_handoff = \"auto\"\n"
			r, h, e := initTestGitRepo(t, i7cTOML)
			runTestGit(t, r, "checkout", "-b", "feat/i7c5-i7c6-scope")
			writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "backend", "SKILL.md"),
				makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
			gOpts := GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatClaude, HomeDir: h, Env: e}
			bound := "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. "

			// I7C-5 (b): bare manifest names trigger architect_spec_missing; prose tokens stay allowed.
			for _, tok := range []string{"go.mod", "go.sum", "Makefile", "Dockerfile"} {
				dec, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
					Cwd:      r,
					ToolName: "Agent",
					ToolInput: map[string]any{
						"model":  "standard",
						"prompt": bound + "Update " + tok + " now.",
					},
				}), gOpts)
				if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "architect_spec_missing" {
					t.Errorf("I7C-5 architect_spec_missing bare manifest %q = (%+v, %v), want deny/architect_spec_missing", tok, dec, err)
				}
			}
			for _, tok := range []string{"values.sum", "x.mod", "ordinary English prose"} {
				dec, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
					Cwd:      r,
					ToolName: "Agent",
					ToolInput: map[string]any{
						"model":  "standard",
						"prompt": bound + "Check " + tok + " carefully.",
					},
				}), gOpts)
				if err != nil || dec.Decision != GuardDecisionAllow {
					t.Errorf("I7C-5 negative prose %q = (%+v, %v), want allow", tok, dec, err)
				}
			}

			// I7C-6 (a): non-Go directory globs and ordered '!' negations via evaluateArchitectSpecScope.
			for _, dir := range []string{"gen/", "ui/", "cfg/", "internal/testparsers/"} {
				dec, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
					Cwd:      r,
					ToolName: "Agent",
					ToolInput: map[string]any{
						"model":  "standard",
						"prompt": bound + "Inspect " + dir + " files.",
					},
				}), gOpts)
				if err != nil || dec.Decision != GuardDecisionDeny || (dec.Rule != "architect_spec_missing" && dec.Rule != "blocked_new_globs") {
					t.Errorf("I7C-6 scope dir glob %q = (%+v, %v), want deny/architect_spec_missing", dir, dec, err)
				}
			}
			// Negated directory glob negdir/ and non-security directory pkg/plain/ must stay allowed (I7C-6 a & b).
			for _, dir := range []string{"negdir/", "pkg/plain/"} {
				dec, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
					Cwd:      r,
					ToolName: "Agent",
					ToolInput: map[string]any{
						"model":  "standard",
						"prompt": bound + "Inspect " + dir + " files.",
					},
				}), gOpts)
				if err != nil || dec.Decision != GuardDecisionAllow {
					t.Errorf("I7C-6 scope dir %q = (%+v, %v), want allow (no false security surface or negated block)", dir, dec, err)
				}
			}
		})

		t.Run("R4_3_SendMessageBlockedNewOnNonCodingAndInvalidSkillNoSkip", func(t *testing.T) {
			r43TOML := strings.Replace(
				strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1),
				`protected_files = ["docs/intent.md"]`,
				`protected_files = ["docs/intent.md"]`+"\n"+`blocked_new_globs = ["internal/blocked/**"]`,
				1,
			) + "\n[stewardkit.specialists]\narchitect_handoff = \"auto\"\n"
			r, h, e := initTestGitRepo(t, r43TOML)
			runTestGit(t, r, "checkout", "-b", "feat/r43-send-message")
			for _, spec := range []struct {
				dom, tier, effort string
			}{
				{"testing", "standard", "medium"},
				{"documentation", "lightweight", "medium"},
				{"specialist-author", "flagship", "high"},
				{"git-workflow", "lightweight", "low"},
				{"researcher", "standard", "medium"},
				{"auditor", "frontier", "high"},
			} {
				writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", spec.dom, "SKILL.md"),
					makeValidGuardSpecialistSkill(spec.dom, "stewardkit-tailored-"+spec.dom, spec.tier, spec.effort), 0o644)
			}
			writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "broken-nc", "SKILL.md"),
				"---\nname: broken-nc\nrecommended_model_tier: gpt-99\n---\n# stub\n", 0o644)
			gOpts := GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatClaude, HomeDir: h, Env: e}

			// 1. Lead send_message to non-coding domains targeting blocked_new_globs -> MUST DENY blocked_new_globs.
			for _, dom := range []string{"testing", "documentation", "specialist-author", "git-workflow"} {
				dec, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
					Cwd:      r,
					ToolName: "send_message",
					ToolInput: map[string]any{
						"Message": fmt.Sprintf("Read .stewardkit/specialists/%s/SKILL.md and create internal/blocked/new.go.", dom),
					},
				}), gOpts)
				if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_new_globs" {
					t.Errorf("R4-3 Lead send_message to %s targeting blocked_new_globs = (%+v, %v), want deny/blocked_new_globs", dom, dec, err)
				}
			}

			// 2. Lead send_message citing broken non-coding SKILL.md with multi-file target -> MUST NOT skip architect_spec_missing.
			decBroken, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
				Cwd:      r,
				ToolName: "send_message",
				ToolInput: map[string]any{
					"Message": "Read .stewardkit/specialists/broken-nc/SKILL.md and edit internal/a/one.go and internal/b/two.go.",
				},
			}), gOpts)
			if err != nil || decBroken.Decision != GuardDecisionDeny || decBroken.Rule != "architect_spec_missing" {
				t.Errorf("R4-3 broken non-coding skill skipped architect_spec_missing: (%+v, %v)", decBroken, err)
			}

			// 3. Valid Lead dispatch to researcher/auditor (no blocked_new_globs) -> ALLOW.
			for _, dom := range []string{"researcher", "auditor"} {
				dec, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
					Cwd:      r,
					ToolName: "send_message",
					ToolInput: map[string]any{
						"Message": fmt.Sprintf("Read .stewardkit/specialists/%s/SKILL.md and inspect internal/a/one.go and internal/b/two.go.", dom),
					},
				}), gOpts)
				if err != nil || dec.Decision != GuardDecisionAllow {
					t.Errorf("R4-3 valid Lead dispatch to %s = (%+v, %v), want allow", dom, dec, err)
				}
			}

			// 4. Compliant worker reply (leading "Loaded skill:" or authenticated AgentType) -> ALLOW.
			decWorkerPrefix, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
				Cwd:      r,
				ToolName: "send_message",
				ToolInput: map[string]any{
					"Message": "Loaded skill: testing (.stewardkit/specialists/testing/SKILL.md)\nDo not create internal/blocked/new.go yet.",
				},
			}), gOpts)
			if err != nil || decWorkerPrefix.Decision != GuardDecisionAllow {
				t.Errorf("R4-3 compliant worker reply (Loaded skill: prefix) = (%+v, %v), want allow", decWorkerPrefix, err)
			}
		})

		t.Run("R4_10_MultiPathSecuritySurfaceSingleBatchLookup", func(t *testing.T) {
			r, h, e := initTestGitRepo(t, strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "strict"`, 1)+"\n[stewardkit.specialists]\narchitect_handoff = \"auto\"\n")
			runTestGit(t, r, "checkout", "-b", "feat/r410-batch-sec")
			writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "backend", "SKILL.md"),
				makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
			gOpts := GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatClaude, HomeDir: h, Env: e}
			bound := "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. "
			// Mix of normal file, security-surface file, and non-security dir.
			dec, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
				Cwd:      r,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"model":  "standard",
					"prompt": bound + "Update pkg/plain/helper.go, internal/auth/token.go, and pkg/plain/.",
				},
			}), gOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "architect_spec_missing" {
				t.Fatalf("R4-10 batch security surface = (%+v, %v), want deny/architect_spec_missing", dec, err)
			}
			if !strings.Contains(dec.Reason, "security_surface:internal/auth/token.go") {
				t.Errorf("R4-10 missing security_surface:internal/auth/token.go in reason: %q", dec.Reason)
			}
			if strings.Contains(dec.Reason, "security_surface:pkg/plain/") {
				t.Errorf("R4-10 unexpected security_surface on non-security dir pkg/plain/: %q", dec.Reason)
			}
		})
	})

	t.Run("I7E_1_NonEnforcedStandardAndGlobalArchitectSpec", func(t *testing.T) {
		nowFn := func() time.Time { return time.Date(2026, 12, 26, 5, 10, 0, 0, time.UTC) }
		makeStdRepo := func(t *testing.T, archHandoff string) (string, string, map[string]string, GuardOptions) {
			t.Helper()
			tomlCfg := minimalProjectTOML + "\n[stewardkit.specialists]\narchitect_handoff = \"" + archHandoff + "\"\n"
			r, h, e := initTestGitRepo(t, tomlCfg)
			runTestGit(t, r, "checkout", "-b", "feat/i7e-1-non-enforced")
			return r, h, e, GuardOptions{
				Event:   GuardEventPreToolUse,
				Format:  HookFormatClaude,
				HomeDir: h,
				Env:     e,
				Now:     nowFn,
			}
		}

		// Cases 1-7: standard profile (enforced=false, architect_handoff="auto").
		t.Run("standard_auto_matrix", func(t *testing.T) {
			r, _, _, gOpts := makeStdRepo(t, "auto")
			cases := []struct {
				name      string
				toolInput map[string]any
				wantDec   string
				wantRule  string
				wantAdv   bool
				forbidAdv bool
			}{
				{
					name:      "1_backend_1file_advisory",
					toolInput: map[string]any{"subagent_type": "backend", "prompt": "Fix a typo in internal/app/run.go."},
					wantDec:   GuardDecisionAllow,
					wantAdv:   true,
				},
				{
					name:      "1_backend_2files_block",
					toolInput: map[string]any{"subagent_type": "backend", "prompt": "Refactor internal/app/run.go and internal/app/util.go."},
					wantDec:   GuardDecisionDeny,
					wantRule:  "architect_spec_missing",
				},
				{
					name:      "2_empty_types_1file_advisory",
					toolInput: map[string]any{"prompt": "Update internal/app/run.go."},
					wantDec:   GuardDecisionAllow,
					wantAdv:   true,
				},
				{
					name:      "2_empty_types_2files_block",
					toolInput: map[string]any{"prompt": "Update internal/app/run.go and internal/app/util.go."},
					wantDec:   GuardDecisionDeny,
					wantRule:  "architect_spec_missing",
				},
				{
					name:      "3_general_purpose_1file_advisory",
					toolInput: map[string]any{"subagent_type": "general-purpose", "prompt": "Update internal/app/run.go."},
					wantDec:   GuardDecisionAllow,
					wantAdv:   true,
				},
				{
					name:      "3_general_purpose_2files_block",
					toolInput: map[string]any{"subagent_type": "general-purpose", "prompt": "Update internal/app/run.go and internal/app/util.go."},
					wantDec:   GuardDecisionDeny,
					wantRule:  "architect_spec_missing",
				},
				{
					name:      "4_generic_pure_prose_silent_allow",
					toolInput: map[string]any{"subagent_type": "general-purpose", "prompt": "Summarize the release notes prose and clarify the README wording."},
					wantDec:   GuardDecisionAllow,
					forbidAdv: true,
				},
				{
					name:      "5_explore_2files_silent_allow",
					toolInput: map[string]any{"subagent_type": "Explore", "prompt": "Inspect internal/app/run.go and internal/app/util.go."},
					wantDec:   GuardDecisionAllow,
					forbidAdv: true,
				},
				{
					name:      "6_researcher_2files_silent_allow",
					toolInput: map[string]any{"subagent_type": "researcher", "prompt": "Inspect internal/app/run.go and internal/app/util.go."},
					wantDec:   GuardDecisionAllow,
					forbidAdv: true,
				},
				{
					name:      "7_mixed_backend_and_research_block",
					toolInput: map[string]any{"subagent_type": "backend", "name": "research", "prompt": "Update internal/app/run.go and internal/app/util.go."},
					wantDec:   GuardDecisionDeny,
					wantRule:  "architect_spec_missing",
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					dec, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
						Cwd:       r,
						ToolName:  "Agent",
						ToolInput: tc.toolInput,
					}), gOpts)
					if err != nil {
						t.Fatalf("EvaluateGuard: %v", err)
					}
					if dec.Decision != tc.wantDec {
						t.Fatalf("decision = %q (rule=%q reason=%q), want %q", dec.Decision, dec.Rule, dec.Reason, tc.wantDec)
					}
					if tc.wantRule != "" && dec.Rule != tc.wantRule {
						t.Fatalf("rule = %q, want %q", dec.Rule, tc.wantRule)
					}
					if tc.wantAdv && !strings.Contains(dec.AdditionalContext, "Architect Spec advisory:") {
						t.Fatalf("expected Architect Spec advisory in AdditionalContext, got %q", dec.AdditionalContext)
					}
					if tc.forbidAdv && dec.AdditionalContext != "" {
						t.Fatalf("expected silent allow (empty AdditionalContext), got %q", dec.AdditionalContext)
					}
				})
			}
		})

		// Case 8: standard + architect_handoff="always" generic 1-file block vs. pure prose silent allow.
		t.Run("8_standard_always_generic_code_vs_prose", func(t *testing.T) {
			r, _, _, gOpts := makeStdRepo(t, "always")
			decCode, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
				Cwd:       r,
				ToolName:  "Agent",
				ToolInput: map[string]any{"subagent_type": "general-purpose", "prompt": "Update internal/app/run.go."},
			}), gOpts)
			if err != nil || decCode.Decision != GuardDecisionDeny || decCode.Rule != "architect_spec_missing" {
				t.Fatalf("always generic 1-file code = (%+v, %v), want deny/architect_spec_missing", decCode, err)
			}
			decProse, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
				Cwd:       r,
				ToolName:  "Agent",
				ToolInput: map[string]any{"subagent_type": "general-purpose", "prompt": "Summarize the onboarding checklist prose."},
			}), gOpts)
			if err != nil || decProse.Decision != GuardDecisionAllow || decProse.AdditionalContext != "" {
				t.Fatalf("always generic pure prose = (%+v, %v), want silent allow", decProse, err)
			}
		})

		// Case 9: Global Mode multi-domain coding (backend+researcher) block vs. non-coding (researcher+code-review) silent allow.
		t.Run("9_global_mode_multidomain_coding_vs_noncoding", func(t *testing.T) {
			r, h, e := initTestGitRepo(t, "")
			runTestGit(t, r, "checkout", "-b", "feat/i7e-1-global")
			ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: h, Env: e})
			if err != nil {
				t.Fatalf("config.UserConfigPath: %v", err)
			}
			writeTestFile(t, ucPath, `[stewardkit]
schema_version = 1
profile = "standard"
orchestration_mode = "subagents"

[stewardkit.specialists]
architect_handoff = "auto"
`, 0o644)
			backendSkill := filepath.Join(h, ".claude", "skills", "custom-backend", "SKILL.md")
			researchSkill := filepath.Join(h, ".claude", "skills", "custom-researcher", "SKILL.md")
			reviewSkill := filepath.Join(h, ".claude", "skills", "custom-review", "SKILL.md")
			writeTestFile(t, backendSkill, makeValidGuardSpecialistSkill("backend", "custom-backend", "standard", "medium"), 0o644)
			writeTestFile(t, researchSkill, makeValidGuardSpecialistSkill("researcher", "custom-researcher", "standard", "medium"), 0o644)
			writeTestFile(t, reviewSkill, makeValidGuardSpecialistSkill("code-review", "custom-review", "frontier", "high"), 0o644)
			gOpts := GuardOptions{Event: GuardEventPreToolUse, Format: HookFormatClaude, HomeDir: h, Env: e, Now: nowFn}

			decCoding, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
				Cwd:      r,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"prompt": "Read " + backendSkill + " and " + researchSkill + ". Refactor internal/app/run.go and internal/app/util.go.",
				},
			}), gOpts)
			if err != nil || decCoding.Decision != GuardDecisionDeny || decCoding.Rule != "architect_spec_missing" {
				t.Fatalf("global multi-domain coding = (%+v, %v), want deny/architect_spec_missing", decCoding, err)
			}

			decNonCoding, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
				Cwd:      r,
				ToolName: "Agent",
				ToolInput: map[string]any{
					"prompt": "Read " + researchSkill + " and " + reviewSkill + ". Inspect internal/app/run.go and internal/app/util.go.",
				},
			}), gOpts)
			if err != nil || decNonCoding.Decision != GuardDecisionAllow || strings.Contains(decNonCoding.AdditionalContext, "Architect Spec") {
				t.Fatalf("global multi-domain non-coding = (%+v, %v), want allow without Architect Spec advisory/block", decNonCoding, err)
			}
		})

		// Case 10: Saved branch spec unlocks non-enforced standard coding spawns cleanly.
		t.Run("10_saved_branch_spec_unlocks_standard", func(t *testing.T) {
			r, h, e, gOpts := makeStdRepo(t, "auto")
			cfg, err := config.Load(ctx, r, config.LoadOptions{HomeDir: h, Env: e})
			if err != nil {
				t.Fatalf("config.Load: %v", err)
			}
			if _, err := sweepreceipt.SaveBranchSpec(ctx, r, cfg, "feat/i7e-1-non-enforced", sampleValidCompactArchitectSpec, sweepreceipt.SaveSpecOptions{
				ResolveOpts: config.ResolveOptions{HomeDir: h, Env: e},
				Now:         nowFn,
			}); err != nil {
				t.Fatalf("SaveBranchSpec: %v", err)
			}
			dec, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
				Cwd:       r,
				ToolName:  "Agent",
				ToolInput: map[string]any{"subagent_type": "backend", "prompt": "Refactor internal/app/run.go and internal/app/util.go."},
			}), gOpts)
			if err != nil || dec.Decision != GuardDecisionAllow || dec.AdditionalContext != "" {
				t.Fatalf("saved branch spec standard unlock = (%+v, %v), want silent allow", dec, err)
			}
		})
	})

	t.Run("I7F_2_RuntimeVsLabelSubagentTypeAndReadOnlyPreSpecExploration", func(t *testing.T) {
		nowFn := func() time.Time { return time.Date(2026, 12, 26, 6, 12, 0, 0, time.UTC) }
		setupRepo := func(t *testing.T, profile string) (string, string, map[string]string, GuardOptions) {
			t.Helper()
			tomlCfg := strings.Replace(minimalProjectTOML, `profile = "standard"`, `profile = "`+profile+`"`, 1) +
				"\n[stewardkit.specialists]\narchitect_handoff = \"auto\"\n"
			r, h, e := initTestGitRepo(t, tomlCfg)
			writeTestFile(t, filepath.Join(r, ".stewardkit", "specialists", "backend", "SKILL.md"),
				makeValidGuardSpecialistSkill("backend", "stewardkit-tailored-backend", "standard", "medium"), 0o644)
			runTestGit(t, r, "checkout", "-b", "feat/i7f-2-runtime-type")
			return r, h, e, GuardOptions{
				Event:   GuardEventPreToolUse,
				Format:  HookFormatClaude,
				HomeDir: h,
				Env:     e,
				Now:     nowFn,
			}
		}
		boundBackend := "Read .stewardkit/specialists/backend/SKILL.md and cite Loaded skill: stewardkit-tailored-backend (.stewardkit/specialists/backend/SKILL.md) [tailored]. "

		t.Run("strict_enforced_readonly_runtime_and_label_spoof", func(t *testing.T) {
			r, _, _, gOpts := setupRepo(t, "strict")
			cases := []struct {
				name      string
				toolName  string
				toolInput map[string]any
				wantDec   string
				wantRule  string
			}{
				{
					name:     "runtime_research_bound_backend_allowed",
					toolName: "invoke_subagent",
					toolInput: map[string]any{
						"TypeName": "research",
						"model":    "standard",
						"Prompt":   boundBackend + "Inspect internal/app/run.go and internal/app/util.go.",
					},
					wantDec: GuardDecisionAllow,
				},
				{
					name:     "runtime_explore_bound_backend_allowed",
					toolName: "Agent",
					toolInput: map[string]any{
						"subagent_type": "Explore",
						"model":         "standard",
						"prompt":        boundBackend + "Inspect internal/app/run.go and internal/app/util.go.",
					},
					wantDec: GuardDecisionAllow,
				},
				{
					name:     "runtime_self_label_research_denied",
					toolName: "invoke_subagent",
					toolInput: map[string]any{
						"TypeName": "self",
						"Role":     "research",
						"model":    "standard",
						"Prompt":   boundBackend + "Update internal/app/run.go and internal/app/util.go.",
					},
					wantDec:  GuardDecisionDeny,
					wantRule: "architect_spec_missing",
				},
				{
					name:     "swarm_label_only_research_denied",
					toolName: "swarm",
					toolInput: map[string]any{
						"action": "add",
						"name":   "research",
						"model":  "standard",
						"brief":  boundBackend + "Update internal/app/run.go and internal/app/util.go.",
					},
					wantDec:  GuardDecisionDeny,
					wantRule: "architect_spec_missing",
				},
				{
					name:     "mixed_runtime_backend_and_research_denied",
					toolName: "Agent",
					toolInput: map[string]any{
						"subagent_type": "backend",
						"TypeName":      "research",
						"model":         "standard",
						"prompt":        boundBackend + "Update internal/app/run.go and internal/app/util.go.",
					},
					wantDec:  GuardDecisionDeny,
					wantRule: "architect_spec_missing",
				},
				{
					name:     "mixed_runtime_general_purpose_and_research_denied",
					toolName: "Agent",
					toolInput: map[string]any{
						"subagent_type": "general-purpose",
						"TypeName":      "research",
						"model":         "standard",
						"prompt":        boundBackend + "Update internal/app/run.go and internal/app/util.go.",
					},
					wantDec:  GuardDecisionDeny,
					wantRule: "architect_spec_missing",
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					dec, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
						Cwd:       r,
						ToolName:  tc.toolName,
						ToolInput: tc.toolInput,
					}), gOpts)
					if err != nil {
						t.Fatalf("EvaluateGuard: %v", err)
					}
					if dec.Decision != tc.wantDec {
						t.Fatalf("decision = %q (rule=%q reason=%q), want %q", dec.Decision, dec.Rule, dec.Reason, tc.wantDec)
					}
					if tc.wantRule != "" && dec.Rule != tc.wantRule {
						t.Fatalf("rule = %q, want %q", dec.Rule, tc.wantRule)
					}
				})
			}
		})

		t.Run("standard_non_enforced_runtime_vs_label_and_workers", func(t *testing.T) {
			r, _, _, gOpts := setupRepo(t, "standard")
			cases := []struct {
				name       string
				toolName   string
				toolInput  map[string]any
				wantDec    string
				wantRule   string
				wantSilent bool
			}{
				{
					name:     "explore_bound_backend_allowed",
					toolName: "Agent",
					toolInput: map[string]any{
						"subagent_type": "Explore",
						"prompt":        boundBackend + "Inspect internal/app/run.go and internal/app/util.go.",
					},
					wantDec: GuardDecisionAllow,
				},
				{
					name:     "unbound_label_only_research_denied",
					toolName: "Agent",
					toolInput: map[string]any{
						"name":   "research",
						"prompt": "Update internal/app/run.go and internal/app/util.go.",
					},
					wantDec:  GuardDecisionDeny,
					wantRule: "architect_spec_missing",
				},
				{
					name:     "unbound_general_purpose_label_research_denied",
					toolName: "Agent",
					toolInput: map[string]any{
						"subagent_type": "general-purpose",
						"name":          "research",
						"prompt":        "Update internal/app/run.go and internal/app/util.go.",
					},
					wantDec:  GuardDecisionDeny,
					wantRule: "architect_spec_missing",
				},
				{
					name:     "mixed_runtime_backend_and_research_denied",
					toolName: "Agent",
					toolInput: map[string]any{
						"subagent_type": "backend",
						"TypeName":      "research",
						"prompt":        "Update internal/app/run.go and internal/app/util.go.",
					},
					wantDec:  GuardDecisionDeny,
					wantRule: "architect_spec_missing",
				},
				{
					name:     "mixed_runtime_general_purpose_and_research_denied",
					toolName: "Agent",
					toolInput: map[string]any{
						"subagent_type": "general-purpose",
						"TypeName":      "research",
						"prompt":        "Update internal/app/run.go and internal/app/util.go.",
					},
					wantDec:  GuardDecisionDeny,
					wantRule: "architect_spec_missing",
				},
				{
					name:     "plan_bound_backend_denied",
					toolName: "Agent",
					toolInput: map[string]any{
						"subagent_type": "Plan",
						"prompt":        boundBackend + "Update internal/app/run.go and internal/app/util.go.",
					},
					wantDec:  GuardDecisionDeny,
					wantRule: "architect_spec_missing",
				},
				{
					name:     "plan_unbound_allowed",
					toolName: "Agent",
					toolInput: map[string]any{
						"subagent_type": "Plan",
						"prompt":        "Review internal/app/run.go and internal/app/util.go.",
					},
					wantDec:    GuardDecisionAllow,
					wantSilent: true,
				},
				{
					name:     "nested_workers_isolated_runtime_types",
					toolName: "swarm",
					toolInput: map[string]any{
						"action": "add",
						"workers": []any{
							map[string]any{
								"subagent_type": "Explore",
								"prompt":        "Inspect internal/app/run.go and internal/app/util.go.",
							},
							map[string]any{
								"name":   "research",
								"prompt": "Update internal/app/run.go and internal/app/util.go.",
							},
						},
					},
					wantDec:  GuardDecisionDeny,
					wantRule: "architect_spec_missing",
				},
				{
					name:     "nested_workers_inherit_top_runtime_explore_allowed",
					toolName: "swarm",
					toolInput: map[string]any{
						"action":        "add",
						"subagent_type": "Explore",
						"workers": []any{
							map[string]any{
								"name":   "worker-a",
								"prompt": "Inspect internal/app/run.go and internal/app/util.go.",
							},
						},
					},
					wantDec:    GuardDecisionAllow,
					wantSilent: true,
				},
				{
					name:     "nested_workers_override_top_runtime_explore_denied",
					toolName: "swarm",
					toolInput: map[string]any{
						"action":        "add",
						"subagent_type": "Explore",
						"workers": []any{
							map[string]any{
								"subagent_type": "general-purpose",
								"prompt":        "Update internal/app/run.go and internal/app/util.go.",
							},
						},
					},
					wantDec:  GuardDecisionDeny,
					wantRule: "architect_spec_missing",
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					dec, err := EvaluateGuard(ctx, r, mustJSON(GuardInput{
						Cwd:       r,
						ToolName:  tc.toolName,
						ToolInput: tc.toolInput,
					}), gOpts)
					if err != nil {
						t.Fatalf("EvaluateGuard: %v", err)
					}
					if dec.Decision != tc.wantDec {
						t.Fatalf("decision = %q (rule=%q reason=%q), want %q", dec.Decision, dec.Rule, dec.Reason, tc.wantDec)
					}
					if tc.wantRule != "" && dec.Rule != tc.wantRule {
						t.Fatalf("rule = %q, want %q", dec.Rule, tc.wantRule)
					}
					if tc.wantSilent && dec.AdditionalContext != "" {
						t.Fatalf("expected silent allow (empty AdditionalContext), got %q", dec.AdditionalContext)
					}
				})
			}
		})
	})
}
