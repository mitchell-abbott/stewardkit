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
			`pwsh -NoProfile -Command "git push --force origin feat"`,
			`cmd.exe /c "git push --force origin feat"`,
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
			"env -iS \"git push --force\"",
			"sudo -Eu root git push --force",
			"sudo -D /tmp -T 5 git push --force",
			"timeout -vs TERM 5s git push --force",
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
			// R4-SEC-4: fish -C/--init-command, repeatable -c, attached & clustered payloads.
			`fish -C "git push --force"`,
			`fish --init-command "git push --force"`,
			`fish --init-command="git push --force"`,
			`fish -c "true" -c "git push --force"`,
			`fish -c"git push --force"`,
			`fish -C"git push --force"`,
			`fish -lc"git push --force"`,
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
			// R5-SEC-3: ANSI-C escape decoding ($'...') and locale double quotes ($"...").
			`git $'\x70ush' $'\x2d-force'`,
			`git $'\160ush' --force`,
			`git $'\u0070ush' --force`,
			`$'\x67it' push --force`,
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

		// Unsupported/non-POSIX syntax and unquoted git pathspec magic must fail closed as shell_parse_limit.
		failClosedSyntaxCmds := []string{
			"((git push --force origin feat))",
			`fish -c "if true; git push --force; end"`,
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

		// Blocked staged globs bypass vectors: pathspec magic & git -C dir resolution.
		writeTestFile(t, filepath.Join(repo, "secrets", "prod.env"), "K=V\n", 0o644)
		globBypasses := []struct {
			cmd string
			cwd string
		}{
			{cmd: "git add ':(literal).env'", cwd: repo},
			{cmd: "git add :/.env", cwd: filepath.Join(repo, "docs")},
			{cmd: "git add :!.env", cwd: repo},
			{cmd: "git add :^.env", cwd: repo},
			{cmd: "git -C secrets add prod.env", cwd: repo},
			{cmd: "git -C docs -C ../secrets add ':(literal)prod.env'", cwd: repo},
			{cmd: `(git add ':(literal).env')`, cwd: repo},
			{cmd: "# `\ngit add .env", cwd: repo},
			{cmd: `zsh -c -x "git add .env"`, cwd: repo},
			{cmd: "case x in (x) git add .env ;; esac", cwd: repo},
			{cmd: "case x in\n  (x) git add .env ;;\nesac", cwd: repo},
			{cmd: `git add $'.env'`, cwd: repo},
			{cmd: `cat <(case x in x) git add .env ;; esac)`, cwd: repo},
			{cmd: `case x in ('x')git add .env ;; esac`, cwd: repo},
			{cmd: "case x in\n  ('x')git add .env ;;\nesac", cwd: repo},
			{cmd: `fish -iC"git add .env"`, cwd: repo},
			// R5-SEC-3: ANSI-C hex escape and $"..." locale double quotes on blocked globs.
			{cmd: `git add $'\x2eenv'`, cwd: repo},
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
			`fish -C "set -x FOO 1" -c "git status"`,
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
			`git commit -m $'\x6fk'`,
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
			`env -iS "GIT_CONFIG_PARAMETERS='core.hooksPath=/dev/null'" git commit -m msg`,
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
			`fish -d config -c "git commit --no-verify -m x"`,
			// R5-SEC-3: ANSI-C escape, $"..." locale quotes, and DeclClause array/escaped assignments.
			`git commit $'\x2d-no-verify' -m x`,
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
			{"echo " + strings.Repeat("if ", 200) + "; git push {origin,--force}", "force_push"},
			{"case x in " + strings.Repeat("(a) : ;; ", 130) + "esac; git push {origin,--force}", "force_push"},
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

		// R6-SEC-2: Bash ANSI-C $'...' truncates at first decoded NUL byte across all NUL escape forms.
		nulEscapes := []string{`\0`, `\x00`, `\u0000`, `\U00000000`, `\400`, `\c@`}
		for _, esc := range nulEscapes {
			cases := []struct {
				cmd      string
				wantRule string
			}{
				{fmt.Sprintf("git push $'--force%signored' origin feat", esc), "force_push"},
				{fmt.Sprintf("git commit $'--no-verify%signored' -m msg", esc), "git_hook_bypass"},
				{fmt.Sprintf("git add $'.env%ssafe'", esc), "blocked_staged_globs"},
			}
			for _, tc := range cases {
				payload := mustJSON(t, GuardInput{
					ToolName:  "Bash",
					AgentType: "git-workflow",
					ToolInput: map[string]any{"command": tc.cmd},
				})
				dec, err := EvaluateGuard(ctx, repo, payload, opts)
				if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
					t.Errorf("ANSI-C NUL cmd %q = (%+v, %v), want deny/%s", tc.cmd, dec, err, tc.wantRule)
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

	t.Run("StaticBraceExpansionAndCaps", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		opts := GuardOptions{HomeDir: home, Env: env}

		// R6-SEC-4: static Bash comma brace expansion across force_push, git_hook_bypass,
		// blocked_staged_globs, and resource caps.
		denyCases := []struct {
			cmd      string
			wantRule string
		}{
			{`git push {origin,--force}`, "force_push"},
			{`git push --{force,verbose}`, "force_push"},
			{`git push {a,{b,--force}}`, "force_push"},
			{`git push {origin,$'--force'}`, "force_push"},
			{`git commit {-n,-m} msg`, "git_hook_bypass"},
			{`git commit {--no-verify,-m} msg`, "git_hook_bypass"},
			{`export {GIT_CONFIG_KEY_0=core.hooksPath,FOO=1}`, "git_hook_bypass"},
			{`declare -a GIT_CONFIG_PARAMETERS=({"'core.hooksPath=/dev/null'",x})`, "git_hook_bypass"},
			{`git add {.env,README.md}`, "blocked_staged_globs"},
			{"git push " + strings.Repeat("{a,b}", 7), "shell_parse_limit"},
			{"git push " + strings.Repeat("{a,", 20) + "b" + strings.Repeat("}", 20), "shell_parse_limit"},
			{`git push {1..1000000}`, "shell_parse_limit"},
		}
		for _, tc := range denyCases {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": tc.cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("brace cmd %q = (%+v, %v), want deny/%s", tc.cmd, dec, err, tc.wantRule)
			}
		}

		// Benign controls (reflog syntax, non-sequence ranges, non-git brace expansion, quoted braces).
		for _, cmd := range []string{
			`git show HEAD@{1}`,
			`git diff main..HEAD`,
			`git log {HEAD..main}`,
			`echo {1..5}`,
			`echo {1..5..0}`,
			`echo {a,b}`,
			`git commit -m "hello {a,b}"`,
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionAllow {
				t.Errorf("benign brace control %q = (%+v, %v), want allow", cmd, dec, err)
			}
		}
	})

	t.Run("TimeWrapperFlagsUnwrapped", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		opts := GuardOptions{HomeDir: home, Env: env}

		// R6-SEC-5: GNU/BSD `time` value-taking flags must unwrap to the wrapped git command.
		for _, cmd := range []string{
			`/usr/bin/time -o /dev/null git push --force`,
			`/usr/bin/time --output /dev/null git push --force`,
			`/usr/bin/time -f %e git push --force`,
			`/usr/bin/time --format %e git push --force`,
			`/usr/bin/time -ao /dev/null git push --force`,
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "force_push" {
				t.Errorf("time wrapper cmd %q = (%+v, %v), want deny/force_push", cmd, dec, err)
			}
		}
	})

	t.Run("R7CumulativeCapsAndPreOrderAccounting", func(t *testing.T) {
		t.Parallel()
		repo, home, env := initTestGitRepo(t, minimalProjectTOML)
		opts := GuardOptions{HomeDir: home, Env: env}

		// PERF-R7-1: 272-byte 4-level eval + escaped {a,b}x6 OOM bomb, multi-word brace
		// byte/arg bombs, and huge CallExpr arg fan-out must all fail closed quickly.
		evalBomb := "eval eval eval eval " +
			strings.Repeat("{a,b}", 6) +
			strings.Repeat(`\{a,b\}`, 6) +
			strings.Repeat(`\\\{a,b\\\}`, 6) +
			strings.Repeat(`\\\\\\\{a,b\\\\\\\}`, 6)
		perfCases := []struct {
			name string
			cmd  string
		}{
			{name: "eval_4level_brace_oom_bomb", cmd: evalBomb},
			{name: "multi_word_brace_byte_bomb", cmd: "echo " + strings.Repeat(strings.Repeat("x", 4000)+"{1..32} ", 20)},
			{name: "multi_word_brace_arg_bomb", cmd: "echo " + strings.Repeat(strings.Repeat("{a,b}", 6)+" ", 20)},
			{name: "huge_callexpr_arg_fanout", cmd: "echo" + strings.Repeat(" a", 40000)},
			// PERF-R7-2: 500k closed/unclosed commas and huge brace fan-out rejected before syntax.SplitBraces materializes AST nodes.
			{name: "closed_500k_commas_bomb", cmd: "echo {a," + strings.Repeat(",", 500000) + "}"},
			{name: "closed_500k_commas_after_brace_bomb", cmd: "echo {a}," + strings.Repeat(",", 500000) + "}"},
			{name: "unclosed_500k_commas_with_closed_brace_bomb", cmd: "echo {a," + strings.Repeat(",", 500000) + "{b,c}"},
			{name: "unclosed_500k_commas_after_brace_with_closed_brace_bomb", cmd: "echo {a}," + strings.Repeat(",", 500000) + "{b,c}"},
			{name: "closed_brace_plus_200k_literal_braces_bomb", cmd: "echo {a,b}" + strings.Repeat("{x}", 200000)},
			// CR7-3: deep unclosed grouping with no git must hit syntax nesting limit linearly.
			{name: "cr7_3_50k_quoted_brace_subshells", cmd: strings.Repeat("(\"}\";", 50000)},
			{name: "cr7_3_50k_open_parens_no_git", cmd: strings.Repeat("(", 50000)},
			// R7-SEC-3: oversized zero-padded sequence brace byte bomb.
			{name: "oversized_zero_padded_seq_brace", cmd: "echo {" + strings.Repeat("0", 50000) + "1..64}"},
		}
		for _, tc := range perfCases {
			assertShellParseLimitLinear(t, repo, opts, tc.name, tc.cmd)
		}

		// PERF-R7-2 benign control: unclosed `{` with 70 commas must remain allowed.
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
			// CR7-1 / R7-SEC-4: DeclClause scalar value brace expansion across all 5 builtins.
			{`export GIT_CONFIG_KEY_0=core.{a,hooksPath}`, "git_hook_bypass"},
			{`declare -x GIT_CONFIG_KEY_0=core.{a,hooksPath}`, "git_hook_bypass"},
			{`typeset GIT_CONFIG_KEY_0=core.{a,hooksPath}`, "git_hook_bypass"},
			{`readonly GIT_CONFIG_KEY_0=core.{a,hooksPath}`, "git_hook_bypass"},
			{`local GIT_CONFIG_KEY_0=core.{a,hooksPath}`, "git_hook_bypass"},
			{`export GIT_CONFIG_PARAMETERS="'core."{a,hooksPath}"=/dev/null'"`, "git_hook_bypass"},
			{`declare -x GIT_CONFIG_PARAMETERS="'core."{a,hooksPath}"=/dev/null'"`, "git_hook_bypass"},
			{`typeset GIT_CONFIG_PARAMETERS="'core."{a,hooksPath}"=/dev/null'"`, "git_hook_bypass"},
			{`readonly GIT_CONFIG_PARAMETERS="'core."{a,hooksPath}"=/dev/null'"`, "git_hook_bypass"},
			{`local GIT_CONFIG_PARAMETERS="'core."{a,hooksPath}"=/dev/null'"`, "git_hook_bypass"},
			{"export GIT_CONFIG_KEY_0=core." + strings.Repeat("{a,b}", 7), "shell_parse_limit"},
			// Non-POSIX fish `if ...; end` and unquoted git pathspec magic fail closed as shell_parse_limit; quoted pathspecs expand braces natively.
			{`fish -c 'if true; git push {origin,--force}; end'`, "shell_parse_limit"},
			{`fish -c 'if true; git push --{force,verbose}; end'`, "shell_parse_limit"},
			{`git add :(literal)safe.txt && git push {origin,--force}`, "shell_parse_limit"},
			{`git add :(literal)safe.txt && export GIT_CONFIG_KEY_0=core.{a,hooksPath}`, "shell_parse_limit"},
			{`git add ':(literal)safe.txt' && git push {origin,--force}`, "force_push"},
			{`git add ':(literal)safe.txt' && export GIT_CONFIG_KEY_0=core.{a,hooksPath}`, "git_hook_bypass"},
			// R7-SEC-1: Heredoc / quoted param / case parsed natively; >128-deep parens & unclosed quotes fail closed as shell_parse_limit.
			{"cat <<'EOF'\n" + strings.Repeat("(", 150) + "'\nEOF\ngit push {origin,--force}", "force_push"},
			{"echo " + strings.Repeat(`"${a:-"x"}"`, 150) + "; git push {origin,--force}", "force_push"},
			{`case "a""b" in ` + strings.Repeat("(x) : ;; ", 150) + `esac; git push {origin,--force}`, "force_push"},
			{strings.Repeat("(", 130) + "git push {origin,--force}" + strings.Repeat(")", 130), "shell_parse_limit"},
			{"git add :(literal)safe.txt && cat <<'EOF'\n'\nEOF\ngit push --force", "shell_parse_limit"},
			{`echo "unclosed; git push --force`, "shell_parse_limit"},
			{`echo "$(echo ok`, "shell_parse_limit"},
			// R7-SEC-2: Unquoted empty brace alternative elision.
			{`{,git} push --force`, "force_push"},
			{`git {,push} --force`, "force_push"},
			{`git {,commit} --no-verify -m msg`, "git_hook_bypass"},
			{`git {,add} .env`, "blocked_staged_globs"},
			{`git -c {,core.hooksPath=/dev/null} commit -m x`, "git_hook_bypass"},
			{`sh {,-c} "git push --force"`, "force_push"},
			{`git push {origin},--force}`, "force_push"},
			// R7-SEC-3: Static sequence brace expansion (letter & int ranges, including GNU Bash step 0 == 1).
			{`{g..g}it push --force`, "force_push"},
			{`git push -{f..f}`, "force_push"},
			{`git push -{e..f}`, "force_push"},
			{`git push --{f..f}orce`, "force_push"},
			{`git push --{f..f..0}orce`, "force_push"},
			{`git commit -{n..n} -m msg`, "git_hook_bypass"},
			{`git commit -{n..n..0} -m msg`, "git_hook_bypass"},
			{`git add .{e..e}nv`, "blocked_staged_globs"},
			{`git add .{e..e..0}nv`, "blocked_staged_globs"},
			{`git push {1..1000000..0}`, "shell_parse_limit"},
			{`export GIT_CONFIG_KEY_{0..0}=core.hooksPath`, "git_hook_bypass"},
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
			`export GIT_CONFIG_KEY_0=user.{a,name}`,
			`fish -c 'git status'`,
			`git add ':(literal)safe.txt' && git commit -m "hello {a,b}"`,
			`git push {"",origin}`,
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

		// PERF-R8-1 & PERF-R8-2: assignment prefix amplification and repeated brace
		// transient allocations must fail closed with shell_parse_limit well under 2s.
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
			{
				name: "perf_r8_1_export_scalar_brace_prefix",
				cmd:  "export " + strings.Repeat("A", 950000) + "={1..64}",
			},
			{
				name: "perf_r8_2_transient_brace_suffix_churn",
				cmd:  "echo {1..64}" + strings.Repeat("x", 32000) + strings.Repeat("y{a..a}", 63),
			},
			{
				name: "folded_nit_excessive_brace_dots",
				cmd:  "echo {a" + strings.Repeat("..", 70) + "}",
			},
		}
		for _, tc := range perfCases {
			assertShellParseLimitLinear(t, repo, opts, tc.name, tc.cmd)
		}

		// R8-SEC-1 (env -S in-place token splicing), R8-SEC-2 (fallback heredoc &
		// double-quoted `${` deferred fail-closed), R8-SEC-3 (fallback line
		// continuations), and folded fallback `}` brace nit.
		denyCases := []struct {
			cmd      string
			wantRule string
		}{
			// R8-SEC-1
			{`env -S "git" push --force`, "force_push"},
			{`env -S "git push" --force`, "force_push"},
			{`env --split-string=git push --force`, "force_push"},
			{`env -S "-i" -S "git" push --force`, "force_push"},
			{`env -S "-S" "git" push --force`, "force_push"},
			{`env -S "git #comment" push --force`, "force_push"},
			{`env -S "git push -o ;" --force`, "force_push"},
			{`env -S 'git\_push' --force`, "force_push"},
			{`env -S 'git\cignored' push --force`, "force_push"},
			{`env -S "sh -c" "git push --force"`, "force_push"},
			{`env -Sgit commit --no-verify -m msg`, "git_hook_bypass"},
			{`env -S "git" add .env`, "blocked_staged_globs"},
			{`env -S "git -c" core.hooksPath=/dev/null commit -m msg`, "git_hook_bypass"},
			{`env -S "git 'unclosed" push --force`, "shell_parse_limit"},
			{`env -S "FOO='a\\' git" push --force`, "shell_parse_limit"},
			{`env -S $'sh -c "echo \\\' # \\\'; git push --force"'`, "force_push"},
			{`env -S "sh -c \"echo \\' # \\'; git push --force\""`, "force_push"},
			{`env -S '"git\c"' push --force`, "shell_parse_limit"},
			// R8-SEC-2
			{"zsh -c \"() { :; }\ncat <<'EOF'\n'\nEOF\ngit push --force\n# '\"", "shell_parse_limit"},
			{`zsh -c '() { :; }; echo "${a:-"'\''"}"; git push --force; # '\'''`, "shell_parse_limit"},
			{`<< EOF git push --force`, "force_push"},
			{`<<- EOF git push --force`, "force_push"},
			{`<<- EOF git commit --no-verify -m x`, "git_hook_bypass"},
			// Non-Bash zsh anonymous-function syntax & unquoted git pathspec fail closed as shell_parse_limit.
			{`zsh -c $'() { :; }\ngit push --\\\nforce'`, "shell_parse_limit"},
			{`zsh -c $'() { :; }\ngit push --\\\r\nforce'`, "shell_parse_limit"},
			{`zsh -c $'() { :; }\ngit push "--\\\nforce"'`, "shell_parse_limit"},
			{`zsh -c $'() { :; }\ngit push "--\\\r\nforce"'`, "shell_parse_limit"},
			{`zsh -c $'() { :; }\ngi\\\nt commit --no-\\\nverify -m x'`, "shell_parse_limit"},
			{`zsh -c $'() { :; }\ngit add .e\\\nnv'`, "shell_parse_limit"},
			{`zsh -c $'() { :; }; echo "$\\\n{a:-"\'"}"; git push --force; # \''`, "shell_parse_limit"},
			{`zsh -c $'() { :; }; echo "$\\\n(git push --force)"'`, "shell_parse_limit"},
			{`zsh -c $'() { :; }\ncat <\\\n<\'EOF\'\n\'\nEOF\ngit push --force\n# \''`, "shell_parse_limit"},
			{`zsh -c $'() { :; }\n{\\\n git push --force; }'`, "shell_parse_limit"},
			{`zsh -c $'() { :; }\ncat <\\\n(git push --force)'`, "shell_parse_limit"},
			{`zsh -c $'() { :; }\nfalse |\\\n| git push --force'`, "shell_parse_limit"},
			{`zsh -c $'() { :; }\n$\\\n\'git\' push --force'`, "shell_parse_limit"},
			{`git add :(literal)safe.txt && git push {origin},--force}`, "shell_parse_limit"},
			// Valid Bash line continuations still catch exact rules via mvdan.cc/sh/v3/syntax.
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

		// Benign controls (env -S, valid Bash heredoc & "${a:-"x"}", here-string, single-quoted \<LF>).
		allowCases := []string{
			`env -S "git" status`,
			`env -S "git commit -m 'hello #world'"`,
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

		// CR9-1, CR9-2, CR9-3, R9-SEC-1, R9-SEC-2, R9-SEC-3 pinning tests.
		r9DenyCases := []struct {
			cmd      string
			wantRule string
		}{
			// CR9-1: any backslash inside env -S single quotes fails closed.
			{`env -S "sh -c 'echo \"\\\\\\\" ; git push --force; # \"'"`, "shell_parse_limit"},
			// CR9-2 / CR9-3 / R9-SEC-2: Zsh-only syntax & backtick escaping fail closed without fallback scanner.
			{`zsh -c 'echo =(git push --force)'`, "shell_parse_limit"},
			{`zsh -c '() { :; }; echo "` + "`echo \\`git push --force\\``" + `"'`, "shell_parse_limit"},
			{"zsh -c '() { :; }; echo \"$(case x in\n  x) git push --force ;;\nesac)\"'", "shell_parse_limit"},
			// R9-SEC-1: cmd.exe, PowerShell (-com/-c:/-cwa/value flags/escapes), and Fish (escapes/process subst/combinators).
			{`cmd /c "echo ' & git push --force & rem '"`, "shell_parse_limit"},
			{`cmd /c 'echo "\" & git push --force & rem "'`, "shell_parse_limit"},
			{`cmd /c "git push ^--force"`, "shell_parse_limit"},
			{`pwsh -c 'echo "a\"; git push --force; # "'`, "shell_parse_limit"},
			{"pwsh -c 'git push `--force'", "shell_parse_limit"},
			{`pwsh -com "git push --force"`, "force_push"},
			{`pwsh -c:"git push --force"`, "force_push"},
			{`pwsh -cwa "git push --force"`, "force_push"},
			{`pwsh /commandwithargs:"git push --force"`, "force_push"},
			{`pwsh -wd /tmp -ep:Bypass -com "git push --force"`, "force_push"},
			{`fish -c "echo 'a\\''; git push --force; # '"`, "shell_parse_limit"},
			{`fish -c "echo x(git push --force)"`, "shell_parse_limit"},
			{`fish -c "true; and git push --force"`, "force_push"},
			{`fish -c "false; or not git push --force"`, "force_push"},
			// R9-SEC-3: GNU env long-option prefixes, zsh quote-altering options, nocorrect, and `-` modifier.
			{`env --split=git push --force`, "force_push"},
			{`env --ch . git push --force`, "force_push"},
			{`zsh -o rcquotes -c "echo 'a'''; git push --force; # '"`, "force_push"},
			{`zsh -o rcquotes -c "echo '''; git push --force; #'"`, "shell_parse_limit"},
			{`zsh --rc-quotes -c "git status"`, "shell_parse_limit"},
			{`zsh -orcquotes -c "git status"`, "shell_parse_limit"},
			{`zsh -o csh_junkie_quotes -c "git status"`, "shell_parse_limit"},
			{`zsh -c 'nocorrect git push --force'`, "force_push"},
			{`zsh -c '- git push --force'`, "force_push"},
			{`zsh -c -- '- git push --force'`, "force_push"},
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
			`fish -C "set -x FOO 1" -c "git status"`,
			`fish -fcompat script.fish`,
			`pwsh -NoProfile -Command "git status"`,
			`pwsh -f script.ps1 -c "git push --force"`,
			`cmd /c "git status"`,
			`env -S "git status"`,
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

		// W3-R10-FC1: Git unambiguous long-option abbreviations across all 7 inspectors + W3-R10-FC2 `git stage`.
		subagentDenyCases := []struct {
			cmd      string
			wantRule string
		}{
			{`git push --force-w origin feat`, "force_push"},
			{`git push --force-w=feat:abc origin feat`, "force_push"},
			{`git push --force-i origin feat`, "force_push"},
			{`git push --for origin feat`, "force_push"},
			{`git commit --no-veri -m msg`, "git_hook_bypass"},
			{`git push --no-verif origin feat`, "git_hook_bypass"},
			{`git am --no-v patch.mbox`, "git_hook_bypass"},
			{`git config --rem core`, "git_hook_bypass"},
			{`git config --ren core old`, "git_hook_bypass"},
			{`git config --unset- core.hooksPath`, "git_hook_bypass"},
			{`git config --unset-a core.hooksPath`, "git_hook_bypass"},
			{`git config --fil .git/config core.hooksPath /tmp`, "git_hook_bypass"},
			{`git config --c msg core.hooksPath /tmp`, "git_hook_bypass"},
			{`git config --t path core.hooksPath /tmp`, "git_hook_bypass"},
			{`git config --v x --unset core.hooksPath`, "git_hook_bypass"},
			{`git add --c +x .env`, "blocked_staged_globs"},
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
			`git config --ed`,
			`git branch --set-u=origin/main`,
			`git branch --unset-u`,
			`git branch --edit-d`,
			`git tag --colo -d v1.0`,
			`git tag --colu v1.0`,
			`git tag --merged -d v1.0`,
			`git notes --r list add`,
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
		// including path-qualified, Windows .exe, wrapper/subshell forms, and spoofed `-m --dry-run` / `--dry-run=false`.
		leadDenied := []string{
			`stewardkit branch start feat/foo`,
			`stewardkit checkpoint -m "wip"`,
			`stewardkit deliver --base release/next`,
			`/usr/local/bin/stewardkit deliver --merge`,
			`'C:\Tools\stewardkit.exe' branch start feat/win`,
			`C:/Tools/stewardkit.exe checkpoint -m "win"`,
			`env FOO=1 stewardkit checkpoint -m "wrapped"`,
			`bash -c 'stewardkit deliver --base main'`,
			`stewardkit checkpoint -m --dry-run`,
			`stewardkit checkpoint --paths --dry-run -m "x"`,
			`stewardkit checkpoint --paths -h -m "x"`,
			`stewardkit checkpoint --paths --help -m "x"`,
			`stewardkit deliver --dry-run=false`,
			`stewardkit deliver --dry-run --dry-run=false`,
			`stewardkit deliver -- --dry-run`,
			`stewardkit -- DELIVER`,
		}
		for _, cmd := range leadDenied {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}), opts)
			if err != nil {
				t.Fatalf("Lead cmd %q returned unexpected error: %v", cmd, err)
			}
			if dec.Decision != GuardDecisionDeny || dec.Rule != "hard_ban_1_lead_git" {
				t.Errorf("Lead cmd %q = (%s, %s), want (deny, hard_ban_1_lead_git)", cmd, dec.Decision, dec.Rule)
			}
		}

		// 2. Lead session MUST allow --dry-run, --help/-h, and read-only/orchestration stewardkit commands.
		leadAllowed := []string{
			`stewardkit branch start feat/foo --dry-run`,
			`stewardkit checkpoint -m "wip" --dry-run`,
			`stewardkit deliver --dry-run`,
			`stewardkit deliver --dry-run=true`,
			`stewardkit deliver --help`,
			`stewardkit branch start -h`,
			`stewardkit check-delivery --json`,
			`stewardkit sweep-prep --freeze`,
			`stewardkit sweep-stamp --pass code-review --status clean`,
			`stewardkit config --json`,
			`stewardkit check-tests --scaffold`,
			`stewardkit check-tests --scaffold --write --dry-run`,
			`stewardkit scaffold-ci --check`,
			`stewardkit scaffold-ci --dry-run`,
			`stewardkit scaffold-ci --help`,
			`stewardkit simplify-proof --test-cmd "go test ./..." --json`,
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
			`stewardkit branch start feat/foo`,
			`stewardkit checkpoint -m "wip"`,
			`stewardkit deliver --base release/next`,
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
			`stewardkit checkpoint --paths --dry-run -m "x"`,
			`stewardkit checkpoint --paths -h -m "x"`,
			`stewardkit checkpoint --paths --help -m "x"`,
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
			`stewardkit deliver --dry-run`,
			`stewardkit check-tests --scaffold`,
			`stewardkit check-tests --scaffold --write --dry-run`,
			`stewardkit scaffold-ci --check`,
			`stewardkit scaffold-ci --dry-run`,
			`stewardkit simplify-proof --test-cmd "go test ./..." --json`,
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
protected_files = ["docs/intent.md", ".github/workflows/stewardkit-ci.yml", ".github/workflows/stewardkit-sync-nits.yml"]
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
				name:      "Gap #1 uppercase --with-sync-nits=TRUE targeting protected sync-nits workflow",
				agentType: "devops",
				cmd:       `stewardkit scaffold-ci --with-sync-nits=TRUE`,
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
				name:      "simplify-proof --test-cmd git push --force",
				agentType: "backend",
				cmd:       `stewardkit simplify-proof --save-baseline-tests --test-cmd "git push --force"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "force_push",
			},
			{
				name:      "Gap #3 Windows --test-cmd preserves backslash git.exe path",
				agentType: "backend",
				platform:  "windows",
				cmd:       `stewardkit simplify-proof --save-baseline-tests --test-cmd 'C:\git\git.exe push --force'`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "force_push",
			},
			{
				name:      "simplify-proof --test-cmd= git commit --no-verify",
				agentType: "backend",
				cmd:       `stewardkit simplify-proof --save-baseline-tests --test-cmd="git commit --no-verify -m x"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "git_hook_bypass",
			},
			{
				name:      "simplify-proof --test-cmd git add .env",
				agentType: "backend",
				cmd:       `stewardkit simplify-proof --save-baseline-tests --test-cmd "git add .env"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "blocked_staged_globs",
			},
			{
				name:      "simplify-proof --test-cmd bash -c force push",
				agentType: "backend",
				cmd:       `stewardkit simplify-proof --save-baseline-tests --test-cmd "bash -c 'git push --force'"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "force_push",
			},
			{
				name:      "lead simplify-proof --test-cmd stewardkit checkpoint",
				agentType: "",
				cmd:       `stewardkit simplify-proof --save-baseline-tests --test-cmd "stewardkit checkpoint -m x"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "hard_ban_1_lead_git",
			},
			{
				name:      "sweep-prep --run-tests --test-cmd git push --force",
				agentType: "backend",
				cmd:       `stewardkit sweep-prep --run-tests --test-cmd "git push --force"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "force_push",
			},
			{
				name:      "simplify-proof --test-cmd unclosed quote fails closed",
				agentType: "backend",
				cmd:       `stewardkit simplify-proof --save-baseline-tests --test-cmd "'unterminated"`,
				wantDec:   GuardDecisionDeny,
				wantRule:  "shell_parse_limit",
			},
			{
				name:      "simplify-proof --test-cmd benign go test allowed",
				agentType: "backend",
				cmd:       `stewardkit simplify-proof --save-baseline-tests --test-cmd "go test ./..."`,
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
				name:     "kelvin inline flag before simplify-proof --test-cmd force push",
				cmd:      "stewardkit simplify-proof -\u212a= --test-cmd \"git push --force\"",
				wantDec:  GuardDecisionDeny,
				wantRule: "force_push",
			},
			{
				name:     "dotted I inline flag before simplify-proof --test-cmd force push",
				cmd:      "stewardkit simplify-proof -\u0130=1 --test-cmd \"git push --force\"",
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
				name: "subdir simplify-proof --test-cmd git add secrets/prod.key",
				cwd:  pkgDir,
				cmd:  `stewardkit simplify-proof --save-baseline-tests --test-cmd "git add secrets/prod.key"`,
			},
			{
				name: "subdir sweep-prep --run-tests --test-cmd git add secrets/prod.key",
				cwd:  pkgDir,
				cmd:  `stewardkit sweep-prep --run-tests --test-cmd "git add secrets/prod.key"`,
			},
			{
				name: "subdir simplify-proof --test-cmd bash -c git add secrets/prod.key",
				cwd:  pkgDir,
				cmd:  `stewardkit simplify-proof --save-baseline-tests --test-cmd "bash -c 'git add secrets/prod.key'"`,
			},
			{
				name: "external cwd with explicit repo arg git add secrets/prod.key",
				cwd:  outsideDir,
				cmd:  `stewardkit simplify-proof ` + quotedRepo + ` --save-baseline-tests --test-cmd "git add secrets/prod.key"`,
			},
			{
				name: "external cwd with explicit repo arg and inner git -C secrets",
				cwd:  outsideDir,
				cmd:  `stewardkit simplify-proof ` + quotedRepo + ` --save-baseline-tests --test-cmd "git -C secrets add prod.key"`,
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
			ToolInput: map[string]any{"command": `stewardkit simplify-proof --save-baseline-tests --test-cmd "git add .env"`},
		}), opts)
		if err != nil || decBlockEnv.Decision != GuardDecisionDeny || decBlockEnv.Rule != "blocked_staged_globs" {
			t.Errorf("negated subdir --test-cmd git add .env = (%+v, %v), want deny/blocked_staged_globs", decBlockEnv, err)
		}

		// Trailing sibling outside --test-cmd: git add .env resolves to <negRepo>/pkg/.env (allowed by !pkg/.env!).
		decSiblingOK, err := EvaluateGuard(ctx, negRepo, mustJSON(t, GuardInput{
			Cwd:       negPkg,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": `stewardkit simplify-proof --save-baseline-tests --test-cmd "go test ./..." && git add .env`},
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

		// 1. W5B-R3-2: Nested --test-cmd chains from external CWD.
		for _, tc := range []struct {
			name     string
			cmd      string
			wantRule string
		}{
			{
				name:     "nested simplify-proof . -> git -C secrets add prod.key",
				cmd:      `stewardkit simplify-proof ` + quotedRepo + ` --save-baseline-tests --test-cmd "stewardkit simplify-proof . --save-baseline-tests --test-cmd 'git -C secrets add prod.key'"`,
				wantRule: "blocked_staged_globs",
			},
			{
				name:     "nested simplify-proof pkg -> stewardkit scaffold-ci . --force",
				cmd:      `stewardkit simplify-proof ` + quotedRepo + ` --save-baseline-tests --test-cmd "stewardkit simplify-proof pkg --save-baseline-tests --test-cmd 'stewardkit scaffold-ci . --force'"`,
				wantRule: "protected_files",
			},
			{
				name:     "nested simplify-proof . -> stewardkit check-tests . --write .git/hooks/pre-commit",
				cmd:      `stewardkit simplify-proof ` + quotedRepo + ` --save-baseline-tests --test-cmd "stewardkit simplify-proof . --save-baseline-tests --test-cmd 'stewardkit check-tests . --scaffold --write --tests-doc .git/hooks/pre-commit'"`,
				wantRule: "git_hook_bypass",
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
					name:     "symlink link/.. simplify-proof --test-cmd git -C secrets add prod.key",
					cmd:      `stewardkit simplify-proof link/.. --save-baseline-tests --test-cmd "git -C secrets add prod.key"`,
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
					ToolInput: map[string]any{"command": `stewardkit simplify-proof ` + tildeArg + ` --save-baseline-tests --test-cmd "git -C secrets add prod.key"`},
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

		// Trailing sibling after nested --test-cmd from negated pkg/ subdir does NOT leak stack.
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
		decNestedSib, err := EvaluateGuard(ctx, negRepo, mustJSON(t, GuardInput{
			Cwd:       negPkg,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{
				"command": `stewardkit simplify-proof --save-baseline-tests --test-cmd "stewardkit simplify-proof . --save-baseline-tests --test-cmd 'go test ./...'" && git add .env`,
			},
		}), opts)
		if err != nil || decNestedSib.Decision != GuardDecisionAllow {
			t.Errorf("trailing sibling after nested --test-cmd = (%+v, %v), want allow", decNestedSib, err)
		}

		// 2. W5B-R3-3: baseCache memoization keeps repeated huge repo args strictly linear.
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
					"command": fmt.Sprintf(`stewardkit simplify-proof %s --save-baseline-tests --test-cmd "bash -c '%s'"`, tc.repoArg, repeatGitAdds),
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
		for _, mirrorCmd := range []string{"git push --mirror origin", "git push --mi origin"} {
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "git-workflow",
				ToolInput: map[string]any{"command": mirrorCmd},
			}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "force_push" {
				t.Errorf("SEC-5 %q = (%+v, %v), want deny/force_push", mirrorCmd, dec, err)
			}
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
			{"Lead cleanup", "", "stewardkit cleanup", "hard_ban_1_lead_edit"},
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
			"stewardkit cleanup",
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
			"stewardkit hooks allow-once --action lead-edit --reason test",
			"stewardkit hooks status",
			"stewardkit hooks harness check",
			"stewardkit hooks harness list",
			"stewardkit hooks harness install --user",
			"stewardkit check-bar",
			"stewardkit check-delivery",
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
			"stewardkit cleanup --dry-run",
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
			"stewardkit nits sync-github --dry-run",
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

		// PRE130-R1-2: nits sync-github + exact positional [repo] indices.
		for _, tc := range []struct {
			name      string
			agentType string
			cmd       string
			wantRule  string
		}{
			{"Lead nits sync-github", "", "stewardkit nits sync-github", "protected_files"},
			{"Lead nits sync-github --no-write", "", "stewardkit nits sync-github --no-write", "hard_ban_1_lead_git"},
			{"subagent nits sync-github --repo owner/repo", "backend", "stewardkit nits sync-github --repo owner/repo", "protected_files"},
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

		// PRE130-R1-4: Bounded fail-closed patch scanner, Git C-escape unquoting, and copy from/to.
		for _, tc := range []struct {
			name     string
			useAllow bool
			input    map[string]any
			wantRule string
		}{
			{
				name:     "C-quoted octal .git bypass",
				useAllow: true,
				input:    map[string]any{"patch": "--- /dev/null\n+++ \"b/\\056git/hooks/pre-push\"\n@@ -0,0 +1 @@\n+x\n"},
				wantRule: "git_hook_bypass",
			},
			{
				name:     "C-quoted octal protected file",
				useAllow: false,
				input:    map[string]any{"patch": "--- a/docs/intent.md\n+++ \"b/docs/\\151ntent.md\"\n@@ -1 +1 @@\n+x\n"},
				wantRule: "protected_files",
			},
			{
				name:     "C-quoted path with spaces in diff --git",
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

		// PRE130-R1-6: git push --m unambiguously resolves to --mirror -> force_push (even with allow-once all).
		if dec, err := EvaluateGuard(ctx, allowRepo, mustJSON(t, GuardInput{
			Cwd:       allowRepo,
			ToolName:  "Bash",
			AgentType: "git-workflow",
			ToolInput: map[string]any{"command": "git push --m origin"},
		}), allowOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "force_push" {
			t.Errorf("R1-6 git push --m = (%+v, %v), want deny/force_push", dec, err)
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

		// Freeze check on nits sync-github --no-write (subagent must still be blocked by active_freeze).
		if _, err := sweepreceipt.AcquireFreeze(ctx, repo, sweepreceipt.FreezeOptions{
			Reason:            "R1-2 nits sync-github freeze check",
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
			ToolInput: map[string]any{"command": "stewardkit nits sync-github --no-write"},
		}), opts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "active_freeze" {
			t.Errorf("R1-2 frozen nits sync-github --no-write = (%+v, %v), want deny/active_freeze", dec, err)
		}
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "",
			ToolInput: map[string]any{"command": "stewardkit nits sync-github --dry-run"},
		}), opts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("R1-2 frozen nits sync-github --dry-run = (%+v, %v), want allow", dec, err)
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
			{"SEC-2 HERMES_HOME=<repo>/.git harness install --user", repo, "backend", "HERMES_HOME=" + qRepoGit + " stewardkit hooks harness install --harness hermes --user", "git_hook_bypass"},
			{"SEC-2 export HERMES_HOME=<repo>/.git; harness install --user", repo, "backend", "export HERMES_HOME=" + qRepoGit + "; stewardkit hooks harness install --harness hermes --user", "git_hook_bypass"},
			{"SEC-2 skills promote --to global --home <repo>", repo, "", "stewardkit skills promote backend --to global --home " + qRepo, "hard_ban_1_lead_edit"},
			{"SEC-2 skills promote --to global --home <repo>/.git", repo, "backend", "stewardkit skills promote backend --to global --home " + qRepoGit, "git_hook_bypass"},
			{"SEC-2 skills cache clear --cache-dir <repo>", repo, "", "stewardkit skills cache clear --cache-dir " + qRepo, "hard_ban_1_lead_edit"},
			{"SEC-2 skills cache prune --cache-dir <repo>/.git", repo, "backend", "stewardkit skills cache prune --cache-dir " + qRepoGit, "git_hook_bypass"},
			{"SEC-2 sweep-stamp --home <repo>/.git", repo, "backend", "stewardkit sweep-stamp --pass code-review --agent-id a1 --findings 0 --home " + qRepoGit, "git_hook_bypass"},
			{"SEC-2 sweep-prep --freeze --home <repo>/.git", repo, "backend", "stewardkit sweep-prep --freeze --home " + qRepoGit, "git_hook_bypass"},
			{"SEC-2 hooks allow-once --home <repo>/.git", repo, "backend", "stewardkit hooks allow-once --action lead-edit --reason x --home " + qRepoGit, "git_hook_bypass"},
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

		// PRE130B-R1-1(a): sweep-prep without --freeze/--unfreeze still enforces external-state containment.
		outsideHome := t.TempDir()
		for _, tc := range []struct {
			name      string
			agentType string
			cmd       string
			wantRule  string
		}{
			{"R1-1a sweep-prep --home <repo>/.git", "backend", "stewardkit sweep-prep --home " + qRepoGit, "git_hook_bypass"},
			{"R1-1a XDG_STATE_HOME=<repo>/.git sweep-prep", "backend", "XDG_STATE_HOME=" + qRepoGit + " stewardkit sweep-prep", "git_hook_bypass"},
			{"R1-1a sweep-prep --home <repo> (Lead)", "", "stewardkit sweep-prep --home " + qRepo, "hard_ban_1_lead_edit"},
			{"R1-1b HERMES_HOME=<repo>/.git install-global", "backend", "HERMES_HOME=" + qRepoGit + " stewardkit install-global --harnesses hermes", "git_hook_bypass"},
			{"R1-1b HERMES_HOME=<repo>/.git skills promote --to global", "backend", "HERMES_HOME=" + qRepoGit + " stewardkit skills promote backend --to global --harness hermes", "git_hook_bypass"},
			{"R1-1d HOME=<repo>/.git harness install --user --home ~/sub", "backend", "HOME=" + qRepoGit + " stewardkit hooks harness install --user --home ~/sub", "git_hook_bypass"},
			{"R1-1d HOME=<repo>/.git sweep-prep --home ~/state", "backend", "HOME=" + qRepoGit + " stewardkit sweep-prep --home ~/state", "git_hook_bypass"},
			{"R1-1d HOME=<repo>/.git sweep-prep --out ~/x", "backend", "HOME=" + qRepoGit + " stewardkit sweep-prep --out ~/x", "git_hook_bypass"},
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

		// PRE130B-R1-1(c): Windows APPDATA, LOCALAPPDATA, and USERPROFILE containment (simulated Platform="windows").
		winOpts := GuardOptions{
			Event:    GuardEventPreToolUse,
			Platform: "windows",
			Config:   cfg,
			HomeDir:  `C:\Users\dev`,
			Env: map[string]string{
				"USERPROFILE":  `C:\Users\dev`,
				"APPDATA":      `C:\Users\dev\AppData\Roaming`,
				"LOCALAPPDATA": `C:\Users\dev\AppData\Local`,
			},
		}
		for _, tc := range []struct {
			name     string
			cmd      string
			wantRule string
		}{
			{"R1-1c Windows LOCALAPPDATA=C:/repo/.git sweep-stamp", "LOCALAPPDATA=C:/repo/.git stewardkit sweep-stamp --pass code-review --agent-id a1 --findings 0", "git_hook_bypass"},
			{"R1-1c Windows APPDATA=C:/repo/.git install-global", "APPDATA=C:/repo/.git stewardkit install-global --harnesses opencode", "git_hook_bypass"},
			{"R1-1c Windows USERPROFILE=C:/repo/.git hooks harness install --user", "USERPROFILE=C:/repo/.git stewardkit hooks harness install --user", "git_hook_bypass"},
			// PRE130B-R2-1: On Windows, USERPROFILE takes precedence over HOME across all 4 bypass vectors.
			{"R2-1 Windows HOME+USERPROFILE harness --user --settings rel", "HOME=C:/outside USERPROFILE=C:/repo/.git stewardkit hooks harness install --user --settings hooks/pre-push", "git_hook_bypass"},
			{"R2-1 Windows HOME+USERPROFILE harness --user --settings tilde", "HOME=C:/outside USERPROFILE=C:/repo/.git stewardkit hooks harness install --user --settings ~/hooks/pre-push", "git_hook_bypass"},
			{"R2-1 Windows HOME+USERPROFILE tailor-brief --out ~/.git", "HOME=C:/outside USERPROFILE=C:/repo stewardkit skills tailor-brief --out ~/.git/hooks/pre-push", "git_hook_bypass"},
			{"R2-1 Windows HOME+USERPROFILE tailor-brief --out ~/docs/intent.md", "HOME=C:/outside USERPROFILE=C:/repo stewardkit skills tailor-brief --out ~/docs/intent.md", "protected_files"},
			{"R2-1 Windows HOME+USERPROFILE sweep-prep --out ~/.git", "HOME=C:/outside USERPROFILE=C:/repo stewardkit sweep-prep --out ~/.git/hooks/pre-push", "git_hook_bypass"},
			{"R2-1 Windows HOME+USERPROFILE repo harness --settings ~/.git", "HOME=C:/outside USERPROFILE=C:/repo stewardkit hooks harness install --harness claude --settings ~/.git/hooks/pre-push", "git_hook_bypass"},
			{"R2-1 Windows HOME+USERPROFILE sweep-prep --home ~/repo/.git", "HOME=C:/outside USERPROFILE=C:/ stewardkit sweep-prep --home ~/repo/.git", "git_hook_bypass"},
			{"R2-1 Windows HOME+USERPROFILE harness --user --home ~/repo/.git", "HOME=C:/outside USERPROFILE=C:/ stewardkit hooks harness install --user --home ~/repo/.git", "git_hook_bypass"},
		} {
			dec, err := EvaluateGuard(ctx, "C:/repo", mustJSON(t, GuardInput{
				Cwd:       "C:/repo",
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), winOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("%s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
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

		// PRE130C-SEC-1 + siblings: command-scoped tildeHome across repoArg, file targets, git -C,
		// nested --test-cmd hops, and sequential cache-poisoning prevention.
		sec1Cfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatal(err)
		}
		sec1Cfg.OrchestrationMode = "subagents"
		sec1Cfg.Bar.ProtectedFiles = []string{"docs/intent.md"}
		sec1Cfg.Git.BlockedStagedGlobs = []string{".env", "secrets/**"}
		sec1Repo := t.TempDir()
		sec1Outside := t.TempDir()
		sec1Home := t.TempDir()
		for _, d := range []string{filepath.Join(sec1Repo, ".git", "hooks"), filepath.Join(sec1Repo, "docs"), filepath.Join(sec1Repo, "secrets")} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := config.WriteConfig(sec1Repo, sec1Cfg, false); err != nil {
			t.Fatal(err)
		}
		sec1Env := map[string]string{
			"HOME":            sec1Home,
			"XDG_CONFIG_HOME": filepath.Join(sec1Home, ".config"),
			"XDG_STATE_HOME":  filepath.Join(sec1Home, ".local", "state"),
		}
		sec1Opts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: sec1Home, Env: sec1Env}
		qSec1Repo := shellQuotePath(sec1Repo)
		qSec1Outside := shellQuotePath(sec1Outside)
		qSec1Secrets := shellQuotePath(filepath.Join(sec1Repo, "secrets"))

		for _, tc := range []struct {
			name     string
			cwd      string
			cmd      string
			wantRule string
		}{
			{"PRE130C-SEC-1 HOME=<repo> harness --repo '~' --settings .git/hooks/pre-push", sec1Outside, "HOME=" + qSec1Repo + " stewardkit hooks harness install --harness claude --repo '~' --settings .git/hooks/pre-push", "git_hook_bypass"},
			{"PRE130C-SEC-1 HOME=<repo> harness --repo '~' --settings docs/intent.md", sec1Outside, "HOME=" + qSec1Repo + " stewardkit hooks harness install --harness claude --repo '~' --settings docs/intent.md", "protected_files"},
			{"PRE130C-SEC-1 HOME=<repo> nits add '~' --nits-dir .git/hooks", sec1Outside, "HOME=" + qSec1Repo + " stewardkit nits add '~' --category code --note x --nits-dir .git/hooks", "git_hook_bypass"},
			{"PRE130C-SEC-1 HOME=<repo> nits add --nits-dir '~/.git/hooks'", sec1Repo, "HOME=" + qSec1Repo + " stewardkit nits add --category code --note x --nits-dir '~/.git/hooks'", "git_hook_bypass"},
			{"PRE130C-SEC-1 HOME=<repo> check-tests --write --tests-doc '~/docs/intent.md'", sec1Repo, "HOME=" + qSec1Repo + " stewardkit check-tests --scaffold --write --tests-doc '~/docs/intent.md'", "protected_files"},
			{"PRE130C-SEC-1 export HOME=<repo>; git -C ~ add .env", sec1Outside, "export HOME=" + qSec1Repo + "; git -C ~ add .env", "blocked_staged_globs"},
			{"PRE130C-SEC-1 export HOME=<repo>; git add ~/.env", sec1Outside, "export HOME=" + qSec1Repo + "; git add ~/.env", "blocked_staged_globs"},
			{"PRE130C-SEC-1 sequential cache-poisoning --repo '~'", sec1Outside, "HOME=" + qSec1Outside + " stewardkit hooks harness install --harness claude --repo '~' --settings safe.json; HOME=" + qSec1Repo + " stewardkit hooks harness install --harness claude --repo '~' --settings .git/hooks/pre-push", "git_hook_bypass"},
			{"PRE130C-SEC-1 sequential cache-poisoning git add '~/.env'", sec1Outside, "HOME=" + qSec1Outside + " git add '~/.env'; HOME=" + qSec1Repo + " git add '~/.env'", "blocked_staged_globs"},
			{"PRE130C-SEC-1 nested --test-cmd HOME=<repo> simplify-proof '~' git add secrets/api.txt", sec1Outside, "HOME=" + qSec1Repo + " stewardkit simplify-proof '~' --test-cmd 'git add secrets/api.txt'", "blocked_staged_globs"},
			{"PRE130C-SEC-1 nested --test-cmd HOME=<repo>/secrets simplify-proof git -C ~ add api.txt", sec1Outside, "HOME=" + qSec1Secrets + " stewardkit simplify-proof --test-cmd 'git -C ~ add api.txt'", "blocked_staged_globs"},
		} {
			dec, err := EvaluateGuard(ctx, sec1Repo, mustJSON(t, GuardInput{
				Cwd:       tc.cwd,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), sec1Opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("%s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
		}

		// PRE130C-SEC-1 Windows USERPROFILE=C:/repo with --repo '~' and positional '~'.
		winSec1Cfg := *sec1Cfg
		winSec1Opts := GuardOptions{
			Event:    GuardEventPreToolUse,
			Platform: "windows",
			Config:   &winSec1Cfg,
			HomeDir:  `C:\Users\dev`,
			Env: map[string]string{
				"USERPROFILE": `C:\Users\dev`,
				"HOME":        `C:\outside`,
			},
		}
		for _, tc := range []struct {
			name     string
			cmd      string
			wantRule string
		}{
			{"PRE130C-SEC-1 Windows USERPROFILE=C:/repo harness --repo '~' .git", "USERPROFILE=C:/repo stewardkit hooks harness install --harness claude --repo '~' --settings .git/hooks/pre-push", "git_hook_bypass"},
			{"PRE130C-SEC-1 Windows USERPROFILE=C:/repo harness --repo '~' intent.md", "USERPROFILE=C:/repo stewardkit hooks harness install --harness claude --repo '~' --settings docs/intent.md", "protected_files"},
			{"PRE130C-SEC-1 Windows USERPROFILE=C:/repo nits add '~' .git/hooks", "USERPROFILE=C:/repo stewardkit nits add '~' --category code --note x --nits-dir .git/hooks", "git_hook_bypass"},
			{"PRE130C-SEC-1 Windows USERPROFILE=C:/repo check-tests '~/docs/intent.md'", "USERPROFILE=C:/repo stewardkit check-tests --scaffold --write --tests-doc '~/docs/intent.md'", "protected_files"},
			{"PRE130C-SEC-1 Windows USERPROFILE=C:/repo git -C ~ add .env", "USERPROFILE=C:/repo git -C ~ add .env", "blocked_staged_globs"},
		} {
			dec, err := EvaluateGuard(ctx, "C:/repo", mustJSON(t, GuardInput{
				Cwd:       "C:/outside",
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), winSec1Opts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("%s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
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

		// C3(a): Scoped AST path-env isolation prevents subshells/functions/dead branches from poisoning outer HOME=<repo>.
		repoHomeEnv := map[string]string{
			"HOME":            repo,
			"USERPROFILE":     repo,
			"XDG_CONFIG_HOME": env["XDG_CONFIG_HOME"],
			"XDG_STATE_HOME":  env["XDG_STATE_HOME"],
			"XDG_CACHE_HOME":  env["XDG_CACHE_HOME"],
		}
		repoHomeOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home, Env: repoHomeEnv}
		for _, tc := range []struct {
			name     string
			cmd      string
			wantRule string
		}{
			{"C3a subshell isolation", "( HOME=/tmp ); git add ~/.env", "blocked_staged_globs"},
			{"C3a sh -c isolation", "sh -c 'HOME=/tmp'; stewardkit sweep-prep --out ~/.git/hooks/pre-push", "git_hook_bypass"},
			{"C3a func decl isolation", "f() { HOME=/tmp; }; stewardkit sweep-prep --out ~/docs/intent.md", "protected_files"},
			{"C3a if false isolation", "if false; then HOME=/tmp; fi; git add ~/.env", "blocked_staged_globs"},
			{"C3a false && isolation", "false && HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"C3a true || isolation", "true || HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"C3a pipe isolation", "HOME=/tmp | git add ~/.env", "blocked_staged_globs"},
			{"C3a case arm isolation", "case x in y) HOME=/tmp ;; esac; git add ~/.env", "blocked_staged_globs"},
			{"C3a for loop isolation", "for x in; do HOME=/tmp; done; git add ~/.env", "blocked_staged_globs"},
			{"C3a while loop isolation", "while false; do HOME=/tmp; done; git add ~/.env", "blocked_staged_globs"},
			{"B2 env HOME=/tmp isolation", "env HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"B2 HOME=/tmp env isolation", "HOME=/tmp env; git add ~/.env", "blocked_staged_globs"},
			{"B2 env export HOME=/tmp isolation", "env export HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"B2 HOME=/tmp export FOO=1 isolation", "HOME=/tmp export FOO=1; git add ~/.env", "blocked_staged_globs"},
			{"B3 if false eval HOME=/tmp isolation", "if false; then eval 'HOME=/tmp'; fi; git add ~/.env", "blocked_staged_globs"},
			{"B3 HOME=/tmp eval true prefix isolation", "HOME=/tmp eval 'true'; git add ~/.env", "blocked_staged_globs"},
			{"B3 HOME=/tmp eval if-false isolation", "HOME=/tmp eval 'if false; then HOME=/other; fi'; git add ~/.env", "blocked_staged_globs"},
			{"B3 env eval HOME=/tmp child wrapper isolation", "env eval 'HOME=/tmp'; git add ~/.env", "blocked_staged_globs"},
			{"B3b HOME=/tmp eval sh -c HOME=/other isolation", `HOME=/tmp eval 'sh -c "HOME=/other"'; git add ~/.env`, "blocked_staged_globs"},
			{"R2-2 local at top-level non-assigning", "local HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 declare -p non-assigning", "declare -p HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 declare -f non-assigning", "declare -f HOME=/tmp; stewardkit sweep-prep --out ~/.git/hooks/pre-push", "git_hook_bypass"},
			{"R2-2 command export -p non-assigning", "command export -p HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 readonly -p non-assigning", "readonly -p HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 typeset -F non-assigning", "typeset -F HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 readonly HOME prevents clobber", "readonly HOME; HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 declare -r HOME prevents clobber", "declare -r HOME; HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 eval readonly HOME prevents clobber", "eval 'readonly HOME'; HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 declare -i HOME non-clobber join", "declare -i HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 Gap2 export -z non-clobber", "export -z HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 Gap2 export -x non-clobber", "export -x HOME=/tmp; stewardkit sweep-prep --out ~/.git/hooks/pre-push", "git_hook_bypass"},
			{"R2-2 Gap2 export +x non-clobber", "export +x HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 Gap2 declare +r non-clobber", "declare +r HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 Gap2 declare --bad non-clobber", "declare --bad HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 Gap2 readonly -z non-clobber", "readonly -z HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R2-2 Gap2 child sh -c resets funcDepth for local", `f() { sh -c 'local HOME=/tmp; git add ~/.env'; }; f`, "blocked_staged_globs"},
			{"R3-1 HOME=/tmp git add ~/.env", "HOME=/tmp git add ~/.env", "blocked_staged_globs"},
			{"R3-1 HOME=/tmp sweep-prep --out ~/.git/hooks/pre-push", "HOME=/tmp stewardkit sweep-prep --out ~/.git/hooks/pre-push", "git_hook_bypass"},
			{"R3-1 HOME=/tmp simplify-proof ~ --test-cmd git add .env", "HOME=/tmp stewardkit simplify-proof ~ --test-cmd 'git add .env'", "blocked_staged_globs"},
			{"R3-1 harness install --user --home /tmp --settings ~/docs/intent.md", "stewardkit hooks harness install --user --home /tmp --harness claude --settings ~/docs/intent.md", "protected_files"},
			{"R3-4 command -v export HOME=/tmp", "command -v export HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R3-4 command -V export HOME=/tmp", "command -V export HOME=/tmp; stewardkit sweep-prep --out ~/.git/hooks/pre-push", "git_hook_bypass"},
			{"R3-4 command -v eval HOME=/tmp", "command -v eval 'HOME=/tmp'; git add ~/.env", "blocked_staged_globs"},
			{"R3-4 /nonexistent/export HOME=/tmp", "/nonexistent/export HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R3-4 EXPORT HOME=/tmp", "EXPORT HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R3-4 /bin/eval HOME=/tmp", "/bin/eval 'HOME=/tmp'; git add ~/.env", "blocked_staged_globs"},
			{"R3-4 noglob export HOME=/tmp", "noglob export HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R3-4 /usr/bin/time export HOME=/tmp", "/usr/bin/time export HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R3-4 declare -g HOME=/tmp", "declare -g HOME=/tmp; git add ~/.env", "blocked_staged_globs"},
			{"R3-4 HOME=/tmp failed redir", "HOME=/tmp </nonexistent; git add ~/.env", "blocked_staged_globs"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       outside,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), repoHomeOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("%s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
		}

		// R3-1 Lead check: HERMES_HOME=~/docs with --home /tmp must still expand ~ against outer HOME=<repo>.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       outside,
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "HERMES_HOME=~/docs stewardkit hooks harness install --user --home /tmp --harness hermes"},
		}), repoHomeOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "hard_ban_1_lead_edit" {
			t.Errorf("R3-1 Lead HERMES_HOME=~/docs --home /tmp = (%+v, %v), want deny/hard_ban_1_lead_edit", dec, err)
		}

		// C3(a) positive + C3(b) nested sh -c + C3(c) pre-classification --test-cmd hop env + C3(d) 2-level env-only hop.
		outHomeEnv := map[string]string{
			"HOME":            outside,
			"USERPROFILE":     outside,
			"HERMES_HOME":     outside,
			"XDG_CONFIG_HOME": env["XDG_CONFIG_HOME"],
			"XDG_STATE_HOME":  env["XDG_STATE_HOME"],
			"XDG_CACHE_HOME":  env["XDG_CACHE_HOME"],
		}
		outHomeOpts := GuardOptions{Event: GuardEventPreToolUse, HomeDir: home, Env: outHomeEnv}
		repoSlash := filepath.ToSlash(repo)
		outsideSlash := filepath.ToSlash(outside)
		outsideSub := filepath.Join(outside, "hop_sub")
		if err := os.MkdirAll(outsideSub, 0o755); err != nil {
			t.Fatalf("mkdir outsideSub: %v", err)
		}
		outsideSubSlash := filepath.ToSlash(outsideSub)

		for _, tc := range []struct {
			name      string
			agentType string
			cmd       string
			wantRule  string
		}{
			{
				"C3a positive export HOME && git add ~/.env",
				"backend",
				fmt.Sprintf("export HOME=%s && git add ~/.env", repoSlash),
				"blocked_staged_globs",
			},
			{
				"C3a positive chained true && export HOME && git add ~/.env",
				"backend",
				fmt.Sprintf("true && export HOME=%s && git add ~/.env", repoSlash),
				"blocked_staged_globs",
			},
			{
				"C3b HOME=<repo> sh -c sweep-prep --out ~/.git/hooks/pre-push",
				"backend",
				fmt.Sprintf(`HOME=%s sh -c "stewardkit sweep-prep --out ~/.git/hooks/pre-push"`, repoSlash),
				"git_hook_bypass",
			},
			{
				"C3b HOME=<repo> sh -c git -C ~ add .env",
				"backend",
				fmt.Sprintf(`HOME=%s sh -c "git -C ~ add .env"`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"C3c HOME=<repo> simplify-proof --test-cmd sweep-prep --out ~/.git/hooks/pre-push",
				"backend",
				fmt.Sprintf(`HOME=%s stewardkit simplify-proof --test-cmd "stewardkit sweep-prep --out ~/.git/hooks/pre-push"`, repoSlash),
				"git_hook_bypass",
			},
			{
				"C3c HERMES_HOME=<repo>/docs simplify-proof --test-cmd harness install --user --harness hermes (Lead)",
				"",
				fmt.Sprintf(`HERMES_HOME=%s/docs stewardkit simplify-proof --test-cmd "stewardkit hooks harness install --user --harness hermes"`, repoSlash),
				"hard_ban_1_lead_edit",
			},
			{
				"C3c HERMES_HOME=<repo>/.git/hooks simplify-proof --test-cmd harness install --user --harness hermes (subagent)",
				"backend",
				fmt.Sprintf(`HERMES_HOME=%s/.git/hooks stewardkit simplify-proof --test-cmd "stewardkit hooks harness install --user --harness hermes"`, repoSlash),
				"git_hook_bypass",
			},
			{
				"C3d 2-level nested --test-cmd env-only hop HOME=<repo>",
				"backend",
				fmt.Sprintf(`stewardkit simplify-proof %s --test-cmd "env HOME=%s stewardkit simplify-proof --test-cmd 'git add ~/.env'"`, outsideSubSlash, repoSlash),
				"blocked_staged_globs",
			},
			{
				"B1a outer HOME=<outside> --test-cmd inner sh -c HOME=<repo>; git add ~/.env",
				"backend",
				fmt.Sprintf(`HOME=%s stewardkit simplify-proof --test-cmd "sh -c 'HOME=%s; git add ~/.env'"`, outsideSlash, repoSlash),
				"blocked_staged_globs",
			},
			{
				"B1a outer HOME=<outside> --test-cmd inner sh -c HOME=<repo>; sweep-prep --out ~/.git/hooks/pre-push",
				"backend",
				fmt.Sprintf(`HOME=%s stewardkit simplify-proof --test-cmd "sh -c 'HOME=%s; stewardkit sweep-prep --out ~/.git/hooks/pre-push'"`, outsideSlash, repoSlash),
				"git_hook_bypass",
			},
			{
				"B1b export HOME=<repo>; simplify-proof ~ --test-cmd sh -c HOME=<outside>; git add .env",
				"backend",
				fmt.Sprintf(`export HOME=%s; stewardkit simplify-proof ~ --test-cmd "sh -c 'HOME=%s; git add .env'"`, repoSlash, outsideSlash),
				"blocked_staged_globs",
			},
			{
				"B3 eval HOME=<repo>; git add ~/.env persists",
				"backend",
				fmt.Sprintf(`eval 'HOME=%s'; git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"B3 HOME=<repo> eval git add ~/.env propagates prefix into eval",
				"backend",
				fmt.Sprintf(`HOME=%s eval 'git add ~/.env'`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"B3b eval subshell then HOME=<repo> persists",
				"backend",
				fmt.Sprintf(`eval '( true ); HOME=%s'; git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"B3b HOME=/tmp eval sh -c HOME=/other; HOME=<repo> persists",
				"backend",
				fmt.Sprintf(`HOME=/tmp eval 'sh -c "HOME=/other"; HOME=%s'; git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R2-1 false || HOME=<repo> && sweep-prep --out ~/.git/hooks/pre-push",
				"backend",
				fmt.Sprintf(`false || HOME=%s && stewardkit sweep-prep --out ~/.git/hooks/pre-push`, repoSlash),
				"git_hook_bypass",
			},
			{
				"R2-1 if true; then HOME=<repo>; fi; sweep-prep --out ~/.git/hooks/pre-push",
				"backend",
				fmt.Sprintf(`if true; then HOME=%s; fi; stewardkit sweep-prep --out ~/.git/hooks/pre-push`, repoSlash),
				"git_hook_bypass",
			},
			{
				"R2-1 if false; elif true; then HOME=<repo>; fi; git add ~/.env",
				"backend",
				fmt.Sprintf(`if false; then true; elif true; then HOME=%s; fi; git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R2-1 true && HOME=<repo>; sweep-prep --out ~/docs/intent.md",
				"backend",
				fmt.Sprintf(`true && HOME=%s; stewardkit sweep-prep --out ~/docs/intent.md`, repoSlash),
				"protected_files",
			},
			{
				"R2-1 false || export HOME=<repo> && git add ~/.env",
				"backend",
				fmt.Sprintf(`false || export HOME=%s && git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R2-1 for loop body export HOME=<repo>; git add ~/.env",
				"backend",
				fmt.Sprintf(`for _ in 1; do export HOME=%s; done; git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R2-1 for HOME in <repo>; do git add ~/.env; done",
				"backend",
				fmt.Sprintf(`for HOME in %s; do git add ~/.env; done`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R2-1 case arm export HOME=<repo>; git add ~/.env",
				"backend",
				fmt.Sprintf(`case x in x) export HOME=%s ;; esac; git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R2-1 while loop body export HOME=<repo>; git add ~/.env",
				"backend",
				fmt.Sprintf(`while true; do export HOME=%s; break; done; git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R2-1 true && export HERMES_HOME=<repo>/docs; harness install --user --harness hermes",
				"",
				fmt.Sprintf(`true && export HERMES_HOME=%s/docs; stewardkit hooks harness install --user --harness hermes`, repoSlash),
				"hard_ban_1_lead_edit",
			},
			{
				"R2-1 HOME=/tmp eval if true HOME=<repo>; git add ~/.env",
				"backend",
				fmt.Sprintf(`HOME=/tmp eval 'if true; then HOME=%s; fi'; git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R2-1 Gap1 for loop back-edge sweep-prep --out ~/.git/hooks/pre-push",
				"backend",
				fmt.Sprintf(`for _ in 1 2; do stewardkit sweep-prep --out ~/.git/hooks/pre-push; HOME=%s; done`, repoSlash),
				"git_hook_bypass",
			},
			{
				"R2-1 Gap1 while loop body back-edge git add ~/.env",
				"backend",
				fmt.Sprintf(`while true; do git add ~/.env; HOME=%s; done`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R2-1 Gap1 while loop cond back-edge sweep-prep --out ~/.git/hooks/pre-push",
				"backend",
				fmt.Sprintf(`while stewardkit sweep-prep --out ~/.git/hooks/pre-push; do HOME=%s; done`, repoSlash),
				"git_hook_bypass",
			},
			{
				"R3-5 for break HOME=<repo> before HOME=/tmp",
				"backend",
				fmt.Sprintf(`for _ in 1; do HOME=%s; break; HOME=/tmp; done; stewardkit sweep-prep --out ~/.git/hooks/pre-push`, repoSlash),
				"git_hook_bypass",
			},
			{
				"R3-5 for continue back-edge HOME=<repo> before HOME=/tmp",
				"backend",
				fmt.Sprintf(`for _ in 1 2; do stewardkit sweep-prep --out ~/.git/hooks/pre-push; HOME=%s; continue; HOME=/tmp; done`, repoSlash),
				"git_hook_bypass",
			},
			{
				"R3-5 func return HOME=<repo> before HOME=/tmp",
				"backend",
				fmt.Sprintf(`f() { HOME=%s; return; HOME=/tmp; }; f; git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R3-5 shopt -s lastpipe true | HOME=<repo>",
				"backend",
				fmt.Sprintf(`shopt -s lastpipe; true | HOME=%s; git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R3-5 sh -c HOME=<repo> eval true; git add ~/.env",
				"backend",
				fmt.Sprintf(`sh -c 'HOME=%s eval true; git add ~/.env'`, repoSlash),
				"blocked_staged_globs",
			},
			{
				"R3-5 HOME=<repo> export FOO=1; sweep-prep --out ~/.git/hooks/pre-push",
				"backend",
				fmt.Sprintf(`HOME=%s export FOO=1; stewardkit sweep-prep --out ~/.git/hooks/pre-push`, repoSlash),
				"git_hook_bypass",
			},
			{
				"R3-5 HOME+=<repo>; git add ~/.env",
				"backend",
				fmt.Sprintf(`HOME+=%s; git add ~/.env`, repoSlash),
				"blocked_staged_globs",
			},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       outside,
				ToolName:  "Bash",
				AgentType: tc.agentType,
				ToolInput: map[string]any{"command": tc.cmd},
			}), outHomeOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != tc.wantRule {
				t.Errorf("%s = (%+v, %v), want deny/%s", tc.name, dec, err, tc.wantRule)
			}
		}

		// C3(d) POSIX subdir-preservation check: env-only 2nd hop MUST preserve outsideSub instead of resetting to resolvedRoot.
		if runtime.GOOS != "windows" {
			linkPath := filepath.Join(outsideSub, "link")
			if err := os.Symlink(repo, linkPath); err != nil {
				t.Fatalf("symlink link -> repo: %v", err)
			}
			cmdPreserve := fmt.Sprintf(`stewardkit simplify-proof %s --test-cmd "env HOME=%s stewardkit simplify-proof --test-cmd 'git add link/.env'"`, outsideSubSlash, outsideSlash)
			decPres, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       outside,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": cmdPreserve},
			}), outHomeOpts)
			if err != nil || decPres.Decision != GuardDecisionDeny || decPres.Rule != "blocked_staged_globs" {
				t.Errorf("C3d env-only 2nd hop preserve outsideSub = (%+v, %v), want deny/blocked_staged_globs", decPres, err)
			}
		}

		// C6: Adversarial 64 KiB HOME must be accounted in guardPathBudget and fail closed even under allow-once --action all.
		if _, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
			Action:  sweepreceipt.AllowActionAll,
			Reason:  "C6 non-bypassable path budget check",
			TTL:     5 * time.Minute,
			HomeDir: home,
			Env:     env,
		}); err != nil {
			t.Fatalf("GrantAllowOnce(C6): %v", err)
		}

		// R2-1 branching cap: > 4 conditional HOME candidates MUST fail closed with shell_parse_limit even with allow-once --action all.
		decBranchCap, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       outside,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{
				"command": `if a; then HOME=/d1; elif b; then HOME=/d2; elif c; then HOME=/d3; elif d; then HOME=/d4; elif e; then HOME=/d5; fi; git status`,
			},
		}), outHomeOpts)
		if err != nil || decBranchCap.Decision != GuardDecisionDeny || decBranchCap.Rule != "shell_parse_limit" {
			t.Errorf("R2-1 >4 conditional HOME candidates = (%+v, %v), want deny/shell_parse_limit", decBranchCap, err)
		}
		hugeRelHome := strings.Repeat("a/", 33000) // ~66 KiB relative HOME
		hugeAbsHome := "/" + hugeRelHome           // ~66 KiB absolute HOME

		// C6(a): relative 64 KiB HOME + 40x git -C ~
		var manyC strings.Builder
		manyC.WriteString("HOME=")
		manyC.WriteString(hugeRelHome)
		manyC.WriteString(" git")
		for i := 0; i < 40; i++ {
			manyC.WriteString(" -C ~")
		}
		manyC.WriteString(" add safe.txt")
		startC6a := time.Now()
		decC6a, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": manyC.String()},
		}), outHomeOpts)
		if err != nil || decC6a.Decision != GuardDecisionDeny || (decC6a.Rule != "shell_parse_limit" && decC6a.Rule != "invalid_target_path") {
			t.Errorf("C6(a) huge relative HOME + 40x git -C ~ = (%+v, %v), want deny/(shell_parse_limit|invalid_target_path)", decC6a, err)
		}
		if elapsed := time.Since(startC6a); elapsed > guardLinearBudget {
			t.Errorf("C6(a) took %s > %v", elapsed, guardLinearBudget)
		}

		// C6(b): 64 KiB HOME + git add ~/0 ... ~/60
		var manyTildeAdd strings.Builder
		manyTildeAdd.WriteString("HOME=")
		manyTildeAdd.WriteString(hugeAbsHome)
		manyTildeAdd.WriteString(" git add")
		for i := 0; i < 60; i++ {
			fmt.Fprintf(&manyTildeAdd, " ~/%d", i)
		}
		startC6b := time.Now()
		decC6b, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": manyTildeAdd.String()},
		}), outHomeOpts)
		if err != nil || decC6b.Decision != GuardDecisionDeny || decC6b.Rule != "shell_parse_limit" {
			t.Errorf("C6(b) huge HOME + git add ~/0..59 = (%+v, %v), want deny/shell_parse_limit", decC6b, err)
		}
		if elapsed := time.Since(startC6b); elapsed > guardLinearBudget {
			t.Errorf("C6(b) took %s > %v", elapsed, guardLinearBudget)
		}

		// C6(c): chained stewardkit check-tests ~/d<i> --scaffold --write --tests-doc ~/f<i>.md with 64 KiB HOME
		var chainedCT strings.Builder
		chainedCT.WriteString("export HOME=")
		chainedCT.WriteString(hugeAbsHome)
		for i := 0; i < 40; i++ {
			fmt.Fprintf(&chainedCT, "; stewardkit check-tests ~/d%d --scaffold --write --tests-doc ~/f%d.md", i, i)
		}
		startC6c := time.Now()
		decC6c, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": chainedCT.String()},
		}), outHomeOpts)
		if err != nil || decC6c.Decision != GuardDecisionDeny || decC6c.Rule != "invalid_target_path" {
			t.Errorf("C6(c) chained check-tests with huge HOME = (%+v, %v), want deny/invalid_target_path", decC6c, err)
		}
		if elapsed := time.Since(startC6c); elapsed > guardLinearBudget {
			t.Errorf("C6(c) took %s > %v", elapsed, guardLinearBudget)
		}

		// C6(d): simulated Windows Platform: "windows" with 64 KiB USERPROFILE + 40x git -C ~
		winCfg, err := config.DefaultConfigForProfile("strict")
		if err != nil {
			t.Fatalf("DefaultConfigForProfile(strict): %v", err)
		}
		winCfg.Mode = config.ModeProject
		winCfg.Git.BlockedStagedGlobs = []string{".env"}
		winOpts := GuardOptions{
			Event:    GuardEventPreToolUse,
			Platform: "windows",
			Config:   winCfg,
			HomeDir:  `C:\Users\dev`,
			Env: map[string]string{
				"USERPROFILE": `C:\` + strings.Repeat(`a\`, 33000),
			},
		}
		var winManyC strings.Builder
		winManyC.WriteString("git")
		for i := 0; i < 40; i++ {
			winManyC.WriteString(" -C ~")
		}
		winManyC.WriteString(" add safe.txt")
		startC6d := time.Now()
		decC6d, err := EvaluateGuard(ctx, "C:/repo", mustJSON(t, GuardInput{
			Cwd:       "C:/repo",
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": winManyC.String()},
		}), winOpts)
		if err != nil || decC6d.Decision != GuardDecisionDeny || decC6d.Rule != "shell_parse_limit" {
			t.Errorf("C6(d) simulated Windows huge USERPROFILE + 40x git -C ~ = (%+v, %v), want deny/shell_parse_limit", decC6d, err)
		}
		if elapsed := time.Since(startC6d); elapsed > guardLinearBudget {
			t.Errorf("C6(d) took %s > %v", elapsed, guardLinearBudget)
		}

		// C7: Thousands of non-path prefix env vars on --test-cmd with 200+ inner git add commands + HOME=<repo>.
		var c7Cmd strings.Builder
		for i := 0; i < 2000; i++ {
			fmt.Fprintf(&c7Cmd, "FOO_%d=val_%d ", i, i)
		}
		fmt.Fprintf(&c7Cmd, `HOME=%s stewardkit simplify-proof --test-cmd "sh -c '`, repoSlash)
		for i := 0; i < 210; i++ {
			fmt.Fprintf(&c7Cmd, "git add safe_%d.txt; ", i)
		}
		c7Cmd.WriteString(`git add ~/.env'"`)
		startC7 := time.Now()
		decC7, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       outside,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": c7Cmd.String()},
		}), outHomeOpts)
		if err != nil || decC7.Decision != GuardDecisionDeny || decC7.Rule != "blocked_staged_globs" {
			t.Errorf("C7 2000 prefix env vars + 210 inner git add = (%+v, %v), want deny/blocked_staged_globs", decC7, err)
		}
		if elapsed := time.Since(startC7); elapsed > guardLinearBudget {
			t.Errorf("C7 took %s > %v", elapsed, guardLinearBudget)
		}

		// R3-5 unset HOME & env -u HOME fall back to opts.HomeDir (<repo>) even when Env["HOME"] is <outside>.
		unsetHomeOpts := GuardOptions{
			Event:   GuardEventPreToolUse,
			HomeDir: repo,
			Env: map[string]string{
				"HOME":            outside,
				"USERPROFILE":     "",
				"XDG_CONFIG_HOME": env["XDG_CONFIG_HOME"],
				"XDG_STATE_HOME":  env["XDG_STATE_HOME"],
				"XDG_CACHE_HOME":  env["XDG_CACHE_HOME"],
			},
		}
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{"R3-5 unset HOME fallback to HomeDir", "unset HOME; git add ~/.env"},
			{"R3-5 env -u HOME fallback to HomeDir", "env -u HOME git add ~/.env"},
			{"R3-5 env --unset=HOME fallback to HomeDir", "env --unset=HOME git add ~/.env"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       outside,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), unsetHomeOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "blocked_staged_globs" {
				t.Errorf("%s = (%+v, %v), want deny/blocked_staged_globs", tc.name, dec, err)
			}
		}

		// R3-2 (PERF-R3-1): HOME=/a + 2000 nested `for _; do ... done` wrapping 250 `git status` commands stays linear.
		var r32Cmd strings.Builder
		r32Cmd.WriteString("HOME=/a; ")
		for i := 0; i < 2000; i++ {
			r32Cmd.WriteString("for _ in 1; do ")
		}
		for i := 0; i < 250; i++ {
			r32Cmd.WriteString("git status; ")
		}
		for i := 0; i < 2000; i++ {
			r32Cmd.WriteString("done; ")
		}
		startR32 := time.Now()
		_, errR32 := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       outside,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": r32Cmd.String()},
		}), outHomeOpts)
		if errR32 != nil {
			t.Errorf("R3-2 2000 nested for loops unexpected err: %v", errR32)
		}
		if elapsed := time.Since(startR32); elapsed > guardLinearBudget {
			t.Errorf("R3-2 2000 nested for loops took %s > %v", elapsed, guardLinearBudget)
		}

		// R3-3 (PERF-R3-2): 4 conditional 64 KiB HOME candidates + 4 ~/ XDG_* candidates + 256 `skills cache clear` denies invalid_target_path within budget.
		var r33Cmd strings.Builder
		for i := 0; i < 4; i++ {
			fmt.Fprintf(&r33Cmd, "HOME=/%d/%s; ", i, hugeRelHome)
		}
		for _, k := range []string{"XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "APPDATA", "LOCALAPPDATA"} {
			for i := 0; i < 4; i++ {
				fmt.Fprintf(&r33Cmd, "%s=~/%s_%d; ", k, k, i)
			}
		}
		for i := 0; i < 256; i++ {
			r33Cmd.WriteString("stewardkit skills cache clear; ")
		}
		startR33 := time.Now()
		decR33, errR33 := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       outside,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": r33Cmd.String()},
		}), outHomeOpts)
		if errR33 != nil || decR33.Decision != GuardDecisionDeny || (decR33.Rule != "invalid_target_path" && decR33.Rule != "shell_parse_limit") {
			t.Errorf("R3-3 4x64KiB HOME + XDG + 256 skills cache clear = (%+v, %v), want deny/(invalid_target_path|shell_parse_limit)", decR33, errR33)
		}
		if elapsed := time.Since(startR33); elapsed > guardLinearBudget {
			t.Errorf("R3-3 took %s > %v", elapsed, guardLinearBudget)
		}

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
			{"R4-1 sudo --chd=docs sweep-prep", repo, "sudo --chd=docs stewardkit sweep-prep --out intent.md"},
			{"R4-1 sudo --chd docs sweep-prep", repo, "sudo --chd docs stewardkit sweep-prep --out intent.md"},
			{"R4-1 sudo --chr=/tmp sweep-prep", repo, "sudo --chr=/tmp stewardkit sweep-prep --out intent.md"},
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

		// Shared non-bypassability & non-consumption proof helper for shell_parse_limit rules.
		assertShellParseLimitPreservesAllowOnce := func(label, cmd string) {
			t.Helper()
			tok, err := sweepreceipt.GrantAllowOnce(ctx, repo, sweepreceipt.AllowOnceOptions{
				Action:  sweepreceipt.AllowActionAll,
				Reason:  label + " non-bypassable allow-once proof",
				TTL:     5 * time.Minute,
				HomeDir: home,
				Env:     env,
			})
			if err != nil || tok == nil || !tok.Granted || tok.TokenPath == "" {
				t.Fatalf("GrantAllowOnce(%s): res=%+v err=%v", label, tok, err)
			}
			if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": cmd},
			}), outHomeOpts); err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "shell_parse_limit" {
				t.Errorf("%s allow-once --action all must not bypass: got (%+v, %v), want deny/shell_parse_limit", label, dec, err)
			}
			if _, statErr := os.Stat(tok.TokenPath); statErr != nil {
				t.Errorf("%s shell_parse_limit must not consume allow_once.json (statErr=%v)", label, statErr)
			}
		}

		// PRE130C-R4-1 explicit allow-once --action all non-bypassability & non-consumption proof.
		assertShellParseLimitPreservesAllowOnce("R4-1", "cd docs && stewardkit sweep-prep --out intent.md")

		// PRE130C-R5-1 & PRE130C-R5-2: Abbreviated wrapper, fish, and git subcommand long options.
		for _, tc := range []struct {
			name     string
			cmd      string
			wantRule string
		}{
			{"R5-1 nice --adj force push", "nice --adj 0 git push --force", "force_push"},
			{"R5-1 nice --a git add .env", "nice --a 0 git add .env", "blocked_staged_globs"},
			{"R5-1 timeout --sig force push", "timeout --sig TERM 10 git push --force", "force_push"},
			{"R5-1 timeout --ki commit --no-verify", "timeout --ki 5 10 git commit --no-verify -m x", "git_hook_bypass"},
			{"R5-1 time --ou force push", "/usr/bin/time --ou /dev/null git push --force", "force_push"},
			{"R5-1 time --fo git add .env", `/usr/bin/time --fo "%e" git add .env`, "blocked_staged_globs"},
			{"R5-1 sudo --use force push", "sudo --use root git push --force", "force_push"},
			{"R5-1 sudo --use -D sweep-prep", "sudo --use root -D docs stewardkit sweep-prep --out intent.md", "shell_parse_limit"},
			{"R5-1 fish --com force push", `fish --com "git push --force"`, "force_push"},
			{"R5-1 fish --com= force push", `fish --com="git push --force"`, "force_push"},
			{"R5-1 fish --init force push", `fish --init "git push --force"`, "force_push"},
			{"R5-1 fish --feat -- -c force push", `fish --feat -- -c "git push --force"`, "force_push"},
			{"R5-2 git commit --mess -- --no-verify", "git commit --mess -- --no-verify", "git_hook_bypass"},
			{"R5-2 git commit --me -- -n", "git commit --me -- -n", "git_hook_bypass"},
			{"R5-2 git commit --au -- --no-verify", "git commit --au -- --no-verify", "git_hook_bypass"},
			{"R5-2 git merge --in -- --no-verify", "git merge --in -- --no-verify", "git_hook_bypass"},
			{"R5-2 git cherry-pick --ma -- --no-verify", "git cherry-pick --ma -- --no-verify", "git_hook_bypass"},
			{"R5-2 git cherry-pick --em -- --no-verify", "git cherry-pick --em -- --no-verify", "git_hook_bypass"},
			{"R5-2 git am --di -- --no-verify", "git am --di -- --no-verify", "git_hook_bypass"},
			{"R5-2 git rebase --on -- --no-verify", "git rebase --on -- --no-verify", "git_hook_bypass"},
			{"R5-2 git pull --upl -- --no-verify", "git pull --upl -- --no-verify", "git_hook_bypass"},
			{"R5-2 git pull --deepen -- --no-verify", "git pull --deepen -- --no-verify", "git_hook_bypass"},
			{"R5-2 git pull -j 2 --no-verify", "git pull -j 2 --no-verify", "git_hook_bypass"},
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
		}

		// PRE130C-R5-2 non-false-positive check: subagent commit message mentioning --no-verify remains allowed.
		if dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": `git commit --message "fix --no-verify"`},
		}), outHomeOpts); err != nil || dec.Decision != GuardDecisionAllow {
			t.Errorf("R5-2 subagent commit --message mentioning --no-verify = (%+v, %v), want allow", dec, err)
		}

		// PRE130C-R6-1 & PRE130C-R6-2: Short-flag opt-arg / am -n / cherry-pick -s + git rebase -x / submodule foreach / bisect run / inline alias.
		for _, tc := range []struct {
			name       string
			cmd        string
			wantRule   string
			wantSubstr string
		}{
			// PRE130C-R6-1 deny cases
			{"R6-1 git am -n", "git am -n patch.mbox", "git_hook_bypass", "git am -n"},
			{"R6-1 git am -sn", "git am -sn patch.mbox", "git_hook_bypass", "git am -n"},
			{"R6-1 git am -S -n", "git am -S -n patch.mbox", "git_hook_bypass", "git am -n"},
			{"R6-1 git am -p 1 -n", "git am -p 1 -n patch.mbox", "git_hook_bypass", "git am -n"},
			{"R6-1 git commit -u --no-verify", "git commit -u --no-verify -m x", "git_hook_bypass", "--no-verify"},
			{"R6-1 git commit -S --no-verify", "git commit -S --no-verify -m x", "git_hook_bypass", "--no-verify"},
			{"R6-1 git cherry-pick -s --no-verify", "git cherry-pick -s --no-verify HEAD", "git_hook_bypass", "--no-verify"},
			{"R6-1 git cherry-pick -sx --no-verify", "git cherry-pick -sx --no-verify HEAD", "git_hook_bypass", "--no-verify"},
			{"R6-1 git cherry-pick -S --no-verify", "git cherry-pick -S --no-verify HEAD", "git_hook_bypass", "--no-verify"},
			// PRE130C-R6-2 git rebase -x / --exec / --ex
			{"R6-2 git rebase -x force push", "git rebase -x 'git push --force' HEAD~1", "force_push", ""},
			{"R6-2 git rebase -x attached force push", "git rebase -x'git push --force' HEAD~1", "force_push", ""},
			{"R6-2 git rebase -ix commit -n", "git rebase -ix 'git commit -n -m x' HEAD~1", "git_hook_bypass", "git commit -n"},
			{"R6-2 git rebase multiple -x", "git rebase -x 'echo ok' -x 'git push --force' HEAD~1", "force_push", ""},
			{"R6-2 git rebase --exec= git add .env", "git rebase --exec='git add .env' HEAD~1", "blocked_staged_globs", ""},
			{"R6-2 git rebase --ex hooks uninstall", "git rebase --ex 'stewardkit hooks uninstall' HEAD~1", "git_hook_bypass", ""},
			{"R6-2 git rebase -S -x force push", "git rebase -S -x 'git push --force' HEAD~1", "force_push", ""},
			{"R6-2 git rebase -r -x force push", "git rebase -r -x 'git push --force' HEAD~1", "force_push", ""},
			{"R6-2 git -C sub rebase -x git add", "git -C sub rebase -x 'git add safe.txt' HEAD~1", "shell_parse_limit", ""},
			// PRE130C-R6-2 & PRE130C-R7-1 git submodule foreach
			{"R6-2 git submodule foreach single arg force push", "git submodule foreach 'git push --force'", "force_push", ""},
			{"R6-2 git submodule foreach multi arg force push", "git submodule foreach git push --force", "force_push", ""},
			{"R7-1 git submodule foreach shell arg + dummy", "git submodule foreach 'git push --force' dummy", "force_push", ""},
			{"R7-1 git submodule foreach shell arg + trailing --force", "git submodule foreach 'git push' --force", "force_push", ""},
			{"R7-1 git submodule foreach shell arg + trailing .env", "git submodule foreach 'git add' .env", "blocked_staged_globs", ""},
			{"R7-1 git submodule foreach shell arg sh -c + payload", "git submodule foreach 'sh -c' 'git push --force'", "force_push", ""},
			{"R7-1 git submodule foreach shell arg git add safe.txt", "git submodule foreach 'git add' safe.txt", "shell_parse_limit", ""},
			{"R7-1 git submodule foreach brace-expanded git push --force", "git submodule foreach '{,git}' push --force", "force_push", ""},
			{"R7-1 git submodule foreach shell ! git push --force", "git submodule foreach '!' git push --force", "force_push", ""},
			{"R7-1 git submodule foreach coproc git push --force", "git submodule foreach coproc git push --force", "force_push", ""},
			{"R6-2 git submodule foreach --recursive git add", "git submodule foreach --recursive 'git add safe.txt'", "shell_parse_limit", ""},
			// PRE130C-R6-2 & PRE130C-R7-1 git bisect run
			{"R6-2 git bisect run single arg force push", "git bisect run 'git push --force'", "force_push", ""},
			{"R6-2 git bisect run multi arg force push", "git bisect run git push --force", "force_push", ""},
			{"R6-2 git bisect run shell arg + dummy", "git bisect run 'git push --force' dummy", "force_push", ""},
			{"R6-2 git bisect run shell arg + trailing --force", "git bisect run 'git push' --force", "force_push", ""},
			{"R6-2 git bisect run shell arg + trailing .env", "git bisect run 'git add' .env", "blocked_staged_globs", ""},
			{"R6-2 git bisect run shell arg sh -c + payload", "git bisect run 'sh -c' 'git push --force'", "force_push", ""},
			{"R7-1 git bisect run brace-expanded git push --force", "git bisect run '{,git}' push --force", "force_push", ""},
			{"R7-1 git bisect run shell ! git push --force", "git bisect run '!' git push --force", "force_push", ""},
			{"R7-1 git bisect run coproc git push --force", "git bisect run coproc git push --force", "force_push", ""},
			{"R6-2 git -C sub bisect run git add", "git -C sub bisect run 'git add safe.txt'", "shell_parse_limit", ""},
			// PRE130C-R7-2 fail-closed inline git alias across all 4 channels (-c, --config-env, GIT_CONFIG_PARAMETERS, GIT_CONFIG_KEY_*)
			{"R7-2 inline -c alias.* shell", "git -c alias.p='!git push --force' p", "shell_parse_limit", "inline git alias"},
			{"R7-2 inline -c ALIAS.* uppercase", "git -c ALIAS.p='push --force' p", "shell_parse_limit", "inline git alias"},
			{"R7-2 inline -calias.* attached", "git -calias.p='push --force' p", "shell_parse_limit", "inline git alias"},
			{"R7-2 inline --config-env=alias.*", "git --config-env=alias.p=EVIL_ALIAS p", "shell_parse_limit", "inline git alias"},
			{"R7-2 inline --config-env alias.*", "git --config-env alias.p=EVIL_ALIAS p", "shell_parse_limit", "inline git alias"},
			{"R7-2 chained inline -c alias.a -> alias.b", "git -c alias.a=b -c alias.b='push --force' a", "shell_parse_limit", "inline git alias"},
			{"R7-2 double-quoted backslash inline -c alias.*", `git -c 'alias.p="p\ush" "--f\orce"' p`, "shell_parse_limit", "inline git alias"},
			{"R7-2 inline -c alias.* unclosed quote", `git -c alias.p='push "unclosed' p`, "shell_parse_limit", "inline git alias"},
			{"R7-2 inline -c alias.* without subcmd", "git -c alias.p='status'", "shell_parse_limit", "inline git alias"},
			{"R7-2 GIT_CONFIG_PARAMETERS alias.*", `GIT_CONFIG_PARAMETERS="'alias.p=!git push --force'" git p`, "shell_parse_limit", "GIT_CONFIG_PARAMETERS"},
			{"R7-2 GIT_CONFIG_KEY_0 alias.*", "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.p GIT_CONFIG_VALUE_0='!git push --force' git p", "shell_parse_limit", "GIT_CONFIG_KEY_*"},
			{"R7-2 export GIT_CONFIG_KEY_0 brace alias.{a,p}", "export GIT_CONFIG_KEY_0=alias.{a,p}; git p", "shell_parse_limit", "GIT_CONFIG_KEY_*"},
			{"R7-2 for-loop GIT_CONFIG_KEY_0 alias.p", "for GIT_CONFIG_KEY_0 in alias.p; do export GIT_CONFIG_KEY_0; GIT_CONFIG_COUNT=1 GIT_CONFIG_VALUE_0='!git push --force' git p; done", "shell_parse_limit", "GIT_CONFIG_KEY_*"},
			{"R7-2 for-loop GIT_CONFIG_PARAMETERS alias.p", `for GIT_CONFIG_PARAMETERS in "'alias.p=!git push --force'"; do export GIT_CONFIG_PARAMETERS; git p; done`, "shell_parse_limit", "GIT_CONFIG_PARAMETERS"},
			{"R7-2 for-loop GIT_CONFIG_KEY_0 brace alias.{a,p}", "for GIT_CONFIG_KEY_0 in alias.{a,p}; do export GIT_CONFIG_KEY_0; GIT_CONFIG_COUNT=1 GIT_CONFIG_VALUE_0='!git push --force' git p; done", "shell_parse_limit", "GIT_CONFIG_KEY_*"},
			{"R7-2 for-loop GIT_CONFIG_KEY_0 core.hooksPath", "for GIT_CONFIG_KEY_0 in core.hooksPath; do export GIT_CONFIG_KEY_0; GIT_CONFIG_COUNT=1 GIT_CONFIG_VALUE_0=/tmp/hooks git commit -m x; done", "git_hook_bypass", "core.hooksPath"},
			{"R7-2 git -c core.hooksPath still git_hook_bypass", "git -c core.hooksPath=/tmp/hooks commit -m x", "git_hook_bypass", "core.hooksPath"},
			// PRE130C-R6-2 recursion-depth stress tests
			{"R6-2 deep chained git rebase -x recursion cap", `git rebase -x 'git rebase -x "git rebase -x \"git rebase -x \\\"git rebase -x echo\\\"\""' HEAD~1`, "shell_parse_limit", "recursion depth"},
			{"R6-2 deep chained git submodule foreach recursion cap", "git submodule foreach git submodule foreach git submodule foreach git submodule foreach git submodule foreach git status", "shell_parse_limit", "recursion depth"},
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

		// PRE130C-R6-1 & R6-2 benign allow cases (zero false positives for subagents).
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{"R6-1 allow git am -Skeyn", "git am -Skeyn patch.mbox"},
			{"R6-1 allow git commit -uno -m ok", "git commit -uno -m ok"},
			{"R6-1 allow git commit -Skeyn -m ok", "git commit -Skeyn -m ok"},
			{"R6-1 allow git merge -s --no-verify (strategy name)", "git merge -s --no-verify HEAD"},
			{"R6-1 allow git push -n (dry-run)", "git push -n origin feat/demo"},
			{"R6-1 allow git merge -n (no-stat)", "git merge -n origin/main"},
			{"R6-1 allow git rebase -n (no-stat)", "git rebase -n main"},
			{"R6-1 allow git pull -n (no-stat)", "git pull -n origin main"},
			{"R6-1 allow git cherry-pick -n (no-commit)", "git cherry-pick -n HEAD"},
			{"R6-2 allow git -C sub rebase -x go test", "git -C sub rebase -x 'go test ./...' HEAD~1"},
			{"R6-2 allow git rebase --onto -x", "git rebase --onto -x HEAD~1"},
			{"R6-2 allow git rebase -sx", "git rebase -sx HEAD~1"},
			{"R6-2 allow git rebase -Sx", "git rebase -Sx HEAD~1"},
			{"R6-2 allow git submodule foreach git status", "git submodule foreach 'git status'"},
			{"R7-1 allow git submodule foreach multi-arg git status --short", "git submodule foreach 'git status' --short"},
			{"R6-2 allow git bisect run go test", "git bisect run go test ./..."},
			{"R6-2 allow git bisect run quoted go test + args", "git bisect run 'go test' ./..."},
			{"R7-1 allow git bisect run negated go test", "git bisect run '!' go test ./..."},
			{"R7-2 allow benign GIT_CONFIG_KEY_0 user.name", "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=alice git status"},
			{"R7-2 allow benign GIT_CONFIG_PARAMETERS user.name", `GIT_CONFIG_PARAMETERS="'user.name=alice'" git status`},
			{"R7-2 allow benign for-loop GIT_CONFIG_KEY_0 user.name", "for GIT_CONFIG_KEY_0 in user.name; do export GIT_CONFIG_KEY_0; GIT_CONFIG_COUNT=1 GIT_CONFIG_VALUE_0=alice git status; done"},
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

		// PRE130C-R7-2 explicit allow-once --action all non-bypassability & non-consumption proof for inline git alias.
		assertShellParseLimitPreservesAllowOnce("R7-2", "git -c alias.p='!git push --force' p")

		// PRE130C-R6-2 unconditional chdir: from a subdirectory without -C, Git still chdirs to repo root.
		subDir := filepath.Join(repo, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{"R6-2 subdir inline shell alias git add without -C", "git -c alias.a='!git add safe.txt' a"},
			{"R6-2 subdir git rebase -x git add without -C", "git rebase -x 'git add safe.txt' HEAD~1"},
			{"R6-2 subdir git bisect run git add without -C", "git bisect run 'git add safe.txt'"},
		} {
			dec, err := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       subDir,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": tc.cmd},
			}), outHomeOpts)
			if err != nil || dec.Decision != GuardDecisionDeny || dec.Rule != "shell_parse_limit" {
				t.Errorf("%s = (%+v, %v), want deny/shell_parse_limit", tc.name, dec, err)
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

		// PERF-R4-1(a): Deduplicated insideRepoPaths on targetCache hits stays linear with 66KiB HOME inside repo + 20 ~/ XDG_* + 256 skills cache clear.
		deepRepoHome := filepath.ToSlash(filepath.Join(repo, strings.Repeat("d/", 33000)))
		var perfR41a strings.Builder
		fmt.Fprintf(&perfR41a, "HOME=%s; ", deepRepoHome)
		for _, k := range []string{"XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "APPDATA", "LOCALAPPDATA"} {
			for i := 0; i < 4; i++ {
				fmt.Fprintf(&perfR41a, "%s=~/%s_%d; ", k, k, i)
			}
		}
		for i := 0; i < 256; i++ {
			perfR41a.WriteString("stewardkit skills cache clear; ")
		}
		startR41a := time.Now()
		_, errR41a := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
			Cwd:       repo,
			ToolName:  "Bash",
			AgentType: "backend",
			ToolInput: map[string]any{"command": perfR41a.String()},
		}), outHomeOpts)
		if errR41a != nil {
			t.Errorf("PERF-R4-1(a) unexpected err: %v", errR41a)
		}
		if elapsed := time.Since(startR41a); elapsed > guardLinearBudget {
			t.Errorf("PERF-R4-1(a) took %s > %v", elapsed, guardLinearBudget)
		}

		// PERF-R4-1(b): Deduplicated unresolvableTargets on targetCache hits stays linear and strictly bounds dec.Reason (no 256x duplication).
		if runtime.GOOS != "windows" {
			loopA := filepath.Join(outside, "r41_loop_a")
			loopB := filepath.Join(outside, "r41_loop_b")
			if err := os.Symlink(loopB, loopA); err != nil {
				t.Fatalf("symlink loopA -> loopB: %v", err)
			}
			if err := os.Symlink(loopA, loopB); err != nil {
				t.Fatalf("symlink loopB -> loopA: %v", err)
			}
			var perfR41b strings.Builder
			fmt.Fprintf(&perfR41b, "HOME=%s; ", filepath.ToSlash(loopA))
			for _, k := range []string{"XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "APPDATA", "LOCALAPPDATA"} {
				for i := 0; i < 4; i++ {
					fmt.Fprintf(&perfR41b, "%s=~/%s_%d; ", k, k, i)
				}
			}
			for i := 0; i < 256; i++ {
				perfR41b.WriteString("stewardkit skills cache clear; ")
			}
			startR41b := time.Now()
			decR41b, errR41b := EvaluateGuard(ctx, repo, mustJSON(t, GuardInput{
				Cwd:       repo,
				ToolName:  "Bash",
				AgentType: "backend",
				ToolInput: map[string]any{"command": perfR41b.String()},
			}), outHomeOpts)
			if errR41b != nil || decR41b.Decision != GuardDecisionDeny || decR41b.Rule != "invalid_target_path" {
				t.Errorf("PERF-R4-1(b) unresolvable 256x skills cache clear = (%+v, %v), want deny/invalid_target_path", decR41b, errR41b)
			}
			if len(decR41b.Reason) > 4096 {
				t.Errorf("PERF-R4-1(b) dec.Reason length = %d (> 4096), expected deduplicated unresolvableTargets without 256x duplication", len(decR41b.Reason))
			}
			if elapsed := time.Since(startR41b); elapsed > guardLinearBudget {
				t.Errorf("PERF-R4-1(b) took %s > %v", elapsed, guardLinearBudget)
			}
		}
	})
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

	repoSpecTOML := minimalProjectTOML + "\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"auto\"\n"
	strictRepo, strictHome, strictEnv := initTestGitRepo(t, repoSpecTOML)
	writeTestFile(t, filepath.Join(strictRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), "---\nname: backend\n---\n# Backend\n", 0o644)
	writeTestFile(t, filepath.Join(strictRepo, ".stewardkit", "specialists", "code-review", "SKILL.md"), "---\nname: code-review\n---\n# Code Review\n", 0o644)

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
		if err != nil || decDirSkill.Decision != GuardDecisionDeny || decDirSkill.Rule != "unbound_subagent_spawn" {
			t.Fatalf("directory SKILL.md = (%+v, %v), want deny/unbound_subagent_spawn", decDirSkill, err)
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
				if serr != nil || decSym.Decision != GuardDecisionDeny || decSym.Rule != "unbound_subagent_spawn" {
					t.Fatalf("symlink SKILL.md (%q) = (%+v, %v), want deny/unbound_subagent_spawn", ref, decSym, serr)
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
		writeTestFile(t, filepath.Join(singleRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), "---\nname: backend\n---\n# Backend\n", 0o644)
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

		// Adding a repo specialist SKILL.md activates enforcement even under tailor_missing = "off".
		writeTestFile(t, filepath.Join(stdOffRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), "---\nname: backend\n---\n# Backend\n", 0o644)
		decOffWithSpec, err := EvaluateGuard(ctx, stdOffRepo, unboundPayload, GuardOptions{Event: GuardEventPreToolUse, HomeDir: stdOffHome, Env: stdOffEnv})
		if err != nil || decOffWithSpec.Decision != GuardDecisionDeny || decOffWithSpec.Rule != "unbound_subagent_spawn" {
			t.Fatalf("standard tailor_missing=off with repo specialist = (%+v, %v), want deny/unbound_subagent_spawn", decOffWithSpec, err)
		}

		// Standard profile with default tailor_missing = "auto" (and zero repo specialists) -> DENY!
		stdAutoRepo, stdAutoHome, stdAutoEnv := initTestGitRepo(t, minimalProjectTOML)
		decStdAuto, err := EvaluateGuard(ctx, stdAutoRepo, unboundPayload, GuardOptions{Event: GuardEventPreToolUse, HomeDir: stdAutoHome, Env: stdAutoEnv})
		if err != nil || decStdAuto.Decision != GuardDecisionDeny || decStdAuto.Rule != "unbound_subagent_spawn" {
			t.Fatalf("standard tailor_missing=auto without repo specialists = (%+v, %v), want deny/unbound_subagent_spawn", decStdAuto, err)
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
		offTOML := minimalProjectTOML + "\n[stewardkit.specialists]\nstorage = \"repo\"\ntailor_missing = \"off\"\n"
		offRepo, offHome, offEnv := initTestGitRepo(t, offTOML)
		writeTestFile(t, filepath.Join(offRepo, ".stewardkit", "specialists", "backend", "SKILL.md"), "---\nname: backend\n---\n# Backend\n", 0o644)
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
		cacheTOML := minimalProjectTOML + "\n[stewardkit.specialists]\nstorage = \"cache\"\ntailor_missing = \"auto\"\n"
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
	writeTestFile(t, filepath.Join(repo, ".stewardkit", "specialists", "backend", "SKILL.md"), "---\nname: backend\n---\n# Backend\n", 0o644)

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

		// Bound invoke_subagent (real regular SKILL.md + Loaded skill:) -> allow + {}.
		boundSub := mustJSON(t, map[string]any{
			"hookEventName":  "PreToolUse",
			"conversationId": "conv-lead-1",
			"workspacePaths": []string{repo},
			"toolCall": map[string]any{
				"name": "invoke_subagent",
				"args": map[string]any{
					"TypeName": "research",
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
