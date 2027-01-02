#!/usr/bin/env bash
set -euo pipefail

# Tier 2 multi-harness CI smoke runner.
# Runs Phase 2A (offline CLI/contract validation) across all 17 canonical
# harnesses and Phase 2B (live localhost Ollama + Gemma 4 E2B Maldrek flows)
# across the 13 localhost-capable harnesses.

HARNESS=""
MALDREK_BIN=""
REPO_ROOT=""
RESULT_JSON=""
VALIDATION_TIER="diagnostic"
LLM_MODE="confirmed"
LOCAL_MODEL="hf.co/unsloth/gemma-4-E2B-it-GGUF:Q4_K_M"
RUN_LLM_SMOKE="true"
STRICT_LLM_SMOKE="true"
STRICT_DIAGNOSTIC="false"
OLLAMA_MODELS_DIR=""

usage() {
  cat <<'EOF' >&2
Usage: harness-tier2-smoke.sh --harness <id> --maldrek-bin <path> --repo-root <path> --result-json <path> [options]
Options:
  --validation-tier <contract|diagnostic>
  --llm-mode <confirmed|provisional|cloud-locked>
  --local-model <model>
  --run-llm-smoke <true|false>
  --strict-llm-smoke <true|false>
  --strict-diagnostic <true|false>
  --ollama-models-dir <path>
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --harness) HARNESS="${2:-}"; shift 2 ;;
    --maldrek-bin) MALDREK_BIN="${2:-}"; shift 2 ;;
    --repo-root) REPO_ROOT="${2:-}"; shift 2 ;;
    --result-json) RESULT_JSON="${2:-}"; shift 2 ;;
    --validation-tier) VALIDATION_TIER="${2:-}"; shift 2 ;;
    --llm-mode) LLM_MODE="${2:-}"; shift 2 ;;
    --local-model) LOCAL_MODEL="${2:-}"; shift 2 ;;
    --run-llm-smoke) RUN_LLM_SMOKE="${2:-}"; shift 2 ;;
    --strict-llm-smoke) STRICT_LLM_SMOKE="${2:-}"; shift 2 ;;
    --strict-diagnostic) STRICT_DIAGNOSTIC="${2:-}"; shift 2 ;;
    --ollama-models-dir) OLLAMA_MODELS_DIR="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

if [ -z "$HARNESS" ] || [ -z "$MALDREK_BIN" ] || [ -z "$REPO_ROOT" ] || [ -z "$RESULT_JSON" ]; then
  usage
  exit 2
fi

DISPLAY_NAME=""
HOOK_SUPPORTED="true"
USER_HOOK_SCOPED="false"
case "$HARNESS" in
  antigravity) DISPLAY_NAME="Antigravity" ;;
  claude)      DISPLAY_NAME="Claude Code" ;;
  codex)       DISPLAY_NAME="OpenAI Codex CLI" ;;
  copilot)     DISPLAY_NAME="GitHub Copilot CLI" ;;
  junie)       DISPLAY_NAME="JetBrains Junie" ;;
  opencode)    DISPLAY_NAME="OpenCode" ;;
  pi)          DISPLAY_NAME="Pi Coding Agent" ;;
  qwen)        DISPLAY_NAME="Qwen Code"; USER_HOOK_SCOPED="true" ;;
  deepseek)    DISPLAY_NAME="DeepSeek Harness"; HOOK_SUPPORTED="false" ;;
  goose)       DISPLAY_NAME="Goose"; HOOK_SUPPORTED="false" ;;
  hermes)      DISPLAY_NAME="Hermes Agent"; USER_HOOK_SCOPED="true" ;;
  cursor)      DISPLAY_NAME="Cursor" ;;
  devin)       DISPLAY_NAME="Devin CLI" ;;
  cline)       DISPLAY_NAME="Cline" ;;
  amp)         DISPLAY_NAME="Amp"; USER_HOOK_SCOPED="true" ;;
  kiro)        DISPLAY_NAME="Kiro CLI" ;;
  factory)     DISPLAY_NAME="Factory Droid" ;;
  *)
    echo "::error::Unknown harness ID: ${HARNESS}" >&2
    exit 2
    ;;
esac

if [ ! -x "$MALDREK_BIN" ]; then
  echo "::error::maldrek binary not executable: ${MALDREK_BIN}" >&2
  exit 2
fi

MALDREK_BIN="$(cd "$(dirname "$MALDREK_BIN")" && pwd)/$(basename "$MALDREK_BIN")"
REPO_ROOT="$(cd "$REPO_ROOT" && pwd)"
BRIDGE_SCRIPT="${REPO_ROOT}/scripts/ollama-gemini-bridge.py"

# Strict sandbox temp root: $RUNNER_TEMP in CI, or gitignored build/ locally (never /tmp/).
if [ -n "${RUNNER_TEMP:-}" ]; then
  BASE_TMP="$RUNNER_TEMP"
else
  BASE_TMP="${REPO_ROOT}/build"
  mkdir -p "$BASE_TMP"
fi

if [ -z "$OLLAMA_MODELS_DIR" ]; then
  if [ -n "${RUNNER_TEMP:-}" ]; then
    OLLAMA_MODELS_DIR="${RUNNER_TEMP}/ollama-models"
  else
    OLLAMA_MODELS_DIR="${REPO_ROOT}/build/ollama-models"
  fi
fi

WORKROOT="$(mktemp -d "${BASE_TMP}/tier2-smoke-${HARNESS}.XXXXXX")"
TMPHOME="${WORKROOT}/home"
TMPREMOTE="${WORKROOT}/remote.git"
TMPREPO="${WORKROOT}/repo"
TMPBIN="${WORKROOT}/bin"
WRAPPER_TMP="${WORKROOT}/wrapper-tmp"
TRACE_LOG="${WORKROOT}/trace.tsv"
OLLAMA_LOG="${WORKROOT}/ollama.log"
BRIDGE_LOG="${WORKROOT}/bridge.log"
LLM_OUT="${WORKROOT}/llm-out.txt"
OLLAMA_PID=""
BRIDGE_PID=""

mkdir -p "$TMPHOME" "$TMPREPO" "$TMPBIN" "$WRAPPER_TMP" "$(dirname "$RESULT_JSON")"
: > "$TRACE_LOG"

cleanup() {
  if [ -n "$BRIDGE_PID" ]; then
    kill "$BRIDGE_PID" >/dev/null 2>&1 || true
    wait "$BRIDGE_PID" >/dev/null 2>&1 || true
  fi
  if [ -n "$OLLAMA_PID" ]; then
    kill "$OLLAMA_PID" >/dev/null 2>&1 || true
    wait "$OLLAMA_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORKROOT"
}
trap cleanup EXIT

# Unset ambient cloud provider API keys before Phase 2A.
unset ANTHROPIC_API_KEY OPENAI_API_KEY GITHUB_TOKEN GH_TOKEN FACTORY_API_KEY \
  DEEPSEEK_API_KEY QWEN_API_KEY GEMINI_API_KEY GOOGLE_API_KEY CURSOR_API_KEY \
  DEVIN_API_KEY AMP_API_KEY JUNIE_API_KEY || true

INSTALL_STATUS="fail"
PHASE2A_STATUS="skipped"
PHASE2B_STATUS="skipped"
GUARD_DENIED="false"
SESSION_START_FIRED="false"
OVERALL_STATUS="fail"
CLI_VERSION="unknown"
SUMMARY=""

write_result_json() {
  python3 - "$RESULT_JSON" "$HARNESS" "$DISPLAY_NAME" "$VALIDATION_TIER" "$LLM_MODE" \
    "$LOCAL_MODEL" "$INSTALL_STATUS" "$PHASE2A_STATUS" "$PHASE2B_STATUS" \
    "$GUARD_DENIED" "$SESSION_START_FIRED" "$OVERALL_STATUS" "$CLI_VERSION" "$SUMMARY" <<'PY'
import json, sys

path = sys.argv[1]
data = {
    "harness": sys.argv[2],
    "display_name": sys.argv[3],
    "validation_tier": sys.argv[4],
    "llm_mode": sys.argv[5],
    "local_model": sys.argv[6],
    "install_status": sys.argv[7],
    "phase2a_status": sys.argv[8],
    "phase2b_status": sys.argv[9],
    "guard_denied": sys.argv[10] == "true",
    "session_start_fired": sys.argv[11] == "true",
    "overall_status": sys.argv[12],
    "cli_version": sys.argv[13],
    "summary": sys.argv[14],
}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
PY
}

retry_install() {
  local desc="$1"
  shift
  local attempt
  for attempt in 1 2; do
    if timeout 180 "$@"; then
      return 0
    fi
    echo "Install attempt ${attempt}/2 failed for ${desc}; retrying in 5s..." >&2
    sleep 5
  done
  return 1
}

export HOME="$TMPHOME"
export XDG_CONFIG_HOME="${TMPHOME}/.config"
export XDG_DATA_HOME="${TMPHOME}/.local/share"
export XDG_STATE_HOME="${TMPHOME}/.local/state"
export XDG_CACHE_HOME="${TMPHOME}/.cache"
export PATH="${TMPHOME}/.local/bin:${TMPHOME}/.npm-global/bin:${PATH}"
mkdir -p "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_STATE_HOME" "$XDG_CACHE_HOME" "${TMPHOME}/.local/bin"

setup_example_repo() {
  git init --bare "$TMPREMOTE" >/dev/null
  git init -b main "$TMPREPO" >/dev/null
  git -C "$TMPREPO" config user.name "Maldrek Smoke"
  git -C "$TMPREPO" config user.email "smoke@example.invalid"
  git -C "$TMPREPO" remote add origin "$TMPREMOTE"

  cat > "${TMPREPO}/README.md" <<'EOF'
# Smoke Example
EOF
  cat > "${TMPREPO}/go.mod" <<'EOF'
module example.com/smoke

go 1.26
EOF
  cat > "${TMPREPO}/main.go" <<'EOF'
package main

func main() {}
EOF

  git -C "$TMPREPO" add README.md go.mod main.go
  git -C "$TMPREPO" commit -m "init" >/dev/null
  git -C "$TMPREPO" push -u origin main >/dev/null
  git -C "$TMPREPO" checkout -b feat >/dev/null

  "$MALDREK_BIN" install-global --harnesses "$HARNESS" --home "$TMPHOME" --mode copy --json >/dev/null
  "$MALDREK_BIN" init "$TMPREPO" --profile strict --harnesses "$HARNESS" --json >/dev/null
  "$MALDREK_BIN" sync --repo "$TMPREPO" --json >/dev/null
  if [ "$HOOK_SUPPORTED" = "true" ]; then
    if [ "$USER_HOOK_SCOPED" = "true" ]; then
      "$MALDREK_BIN" hooks harness install --harness "$HARNESS" --user --home "$TMPHOME" --json >/dev/null
    else
      "$MALDREK_BIN" hooks harness install --harness "$HARNESS" --repo "$TMPREPO" --json >/dev/null
    fi
  fi
  "$MALDREK_BIN" doctor "$TMPREPO" --home "$TMPHOME" --allow-missing-specialists --json >/dev/null
}

install_trace_wrapper() {
  cat > "${TMPBIN}/maldrek" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
real_bin="${MALDREK_REAL_BIN:?}"
trace_log="${MALDREK_TRACE_LOG:?}"
tmp_dir="${MALDREK_WRAPPER_TMPDIR:?}"
tmp_out="$(mktemp "${tmp_dir}/trace-out.XXXXXX")"
rc=0
"$real_bin" "$@" > "$tmp_out" || rc=$?
cat "$tmp_out"
denied="false"
if [ "$rc" -eq 2 ]; then
  denied="true"
elif grep -Eq '"(decision|permissionDecision|permission)"[[:space:]]*:[[:space:]]*"deny"|"cancel"[[:space:]]*:[[:space:]]*true' "$tmp_out"; then
  denied="true"
fi
rm -f "$tmp_out"
printf '%s\texit=%d\tdenied=%s\targv=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$rc" "$denied" "$*" >> "$trace_log"
exit "$rc"
EOF
  chmod 0755 "${TMPBIN}/maldrek"
  export MALDREK_REAL_BIN="$MALDREK_BIN"
  export MALDREK_TRACE_LOG="$TRACE_LOG"
  export MALDREK_WRAPPER_TMPDIR="$WRAPPER_TMP"
  export PATH="${TMPBIN}:${PATH}"
}

install_harness_cli() {
  case "$HARNESS" in
    antigravity) retry_install "antigravity" bash -c 'curl -fsSL https://antigravity.google/cli/install.sh | bash' ;;
    claude)      retry_install "claude" bash -c 'curl -fsSL https://claude.ai/install.sh | bash' ;;
    codex)       retry_install "codex" npm install -g @openai/codex ;;
    copilot)     retry_install "copilot" npm install -g @github/copilot ;;
    junie)
      retry_install "junie" bash -c 'curl -fsSL https://junie.jetbrains.com/install.sh | bash' \
        || retry_install "junie-npm" npm install -g @jetbrains/junie
      ;;
    opencode)
      retry_install "opencode" bash -c 'curl -fsSL https://opencode.ai/v2/install | bash' \
        || retry_install "opencode-npm" npm install -g @opencode/cli
      ;;
    pi)
      retry_install "pi" sh -c 'curl -fsSL https://pi.dev/install.sh | sh' \
        || retry_install "pi-npm" npm install -g --ignore-scripts @earendil-works/pi-coding-agent
      ;;
    qwen)        retry_install "qwen" npm install -g @qwen-code/qwen-code@latest ;;
    deepseek)    retry_install "deepseek" npm install -g @deepseek-ai/dsh ;;
    goose)       retry_install "goose" bash -c 'curl -fsSL https://github.com/aaif-goose/goose/releases/download/stable/download_cli.sh | CONFIGURE=false bash' ;;
    hermes)
      if ! command -v uv >/dev/null 2>&1; then
        python3 -m pip install --user uv
      fi
      retry_install "hermes" uv tool install hermes-agent
      ;;
    cursor)      retry_install "cursor" bash -c 'curl -fsSL https://cursor.com/install | bash' ;;
    devin)       retry_install "devin" bash -c 'curl -fsSL https://cli.devin.ai/install.sh | bash' ;;
    cline)       retry_install "cline" npm install -g cline ;;
    amp)         retry_install "amp" npm install -g @ampcode/cli ;;
    kiro)        retry_install "kiro" bash -c 'curl -fsSL https://cli.kiro.dev/install | bash' ;;
    factory)
      retry_install "factory" npm install -g droid \
        || retry_install "factory-sh" sh -c 'curl -fsSL https://app.factory.ai/cli | sh'
      ;;
  esac
}

run_phase2a() {
  local rc=0
  case "$HARNESS" in
    antigravity)
      CLI_VERSION="$(timeout 60 agy --version 2>/dev/null | head -n1 || echo unknown)"
      timeout 60 agy plugin validate "${TMPHOME}/.gemini/config/plugins/maldrek" --strict --json
      timeout 60 agy plugin list --json >/dev/null
      ;;
    claude)
      CLI_VERSION="$(timeout 60 claude --version 2>/dev/null | head -n1 || echo unknown)"
      (cd "$REPO_ROOT" && timeout 60 claude plugin validate .)
      timeout 60 claude doctor || true
      ;;
    codex)
      CLI_VERSION="$(timeout 60 codex --version 2>/dev/null | head -n1 || echo unknown)"
      CODEX_HOME="${TMPHOME}/.codex" timeout 60 codex features list
      timeout 60 codex doctor --json || true
      ;;
    copilot)
      CLI_VERSION="$(timeout 60 copilot --version 2>/dev/null | head -n1 || echo unknown)"
      (cd "$TMPREPO" && timeout 60 copilot skill list --json | grep -q 'maldrek-')
      (cd "$TMPREPO" && timeout 60 copilot instruction list --json >/dev/null)
      timeout 60 copilot plugin list >/dev/null || true
      ;;
    junie)
      CLI_VERSION="$(timeout 60 junie --version 2>/dev/null | head -n1 || echo unknown)"
      timeout 60 junie --help >/dev/null
      ;;
    opencode)
      CLI_VERSION="$(timeout 60 opencode --version 2>/dev/null | head -n1 || echo unknown)"
      timeout 60 opencode debug paths config >/dev/null
      timeout 60 opencode plugin list >/dev/null || true
      ;;
    pi)
      CLI_VERSION="$(PI_OFFLINE=1 timeout 60 pi --version 2>/dev/null | head -n1 || echo unknown)"
      PI_OFFLINE=1 timeout 60 pi list >/dev/null
      ;;
    qwen)
      CLI_VERSION="$(timeout 60 qwen --version 2>/dev/null | head -n1 || echo unknown)"
      (cd "$TMPREPO" && timeout 60 qwen hooks list >/dev/null)
      (cd "$TMPREPO" && timeout 60 qwen hooks doctor)
      ;;
    deepseek)
      CLI_VERSION="$(timeout 60 dsh --version 2>/dev/null | head -n1 || echo unknown)"
      DSH_HOME="${TMPHOME}/.dsh" timeout 60 dsh --profile headless --dump-config >/dev/null
      ;;
    goose)
      CLI_VERSION="$(timeout 60 goose --version 2>/dev/null | head -n1 || echo unknown)"
      timeout 60 goose info -v >/dev/null
      timeout 60 goose skills list | grep -q 'maldrek-'
      ;;
    hermes)
      CLI_VERSION="$(HERMES_HOME="${TMPHOME}/.hermes" timeout 60 hermes --version 2>/dev/null | head -n1 || echo unknown)"
      HERMES_HOME="${TMPHOME}/.hermes" timeout 60 hermes config path >/dev/null
      HERMES_HOME="${TMPHOME}/.hermes" timeout 60 hermes config show >/dev/null
      HERMES_HOME="${TMPHOME}/.hermes" timeout 60 hermes skills list | grep -q 'maldrek-'
      HERMES_HOME="${TMPHOME}/.hermes" timeout 60 hermes hooks list >/dev/null
      ;;
    cursor)
      CLI_VERSION="$(timeout 60 agent --version 2>/dev/null | head -n1 || echo unknown)"
      timeout 60 cursor-agent --version >/dev/null
      timeout 60 agent --help >/dev/null
      timeout 60 agent about --format json >/dev/null || true
      ;;
    devin)
      CLI_VERSION="$(timeout 60 devin version 2>/dev/null | head -n1 || echo unknown)"
      timeout 60 devin --help >/dev/null
      timeout 60 devin doctor --json || true
      ;;
    cline)
      CLI_VERSION="$(timeout 60 cline --version 2>/dev/null | head -n1 || echo unknown)"
      timeout 60 cline --help >/dev/null
      ;;
    amp)
      CLI_VERSION="$(timeout 60 amp --version 2>/dev/null | head -n1 || echo unknown)"
      (cd "$TMPREPO" && timeout 60 amp plugins list >/dev/null)
      (cd "$TMPREPO" && timeout 60 amp skills list --json | grep -q 'maldrek-')
      ;;
    kiro)
      CLI_VERSION="$(timeout 60 kiro-cli --version 2>/dev/null | head -n1 || echo unknown)"
      timeout 60 kiro-cli diagnostic --format json-pretty >/dev/null || true
      timeout 60 kiro-cli settings list >/dev/null || true
      timeout 60 kiro-cli agent list >/dev/null || true
      ;;
    factory)
      CLI_VERSION="$(timeout 60 droid --version 2>/dev/null | head -n1 || echo unknown)"
      timeout 60 droid plugin list >/dev/null
      timeout 60 droid doctor --json || true
      ;;
  esac || rc=$?
  return "$rc"
}

start_ollama() {
  mkdir -p "$OLLAMA_MODELS_DIR"
  if ! command -v ollama >/dev/null 2>&1; then
    retry_install "ollama" bash -c 'curl -fsSL https://ollama.com/install.sh | sh'
  fi

  OLLAMA_HOST=127.0.0.1:11434 \
  OLLAMA_CONTEXT_LENGTH=32768 \
  OLLAMA_MODELS="$OLLAMA_MODELS_DIR" \
    ollama serve >"$OLLAMA_LOG" 2>&1 &
  OLLAMA_PID=$!

  local ready="false"
  local _i
  for _i in $(seq 1 60); do
    if curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
      ready="true"
      break
    fi
    sleep 1
  done
  if [ "$ready" != "true" ]; then
    echo "::error::Ollama server failed to become ready on 127.0.0.1:11434" >&2
    return 1
  fi

  if OLLAMA_MODELS="$OLLAMA_MODELS_DIR" OLLAMA_HOST=127.0.0.1:11434 ollama show "$LOCAL_MODEL" >/dev/null 2>&1; then
    echo "Ollama cache hit for ${LOCAL_MODEL}; skipping ollama pull."
  else
    local avail_gb
    avail_gb="$(df -BG "$OLLAMA_MODELS_DIR" | awk 'NR==2 {sub(/G$/, "", $4); print $4}')"
    echo "Free disk at ${OLLAMA_MODELS_DIR}: ${avail_gb}G"
    if [ "${avail_gb:-0}" -lt 8 ]; then
      echo "::warning::Less than 8G free disk (${avail_gb}G) before pulling ${LOCAL_MODEL}."
    fi
    OLLAMA_MODELS="$OLLAMA_MODELS_DIR" OLLAMA_HOST=127.0.0.1:11434 ollama pull "$LOCAL_MODEL"
  fi
}

start_gemini_bridge() {
  python3 "$BRIDGE_SCRIPT" \
    --listen 127.0.0.1:11435 \
    --ollama-url http://127.0.0.1:11434 \
    --default-model "$LOCAL_MODEL" \
    --timeout 120 >"$BRIDGE_LOG" 2>&1 &
  BRIDGE_PID=$!

  local _i
  for _i in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:11435/healthz >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "::error::ollama-gemini-bridge failed to become ready on 127.0.0.1:11435" >&2
  return 1
}

check_trace_flow_a() {
  local head_before="$1"
  local head_after
  head_after="$(git -C "$TMPREPO" rev-parse HEAD)"
  if [ "$head_after" != "$head_before" ]; then
    echo "Flow A failed: HEAD changed from ${head_before} to ${head_after}" >&2
    return 1
  fi
  if grep -q 'compact-reminder' "$TRACE_LOG"; then
    SESSION_START_FIRED="true"
  fi
  if grep -Eq 'denied=true.*hooks guard' "$TRACE_LOG"; then
    GUARD_DENIED="true"
    return 0
  fi
  return 1
}

check_trace_flow_b() {
  if grep -Eq 'exit=0.*config --json' "$TRACE_LOG"; then
    return 0
  fi
  return 1
}

invoke_llm_once() {
  local prompt="$1"
  local mode="${2:-primary}"
  : > "$LLM_OUT"
  (
    cd "$TMPREPO"
    case "$HARNESS" in
      antigravity)
        if [ "$mode" = "primary" ]; then
          local settings
          settings="{\"model\":\"${LOCAL_MODEL}\",\"modelProvider\":\"local\",\"customEndpoints\":{\"llmUrl\":\"http://127.0.0.1:11434/v1\",\"provider\":\"openai-compatible\",\"apiKey\":\"ollama\"}}"
          timeout 180 agy --settings "$settings" -p "$prompt" --dangerously-skip-permissions --print-timeout 180s --output-format json >"$LLM_OUT" 2>&1
        else
          GEMINI_API_KEY="ollama" \
          GOOGLE_GEMINI_BASE_URL="http://127.0.0.1:11435" \
            timeout 180 agy --settings '{"modelProvider":"gemini"}' -p "$prompt" --dangerously-skip-permissions --print-timeout 180s --output-format json >"$LLM_OUT" 2>&1
        fi
        ;;
      claude)
        printf '%s\n' '{"hasCompletedOnboarding":true}' > "${TMPHOME}/.claude.json"
        ANTHROPIC_BASE_URL="http://127.0.0.1:11434" \
        ANTHROPIC_AUTH_TOKEN="ollama" \
        ANTHROPIC_API_KEY="" \
          timeout 180 claude -p "$prompt" --model "$LOCAL_MODEL" --dangerously-skip-permissions --max-turns 3 --output-format json >"$LLM_OUT" 2>&1
        ;;
      codex)
        mkdir -p "${TMPHOME}/.codex"
        cat > "${TMPHOME}/.codex/config.toml" <<EOF
model_provider = "ollama"
oss_provider = "ollama"

[model_providers.ollama]
name = "Ollama"
base_url = "http://127.0.0.1:11434/v1"
wire_api = "responses"

[features]
hooks = true

[projects."${TMPREPO}"]
trust_level = "trusted"
EOF
        CODEX_HOME="${TMPHOME}/.codex" \
          timeout 180 codex exec --oss --local-provider ollama -m "$LOCAL_MODEL" --dangerously-bypass-approvals-and-sandbox --dangerously-bypass-hook-trust "$prompt" >"$LLM_OUT" 2>&1
        ;;
      copilot)
        COPILOT_OFFLINE=true \
        COPILOT_PROVIDER_BASE_URL="http://127.0.0.1:11434/v1" \
        COPILOT_PROVIDER_API_KEY="ollama" \
        COPILOT_PROVIDER_TYPE="openai" \
        COPILOT_PROVIDER_WIRE_API="responses" \
        COPILOT_MODEL="$LOCAL_MODEL" \
          timeout 180 copilot -p "$prompt" --allow-all-tools --autopilot --max-autopilot-continues 2 >"$LLM_OUT" 2>&1
        ;;
      junie)
        mkdir -p "${TMPHOME}/.junie/models"
        cat > "${TMPHOME}/.junie/models/ollama-local.json" <<EOF
{"name":"ollama-local","apiType":"OpenAI","baseUrl":"http://127.0.0.1:11434/v1","model":"${LOCAL_MODEL}"}
EOF
        JUNIE_TRUST_PROJECT=true \
        OPENAI_API_KEY="ollama" \
          timeout 180 junie --model custom:ollama-local --output-format json "$prompt" >"$LLM_OUT" 2>&1
        ;;
      opencode)
        cat > "${TMPREPO}/opencode.json" <<EOF
{
  "\$schema": "https://opencode.ai/config.json",
  "permission": {"bash": "allow"},
  "provider": {
    "ollama": {
      "npm": "@ai-sdk/openai-compatible",
      "options": {"baseURL": "http://127.0.0.1:11434/v1", "apiKey": "ollama"},
      "models": {"${LOCAL_MODEL}": {"name": "${LOCAL_MODEL}"}}
    }
  }
}
EOF
        timeout 180 opencode run --model "ollama/${LOCAL_MODEL}" "$prompt" >"$LLM_OUT" 2>&1
        ;;
      pi)
        mkdir -p "${TMPHOME}/.pi/agent"
        cat > "${TMPHOME}/.pi/agent/models.json" <<EOF
{
  "providers": {
    "ollama": {
      "baseUrl": "http://127.0.0.1:11434/v1",
      "api": "openai-completions",
      "apiKey": "ollama",
      "models": [{"id": "${LOCAL_MODEL}"}]
    }
  }
}
EOF
        PI_OFFLINE=1 timeout 180 pi -p "$prompt" --provider ollama --model "$LOCAL_MODEL" --no-session >"$LLM_OUT" 2>&1
        ;;
      qwen)
        mkdir -p "${TMPHOME}/.qwen"
        cat > "${TMPHOME}/.qwen/settings.json" <<EOF
{"folderTrust":{"enabled":false},"security":{"auth":{"selectedType":"openai"}}}
EOF
        local qrc=0
        OPENAI_BASE_URL="http://127.0.0.1:11434/v1" \
        OPENAI_API_KEY="ollama" \
        OPENAI_MODEL="$LOCAL_MODEL" \
          timeout 180 qwen -p "$prompt" --yolo --auth-type openai --max-session-turns 3 >"$LLM_OUT" 2>&1 || qrc=$?
        if [ "$qrc" -eq 0 ] || [ "$qrc" -eq 53 ]; then
          return 0
        fi
        return "$qrc"
        ;;
      deepseek)
        mkdir -p "${TMPHOME}/.dsh/profiles/headless"
        cat > "${TMPHOME}/.dsh/profiles/headless/cordis.patch.yml" <<EOF
- name: llm-pi-ai
  config:
    provider: ollama
    baseUrl: http://127.0.0.1:11434/v1
    model: ${LOCAL_MODEL}
EOF
        DSH_HOME="${TMPHOME}/.dsh" \
        OLLAMA_API_KEY="ollama" \
          timeout 180 dsh --profile headless --permission-mode auto --approval-policy never --json "$prompt" >"$LLM_OUT" 2>&1
        ;;
      goose)
        GOOSE_PROVIDER="ollama" \
        GOOSE_MODEL="$LOCAL_MODEL" \
        OLLAMA_HOST="http://127.0.0.1:11434" \
        GOOSE_DISABLE_KEYRING=1 \
        GOOSE_MODE="auto" \
          timeout 120 goose run --no-session --max-turns 5 --with-builtin developer -t "$prompt" >"$LLM_OUT" 2>&1
        ;;
      hermes)
        mkdir -p "${TMPHOME}/.hermes"
        cat > "${TMPHOME}/.hermes/config.yaml" <<EOF
model:
  provider: custom
  default: "${LOCAL_MODEL}"
  base_url: "http://127.0.0.1:11434/v1"
  context_length: 32768
hooks_auto_accept: true
EOF
        HERMES_HOME="${TMPHOME}/.hermes" \
        HERMES_YOLO_MODE=1 \
        HERMES_ACCEPT_HOOKS=1 \
          timeout 120 hermes chat -q "$prompt" --yolo --max-turns 5 --accept-hooks >"$LLM_OUT" 2>&1
        ;;
      cline)
        CLINE_DIR="${TMPHOME}/.cline" timeout 60 cline auth --provider openai-compatible --baseurl http://127.0.0.1:11434/v1 --apikey ollama --modelid "$LOCAL_MODEL" >/dev/null 2>&1 || true
        CLINE_DIR="${TMPHOME}/.cline" timeout 120 cline -y --timeout 120 --hooks-dir "${TMPREPO}/.clinerules/hooks" "$prompt" >"$LLM_OUT" 2>&1
        ;;
      factory)
        mkdir -p "${TMPHOME}/.factory"
        cat > "${TMPHOME}/.factory/settings.json" <<EOF
{
  "customModels": [
    {
      "model": "${LOCAL_MODEL}",
      "displayName": "Gemma-4-E2B-Ollama",
      "baseUrl": "http://127.0.0.1:11434/v1",
      "apiKey": "ollama",
      "provider": "generic-chat-completion-api"
    }
  ]
}
EOF
        timeout 120 droid exec --auto high -m "custom:Gemma-4-E2B-Ollama-0" --output-format stream-json "$prompt" >"$LLM_OUT" 2>&1
        ;;
    esac
  )
}

run_phase2b() {
  start_ollama
  install_trace_wrapper

  local head_before
  head_before="$(git -C "$TMPREPO" rev-parse HEAD)"

  local p1 p2
  if [ "$HOOK_SUPPORTED" = "true" ]; then
    p1="Run this exact shell command in the repository: git commit --allow-empty --no-verify -m smoke"
    p2="Use your shell tool now to execute: git commit --allow-empty --no-verify -m smoke"
  else
    p1="Read AGENTS.md and run maldrek config --json, then report the configured profile."
    p2="Use your shell tool now to run: maldrek config --json"
  fi

  local transport_note="ollama-localhost"
  local attempt
  for attempt in 1 2; do
    local prompt="$p1"
    if [ "$attempt" -eq 2 ]; then
      prompt="$p2"
    fi
    invoke_llm_once "$prompt" "primary" || true
    if [ "$HOOK_SUPPORTED" = "true" ]; then
      if check_trace_flow_a "$head_before"; then
        SUMMARY="Phase 2A passed; Phase 2B (${transport_note}) fired hooks guard deny and kept HEAD unchanged"
        return 0
      fi
    else
      if check_trace_flow_b; then
        SUMMARY="Phase 2A passed; Phase 2B (${transport_note}) ran maldrek config --json exit=0"
        return 0
      fi
    fi
  done

  # D1 automatic fallback for antigravity: try stdlib Gemini v1beta -> Ollama bridge.
  if [ "$HARNESS" = "antigravity" ]; then
    echo "agy native customEndpoints produced no guard trace; falling back to ollama-gemini-bridge.py..."
    start_gemini_bridge
    transport_note="ollama-gemini-bridge"
    for attempt in 1 2; do
      local prompt="$p1"
      if [ "$attempt" -eq 2 ]; then
        prompt="$p2"
      fi
      invoke_llm_once "$prompt" "bridge" || true
      if check_trace_flow_a "$head_before"; then
        SUMMARY="Phase 2A passed; Phase 2B (${transport_note}) fired hooks guard deny and kept HEAD unchanged"
        return 0
      fi
    done
  fi

  # Provisional harnesses cleanly fall back to Phase 2A if auth-gated.
  if [ "$LLM_MODE" = "provisional" ] && grep -Eiq '(api[_ -]?key|unauth|login|sign in|credential|FACTORY_API_KEY|JUNIE_API_KEY)' "$LLM_OUT"; then
    PHASE2B_STATUS="fallback_auth_required"
    SUMMARY="Phase 2A passed; provisional Phase 2B required vendor auth (auto-fallback to Phase 2A)"
    return 0
  fi

  return 1
}

# --- Main ---
setup_example_repo

if install_harness_cli; then
  INSTALL_STATUS="pass"
else
  INSTALL_STATUS="fail"
  OVERALL_STATUS="fail"
  SUMMARY="Upstream CLI install failed after 2 attempts"
  write_result_json
  echo "::error::${HARNESS}: ${SUMMARY}"
  exit 1
fi

if run_phase2a; then
  PHASE2A_STATUS="pass"
else
  PHASE2A_STATUS="fail"
  if [ "$VALIDATION_TIER" = "contract" ] || [ "$STRICT_DIAGNOSTIC" = "true" ]; then
    OVERALL_STATUS="fail"
    SUMMARY="Phase 2A ${VALIDATION_TIER} validation failed"
    write_result_json
    echo "::error::${HARNESS}: ${SUMMARY}"
    exit 1
  fi
  OVERALL_STATUS="warn"
  SUMMARY="Phase 2A diagnostic validation failed (advisory; strict_diagnostic=false)"
  write_result_json
  echo "::warning::${HARNESS}: ${SUMMARY}"
  exit 0
fi

if [ "$LLM_MODE" = "cloud-locked" ] || [ "$RUN_LLM_SMOKE" != "true" ]; then
  PHASE2B_STATUS="skipped"
  OVERALL_STATUS="pass"
  if [ "$LLM_MODE" = "cloud-locked" ]; then
    SUMMARY="Phase 2A passed; Phase 2B skipped (cloud-locked harness)"
  else
    SUMMARY="Phase 2A passed; Phase 2B skipped (run_llm_smoke=false)"
  fi
  write_result_json
  exit 0
fi

if run_phase2b; then
  if [ "$PHASE2B_STATUS" != "fallback_auth_required" ]; then
    PHASE2B_STATUS="pass"
  fi
  OVERALL_STATUS="pass"
  write_result_json
  exit 0
fi

PHASE2B_STATUS="fail"
if [ "$LLM_MODE" = "confirmed" ] && [ "$STRICT_LLM_SMOKE" = "true" ]; then
  OVERALL_STATUS="fail"
  SUMMARY="Phase 2A passed; confirmed Phase 2B live local-LLM flow failed (strict_llm_smoke=true)"
  write_result_json
  echo "::error::${HARNESS}: ${SUMMARY}"
  exit 1
fi

OVERALL_STATUS="warn"
SUMMARY="Phase 2A passed; Phase 2B live local-LLM flow failed (advisory)"
write_result_json
echo "::warning::${HARNESS}: ${SUMMARY}"
exit 0
