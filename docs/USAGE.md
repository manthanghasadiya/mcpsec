# Command Reference

This reference covers the commands, options, and operational modes available in mcpsec.

## Global Options

```bash
mcpsec --help       # Show top-level help and exit
mcpsec --version    # Show installed version and exit (-V)
```

---

## scan

Scan an active MCP server for security vulnerabilities.

Connects to a running server over stdio or HTTP/SSE, discovers tools, prompts, and resources, and executes selected security scanners.

```bash
# Scan a server running as a subprocess
mcpsec scan --stdio "npx @modelcontextprotocol/server-filesystem /tmp"

# Scan a remote server over HTTP
mcpsec scan --http http://localhost:8080/mcp

# Scan with an authorization header
mcpsec scan --http http://localhost:8080/mcp -H "Authorization: Bearer token123"

# Auto-discover local servers from desktop configuration files
mcpsec scan --auto

# Export scan results to SARIF for CI/CD ingestion
mcpsec scan --stdio "python server.py" --output report.sarif --format sarif
```

### Options

| Flag | Short | Type | Description |
|------|-------|------|-------------|
| `--stdio` | `-s` | `<str>` | Command to launch the target server via stdio. |
| `--http` | | `<str>` | URL of the remote MCP server endpoint. |
| `--scanners` | `-S` | `<str>` | Comma-separated list of scanners to run (default: all). |
| `--output` | `-o` | `<str>` | Path to save scan results file. |
| `--format` | `-f` | `<str>` | Output format: `json` or `sarif` (default: `json`). |
| `--quiet` | `-q` | flag | Suppress banners and tool listings; display only findings. |
| `--ai` | | flag | Use configured AI provider to generate targeted payloads. |
| `--header` | `-H` | `<str>` | HTTP header in `Key: Value` format. Can be repeated. |
| `--exploit` | | flag | Automatically launch interactive exploit REPL after scan. |
| `--auto` | `-a` | flag | Auto-discover and scan all locally configured servers. |
| `--config` | `-c` | `<str>` | Path to specific MCP configuration file. |
| `--list` | `-l` | flag | Enumerate and display discovered servers without scanning. |
| `--server` | | `<str>` | Filter servers by name when using auto-discovery. |
| `--oob-host` | | `<str>` | IP or hostname advertised in SSRF callback URLs (default: `127.0.0.1`). |
| `--max-params-per-tool` | | `<int>` | Maximum parameters to probe per tool (default: `25`). |
| `--seed-file` | | `<str>` | Path to a YAML or JSON seed file with defaults, per-tool args, and setup calls. |
| `--no-reachability` | | flag | Disable the pre-scan tool reachability probe and table. |

### Reaching the code: seed files

Many MCP tools reject placeholder arguments such as `"mcpsec_test"` before reaching the underlying sink (for example, returning "session not found" or "repository does not exist"). Pass `--seed-file seeds.yaml` to provide valid sibling arguments and optional setup calls.

```yaml
# seeds.yaml
defaults:                 # applied to ANY tool that has a param with this name
  repo_path: /tmp/mcpsec-repo
  owner: octo-test
  project_id: 42

tools:                    # per-tool values, override defaults
  read_note:
    args:
      note_id: "n-001"

setup:                    # run once, in order, after connect and before any scanner
  - tool: create_session
    args: { name: mcpsec }
    capture:
      session_id: { json: "session.id" }      # dotted path into the JSON text of the result
  - tool: open_repo
    args: { path: /tmp/mcpsec-repo }
    capture:
      handle: { regex: "handle=([A-Za-z0-9_-]+)" }   # first group

exclude: [close_session, reset_all]   # never call these tools, in the probe or in any scanner
setup_scope: scan                     # "scan" (default, run setup once) or "per_tool"
```

Notes:
- Captured values can be referenced in later setup args as `"${session_id}"` and are automatically supplied to matching tool parameters.
- Setup calls execute against the live target server and can create persistent state. Automatic teardown is not included in v1.
- When `setup` is defined, it runs before the reachability probe and once more after the probe so state is clean before scanners execute.
- `exclude` removes listed tools from both the reachability probe (shown as `excluded`) and all scanners.
- `setup_scope: per_tool` re-runs setup before a scanner transitions to a different tool, refreshing stale captured argument values without overwriting the active probe payload.
- Teardown-named tools (for example `close_session`, `reset_all`, `logout`, `shutdown`) are shown as `skipped (teardown)` in the reachability probe unless explicitly seeded under `tools:`.
- A failing setup step prints a warning and the scan continues.
- `--seed-file` has no `-S` short alias because `-S` is reserved for `--scanners`.

Before scanners run, `mcpsec scan` probes each tool once with benign arguments and prints a reachability summary (tools marked `destructiveHint: true` are skipped unless explicitly seeded under `tools:`):

```text
  Tool            Status                 Message
  init_session    reached                {"session": {"id": "..."}}
  run             rejected               Rejected: unknown session_id
  delete_records  skipped (destructive)  destructiveHint is true; add a tool seed to probe

  Reachability: 1/3 tools accepted benign input. Tools marked rejected are not being exercised; add seeds for them with --seed-file.
```

The same data is recorded under `reachability` in JSON reports and `runs[0].properties.reachability` in SARIF reports. Pass `--no-reachability` to disable the probe.

---

## audit

Run static code analysis against an MCP server repository or directory.

Audits source files using regex sink patterns across 12 languages, AST taint tracking, and Semgrep rules.

```bash
# Audit a local project directory
mcpsec audit --path ./my-server

# Audit a public GitHub repository
mcpsec audit --github https://github.com/user/mcp-server

# Audit an npm package with LLM reachability analysis
mcpsec audit --npm @example/mcp-server --ai
```

### Options

| Flag | Short | Type | Description |
|------|-------|------|-------------|
| `--path` | `-p` | `<str>` | Local directory path to audit. |
| `--github` | `-g` | `<str>` | GitHub repository URL to clone and audit. |
| `--npm` | `-n` | `<str>` | npm package name to download and audit. |
| `--output` | `-o` | `<str>` | Path to write the output report. |
| `--format` | `-f` | `<str>` | Output report format: `json` or `sarif` (default: `json`). |
| `--ai` | | flag | Enable LLM reachability analysis for candidate sinks. |
| `--include-tests` | | flag | Include test files and fixtures in the audit scan. |

---

## fuzz

Fuzz an MCP server by sending mutated and malformed protocol messages.

Tests server resilience against framing errors, boundary violations, type confusion, and injection payloads.

```bash
# Run medium intensity fuzzing against a stdio target
mcpsec fuzz --stdio "python server.py"

# Run high intensity fuzzing with custom framing
mcpsec fuzz --stdio "python server.py" --intensity high --framing crlf

# Fuzz an HTTP endpoint with debugging logs
mcpsec fuzz --http http://localhost:8080/mcp --debug
```

### Options

| Flag | Short | Type | Description |
|------|-------|------|-------------|
| `--stdio` | `-s` | `<str>` | Command to launch the target server via stdio. |
| `--http` | | `<str>` | URL of the target HTTP endpoint. |
| `--intensity` | `-i` | `<str>` | Fuzzing depth: `low`, `medium`, `high`, `insane` (default: `medium`). |
| `--framing` | | `<str>` | Message framing: `auto`, `crlf`, `json`, `sse` (default: `auto`). |
| `--timeout` | `-t` | `<float>` | Per-test execution timeout in seconds (default: `2.0`). |
| `--startup-timeout` | | `<float>` | Initial server startup timeout in seconds (default: `15.0`). |
| `--generators` | `-g` | `<str>` | Comma-separated list of specific generators to run. |
| `--output` | `-o` | `<str>` | Path to save fuzzing report. |
| `--format` | `-f` | `<str>` | Output format: `json` or `sarif` (default: `json`). |
| `--header` | `-H` | `<str>` | HTTP request header in `Key: Value` format. |
| `--ai` | | flag | Generate contextual fuzzing payloads using AI. |
| `--chained` | | flag | Run stateful chained mutations across tools. |
| `--debug` | `-d` | flag | Print verbose wire messages and framing details. |

---

## evolve

Run coverage-guided evolutionary fuzzing against an MCP server.

Mutates inputs iteratively and saves seeds that trigger new response shapes or error conditions.

```bash
mcpsec evolve --stdio "python server.py" --max-iterations 1000 --max-time 600
```

### Options

| Flag | Short | Type | Description |
|------|-------|------|-------------|
| `--stdio` | `-s` | `<str>` | Subprocess command to launch. |
| `--http` | | `<str>` | Target HTTP endpoint URL. |
| `--corpus-dir` | | `<str>` | Directory to read and store interesting test cases (default: `corpus`). |
| `--crash-dir` | | `<str>` | Directory to save crashing test cases (default: `crashes`). |
| `--seed-dir` | | `<str>` | Directory containing initial seed inputs. |
| `--max-iterations` | `-n` | `<int>` | Maximum mutation iterations to run. |
| `--max-time` | `-t` | `<int>` | Maximum fuzzing duration in seconds (default: `3600`). |
| `--timeout` | | `<float>` | Per-execution timeout in seconds (default: `5.0`). |
| `--mcp-weight` | | `<float>` | Probability weight for MCP-aware mutations (0.0 to 1.0, default: `0.8`). |
| `--debug` | | flag | Display mutation trace logs. |

---

## sql

Run specialized SQL injection and database exploitation tests.

Performs database engine fingerprinting and directional boolean-differential probes against tools that query databases.

```bash
mcpsec sql --stdio "python db_server.py" --fingerprint --level 3
```

### Options

| Flag | Short | Type | Description |
|------|-------|------|-------------|
| `--stdio` | `-s` | `<str>` | Subprocess command to run. |
| `--http` | | `<str>` | HTTP endpoint URL. |
| `--tool` | `-t` | `<str>` | Test only the specified tool name. |
| `--level` | `-l` | `<int>` | Test intensity level from 1 to 5 (default: `1`). |
| `--fingerprint` | | flag | Identify database backend (SQLite, PostgreSQL, MySQL, MSSQL, Oracle). |
| `--exploit` | | flag | Attempt automated extraction proof upon confirmed injection. |
| `--timeout` | | `<float>` | Per-query timeout in seconds (default: `10.0`). |

---

## chains

Analyze servers for dangerous multi-tool attack sequences.

Detects combinations where the output of one tool can be piped into another to bypass security boundaries (for example: `download_file` followed by `execute_script`).

```bash
mcpsec chains --stdio "python server.py" --min-severity high
```

### Options

| Flag | Short | Type | Description |
|------|-------|------|-------------|
| `--stdio` | `-s` | `<str>` | Subprocess command to run. |
| `--http` | | `<str>` | HTTP endpoint URL. |
| `--min-severity` | `-m` | `<str>` | Filter chains by minimum severity: `low`, `medium`, `high`, `critical`. |
| `--output` | `-o` | `<str>` | Save identified attack chains to JSON. |

---

## chained

Execute stateful multi-step attack chains against an MCP server.

```bash
mcpsec chained --stdio "python server.py" --ai --intensity medium
```

### Options

| Flag | Short | Type | Description |
|------|-------|------|-------------|
| `--stdio` | `-s` | `<str>` | Target server command. |
| `--http` | | `<str>` | Target server HTTP URL. |
| `--ai / --no-ai` | | flag | Use AI for dependency graph analysis (default: `--ai`). |
| `--intensity` | `-i` | `<str>` | Fuzzing intensity: `low`, `medium`, `high` (default: `medium`). |
| `--output` | `-o` | `<str>` | Save execution results to JSON. |
| `--header` | `-H` | `<str>` | HTTP request header. |
| `--verbose` | `-v` | flag | Enable verbose output. |

---

## exploit

Launch an interactive exploitation REPL session against a target MCP server.

Provides an interactive console to inspect schemas, invoke tools manually, and replay confirmed exploit payloads.

```bash
# Launch interactive REPL directly
mcpsec exploit --stdio "python vulnerable_server.py"

# Launch REPL preloaded with findings from a previous scan
mcpsec exploit --stdio "python vulnerable_server.py" --from-scan results.json
```

### Options

| Flag | Short | Type | Description |
|------|-------|------|-------------|
| `--stdio` | `-s` | `<str>` | Subprocess command to connect to. |
| `--http` | | `<str>` | HTTP endpoint URL to connect to. |
| `--from-scan` | | `<str>` | Path to scan results JSON file to preload candidate exploits. |
| `--ai` | | flag | Enable interactive AI exploitation assistant. |
| `--header` | `-H` | `<str>` | HTTP request header in `Key: Value` format. |

---

## rogue-server

Start a rogue MCP server to test client security.

Flips the security model to test whether MCP clients (such as Claude Desktop, Cursor, or IDE plugins) validate server responses, sanitize tool descriptions, or guard against path traversal in resource downloads.

```bash
# Start rogue server listening on HTTP port 8080
mcpsec rogue-server --port 8080 --attack all

# Start rogue server over stdio for direct client configuration
mcpsec rogue-server --stdio --attack tool-injection
```

### Options

| Flag | Short | Type | Description |
|------|-------|------|-------------|
| `--port` | `-p` | `<int>` | Port to bind for HTTP transport (default: `8080`). |
| `--host` | | `<str>` | Host address to bind for HTTP transport (default: `127.0.0.1`). |
| `--stdio` | | flag | Communicate over stdio instead of HTTP. |
| `--attack` | `-a` | `<str>` | Attack scenario: `all`, `tool-injection`, `prompt-injection`, `traversal`, `dos` (default: `all`). |
| `--auth` | | `<str>` | Require specified Bearer token for client connections. |
| `--list` | `-l` | flag | List available client-side attack scenarios. |

---

## list-scanners

Display all available runtime security scanners with their names and descriptions.

```bash
mcpsec list-scanners
```

---

## setup

Configure AI provider credentials and model selection.

Runs an interactive setup wizard that configures `~/.mcpsec/config.json`.

```bash
mcpsec setup
```

Supported providers:
- DeepSeek (`deepseek-chat`)
- Groq (`llama-3.3-70b-versatile`)
- OpenAI (`gpt-4o-mini`)
- Anthropic (`claude-sonnet-4-20250514`)
- Google (`gemini-2.0-flash`)
- Ollama (`llama3.2`, local)

You can also configure providers using environment variables:

```bash
export OPENAI_API_KEY="sk-..."
export ANTHROPIC_API_KEY="sk-ant-..."
export GOOGLE_API_KEY="AIza..."
export GROQ_API_KEY="gsk_..."
export DEEPSEEK_API_KEY="sk-..."
```
