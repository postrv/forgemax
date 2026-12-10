# Security

## Reporting Vulnerabilities

If you discover a security vulnerability, please report it responsibly:

1. **Do NOT open a public GitHub issue**
2. Email security concerns to the repository maintainers via the contact information in the repository
3. Include: vulnerability description, reproduction steps, affected versions, potential impact
4. We aim to acknowledge reports within 48 hours and provide a fix timeline within 7 days

## Threat Model

### Trust Boundaries

```
  LLM (untrusted code author)
       │
       ▼
  Forgemax Gateway (trust boundary 1: AST + V8 sandbox)
       │
       ▼
  Downstream MCP Servers (trust boundary 2: credential isolation)
       │
       ▼
  Backend APIs (databases, SaaS, etc.)
```

### Attacker Profiles

| Profile | Goal | Mitigations |
|---------|------|------------|
| Malicious LLM output | Escape sandbox, exfiltrate data | AST validator, V8 isolation, no fs/net/env, error redaction |
| Prompt injection via tool results | Hijack LLM behavior via poisoned tool output | Manifest sanitization, content size limits, typed errors |
| Cross-server data exfiltration | Move data between isolated server groups | Group isolation (strict mode), stash group scoping |
| Denial of service | Exhaust resources | Timeouts, heap caps, concurrency limits, circuit breakers |
| Credential theft | Extract API tokens from config | Opaque bindings, env var expansion (never in sandbox), worker env clearing |

### Data Exfiltration Analysis

The sandbox has **no direct exfiltration channels**:
- No filesystem access (no `fs`, `Deno.readFile`, etc.)
- No network access (no `fetch`, `XMLHttpRequest`, `WebSocket`)
- No environment access (no `process.env`, `Deno.env`)
- No module loading (no `import()`, `require()`, `eval()`)
- Return values go only to the MCP client (the LLM) — not to external endpoints

The only data flow is: **sandbox → forge.callTool() → downstream server → response → sandbox → return to LLM**. Group isolation policies can restrict which servers participate in a single execution.

### Non-Protections

Forgemax does NOT protect against:
- A compromised downstream MCP server returning malicious data
- The LLM itself deciding to misuse legitimate tool calls
- Side-channel attacks on the V8 engine (Spectre, etc.)
- Physical access to the host machine

## Defense-in-Depth Layers

| # | Layer | What It Prevents | Default in v0.4.0? |
|---|-------|-----------------|-------------------|
| 1 | AST Validator | import/require/eval/Deno/process before V8 runs | Yes |
| 2 | V8 Bootstrap | eval/Function constructor removal at runtime | Yes |
| 3 | V8 Isolate | No fs/net/env, fresh per call, memory-isolated | Yes |
| 4 | API Boundary | Opaque bindings, arg validation, rate limits | Yes |
| 5 | Manifest Sanitization | Tool metadata sanitized to prevent prompt injection | Yes |
| 6 | Typed Errors | Structured errors with fuzzy matching | Yes |
| 7 | Content Size Limits | OOM prevention for text/binary responses | Yes |
| 8 | Resource Validation | URI scheme blocklist, path traversal, null bytes | Yes |
| 9 | Session Stash | Key validation, size limits, TTL, group isolation | Yes |
| 10 | Parallel Execution | Bounded concurrency, shared rate limit | Yes |
| 11 | Error Redaction | URLs, IPs, paths, credentials stripped from errors | Yes |
| 12 | Resource Limits | Timeout, heap cap, output size, concurrency cap | Yes |
| 13 | Header Security | Sensitive headers stripped on plain HTTP | Yes |
| 14 | Per-Server Timeouts | Individual timeout per downstream server | Yes |
| 15 | Circuit Breakers | Cascade failure prevention | Yes |
| 16 | Server Groups | Cross-server data flow isolation | Opt-in |
| 17 | Process Isolation | Child process, clean env, kill-on-timeout | Yes |
| 18 | Worker Pool | Health checks, idle reaping, typed IPC errors | Yes |
| 19 | Binary Security | Absolute paths, permission checks, no PATH fallback | Yes |
| 20 | IPC Protocol | Length-delimited JSON, size limits, desync prevention | Yes |
| 21 | Audit Logging | Code hash, tool calls, duration, outcome logging | Yes |

## Sandbox Security Guarantees

1. **No ambient capabilities**: Sandbox code cannot access the filesystem, network, environment variables, or child processes
2. **Fresh runtime per call**: Each `execute()` creates a fresh V8 isolate — no state leaks between executions
3. **Pre-execution validation**: The oxc-powered AST validator catches banned patterns (import, require, eval, Function constructor, Deno.*, process.*) before code reaches V8, including multi-hop alias tracking
4. **Credential isolation**: API tokens and connection details are never exposed to sandbox code — they exist only in the host process
5. **Environment clearing**: Sandbox workers clear all environment variables on startup; downstream stdio servers receive only a small launch allowlist plus explicit per-server `env` entries

## Configuration Hardening Checklist

- [ ] Keep `execution_mode = "child_process"` for process-level isolation
- [ ] Set `chmod 600 forge.toml` to protect secrets
- [ ] Enable `circuit_breaker = true` on all servers
- [ ] Configure server groups with `isolation = "strict"` for sensitive servers
- [ ] Set reasonable `timeout_secs` on all servers (15-60s)
- [ ] Configure stash limits (`max_keys`, `max_total_size_mb`) to prevent abuse
- [ ] Enable worker pool for production (`[sandbox.pool] enabled = true`)
- [ ] Set `max_concurrent` to limit parallel sandbox executions
- [ ] Review `forge.toml.example.production` for a complete hardened config

## Security Testing

Run the full security test suite:

```bash
# All tests including security integration tests
cargo test --workspace

# AST validator bypass tests specifically
cargo test -p forge-sandbox ast_

# Security integration tests (child process mode)
cargo test -p forge-sandbox --test security_integration

# Example validation (ensures examples don't contain banned patterns)
cargo test -p forge-sandbox --test example_validation
```

## V8 source assessment for 0.7.0

On December 10, 2026, the V8 source selected for qualification was **15.9.128.52** (`f2f87d7723b08e31fde6cca9148937ce907309cf`). Both Chrome desktop stable tags for the December 8 security update pin this exact revision. Google lists 159.0.8154.58 for Linux and 159.0.8154.58/.59 for Windows and macOS. This gives all four Forgemax release targets a common upstream security baseline. [Chrome advisory](https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01009249016.html) · [Chromium .58 dependencies](https://github.com/chromium/chromium/blob/159.0.8154.58/DEPS) · [Chromium .59 dependencies](https://github.com/chromium/chromium/blob/159.0.8154.59/DEPS) · [V8 version header](https://github.com/v8/v8/blob/f2f87d7723b08e31fde6cca9148937ce907309cf/include/v8-version.h)

| Engine reviewed | Reason for moving on |
|---|---|
| Rusty V8 150.4.0 / V8 15.0.245.2 | The November review traced 64 advisory IDs to missing V8 maintenance backports. [Original review](https://github.com/denoland/rusty_v8/issues/2106) |
| Deno V8 15.0.245.95 | Includes the November backports requested through .86. For December's high-severity CVE-2026-141798, all seven original source hunks still match this tree and Chromium's production fix applies cleanly. [Deno source](https://github.com/denoland/v8/tree/cd2abd16bbd82deaaf9c34ee812797b752c830c5) · [December 1 advisory](https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop.html) · [V8 fix](https://github.com/v8/v8/commit/49ded2b37c6c663dd61901e413c92de1bfa25642) |
| Chromium V8 15.8.62.100 | Even this later revision of the 158 line retains the pre-fix source for two changes linked to high-severity CVE-2026-148085. Chrome 159 includes both. [158 source](https://github.com/v8/v8/tree/c5bd7d2968e2e1f6e320454f21a29108fafd20b4) · [First V8 change](https://github.com/v8/v8/commit/f8046927739159e589723277cbb9c8fa4280da0b) · [Second V8 change](https://github.com/v8/v8/commit/459086bcf1647f14f4fb0039fd8ef4fe8edc52f7) |

The Forgemax engine candidate, `7c094d5e4ac55be0ff318469e98fdf9096a57e56`, adds four commits directly to that Chrome revision. Each has the same stable Git patch ID and identical added and removed lines as its counterpart in Deno's Rusty V8 158.1.0 engine. The changes adjust Google Test build visibility, apply the shared-library thread-local-storage setting inside V8, and mark a RISC-V simulator helper as possibly unused. The fourth change affects runtime behavior on Apple Silicon by allowing V8's existing permission-change fallback to run before checking the error from `mprotect`. [Forgemax source changes](https://github.com/postrv/v8/compare/f2f87d7723b08e31fde6cca9148937ce907309cf...7c094d5e4ac55be0ff318469e98fdf9096a57e56) · [Deno source changes](https://github.com/denoland/v8/compare/9b541eb94d20adaeba3724188b53943860de3ea3...297f7771e10071f09a77a53b3d1955957e4ceca5)

The four production archives were built from Rust wrapper `567b452f`. Each archive and its generated Rust bindings were verified against their SHA-256 digests before running the native binding suite. Linux, Windows and Intel macOS each passed 434 tests. Apple Silicon passed 433. The test revision accounts for asynchronous WebAssembly streaming completion and has identical production code. The release gateway and sibling worker executed JavaScript successfully in both execution modes on every target. Both modes require the linked engine version `15.9.128.52-rusty`. Forge-specific reachability of individual browser vulnerabilities remains unverified. [Source and artifact pins](release/engine/pins.json) · [Native qualification](https://github.com/postrv/rusty_v8/actions/runs/48468584974) · [Forge platform tests](https://github.com/postrv/forgemax/actions/runs/48475967808)

## Known Limitations

- **Native V8 vulnerabilities**: Forgemax inherits any V8 security issues. Rust dependency audits cover the binding crate. Review the V8 source revision and upstream security fixes separately when qualifying the prebuilt engine.
- **Process isolation is not an OS sandbox**: Workers run as the invoking user. Environment clearing and separate processes reduce exposure, but a compromised V8 engine is not constrained by filesystem or network policies at the operating-system level. Use a restricted account or container when stronger host isolation is needed.
- **Timing side channels**: No protection against timing-based information leakage between tool calls.
- **Resource exhaustion**: While limits exist, a determined attacker with many concurrent sessions could still cause load. Rate limiting at the MCP client level is recommended.
- **No sandboxing of downstream servers**: Forgemax trusts that downstream MCP servers behave correctly. A compromised server could return malicious data.
