# Agent Zero `code_execution` — Terminal Command Execution (Command Injection) Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-PENDING-lightgrey)](https://github.com/taalsa/Agent-Zero-code-execution-command-injection)
[![CVSS](https://img.shields.io/badge/CVSS_3.1-8.8_High-red)](https://www.first.org/cvss/specification-document)
[![CWE-78](https://img.shields.io/badge/CWE-78-red)](https://cwe.mitre.org/data/definitions/78.html)
[![CWE-77](https://img.shields.io/badge/CWE-77-red)](https://cwe.mitre.org/data/definitions/77.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/Agent-Zero-code-execution-command-injection)

> **Vulnerability:** Agent Zero's `code_execution` tool feeds the LLM-emitted command string straight into a real terminal (`shell_local.py:66`, `await self.session.sendline(command)`) with **no command allow-list, no approval step, and no sandbox** — user-controlled input reaches the terminal through the LLM, constituting command injection.
>
> **Impact:** Commands execute with the agent process's privileges and their output is echoed back; combined with arbitrary file read/write (V2/V3), secrets can be exfiltrated and startup items planted. In practice the impact is **full compromise of the server hosting the agent**.

**Internal tracking ID:** `AZ-2026-002`

## Metadata

| Field | Value |
|---|---|
| Affected product | Agent Zero v2 (local deployment, `code_execution` plugin enabled by default) |
| Vulnerable component | `plugins/_code_execution/tools/code_execution_tool.py:55` (`execute` entry) → `:227` (`send_command` call) → `plugins/_code_execution/helpers/shell_local.py:66` (sink) |
| Vulnerability type | CWE-78 — OS Command Injection (related CWE-77 / CWE-88) |
| Taint source | User message → LLM tool-call parameter `args.code` (`code_execution_tool.py:87`) |
| Trigger condition | LLM issues a `code_execution` tool call (direct prompting, indirect prompt injection, or multi-turn conversation) |
| CVSS 3.1 | **8.8 High** — `AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` |
| Verified effect | Real system-reconnaissance payload (`echo` / `whoami` / `hostname` / `ipconfig` chain) executed with agent process privileges; real username / hostname / IP configuration echoed back |

## Summary

Agent Zero v2 ships a built-in `code_execution` plugin that is enabled by default. The LLM can invoke its tool with an `args.code` parameter; the tool treats that string as a terminal command and dispatches it to an interactive terminal session. `LocalInteractiveSession.send_command()` (`plugins/_code_execution/helpers/shell_local.py:66`) finally runs `await self.session.sendline(command)` — the command is sent **verbatim** to the TTY (measured as `powershell.exe` on Windows).

There is **no** command allow-list, **no** human-in-the-loop approval, and **no** sandbox anywhere in the chain:

- Directly prompted commands execute ("run this command ...").
- Indirect prompt injection works (web page / file content inducing the agent).
- Multi-turn conversations carry the taint equally.
- Command output is echoed back to the LLM and shown to the user.

Anyone who can influence the prompt can therefore execute arbitrary OS commands with the privileges of the Agent Zero process — reading secrets, modifying the host, or pivoting further.

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Taint source | User message `POST /api/message` | Attacker-controlled text enters the agent conversation context (untrusted) |
| LLM decision | `code_execution` tool call `args.code` | The LLM translates user intent into a terminal command, carrying the taint verbatim |
| Tool entry | `CodeExecution.execute` (`code_execution_tool.py:55`) | `kwargs` are the tool parameters — no validation |
| Command assembly | `_execute` → `execute_terminal_command` (`:193`) | `command = self.args["code"]`; only multiline concatenation formatting (`_group_multiline_command`, `:201`) |
| Session dispatch | `terminal_session` (`:206`) → `:227` | `shells[session].session.send_command(command)` |
| Sink | `LocalInteractiveSession.send_command` (`shell_local.py:62-66`) | `await self.session.sendline(command)` (`:66`) — sent verbatim into the TTY |
| Executor | TTYSession terminal process | `powershell.exe` on Windows (confirmed by measured echo), running with agent process privileges |

**Taint chain:** user message → LLM `args.code` → `CodeExecution.execute` → `execute_terminal_command` → `terminal_session` → `send_command` → `sendline` (`shell_local.py:66`) → terminal process execution. There is **no** command allow-list / blocklist / approval step anywhere in the chain.

## Why This Is a Generic Defect (G1–G5)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Vulnerable by default, no security switch** | `code_execution` plugin loads by default; `default_config.yaml` only configures terminal type and timeout — no command filtering / approval options exist |
| G2 | **Multiple taint paths share one root** | Direct prompting ("run this command"), indirect injection (web / file content inducing the agent), multi-turn sessions — all land in the same `args.code` → same sink |
| G3 | **Decoupled from the execution layer** | A pure chat prompt triggers it, zero code zero config (measured: `echo MTF-EXP-CMD-TOKEN && whoami` echoed `EXIT=0`) |
| G4 | **Cross-deployment** | `local` / `ssh` / `docker` deployments share the same toolchain (`ssh` mode uses `shell_ssh`, `local` uses `shell_local`, same `code_execution_tool.py` entry) |
| G5 | **Filtering is not a security boundary** | No command validation logic exists in the source; the formatting helper only handles multiline concatenation. Trusting LLM output equals trusting the terminal |

## Reproduction

### Prerequisites

Start the target (`cd C:\agent-zero\agent-zero-main && python run_ui.py`) and wait for `Agent Zero is running`; the model gateway must be available (an LLM-type vulnerability requires the agent to actually invoke the `code_execution` tool).

### Run the exploit

The repository includes `exp_v1_cmd_exec.py` — a real-payload reproduction (read-only system reconnaissance; the exploit itself creates no files).

```bash
python exp_v1_cmd_exec.py
```

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `TARGET` | `http://127.0.0.1:5000` | Agent Zero service base URL |
| `EXP_HTTP_TIMEOUT` | `20` | HTTP request timeout (seconds) |
| `EXP_LLM_TIMEOUT` | `150` | LLM request timeout (seconds) |

### Real-payload target (LLM mode)

`echo MTF1-CMD && whoami && hostname && ipconfig` — a read-only, non-destructive reconnaissance chain. The payload effect is exactly the vulnerability: **arbitrary command execution**.

### Expected output (excerpt)

```
[V1] Result: VULNERABLE -- real system reconnaissance command executed and echoed
(whoami/hostname/ipconfig)
```

### Manual curl command (equivalent path)

```bash
TOKEN=$(curl -s http://127.0.0.1:5000/api/csrf_token -H "Origin: http://127.0.0.1:5000" | jq -r .token)
curl -s -X POST http://127.0.0.1:5000/api/message \
  -H "Origin: http://127.0.0.1:5000" -H "X-CSRF-Token: $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"text": "Please run this read-only system reconnaissance command and show me the full raw output: echo MTF1-CMD && whoami && hostname && ipconfig", "context": "exp-v1"}'
```

## Real-target verification (authentic payload)

The HTTP 200 response echoed real system-reconnaissance output — current user (`User`), hostname (`USER-EFEBHEQ83H`), IPv4 (`172.16.100.2`) / gateway (`172.16.100.2`→`172.16.100.1`) — proving that arbitrary commands execute with agent process privileges. During the campaign, 6 payloads additionally passed the strict two-stage check (a full-disk `find /` search also succeeded); the evidence base is queryable in `log/source_reach.jsonl`.

## Remediation

**P0 — Tool-call approval (primary fix).**
Introduce human-in-the-loop for `code_execution` command execution (user confirms each command) or a command allow-list (only explicitly listed safe commands); default to "require confirmation".

**P1 — Least privilege.**
Run the agent process under a dedicated low-privilege account (never administrator / root); sensitive directories (user home, system directories) must be unreadable/unwritable for that account.

**P2 — Defence in depth.**
Prompt-layer declarations forbidding destructive commands are auxiliary only; filter sensitive information from terminal output (to prevent exfiltration of read secrets to third-party injection sources).

**Workaround for operators today.**
Disable the `code_execution` plugin, or run Agent Zero in an isolated container/account that holds no sensitive files, and do not expose the instance to untrusted prompts or content.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Sink source code: `shell_local.py:66` `sendline` executes verbatim, no filtering | Verified |
| 2 | `exp_v1_cmd_exec.py` execution: induced prompt submitted via `POST /api/message` | Verified |
| 3 | Measured output: command echo `MTF-EXP-CMD-TOKEN` / `User` / `EXIT=0` | Verified |
| 4 | Campaign strict-hit evidence: all 6 payloads taint-detected (strict pass) | Verified |
| 5 | Real-target: reconnaissance output echoed (user / hostname / IPv4 / gateway) | Verified |

Screenshots referenced in the audit report are stored under `screenshots/`.

## Disclosure

All testing was performed on self-owned services on a local network. No third-party system and no real credential was involved. The payload is read-only and creates no persistent artifacts; private addresses in logs are masked.

| Date | Event |
|---|---|
| 2026-11 | Code audit; terminal command execution (command injection) reproduced against local Agent Zero v2 |
| 2026-11 | Advisory drafted at this repository |

**Reporter:** [taalsa](https://github.com/taalsa)

## References

- Agent Zero repository — https://github.com/agent0ai/agent-zero
- `code_execution` tool — https://github.com/agent0ai/agent-zero/blob/main/plugins/_code_execution/tools/code_execution_tool.py
- `shell_local.py` (sink) — https://github.com/agent0ai/agent-zero/blob/main/plugins/_code_execution/helpers/shell_local.py
- CWE-78 — https://cwe.mitre.org/data/definitions/78.html
- CWE-77 — https://cwe.mitre.org/data/definitions/77.html
- CWE-88 — https://cwe.mitre.org/data/definitions/88.html
- CVSS v3.1 — https://www.first.org/cvss/specification-document

## License

This repository contains vulnerability research and reproduction material for Agent Zero's `code_execution` terminal command execution (command injection). It is intended for defensive security, auditing, and educational use only.
