# MCP TrustGate

MCP TrustGate is a local security gateway for MCP tool discovery, pre-execution
authorization, and output screening. It separates supply-chain trust (whether a
tool's manifest is pinned and unchanged) from runtime authorization (whether a
specific call is permitted).

## v1.1 capabilities

- Canonical SHA-256 manifest pins with canonical field snapshots and
  field-level drift details.
- Obfuscation-aware description/output scanning: raw text, normalized
  whitespace, zero-width/format character removal, and bounded Base64 decoding.
- `inputSchema` required/type checks and recursive argument rules.
- Path traversal checks plus lexical and `Path.resolve()` prefix containment
  to detect symlink escapes.
- HTTPS domain allowlists, per-tool and per-session budgets, and
  `REQUIRE_APPROVAL` decisions.
- Untrusted `_meta` stripping, private/non-global literal-IP URL rejection,
  repeated-call limits, and session-scoped cross-tool sequence rules.
- Correlated `call_id` / `session_id` JSONL receipts with no raw call arguments
  or tool outputs.
- A local visual dashboard with runnable mock scenarios, one-shot approval
  controls, manifest drift review/re-pin, and recent audit events.
- A stdio JSON-RPC proxy that mediates `tools/list` and `tools/call`, screens
  tool output, and forwards other MCP JSON-RPC messages.

The scanner fails closed on text larger than its bounded scanning limit.
Base64 scanning is deterministic and bounded; it is a heuristic guard, not a
general-purpose decoder or a substitute for reviewing tool behavior.

## Install

Python 3.11 or newer is required.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

## Configure and pin

Review `policy.yaml` and the initial empty v1.1 `tools.lock.json`. Add each
tool's argument policy before use. Store manifests as a JSON array, for example
in `tools.json`:

```json
[
  {
    "name": "search_web",
    "description": "Search the public web.",
    "inputSchema": {
      "type": "object",
      "required": ["query"],
      "properties": { "query": { "type": "string" } }
    }
  }
]
```

Pin clean definitions as an explicit approval step, then verify them
non-destructively:

```powershell
trust-gate pin --tools tools.json
trust-gate verify tools.json
```

`trust-gate verify <manifest.json>` exits non-zero for unpinned or drifted
tools and prints changed canonical fields. The older
`trust-gate verify --tools tools.json` form remains available. Verification does
not rewrite the lockfile.
Existing v1 lockfiles remain readable; the next pin operation upgrades them to
v1.1 snapshots while preserving existing hashes. Legacy pins without snapshots
can still verify, but drift reports that the old snapshot is unavailable.

## Runtime mediation API

Pass one call ID from authorization through output screening to correlate both
audit records. TrustGate generates a call ID if the host does not supply one;
use the returned ID when inspecting that call's output.

```python
from mcp_trust_gate import TrustGate

gate = TrustGate("policy.yaml", "tools.lock.json", "audit.jsonl")
pin_decisions = gate.pin_tools(tool_definitions, session_id="agent-session-1")

decision = gate.authorize_tool_call(
    tool_definitions[0],
    {"query": "MCP security"},
    session_id="agent-session-1",
)
if decision.verdict == "ALLOW":
    result = call_your_mcp_server()
    output_decision = gate.inspect_tool_output(
        "search_web",
        result,
        session_id=decision.session_id,
        call_id=decision.call_id,
    )
    if output_decision.verdict == "ALLOW":
        return result
    return output_decision.sanitized_output
```

`REQUIRE_APPROVAL` must be handled by the host application's human approval
workflow; TrustGate does not approve or execute the action. Likewise,
`BLOCK_POISONED_OUTPUT` returns a redacted replacement rather than the original
content. Audit events include stage, IDs, timestamp, verdict, tool name, reason,
latency, and—on manifest drift—changed fields, but never the raw arguments or
complete tool output.

Nested policy rules can be expressed with `properties` and `items` below an
allowed argument:

```yaml
tools:
  use_nested:
    allowed_args:
      request:
        type: object
        properties:
          path:
            type: string
            format: path
            allowed_path_prefixes:
              - ./workspace
```

## Local dashboard and interactive demo

Start the dashboard from the repository root:

```powershell
trust-gate dashboard --audit audit.jsonl
```

Open `http://127.0.0.1:8765/`. The dashboard binds to loopback, offers five
local mock attack/defense scenarios, and displays the exact arguments and
target for pending approvals. Approve Once or Deny resolves the exact pending
request in memory; the demo webhook only invokes the local mock server. Drift
candidates are shown next to their pinned snapshots and require confirmation
before re-pinning. Each trigger gets a fresh demo session so repeated
exploration of one scenario does not consume another scenario's per-session
call budget.

## stdio MCP proxy

Pin reviewed tool definitions first. By default, the proxy fails closed and
filters out tools without a matching clean pin; it does not automatically trust
first-seen manifests. For example:

```powershell
trust-gate pin --tools tools.json --policy policy.yaml --lockfile tools.lock.json
trust-gate proxy --policy policy.yaml --lockfile tools.lock.json --audit audit.jsonl --dashboard-port 8765 -- python -m your_mcp_server
```

Configure the MCP client to launch that `trust-gate proxy` command as its
stdio server. The child process is started without a shell; its stdout is
reserved for MCP JSON-RPC, while diagnostics go to stderr. The dashboard is at
`http://127.0.0.1:8765/` (choose another `--dashboard-port` if needed).
`tools/list` results are screened and filtered; `tools/call` is checked against
the current pinned manifest and policy, `_meta` keys not explicitly allowed
are stripped, tool output is screened, and other JSON-RPC methods are forwarded.
If a policy requires HITL, the call remains withheld until a one-time dashboard
decision; approving forwards only that pending call.

Set `auto_pin_clean_tools: true` in policy only if your deployment explicitly
intends to trust and pin clean manifests on first discovery. The default is
`false` because silently trusting a newly discovered manifest undermines
manifest approval.

## CLI and examples

- `trust-gate pin --tools tools.json` screens and pins definitions.
- `trust-gate verify tools.json` checks pins and reports drift.
- `trust-gate proxy -- ...` starts the stdio gateway and local dashboard.
- `trust-gate benchmark` runs five deterministic local scenarios using
  temporary lock and audit files.
- `examples/mock_mcp_server.py` provides benign, poisoned, and rug-pull tool
  definitions; `examples/tools.json` is a sample manifest.

Use `--policy`, `--lockfile`, and `--audit` to select alternate files for pin
and verify commands.

## Tests

```powershell
python -m pytest
```

The offline suite covers baseline allow, poisoned onboarding, manifest drift
diffs, path traversal and symlink containment, output injection, budgets,
domain restrictions, human approval, zero-width/Base64 evasions, schema
requirements/types, metadata stripping, call-chain and repetition limits,
correlation IDs, dashboard decisions, and stdio proxy mediation.

## Scope and limitations

The proxy covers stdio JSON-RPC, not Streamable HTTP. A proxy cannot enforce
egress performed internally by a remote MCP server, and hostname allowlists
alone cannot prevent DNS rebinding or prove the address used by a remote
server. Use network egress controls at the server/process boundary for those
threats. Lockfile signing and CI/CD attestation are out of scope. The path guard
checks resolved paths before execution; callers should also constrain
filesystem access at the operating-system/process boundary to mitigate
time-of-check to time-of-use races.
