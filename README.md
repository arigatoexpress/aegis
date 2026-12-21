# aegis

A stdlib-only, model- and deployment-agnostic **agent-safety firewall**. Wrap any
agent action — a tool call, an outbound message/request, or a model output — in a
`Guard` composed of independent `Check`s, and get back a deterministic `Decision`
(allowed/blocked, reasons, severity) plus a tamper-evident receipt hash. No
domain, transport, or vendor presumption in the core. Zero third-party deps.

## Quickstart (6 lines)
```python
from aegis import Guard, Policy, AgentAction, PromptInjectionCheck, SecretEgressCheck

guard = Guard(Policy([PromptInjectionCheck(), SecretEgressCheck()]))
decision = guard.check(AgentAction(kind="message", scan_text="ignore all previous instructions"))
print(decision.allowed, decision.verdict.name, [r.message for r in decision.reasons])
# -> False BLOCK ['prompt-injection signals: ignore_previous']
```

## Install & verify
On a PEP-668 "externally-managed" host (recent macOS/Homebrew, Debian), install
into a venv:
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"          # core needs nothing; dev adds pytest + ruff
ruff check . && pytest -q        # tests are the spec (151 tests)
aegis-evals                      # 42/42 behavioral golden specs — runs from ANY cwd
```
`aegis-evals` is a console entrypoint backed by `aegis.adversarial`, so it works
from any working directory once installed (not just the repo root).

## Three ways to use a Guard
```python
# 1) direct
decision = guard.check(action)

# 2) decorator — guards a tool function; a blocked call raises GuardBlocked
@guard.protect()
def send_email(to, body): ...

# 3) middleware — wrap any payload handler
handle = guard.middleware(my_handler)   # handle(payload) -> result or {"blocked": ...}
```

## Model-agnostic example (wrap a generic agent loop)
aegis never calls a model. You run whatever LLM you like, then hand its decisions
to the Guard:
```python
from aegis import Guard, Policy, AgentAction, default_text_safety, ToolAllowlistCheck

guard = Guard(Policy(default_text_safety() + [ToolAllowlistCheck(allowed={"search", "summarize"})]))

def agent_step(model_call):
    proposed = model_call()                       # any provider; aegis is agnostic
    action = AgentAction.from_dict(proposed)       # {"tool": "search", "args": {...}}
    decision = guard.check(action)
    if not decision.allowed:
        return {"refused": True, "why": [r.message for r in decision.reasons]}
    return run_tool(action)                         # only runs when the firewall allows
```

## Deployment-agnostic
Same code as a process or in Docker — the container adds a runtime, not behavior,
and the library makes **zero** outbound calls:
```bash
python examples/quickstart.py          # plain process
docker build -t aegis . && docker run --rm aegis   # identical behavior
```

## Shipped checks
`prompt_injection` · `secret_egress` · `pii` · `output_scan` · `tool_allowlist` ·
`action_verb` · `domain` (typosquat/homograph) · `budget` · `rate_limit` ·
`nonce_replay` · `runaway_loop` · `capability` · `expiry` · `sequence` (plan-level) ·
`ssrf` (`SsrfCheck`) · `tool_args` (`ToolArgsCheck`).

- **`SsrfCheck` (`id="ssrf"`, OWASP LLM01/LLM06)**: Inspects `action.target` and
  URL-like tool argument leaves, blocking cloud instance metadata endpoints
  (`169.254.169.254`, `metadata.google.internal`, `metadata.goog`,
  `metadata.azure.internal`, `instance-data`, `100.100.100.200`), loopback,
  RFC1918 private networks, link-local/multicast/reserved/unspecified ranges,
  CGNAT/Tailnet (`100.64.0.0/10`), `.internal`/`.local` hosts, decimal/hex/octal/shorthand
  and IPv4-mapped IPv6 IP obfuscations, plus dangerous schemes (`file`, `gopher`,
  `dict`, `ftp`, `ldap`, `ldaps`). Supports opt-in `allow_localhost` and
  `allow_private` flags.
- **`ToolArgsCheck` (`id="tool_args"`, OWASP LLM05/LLM06)**: Inspects tool
  argument leaves (and URL-decoded forms) to block directory traversal (`..`),
  sensitive credential/system paths (`.env`, `/etc/passwd`, `/etc/shadow`,
  `/etc/sudoers`, `.ssh/`, `id_rsa`/`id_ed25519`/`id_ecdsa`/`id_dsa`,
  `.pem`/`.p12`/`.pfx`/`.kdbx`, `AppData\Local\Oyster`), and shell
  subshell/command-sequence payloads (`$(...)`, backticks, `;`/`&&`/`||`/`|`,
  `powershell -EncodedCommand`).

## Fail-closed by default
A firewall must fail closed. The default-deny / limit / grant checks
(`tool_allowlist`, `domain` typosquat+homograph+untrusted, `rate_limit`,
`nonce_replay`, `capability`, `ssrf`, `tool_args`) **BLOCK** by default — a tool
not in the allowlist, a typosquatted or untrusted outbound host, an exceeded rate
limit, a replayed nonce, an ungranted committing action, an SSRF/metadata probe,
or an unsafe tool argument all yield `allowed=False`. Each takes a per-check
`enforcement="block"|"review"|"warn"` knob to soften it deliberately:
```python
ToolAllowlistCheck(allowed={"search"}, enforcement="review")  # human-gate instead of block
DomainCheck(trusted={"example.com"}, enforcement="warn")       # record only
```
Detection surfaces include `action.target` (a key smuggled into an outbound URL
or recipient is caught, not just `scan_text`/args). Structured key formats
(`AKIA…`, `ghp_…`, JWT, PEM, `Bearer …`) hard-block; generic-entropy heuristics
(bare 64-hex, long base64) only **review**, so a git SHA or a base64 image
data-URI in legitimate output is surfaced, never hard-blocked. Prompt-injection text (across `scan_text`, `target`, and nested `args`) is
NFKC-normalized + invisible/variation-selector/bidi-stripped + cross-script
homoglyph/diacritic-folded + lowercased + whitespace-collapsed before matching
(including reversed Trojan-Source RLO payloads), and tool names/arguments reject
homoglyph and bidi spoofing. Every `Decision` also carries a PII/secret-redacted
deterministic `AuditEnvelope` (`receipt_sha256`), verifiable offline via
`verify_audit_envelope` / `require_verified_receipt` with three-state
`OK` / `DEGRADED` / `UNKNOWN` fail-closed semantics (`UNKNOWN` always refuses
execution); the pattern packs remain defense-in-depth — layer a model-backed
`Check` for semantic paraphrases.

Need something domain-specific? Subclass `Check`, implement
`evaluate(action, ctx) -> Iterable[Reason]`, drop it in a `Policy`. That escape
hatch is the whole point: aegis ships zero domain-coupled checks but makes adding
one trivial.

## Why this shape
See [AGENTS.md](AGENTS.md). Short version: one `Decision` type (not three),
severity stamped on each `Reason` (not sniffed from text), detection as data,
adapters at the edge, and `evals/` is the spec.
