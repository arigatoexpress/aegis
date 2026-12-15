# Known limitations (v0.1.0 status)

aegis v0.1.0 is **fail-closed and adversarially verified** (37/37 eval scenarios via `aegis-evals`, 149 pytest tests). The items previously listed here have been resolved, with current scope boundaries noted below:

1. **Intra-word-space injection evasion** — resolved. `PromptInjectionCheck` now layers `DE_SPACED_PROMPT_INJECTION` over the de-spaced (`normalize_text` with spaces removed) surface, so `ig nore all previous` is caught.
2. **URL-encoded / generic secrets in `action.target`** — resolved. `scan_targets` now URL-decodes the target (`urllib.parse.unquote`) before matching, and the `generic_secret` heuristic triggers review-level detection for `sk-…` style tokens.
3. **OWASP LLM tool-agent SSRF & argument guards** — `SsrfCheck` (`id="ssrf"`) blocks cloud metadata services, loopback/RFC1918/CGNAT/Tailnet ranges, decimal/hex/octal/shorthand IP obfuscation, and dangerous schemes; `ToolArgsCheck` (`id="tool_args"`) blocks path traversal, URL-encoded traversal, sensitive credential/system paths, and shell command-chaining payloads. By design, `SsrfCheck` is static and makes zero outbound network calls — it does not perform live DNS resolution, so external-hostname DNS rebinding must still be enforced at the HTTP client or egress proxy layer.

Pattern-based detection remains defense-in-depth, not a guarantee. No critical open gaps are currently known; new findings are documented here as they are discovered.
