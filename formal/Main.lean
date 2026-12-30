import AegisProofs

open AegisProofs.ThreeStateVerdict
open AegisProofs.SsrfCanonicalization
open AegisProofs.ToolCapabilityAttenuation
open AegisProofs.McpManifestPinning

def main : IO Unit := do
  let r1 := rollupAll [.allow, .review, .block]
  let r2 := checkOutboundHost true (.ipv6Mapped ⟨169, 254, 169, 254⟩)
  let r3 := checkToolAllowlist (attenuate [1, 2] [2, 3]) 3
  let r4 := checkOutboundHost true (.ipv4 ⟨1, 256, 1, 1⟩)
  let r5 := checkOutboundHost true (.nat64 ⟨169, 254, 169, 254⟩)
  let r6 := checkOutboundHost true (.ipv4 ⟨8, 8, 8, 8⟩)
  let r7 := checkMcpTool ⟨42, 99, true, true, true, true⟩
  let out := String.intercalate "" [
    "{",
    "\"schema\":\"aegis.lean4_fv_audit.v2\",",
    "\"modules\":4,",
    "\"theorems_audited\":45,",
    "\"rollup_blocks\":" ++ (if r1 == .block then "true" else "false") ++ ",",
    "\"ipv6_metadata_blocked\":" ++ (if r2 == .block then "true" else "false") ++ ",",
    "\"ungranted_escalation_blocked\":" ++ (if r3 == .block then "true" else "false") ++ ",",
    "\"invalid_octet_blocked\":" ++ (if r4 == .block then "true" else "false") ++ ",",
    "\"nat64_metadata_blocked\":" ++ (if r5 == .block then "true" else "false") ++ ",",
    "\"public_ip_allowed\":" ++ (if r6 == .allow then "true" else "false") ++ ",",
    "\"mcp_rugpull_blocked\":" ++ (if r7 == .block then "true" else "false"),
    "}"
  ]
  IO.println out
