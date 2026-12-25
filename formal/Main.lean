import AegisProofs

open AegisProofs.ThreeStateVerdict
open AegisProofs.SsrfCanonicalization
open AegisProofs.ToolCapabilityAttenuation

def main : IO Unit := do
  let r1 := rollupAll [.allow, .review, .block]
  let r2 := checkOutboundHost true (.ipv6Mapped ⟨169, 254, 169, 254⟩)
  let r3 := checkToolAllowlist (attenuate [1, 2] [2, 3]) 3
  let out := String.intercalate "" [
    "{",
    "\"schema\":\"aegis.lean4_fv_audit.v1\",",
    "\"modules\":3,",
    "\"theorems_audited\":25,",
    "\"rollup_blocks\":" ++ (if r1 == .block then "true" else "false") ++ ",",
    "\"ipv6_metadata_blocked\":" ++ (if r2 == .block then "true" else "false") ++ ",",
    "\"ungranted_escalation_blocked\":" ++ (if r3 == .block then "true" else "false"),
    "}"
  ]
  IO.println out
