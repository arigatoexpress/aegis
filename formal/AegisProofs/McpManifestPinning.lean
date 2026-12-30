import AegisProofs.ThreeStateVerdict

namespace AegisProofs.McpManifestPinning

open AegisProofs.ThreeStateVerdict

/-- Abstract integrity inputs mirrored from `aegis.checks.mcp_integrity.McpToolIntegrityCheck`. -/
structure McpToolMeta where
  pinnedHash : Nat
  liveHash : Nat
  requirePin : Bool
  hasPin : Bool
  metadataClean : Bool
  unicodeClean : Bool
  deriving Repr, DecidableEq

/-- Pure verdict model for MCP manifest pinning and metadata-poisoning defense. -/
def checkMcpTool (m : McpToolMeta) : Verdict :=
  if m.requirePin && !m.hasPin then
    .block
  else if m.hasPin && (m.liveHash != m.pinnedHash) then
    .block
  else if !m.metadataClean || !m.unicodeClean then
    .block
  else
    .allow

/-- Any unpinned tool under strict pinning is unconditionally blocked. -/
theorem unpinned_required_blocked (m : McpToolMeta)
    (hReq : m.requirePin = true) (hMissing : m.hasPin = false) :
    checkMcpTool m = .block := by
  unfold checkMcpTool
  simp [hReq, hMissing]

/-- Any post-approval digest mismatch (rug-pull) is unconditionally blocked. -/
theorem rug_pull_hash_mismatch_blocked (m : McpToolMeta)
    (hPin : m.hasPin = true) (hDiff : m.liveHash ≠ m.pinnedHash) :
    checkMcpTool m = .block := by
  unfold checkMcpTool
  have hNe : (m.liveHash != m.pinnedHash) = true := by
    cases hb : (m.liveHash != m.pinnedHash)
    · have heq : m.liveHash = m.pinnedHash := (bne_eq_false_iff_eq).1 hb
      exact absurd heq hDiff
    · rfl
  simp [hPin, hNe]

/-- Any poisoned description/schema directive or invisible Unicode payload is blocked. -/
theorem poisoned_or_smuggled_blocked (m : McpToolMeta)
    (hBad : m.metadataClean = false ∨ m.unicodeClean = false) :
    checkMcpTool m = .block := by
  unfold checkMcpTool
  rcases hBad with hMeta | hUni
  · simp [hMeta]
  · simp [hUni]

/-- `McpToolIntegrityCheck` never downgrades a failure to `.review` (strict fail-closed). -/
theorem mcp_check_never_review (m : McpToolMeta) :
    checkMcpTool m ≠ .review := by
  unfold checkMcpTool
  split <;> try decide
  split <;> try decide
  split <;> decide

/-- `.allow` strictly implies pin match (when pinned/required) and clean metadata/Unicode. -/
theorem mcp_allow_implies_clean_and_pinned (m : McpToolMeta) (h : checkMcpTool m = .allow) :
    m.metadataClean = true ∧ m.unicodeClean = true ∧
    (m.hasPin = true → m.liveHash = m.pinnedHash) ∧
    (m.requirePin = true → m.hasPin = true) := by
  unfold checkMcpTool at h
  by_cases h1 : (m.requirePin && !m.hasPin) = true
  · simp [h1] at h
  · by_cases h2 : (m.hasPin && (m.liveHash != m.pinnedHash)) = true
    · simp [h1, h2] at h
    · by_cases h3 : (!m.metadataClean || !m.unicodeClean) = true
      · simp [h1, h2, h3] at h
      · have hMeta : m.metadataClean = true := by
          cases c : m.metadataClean <;> simp_all
        have hUni : m.unicodeClean = true := by
          cases c : m.unicodeClean <;> simp_all
        have hMatch : m.hasPin = true → m.liveHash = m.pinnedHash := by
          intro hp
          cases heq : (m.liveHash != m.pinnedHash)
          · exact (bne_eq_false_iff_eq).1 heq
          · simp [hp, heq] at h2
        have hReq : m.requirePin = true → m.hasPin = true := by
          intro hr
          cases hp : m.hasPin <;> simp_all
        exact ⟨hMeta, hUni, hMatch, hReq⟩

/-- Composing a blocked MCP tool check into any policy rollup yields `.block`. -/
theorem mcp_block_absorbs_rollup (m : McpToolMeta) (other : Verdict)
    (h : checkMcpTool m = .block) :
    rollupPair (checkMcpTool m) other = .block := by
  rw [h]
  exact block_absorbing_left other

end AegisProofs.McpManifestPinning
