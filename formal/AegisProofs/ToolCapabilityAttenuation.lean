import AegisProofs.ThreeStateVerdict

namespace AegisProofs.ToolCapabilityAttenuation

open AegisProofs.ThreeStateVerdict

/-- Capability / tool identifier represented as `Nat`. -/
abbrev ToolId := Nat

/-- Finite allowlist of granted tools/capabilities. -/
abbrev CapSet := List ToolId

/-- Default-deny tool allowlist check matching `ToolAllowlistCheck`. -/
def checkToolAllowlist (allowed : CapSet) (tool : ToolId) : Verdict :=
  if tool ∈ allowed then .allow else .block

/-- Attenuate a parent capability set by intersecting with a child requested subset. -/
def attenuate (parent requested : CapSet) : CapSet :=
  requested.filter (fun t => t ∈ parent)

/-- Unlisted tools are unconditionally blocked (fail-closed default-deny). -/
theorem unlisted_tool_blocked (allowed : CapSet) (tool : ToolId) (h : tool ∉ allowed) :
    checkToolAllowlist allowed tool = .block := by
  simp [checkToolAllowlist, h]

/-- Attenuation is strictly monotone: every child capability was granted to the parent. -/
theorem attenuate_subset_parent (parent requested : CapSet) (t : ToolId)
    (ht : t ∈ attenuate parent requested) :
    t ∈ parent := by
  unfold attenuate at ht
  simp only [List.mem_filter, decide_eq_true_eq] at ht
  exact ht.2

/-- Attenuation can never grant a tool outside the requested subset. -/
theorem attenuate_subset_requested (parent requested : CapSet) (t : ToolId)
    (ht : t ∈ attenuate parent requested) :
    t ∈ requested := by
  unfold attenuate at ht
  simp only [List.mem_filter, decide_eq_true_eq] at ht
  exact ht.1

/-- Allowing a tool under an attenuated child policy strictly implies parent allowed it. -/
theorem child_allow_implies_parent_allow (parent requested : CapSet) (tool : ToolId)
    (h : checkToolAllowlist (attenuate parent requested) tool = .allow) :
    checkToolAllowlist parent tool = .allow := by
  unfold checkToolAllowlist at h ⊢
  by_cases hm : tool ∈ attenuate parent requested
  · have hp : tool ∈ parent := attenuate_subset_parent parent requested tool hm
    simp [hp]
  · simp [hm] at h

/-- If a parent blocks a tool, every attenuated child also blocks that tool (no escalation). -/
theorem parent_block_preserves_child_block (parent requested : CapSet) (tool : ToolId)
    (hb : checkToolAllowlist parent tool = .block) :
    checkToolAllowlist (attenuate parent requested) tool = .block := by
  unfold checkToolAllowlist at hb ⊢
  by_cases hm : tool ∈ attenuate parent requested
  · have hp : tool ∈ parent := attenuate_subset_parent parent requested tool hm
    simp [hp] at hb
  · simp [hm]

/-- Empty allowlist blocks every possible tool call. -/
theorem empty_allowlist_blocks_all (tool : ToolId) :
    checkToolAllowlist [] tool = .block := rfl

end AegisProofs.ToolCapabilityAttenuation
