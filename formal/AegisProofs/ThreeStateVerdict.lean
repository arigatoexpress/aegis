namespace AegisProofs.ThreeStateVerdict

/-- Ordered three-tier outcome matching `aegis.types.Verdict` (`ALLOW`, `REVIEW`, `BLOCK`). -/
inductive Verdict where
  | allow
  | review
  | block
  deriving Repr, DecidableEq, BEq

/-- Only `block` refuses outright (`aegis.types.Decision.allowed == (verdict != BLOCK)`). -/
def Verdict.allowed : Verdict → Bool
  | .allow  => true
  | .review => true
  | .block  => false

/-- Strict fail-closed projection: only `.allow` passes (neither `.review` nor `.block`). -/
def Verdict.isStrictlyAllowed : Verdict → Bool
  | .allow  => true
  | .review => false
  | .block  => false

/-- Strict fail-closed meet where `block` dominates `review`, which dominates `allow`. -/
def rollupPair : Verdict → Verdict → Verdict
  | .block,  _       => .block
  | _,       .block  => .block
  | .review, _       => .review
  | _,       .review => .review
  | .allow,  .allow  => .allow

/-- Roll up a list of independent check verdicts into a single policy decision. -/
def rollupAll : List Verdict → Verdict
  | []      => .allow
  | v :: vs => rollupPair v (rollupAll vs)

/-- `block` is never allowed. -/
theorem block_never_allowed : Verdict.block.allowed = false := rfl

/-- `allow` is identity on left. -/
theorem allow_identity_left (v : Verdict) : rollupPair .allow v = v := by
  cases v <;> rfl

/-- `allow` is identity on right. -/
theorem allow_identity_right (v : Verdict) : rollupPair v .allow = v := by
  cases v <;> rfl

/-- `block` absorbs every other verdict on the left. -/
theorem block_absorbing_left (v : Verdict) : rollupPair .block v = .block := by
  cases v <;> rfl

/-- `block` absorbs every other verdict on the right. -/
theorem block_absorbing_right (v : Verdict) : rollupPair v .block = .block := by
  cases v <;> rfl

/-- Commutativity of check rollup (check ordering cannot soften a block). -/
theorem rollup_comm (a b : Verdict) : rollupPair a b = rollupPair b a := by
  cases a <;> cases b <;> rfl

/-- Associativity of check rollup (policy composition `p1 + p2` is associative). -/
theorem rollup_assoc (a b c : Verdict) :
    rollupPair (rollupPair a b) c = rollupPair a (rollupPair b c) := by
  cases a <;> cases b <;> cases c <;> rfl

/-- Idempotence of check rollup. -/
theorem rollup_idem (a : Verdict) : rollupPair a a = a := by
  cases a <;> rfl

/-- A list of checks allows iff no individual check produces `block`. -/
theorem rollupAll_allowed_iff (vs : List Verdict) :
    (rollupAll vs).allowed = true ↔ ∀ v ∈ vs, v ≠ .block := by
  induction vs with
  | nil => simp [rollupAll, Verdict.allowed]
  | cons hd tl ih =>
    simp only [rollupAll, List.mem_cons]
    have hpair : (rollupPair hd (rollupAll tl)).allowed = true ↔
        hd ≠ .block ∧ (rollupAll tl).allowed = true := by
      cases hd <;> cases rollupAll tl <;> decide
    rw [hpair, ih]
    constructor
    · intro ⟨hh, ht⟩ v hv
      rcases hv with rfl | hmem
      · exact hh
      · exact ht v hmem
    · intro hall
      exact ⟨hall hd (Or.inl rfl), fun v hv => hall v (Or.inr hv)⟩

/-- Any single `block` verdict anywhere in the policy blocks the entire action. -/
theorem any_block_blocks_policy (vs : List Verdict) (hmem : .block ∈ vs) :
    rollupAll vs = .block := by
  induction vs with
  | nil => contradiction
  | cons hd tl ih =>
    simp only [List.mem_cons] at hmem
    simp only [rollupAll]
    rcases hmem with rfl | htl
    · exact block_absorbing_left _
    · rw [ih htl]
      exact block_absorbing_right _

/-- Under the strict projection, a policy list passes iff every single check returns `.allow`. -/
theorem rollupAll_strictly_allowed_iff (vs : List Verdict) :
    (rollupAll vs).isStrictlyAllowed = true ↔ ∀ v ∈ vs, v = .allow := by
  induction vs with
  | nil => simp [rollupAll, Verdict.isStrictlyAllowed]
  | cons hd tl ih =>
    simp only [rollupAll, List.mem_cons]
    have hpair : (rollupPair hd (rollupAll tl)).isStrictlyAllowed = true ↔
        hd = .allow ∧ (rollupAll tl).isStrictlyAllowed = true := by
      cases hd <;> cases rollupAll tl <;> decide
    rw [hpair, ih]
    constructor
    · intro ⟨hh, ht⟩ v hv
      rcases hv with rfl | hmem
      · exact hh
      · exact ht v hmem
    · intro hall
      exact ⟨hall hd (Or.inl rfl), fun v hv => hall v (Or.inr hv)⟩

/-- Any `.review` in a block-free list guarantees the rollup is at least `.review` (never `.allow`). -/
theorem any_review_prevents_strict_allow (vs : List Verdict) (hmem : .review ∈ vs) :
    (rollupAll vs).isStrictlyAllowed = false := by
  cases hs : (rollupAll vs).isStrictlyAllowed with
  | false => rfl
  | true =>
    have hall := (rollupAll_strictly_allowed_iff vs).mp hs
    have hrev := hall .review hmem
    cases hrev

end AegisProofs.ThreeStateVerdict
