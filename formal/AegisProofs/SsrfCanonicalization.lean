import AegisProofs.ThreeStateVerdict

namespace AegisProofs.SsrfCanonicalization

open AegisProofs.ThreeStateVerdict

/-- Structured IPv4 address octets `(a.b.c.d)` (validity checked by `isValidIPv4`). -/
structure IPv4 where
  a : Nat
  b : Nat
  c : Nat
  d : Nat
  deriving Repr, DecidableEq

/-- True iff every octet fits in `[0, 255]`. Rejects malformed values like `1.256.1.1`. -/
def isValidIPv4 (ip : IPv4) : Bool :=
  (ip.a < 256) && (ip.b < 256) && (ip.c < 256) && (ip.d < 256)

/-- Canonical address classification after parsing/decoding (note: string parsing is tested
    differentially in Python; this model proves the post-canonicalization decision kernel). -/
inductive CanonicalHost where
  | ipv4 (ip : IPv4)
  | ipv6Mapped (ip : IPv4)
  | ipv6SixToFour (ip : IPv4)
  | nat64 (ip : IPv4)
  | teredo
  | ipv6Internal
  | internalHostname
  | publicName
  deriving Repr, DecidableEq

/-- True iff an IPv4 address is malformed (`>= 256`), RFC 1918, loopback, link-local / cloud
    metadata, CGNAT (`100.64.0.0/10`), unspecified (`0/8`), RFC 6890 special-use
    (`192.0.0/24`, `192.0.2/24`, `198.18/15`, `198.51.100/24`, `203.0.113/24`), or multicast/reserved (`>= 224`). -/
def isBlockedIPv4 (ip : IPv4) : Bool :=
  (!isValidIPv4 ip) ||
  (ip.a == 0) ||
  (ip.a == 10) ||
  (ip.a == 127) ||
  (ip.a == 100 && ip.b ≥ 64 && ip.b ≤ 127) ||
  (ip.a == 169 && ip.b == 254) ||
  (ip.a == 172 && ip.b ≥ 16 && ip.b ≤ 31) ||
  (ip.a == 192 && ip.b == 0 && ip.c == 0) ||
  (ip.a == 192 && ip.b == 0 && ip.c == 2) ||
  (ip.a == 192 && ip.b == 168) ||
  (ip.a == 198 && (ip.b == 18 || ip.b == 19)) ||
  (ip.a == 198 && ip.b == 51 && ip.c == 100) ||
  (ip.a == 203 && ip.b == 0 && ip.c == 113) ||
  (ip.a ≥ 224)

/-- Pure outbound-host SSRF check (default-deny internal, malformed, and transition ranges). -/
def checkOutboundHost (isHttpScheme : Bool) (host : CanonicalHost) : Verdict :=
  if !isHttpScheme then .block
  else
    match host with
    | .ipv4 ip          => if isBlockedIPv4 ip then .block else .allow
    | .ipv6Mapped ip    => if isBlockedIPv4 ip then .block else .allow
    | .ipv6SixToFour ip => if isBlockedIPv4 ip then .block else .allow
    | .nat64 ip         => if isBlockedIPv4 ip then .block else .allow
    | .teredo           => .block
    | .ipv6Internal     => .block
    | .internalHostname => .block
    | .publicName       => .allow

/-- Non-HTTP(S) schemes are unconditionally blocked. -/
theorem non_http_blocked (host : CanonicalHost) :
    checkOutboundHost false host = .block := rfl

/-- Malformed octets (`>= 256`) are unconditionally blocked. -/
theorem invalid_octet_blocked (isHttp : Bool) (ip : IPv4)
    (hb : ip.a ≥ 256 ∨ ip.b ≥ 256 ∨ ip.c ≥ 256 ∨ ip.d ≥ 256) :
    checkOutboundHost isHttp (.ipv4 ip) = .block := by
  have hinv : isValidIPv4 ip = false := by
    unfold isValidIPv4
    rcases hb with h | h | h | h <;> simp [Nat.not_lt_of_ge h]
  cases isHttp <;> simp [checkOutboundHost, isBlockedIPv4, hinv]

/-- Unspecified `0.x.y.z` is unconditionally blocked. -/
theorem unspecified_0_blocked (isHttp : Bool) (ip : IPv4) (h1 : ip.a = 0) :
    checkOutboundHost isHttp (.ipv4 ip) = .block := by
  cases isHttp <;> simp [checkOutboundHost, isBlockedIPv4, h1]

/-- Multicast/reserved `>= 224` is unconditionally blocked. -/
theorem multicast_reserved_blocked (isHttp : Bool) (ip : IPv4) (h1 : ip.a ≥ 224) :
    checkOutboundHost isHttp (.ipv4 ip) = .block := by
  cases isHttp <;> simp [checkOutboundHost, isBlockedIPv4, h1]

/-- Cloud metadata (`169.254.x.y`) is unconditionally blocked. -/
theorem metadata_169_254_blocked (isHttp : Bool) (ip : IPv4)
    (h1 : ip.a = 169) (h2 : ip.b = 254) :
    checkOutboundHost isHttp (.ipv4 ip) = .block := by
  cases isHttp <;> simp [checkOutboundHost, isBlockedIPv4, h1, h2]

/-- Loopback (`127.x.y.z`) is unconditionally blocked. -/
theorem loopback_127_blocked (isHttp : Bool) (ip : IPv4) (h1 : ip.a = 127) :
    checkOutboundHost isHttp (.ipv4 ip) = .block := by
  cases isHttp <;> simp [checkOutboundHost, isBlockedIPv4, h1]

/-- RFC 1918 private ranges (`10/8`, `172.16/12`, `192.168/16`) are blocked. -/
theorem rfc1918_10_blocked (isHttp : Bool) (ip : IPv4) (h1 : ip.a = 10) :
    checkOutboundHost isHttp (.ipv4 ip) = .block := by
  cases isHttp <;> simp [checkOutboundHost, isBlockedIPv4, h1]

theorem rfc1918_172_16_blocked (isHttp : Bool) (ip : IPv4)
    (h1 : ip.a = 172) (hlo : ip.b ≥ 16) (hhi : ip.b ≤ 31) :
    checkOutboundHost isHttp (.ipv4 ip) = .block := by
  cases isHttp <;> simp [checkOutboundHost, isBlockedIPv4, h1, hlo, hhi]

theorem rfc1918_192_168_blocked (isHttp : Bool) (ip : IPv4)
    (h1 : ip.a = 192) (h2 : ip.b = 168) :
    checkOutboundHost isHttp (.ipv4 ip) = .block := by
  cases isHttp <;> simp [checkOutboundHost, isBlockedIPv4, h1, h2]

/-- RFC 6598 CGNAT range (`100.64.0.0/10`) is blocked. -/
theorem cgnat_100_64_blocked (isHttp : Bool) (ip : IPv4)
    (h1 : ip.a = 100) (hlo : ip.b ≥ 64) (hhi : ip.b ≤ 127) :
    checkOutboundHost isHttp (.ipv4 ip) = .block := by
  cases isHttp <;> simp [checkOutboundHost, isBlockedIPv4, h1, hlo, hhi]

/-- IPv6-mapped IPv4 (`::ffff:a.b.c.d`) preserves every IPv4 block. -/
theorem ipv6_mapped_cannot_bypass (isHttp : Bool) (ip : IPv4)
    (hb : isBlockedIPv4 ip = true) :
    checkOutboundHost isHttp (.ipv6Mapped ip) = .block := by
  cases isHttp <;> simp [checkOutboundHost, hb]

/-- 6to4 transition (`2002:a.b.c.d::`) preserves every IPv4 block. -/
theorem sixtofour_cannot_bypass (isHttp : Bool) (ip : IPv4)
    (hb : isBlockedIPv4 ip = true) :
    checkOutboundHost isHttp (.ipv6SixToFour ip) = .block := by
  cases isHttp <;> simp [checkOutboundHost, hb]

/-- NAT64 (`64:ff9b::a.b.c.d`) preserves every IPv4 block. -/
theorem nat64_cannot_bypass (isHttp : Bool) (ip : IPv4)
    (hb : isBlockedIPv4 ip = true) :
    checkOutboundHost isHttp (.nat64 ip) = .block := by
  cases isHttp <;> simp [checkOutboundHost, hb]

/-- Teredo (`2001::/32`), internal IPv6, and internal hostnames are always blocked. -/
theorem teredo_blocked (isHttp : Bool) :
    checkOutboundHost isHttp .teredo = .block := by
  cases isHttp <;> rfl

theorem ipv6_internal_blocked (isHttp : Bool) :
    checkOutboundHost isHttp .ipv6Internal = .block := by
  cases isHttp <;> rfl

theorem internal_hostname_blocked (isHttp : Bool) :
    checkOutboundHost isHttp .internalHostname = .block := by
  cases isHttp <;> rfl

/-- SSRF checks are strictly binary: never return `.review`. -/
theorem ssrf_never_review (isHttp : Bool) (host : CanonicalHost) :
    checkOutboundHost isHttp host ≠ .review := by
  cases isHttp <;> cases host <;> simp [checkOutboundHost] <;> split <;> decide

/-- Non-vacuity and boundary witnesses: valid public IPs outside blocked CIDRs are allowed. -/
theorem public_8_8_8_8_allowed :
    checkOutboundHost true (.ipv4 ⟨8, 8, 8, 8⟩) = .allow := by decide

theorem boundary_100_63_allowed :
    checkOutboundHost true (.ipv4 ⟨100, 63, 255, 255⟩) = .allow := by decide

theorem boundary_172_15_allowed :
    checkOutboundHost true (.ipv4 ⟨172, 15, 255, 255⟩) = .allow := by decide

/-- Composition theorem: a blocked SSRF verdict in any policy check list blocks the whole rollup. -/
theorem ssrf_block_blocks_policy_rollup (isHttp : Bool) (host : CanonicalHost)
    (vs : List Verdict) (hb : checkOutboundHost isHttp host = .block) :
    rollupAll (checkOutboundHost isHttp host :: vs) = .block := by
  rw [hb]
  exact any_block_blocks_policy (.block :: vs) (List.mem_cons_self ..)

end AegisProofs.SsrfCanonicalization
