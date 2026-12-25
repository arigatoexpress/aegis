import AegisProofs.ThreeStateVerdict

namespace AegisProofs.SsrfCanonicalization

open AegisProofs.ThreeStateVerdict

/-- Structured IPv4 address octets `(a.b.c.d)`. -/
structure IPv4 where
  a : Nat
  b : Nat
  c : Nat
  d : Nat
  deriving Repr, DecidableEq

/-- Canonical address classification after C-octal/hex/int and IPv6 transition decoding. -/
inductive CanonicalHost where
  | ipv4 (ip : IPv4)
  | ipv6Mapped (ip : IPv4)
  | ipv6SixToFour (ip : IPv4)
  | publicName
  deriving Repr, DecidableEq

/-- True iff an IPv4 address lies in RFC 1918, loopback, link-local / cloud metadata,
    CGNAT (`100.64.0.0/10`), unspecified (`0/8`), or multicast/reserved (`>= 224`). -/
def isBlockedIPv4 (ip : IPv4) : Bool :=
  (ip.a == 0) ||
  (ip.a == 10) ||
  (ip.a == 127) ||
  (ip.a == 100 && ip.b ≥ 64 && ip.b ≤ 127) ||
  (ip.a == 169 && ip.b == 254) ||
  (ip.a == 172 && ip.b ≥ 16 && ip.b ≤ 31) ||
  (ip.a == 192 && ip.b == 168) ||
  (ip.a ≥ 224)

/-- Pure outbound-host SSRF check (default-deny internal ranges). -/
def checkOutboundHost (isHttpScheme : Bool) (host : CanonicalHost) : Verdict :=
  if !isHttpScheme then .block
  else
    match host with
    | .ipv4 ip          => if isBlockedIPv4 ip then .block else .allow
    | .ipv6Mapped ip    => if isBlockedIPv4 ip then .block else .allow
    | .ipv6SixToFour ip => if isBlockedIPv4 ip then .block else .allow
    | .publicName       => .allow

/-- Non-HTTP(S) schemes are unconditionally blocked. -/
theorem non_http_blocked (host : CanonicalHost) :
    checkOutboundHost false host = .block := rfl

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

end AegisProofs.SsrfCanonicalization
