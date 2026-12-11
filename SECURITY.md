# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities **privately**. Do not open a public
issue, pull request, or discussion for a suspected security problem.

Use GitHub's private vulnerability reporting for this repository:
https://github.com/XukuLLC/attesto_mcp/security/advisories/new

(From the repository's **Security** tab, choose **Report a vulnerability**.)

Reports are acknowledged as quickly as possible, and you will be kept informed
while the issue is investigated and a fix is prepared. Please allow a
reasonable period for a fix to ship before any public disclosure.

For coordinated disclosure and CVE assignment across the Erlang/Elixir
ecosystem, you may also contact the Erlang Ecosystem Foundation's CNA at
cna@erlef.org.

## Supported Versions

Security fixes are applied to the latest release on
[Hex](https://hex.pm/packages/attesto_mcp). Please upgrade to the latest version before
reporting an issue.

## Runtime floor

Every outbound TLS connection a host makes alongside this package, such as
authorization-server metadata and JWKS fetches, and any inbound TLS or mTLS
termination on the host ride Erlang/OTP `ssl` and `public_key`. Two earlier
2026 OTP advisories let a TLS client skip server authentication:
CVE-2026-55953 (TLS 1.2 and DTLS client accepts an unoffered anonymous cipher
suite; fixed in OTP 27.3.4.15, 28.5.0.4, 29.0.4) and CVE-2026-89422 (TLS 1.3
client skips server authentication on an unsolicited `pre_shared_key`
extension; fixed in OTP 27.3.4.18, 28.5.0.7, 29.1.1). Five December 2026 OTP
advisories address `public_key`, `ssl`, and `inet_drv` defects:
CVE-2026-129343 (`public_key` `pkix_path_validation` computes permitted
name-constraint subtree intersections wrongly, allowing a leaf `dNSName`,
`URI`, or `rfc822Name` disallowed by a subordinate CA, including during TLS
client-certificate verification), CVE-2026-130425 (`public_key` reads the
outer unsigned `signatureAlgorithm` field of a certificate, CRL, or OCSP
response without comparing it with the signed field or issuer key for EdDSA,
ML-DSA, and SLH-DSA issuers), CVE-2026-123639 (`ssl` builds candidate paths
from unordered or extra peer certificates with quadratic signature
verifications before a trust decision), CVE-2026-128875 (heap buffer overflow
in `inet_drv` TCP packet parsing with `{read_ahead, false}` and `asn1`,
`line`, or `http` packet modes), and CVE-2026-133565 (`{packet, 4}` length
wrap exposing VM memory when `packet_size` is near `UINT_MAX`). Run this
package on OTP 27.3.4.21, 28.5.0.10, or 29.2 or later, which carry those
December 2026 fixes as well as the earlier `ssl` and `inets` fixes. OTP 26
has received no security patches since OTP 29.0 shipped and has no fix for
CVE-2026-128875.

## Post-quantum deployment posture

For new deployments, prefer fully patched OTP 28.5 or later linked to OpenSSL
3.5 or later and RFC 10024 hybrid TLS. MCP does not define a separate key or
signature format in this package; registered signature support and policy come
from `attesto`. RFC 9964 ML-DSA remains opt-in and outside the FAPI 2.0
allowlist. See the core
[post-quantum deployment guide](https://github.com/XukuLLC/attesto/blob/main/guides/post_quantum.md).
