# ADR 0036: Add bounded DNSSEC cryptographic primitives

## Status

Accepted

## Context

[ADR 0034](0034-dnssec-validation-contract.md) defines the eventual
fail-closed DNSSEC result vocabulary, while
[ADR 0035](0035-strict-dnssec-wire-and-canonical-query-foundations.md) adds
strict wire models and canonical RRset construction. Neither layer interprets
a DNSKEY, calculates a DS binding, evaluates an RRSIG time window, or verifies
a signature.

Those operations consume untrusted numeric identifiers, key encodings,
signatures, names, and clocks. Delegating support decisions to whatever a JCA
provider happens to accept would make behavior platform-dependent. Comparing
only a DS digest while ignoring its key tag or algorithm, treating an
unselected RRSIG as an invalid signature, or using ordinary signed integer
comparisons for DNSSEC time fields could also turn a candidate-selection issue
into the wrong security outcome.

The cryptographic layer therefore adds deterministic, bounded cryptographic primitives. It
does not select trust anchors, build a chain, authenticate denial, or connect
validation to recursive resolution.

## Decision

### Versioned supported profile

The cryptographic boundary uses one explicit immutable profile rather than
probing installed providers. The initial profile supports these RRSIG/DNSKEY
algorithm numbers:

| Identifier | Algorithm |
| ---: | --- |
| 8 | RSA/SHA-256 |
| 13 | ECDSA P-256/SHA-256 |
| 15 | Ed25519 |

It supports DS digest identifiers 2 (SHA-256) and 4 (SHA-384). The profile has
a stable identifier and exposes its exact sets. Changing either set requires a
reviewed profile version and interoperability evidence. This deliberately
curated profile is not a claim that the runtime implements the complete
IANA algorithm registry or end-to-end DNSSEC validation. A structurally valid
identifier outside the profile is unsupported, not malformed.

The exact registry inputs, retrieval dates, source digests, JCA mappings, wire
lengths, and deliberately omitted IANA implementation requirements are fixed
by the checked-in
[v1 algorithm-profile manifest](../security/dnssec-algorithm-profile-v1.md).

DNSKEY key tags use the RFC 4034 Appendix B calculation over the complete
DNSKEY RDATA. DS calculation hashes the canonical owner name followed by that
same RDATA. A DS candidate matches only when its digest type is supported and
its key tag, algorithm, digest length, and constant-time digest comparison all
match the candidate DNSKEY. Unsupported algorithms and digest types remain
explicit indeterminate conditions; malformed encodings and digest lengths are
bogus data; a supported, well-formed non-match is a DS mismatch.

Algorithm-specific public-key decoding is strict and bounded by the existing
per-key and aggregate DNSSEC byte limits. RSA exponent framing and integer
shape, P-256 coordinate sizes and curve point, and Ed25519 key length are
validated before a JCA key is returned. DNSKEY protocol values other than 3,
non-zone keys, empty or malformed supported key encodings, and malformed
signature lengths do not reach verification as usable keys.

### Candidate signature checks

RRSIG verification consumes one RRset candidate, one RRSIG, one DNSKEY, an
injected `Clock`, the immutable supported profile, and validation limits. It
checks candidate identity before attempting cryptography: covered type,
algorithm, key tag, signer/key owner, class, and the relationship between the
RRSIG Labels field and the RRset owner must agree.

A candidate that does not identify the supplied key or RRset is not applicable
to that pair. It is not reported as a bad cryptographic signature. A future
selector must try only within its shared request budget and decide whether all
applicable candidates failed or whether required data was absent. Unsupported
algorithms are explicit indeterminate outcomes. Malformed supported inputs,
expired or not-yet-valid signatures, cryptographic mismatch, and work-limit
exhaustion retain their distinct bounded reasons.

The signature input is the canonical RRSIG fields excluding the Signature
field followed by the canonical RRset bytes from DNSSEC wire/canonical foundations. The verifier reports
the owner name used for signing and whether it reconstructed a wildcard. A
valid signature check is only evidence that this candidate verified; it is not
an overall `SECURE` result and cannot authorize a cache entry or response
`AD` bit.

### Serial time and wildcard reconstruction

RRSIG inception and expiration are unsigned 32-bit DNS serial values. Time
evaluation uses the injected clock and RFC 1982-style serial comparisons,
including rollover, rather than widening the fields and comparing them as
ordinary epoch seconds. The configured whole-second skew is applied
symmetrically, and equality at either adjusted boundary is valid. Ambiguous or
impossible intervals are rejected rather than guessed.

If the RRSIG Labels value equals the owner label count, the canonical owner is
unchanged. A smaller value reconstructs `*.` plus the corresponding rightmost
owner-label suffix for the signature input. A Labels value larger than the
owner label count is malformed. Wildcard reconstruction proves only the owner
used by the signature. It does not replace the NSEC or NSEC3 closest-encloser
and next-closer proof supplied by the DNSSEC denial validator.

### Deterministic acceptance evidence

Unit tests use published algorithm and digest vectors where available and
exercise malformed key encodings, serial-time rollover and skew boundaries,
candidate mismatches, tampering, defensive copies, and work limits. The
Ed25519 test uses the corrected RRSIG from verified RFC 8080 Erratum 4935;
the original example omitted the algorithm octet and counted the root label,
so treating the uncorrected text as an acceptance oracle would preserve an
invalid signature vector. The
offline hierarchy accepted in DNSSEC contract is reused as an independent integration
oracle. Its RSA/SHA-256 and SHA-256 DS material covers valid positive
candidates, signature tampering, DS mismatch, missing RRSIG evidence, expired
and not-yet-valid signatures, an unsupported private algorithm, two-anchor
rollover material, and wildcard reconstruction under a fixed clock.

The missing-RRSIG fixture remains a selector/chain input because no signature
primitive can verify an absent record. Likewise, the rollover fixture proves
that each represented candidate can be checked; choosing anchors and
establishing a complete path remains DNSSEC positive-chain validation. Wildcard proof authentication
and the NSEC/NSEC3 denial fixtures are integrated by
[ADR 0038](0038-authenticated-denial-cache-and-client-dnssec-state.md).

### Shared primitive work budget

Callers can share one mutable `DnssecCryptoBudget` across DS calculations and
signature checks. The primitive charges digest input bytes before creating the
message digest and charges both one verification attempt and its complete
cryptographic input before initializing a signature check. Refused charges
produce `VALIDATION_LIMIT_EXCEEDED` without attempting the operation. The
budget is thread-safe so accidentally concurrent candidate work cannot
overspend its limits.

Convenience overloads use a fresh default budget for isolated primitive use.
They do not replace the shared budget required by a future chain validator.
The positive-chain validator must create and carry one request budget across candidate iteration,
key discovery, aliases, delegations, and the non-cryptographic record, query,
and depth limits.

### Scope boundary

The cryptographic layer does not add a runtime configuration branch or call the
validating-query factory. It does not implement DNSKEY, DS, or RRSIG set
selection; full request-wide query, record, and depth-budget orchestration
beyond the shared crypto budget; trust-anchor loading; validation subqueries;
positive or CNAME chain construction; authenticated denial; validation-aware
cache provenance; or client `AD`/`CD`/`DO` behavior.

The positive-chain validator adds trust anchors, candidate selection, shared validation work
accounting, positive-chain construction, CNAME validation, key discovery, and
rollover rehearsal. The denial and cache layer adds NSEC/NSEC3 and wildcard denial proofs,
validation-aware caching and expiry, and client flag behavior. DNSSEC runtime evidence integration owns
real-transport, warm-cache, fuzz, telemetry, alert, dashboard, and runbook
evidence.

## Consequences

Later chain code receives platform-independent algorithm support decisions and
can distinguish an inapplicable candidate from malformed data, a failed
cryptographic check, and an unsupported profile. Fixed clocks and DNS serial
arithmetic make time-sensitive tests deterministic, while wildcard
reconstruction is reusable without prematurely authenticating its denial
proof.

The resolver still returns unauthenticated runtime answers. Having a primitive
that can verify one signature does not establish a path to a trust anchor,
prove authenticated non-existence, make cache data eligible, or permit `AD` to
be set.

## References

- [RFC 1982: Serial Number Arithmetic](https://www.rfc-editor.org/rfc/rfc1982.html)
- [RFC 4034: Resource Records for DNSSEC](https://www.rfc-editor.org/rfc/rfc4034.html)
- [RFC 4035: Protocol Modifications for DNSSEC](https://www.rfc-editor.org/rfc/rfc4035.html)
- [RFC 6605: ECDSA for DNSSEC](https://www.rfc-editor.org/rfc/rfc6605.html)
- [RFC 8080: EdDSA for DNSSEC](https://www.rfc-editor.org/rfc/rfc8080.html)
- [Verified RFC 8080 Erratum 4935](https://www.rfc-editor.org/rfc/inline-errata/rfc8080.html)
- [IANA DNSSEC algorithm registries](https://www.iana.org/assignments/dns-sec-alg-numbers)
