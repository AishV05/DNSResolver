# ADR 0034: Define a fail-closed DNSSEC validation contract

## Status

Accepted

## Context

The resolver already bounds wire parsing, correlates upstream exchanges,
checks referral bailiwick, and isolates failed transactions from its caches.
Those controls reduce injection opportunities, but they do not authenticate
DNS data. An on-path party can still alter an otherwise well-formed answer,
delegation, or denial response.

DNSSEC introduces another untrusted-data boundary. DNSKEY and signature counts,
key sizes, canonical RRset construction, validation subqueries, signature time
windows, and NSEC3 hashing can all consume resources or change a security
decision. A partial implementation is especially dangerous: the absence of a
record, an unsupported algorithm, or exhausted work must never silently turn a
signed-but-unprovable response into an unsigned success.

DNSSEC contract therefore fixes the vocabulary, wire behavior, trust-anchor lifecycle,
resource-bound categories, and deterministic fixture matrix before any runtime
validation is connected. This ADR is a contract for subsequent integration work. Its
acceptance does **not** mean the resolver validates DNSSEC today.

## Decision

### Runtime modes and validation states

The eventual runtime configuration has two modes:

| Mode | Contract |
| --- | --- |
| `DISABLED` | Preserve the pre-DNSSEC resolver behavior. Do not attempt DNSSEC validation, do not claim authenticated data, and always clear `AD` in generated client responses. |
| `REQUIRED` | Validate every response covered by a configured trust anchor. Permit only a `SECURE` result or an `INSECURE` result established by an authenticated insecure-delegation proof. Fail closed for an unaccepted result when the client has not set `CD`. |

Every validation attempt produces one explicit state:

| State | Meaning |
| --- | --- |
| `SECURE` | Every RRset relevant to the answer, alias chain, delegation path, or authenticated denial has a complete cryptographic path to a configured trust anchor. |
| `INSECURE` | A secure parent proves that a real delegation has no DS RRset. Missing DS data, missing signatures, unsupported algorithms, and local resource exhaustion are not such a proof. |
| `BOGUS` | A chain that should validate is present but fails a required structural, digest, signature, name, label, time-window, or denial proof check. |
| `INDETERMINATE` | The local validator cannot reach a definitive secure/insecure decision, including because a required algorithm is unsupported, an input exceeds the supported profile, or a validation work bound is exhausted. |

`INSECURE` is deliberately narrow. For NSEC, the parent proof must establish a
delegation and the absence of DS and SOA in the relevant bitmap. For NSEC3, the
equivalent signed proof must be present, including the opt-out rules where they
apply. An empty DS answer by itself is never enough. The local fail-closed rule
also classifies an authenticated delegation whose only algorithms or DS digest
algorithms are unsupported as `INDETERMINATE`, not `INSECURE`. This is a
deliberately stricter availability policy than the unsupported-algorithm
handling described by RFC 6840 section 5.2; it prevents implementation gaps
from becoming downgrade paths.

The typed result carries both the state and a bounded, non-secret reason. Code
must branch on the state rather than infer security from record presence,
exception text, or a nullable value.

The unsuccessful reason vocabulary is fixed at the contract boundary:

- `BOGUS`: `DNSKEY_MISSING`, `RRSIG_MISSING`, `DS_MISMATCH`,
  `SIGNATURE_INVALID`, `SIGNATURE_EXPIRED`, `SIGNATURE_NOT_YET_VALID`,
  `DENIAL_PROOF_INVALID`, or `DNSSEC_DATA_MALFORMED`;
- `INDETERMINATE`: `TRUST_ANCHOR_UNAVAILABLE`, `ALGORITHM_UNSUPPORTED`,
  `DIGEST_UNSUPPORTED`, `NSEC3_PARAMETERS_UNSUPPORTED`,
  `VALIDATION_LIMIT_EXCEEDED`, or `VALIDATION_DATA_UNAVAILABLE`; and
- `SECURE` or `INSECURE`: `NONE` plus a required cryptographic/proof expiry.

Unsuccessful states carry no trusted expiry. The result reports authenticated
data only for `SECURE`; `SECURE` and `INSECURE` are merely eligible for later
cache consideration, not automatically inserted.

### Client and upstream flag behavior

When `REQUIRED` is wired during later integration, validating upstream queries will set
`DO=1` to request DNSSEC records and `CD=1` so an upstream recursive server
does not hide data under its own validation policy. They will clear `AD`.
Upstream `AD` is never trusted or passed through; the resolver makes its own
validation decision. The `DO` bit in an upstream response is not validation
evidence.

Client behavior is fixed as follows:

| Client input and local result | Target response behavior |
| --- | --- |
| `CD=0`, `SECURE` | Return the validated result. Set `AD` only if every relevant Answer RRset and every relevant Authority proof is authentic **and** the request signaled DNSSEC awareness with `DO=1` or `AD=1`. |
| `CD=0`, `INSECURE` | Return the authenticated-insecure result with `AD=0`. |
| `CD=0`, `BOGUS` or `INDETERMINATE` | Return `SERVFAIL`, disclose no unvalidated answer, and make no cache mutation. |
| `CD=1` | Attempt to return structurally and semantically safe raw data, including data that failed DNSSEC validation, with `AD=0`. Failed or indeterminate validation is never inserted into the ordinary answer cache. |

`CD=1` does not bypass packet decoding, correlation, bailiwick, policy, or work
bounds. The response copies the client's `CD` setting. Client `DO` controls the
presentation of DNSSEC authentication records, not whether required-mode
validation occurs. With `DO=0`, authentication records are removed unless the
question explicitly asks for that DNSSEC RR type. A response `AD` bit is a
local assertion only; an upstream value can never cause it to be set.

Cached secure or insecure data carries its validation state, proof
provenance, and cryptographic expiry. The effective lifetime cannot exceed the
earliest ordinary TTL or required RRSIG expiration. `BOGUS` and
`INDETERMINATE` results do not enter the ordinary positive or negative cache.
DNSSEC denial/cache/presentation implements these rules as bounded cache and projection components;
DNSSEC runtime evidence integration must connect them to live resolution.

### Algorithms and trust anchors

The supported algorithm profile will be a versioned manifest derived from the
[IANA DNSSEC algorithm registries](https://www.iana.org/assignments/dns-sec-alg-numbers).
RFC 9904 makes those registries the canonical source of DNSSEC implementation
requirements. Each profile update records the IANA retrieval date, exact
source URL, source digest, supported algorithms and digests, Java provider
mapping, key-size constraints, and tests. A registry entry is not enabled
merely because a JCA provider happens to accept it.

The production root trust-anchor set will be derived only from IANA's signed
publication:

- [`root-anchors.xml`](https://data.iana.org/root-anchors/root-anchors.xml),
  which contains the normative anchor parameters;
- [`root-anchors.p7s`](https://data.iana.org/root-anchors/root-anchors.p7s),
  the detached S/MIME signature; and
- [`icannbundle.pem`](https://data.iana.org/root-anchors/icannbundle.pem), the
  certificate bundle used to verify that signature.

The checked-in manifest must record retrieval time, SHA-256 digests, signature
verification procedure and result, source URLs, anchor key tags, validity
metadata, and reviewer identity outside the generated data. Anchor values must
not be copied from memory or from an unrelated implementation. This is
material during the current rollover: as of this contract on 25 November 2026,
IANA records that KSK-2024 began signing the root on 11 October 2026 while
KSK-2017 remains a valid trust anchor during the rollover.

Trust-anchor changes are reviewed source changes delivered through a versioned
release. A set may contain multiple simultaneous anchors so a rollover can be
rehearsed before an older anchor is removed. Removal requires a deterministic
fixture proving that both the overlap and post-removal states behave as
intended. Automatic RFC 5011 updates, network-time anchor refresh, and mutable
anchor files are outside DNSSEC validation work.

Synthetic fixture keys and private material live only in test sources. They
must never appear in production resources, an application JAR, a container
image, a release bundle, logs, or generated operational evidence.

### Bounded validation work

All limits are immutable validated values and are charged to one client
request across aliases, delegations, key discovery, denial proofs, and retries.
The contract requires finite bounds for:

- DNSKEY and DS validation subqueries;
- DNSKEY, DS, and RRSIG records examined per RRset;
- cryptographic signature-verification attempts;
- aggregate DNSSEC wire bytes retained or processed;
- accepted key sizes and decoded key bytes;
- CNAME and delegation validation depth;
- clock skew applied to RRSIG inception and expiration checks; and
- NSEC3 hashes and extra iterations.

The framework-free value fixes these initial defaults and hard construction
ceilings:

| Limit | Default | Allowed ceiling |
| --- | ---: | ---: |
| Validation subqueries | 32 | 256 |
| Total records in one RRset | 64 | 256 |
| DNSKEY records in one RRset | 16 | 128 and no more than the total RRset limit |
| DS records in one RRset | 16 | 128 and no more than the total RRset limit |
| RRSIG records in one RRset | 32 | 128 and no more than the total RRset limit |
| Signature-verification attempts | 64 | 1,024 |
| DNSSEC bytes | 1,048,576 | 16,777,216 |
| Decoded bytes in one key | 1,024 | 8,192; minimum 32 |
| CNAME validation depth | 16 | 64 |
| Delegation validation depth | 16 | 64 |
| NSEC3 hash operations per validation | 32 | 1,024 |
| NSEC3 extra iterations | 0 | 10; the initial supported profile remains 0 |
| RRSIG clock skew | 5 minutes | 1 hour, in whole seconds |

Reaching a limit produces `INDETERMINATE`; it does not retry without bound,
fall back to non-validating success, or partially populate a cache.
Time-sensitive checks use an injected `Clock` and DNSSEC serial-time rules,
never sleeps or an implicit wall clock.

The initial NSEC3 profile accepts zero extra iterations. A signed proof with a
higher count is rejected predictably rather than silently classified as
insecure. This selects RFC 9276's permitted `SERVFAIL` posture and bounds the
hashing cost. Extended DNS Error 27 is reserved for a later protocol integration and
must not be emitted unless the unsupported NSEC3 parameters were themselves
authenticated as required by that RFC.

### Deterministic fixture matrix

DNSSEC contract uses an entirely offline, scripted root -> `test.` ->
`example.test.` hierarchy, a fixed clock of `2026-11-25T00:00:00Z`, and fixed
test-only RSA/SHA-256 keys. RSA/SHA-256 is a deterministic fixture mechanism,
not the eventual production algorithm profile. Fixtures carry stable case
identifiers and expected states rather than depending on public DNS, current
wall time, or random corruption.

| Stable case ID | Required expectation |
| --- | --- |
| `secure-positive` | `SECURE` signed positive control case |
| `authenticated-insecure-delegation` | `INSECURE` only after the parent NSEC no-DS proof validates |
| `tampered-signature` | `BOGUS` signature-verification failure |
| `ds-mismatch` | `BOGUS` DS/DNSKEY digest mismatch |
| `missing-rrsig` | `BOGUS` missing required signature |
| `expired-rrsig` | `BOGUS` under the injected clock |
| `not-yet-valid-rrsig` | `BOGUS` under the injected clock |
| `secure-wildcard` | `SECURE` signed wildcard plus NSEC next-closer proof |
| `secure-nsec-nxdomain` | `SECURE` NSEC authenticated-denial control case |
| `secure-nsec3-nxdomain` | `SECURE` zero-extra-iteration NSEC3 authenticated-denial control case |
| `unsupported-algorithm` | `INDETERMINATE`, never an unsigned success |
| `two-anchor-rollover` | `SECURE` overlap case with both synthetic root anchors represented |

Separate contract boundary tests classify an exhausted validation budget as
`INDETERMINATE` with `VALIDATION_LIMIT_EXCEEDED`; they do not pretend that the
DNSSEC contract fixture builder is already a validator.

DNSSEC contract fixtures establish the states and stable inputs. They do not prove
that production wire decoding, cryptographic validation, recursive chain
building, denial validation, caching, or server response flags are connected.
Later integration work must reuse them rather than replace them with network-dependent
tests.

### Delivery boundaries

| Capability | Scope |
| --- | --- |
| DNSSEC contract | Accepted contract, framework-free modes/states/results/limits, deterministic signed fixture foundation, fixed clock, and documentation. No runtime validation. |
| DNSSEC wire/canonical foundations | Strict DS, DNSKEY, RRSIG, NSEC, and NSEC3 wire models; canonical names/RRsets; validating upstream `DO`/`CD`; bounded malformed-input tests. |
| DNSSEC cryptographic primitives | DS digests, key tags, RRSIG algorithms and time windows, wildcard canonicalization, published vectors, and tamper tests. |
| DNSSEC positive-chain validation | Versioned IANA-derived root anchors, positive chain construction, CNAME-chain validation, bounded key subqueries, and rollover rehearsal. |
| DNSSEC denial/cache/presentation | Authenticated NSEC/NSEC3 denial, opt-out handling, validation-aware cache provenance/expiry, and client `AD`/`CD`/`DO` behavior. |
| DNSSEC runtime evidence integration | Real UDP/TCP integration, warm-cache parity, fuzz/adversarial gates, fixed-cardinality operations evidence, alerts, dashboards, and runbooks. |

## Consequences

Subsequent implementation has one fail-closed vocabulary and a testable
boundary between authenticated unsigned data and validation failure. Algorithm
and anchor changes become reviewable inputs rather than hidden JCA or network
behavior. The costs are additional validation subqueries, cryptographic work,
cache metadata, clock dependence, and a manual anchor-maintenance process.

`DISABLED` remains the compatibility mode when runtime wiring eventually
lands. Until the remaining integration is complete, the current resolver
remains non-validating, clears `AD`, and must not be advertised as providing
DNSSEC authentication.

The accepted structural, canonicalization, and query decision
is recorded separately in
[ADR 0035](0035-strict-dnssec-wire-and-canonical-query-foundations.md). It does
not change this runtime-validation boundary.

The accepted denial, cache-provenance, and client-projection decision
is recorded in
[ADR 0038](0038-authenticated-denial-cache-and-client-dnssec-state.md).

## References

- [RFC 4033: DNS Security Introduction and Requirements](https://www.rfc-editor.org/rfc/rfc4033.html)
- [RFC 4034: Resource Records for the DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc4034.html)
- [RFC 4035: Protocol Modifications for the DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc4035.html)
- [RFC 5155: DNS Security (DNSSEC) Hashed Authenticated Denial of Existence](https://www.rfc-editor.org/rfc/rfc5155.html)
- [RFC 6840: DNSSEC Implementation Notes](https://www.rfc-editor.org/rfc/rfc6840.html)
- [RFC 9276: Guidance for NSEC3 Parameter Settings](https://www.rfc-editor.org/rfc/rfc9276.html)
- [RFC 9718: DNSSEC Trust Anchor Publication for the Root Zone](https://www.rfc-editor.org/rfc/rfc9718.html)
- [RFC 9904: DNSSEC Cryptographic Algorithm Recommendation Update Process](https://www.rfc-editor.org/rfc/rfc9904.html)
- [IANA DNSSEC algorithm registries](https://www.iana.org/assignments/dns-sec-alg-numbers)
- [IANA root trust anchors and rollover status](https://www.iana.org/dnssec/files)
