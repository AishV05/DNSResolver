# ADR 0037: Pin root trust anchors and validate bounded positive DNSSEC chains

## Status

Accepted

## Context

[ADR 0036](0036-bounded-dnssec-cryptographic-primitives.md) supplies strict
DS matching and per-candidate RRSIG verification, but deliberately does not
choose a trust anchor, authenticate a delegation, aggregate competing
signature candidates, or establish that every RRset in an answer has one
complete path of trust. Treating one valid primitive check as a secure answer
would omit the parent-to-child authentication steps that make DNSSEC useful.

Trust-anchor handling is also a separate supply-chain boundary. Values copied
from memory, refreshed on a query thread, or accepted from an unverified local
file would make the root of trust depend on mutable ambient state. The current
root KSK rollover requires overlap: a validator must accept every reviewed
active anchor, rather than assuming one hard-coded key tag.

The positive-chain validator therefore adds a manually reviewed root-anchor artifact and a bounded
positive-chain validator over injected evidence. Both remain disconnected from
the iterative resolver until authenticated denial, validation-aware caching,
and client flag behavior are added by
[ADR 0038](0038-authenticated-denial-cache-and-client-dnssec-state.md).

## Decision

### Reviewed, manually pinned root anchors

`IanaRootTrustAnchorLoader` reads exactly one classpath resource,
`iana-root-trust-anchors-v1.manifest`. It verifies the pinned SHA-256 digest of
the complete manifest before parsing it, then applies a strict field order and
schema. The manifest records the RFC 9718 specification, retrieval and XML
last-modified times, the exact IANA XML, detached CMS signature, and CA-bundle
URLs and SHA-256 digests, the successful CMS verification command and result,
the IANA container identity, and every anchor validity interval and DS field.
An optional DNSKEY is accepted only when its algorithm, key tag, and complete
DS digest agree with the recorded anchor.

The loader accepts only root-zone, class-`IN` anchors supported by the pinned
cryptographic profile. It evaluates inclusive start and exclusive end times
against an injected `Clock` or `Instant`, rejects a set with no active anchor,
and returns an immutable `DnssecTrustAnchorSet` containing only the active
entries and their provenance. In the manifest retrieved on 30 November 2026,
the active SHA-256 DS anchors are RSA/SHA-256 key tags 20326 (KSK-2017) and
38696 (KSK-2024); the expired 19036 entry remains in the reviewed artifact but
is not returned as active.

Loading performs no network I/O, accepts no caller-selected path, and mutates
no state. Anchor changes require a reviewed manifest update and release.
Automatic RFC 5011 maintenance, network refresh, and mutable external anchor
files remain outside DNSSEC validation work.

### Typed authoritative evidence

`DnssecPositiveValidationRequest` describes an immutable positive-answer
graph: anchor zone and class, original question, trust anchors, explicit
parent-to-child `DnssecZoneLink` values, and the ordered answer RRsets.
`DnssecRrsetEvidence` keeps each RRset and its offered RRSIG records together
with the authoritative zone from which that evidence was obtained. The
validator does not infer authority provenance from a flattened client answer.

`DnssecValidationDataSource` is an injected lookup boundary for DS and DNSKEY
RRsets. Its `DnssecLookupResult` distinguishes `FOUND`,
`AUTHORITATIVE_ABSENT`, and `UNAVAILABLE`, so authenticated absence cannot be
confused with a transport or collection failure. The positive-chain validator deliberately
provides no network-backed implementation; the production resolver does not
yet retain the per-exchange evidence this interface requires.

### RFC 4035 authentication order

`DnssecPositiveChainValidator` authenticates the positive graph in this order:

1. Select every active anchor for the requested anchor zone and class, match
   the anchor DS records to received root DNSKEY candidates, and authenticate
   the root DNSKEY RRset with a matched key.
2. For each explicit child-zone link on a relevant answer path, authenticate
   the child's DS RRset with the already authenticated parent DNSKEY RRset.
3. Match that authenticated DS RRset to child DNSKEY candidates, authenticate
   the child DNSKEY RRset with at least one matched key, and only then promote
   the complete authenticated child DNSKEY RRset for signatures in that zone.
4. Authenticate every ordered CNAME and terminal-answer RRset with the keys of
   the deepest explicitly linked zone that contains its owner. Evidence cannot
   claim an ancestor authority to skip a declared child delegation.

This is the RFC 4035 parent-DS to child-DNSKEY chain. A missing DS RRset is not
treated as an insecure delegation in this scope because that decision requires
an authenticated denial proof. A wildcard-reconstructed signature likewise
cannot become `SECURE` until its closest-encloser and next-closer proof is
validated.

The returned secure expiry is the earliest required RRSIG expiration, parent
chain expiry, and finite anchor validity end. It is cryptographic provenance
for later cache work, not a cache lifetime: ordinary TTL aging and cache
eligibility are supplied by
[ADR 0038](0038-authenticated-denial-cache-and-client-dnssec-state.md).

### Deterministic candidate aggregation

`DnssecRrsetValidator` sorts the supplied records, signatures, and DNSKEYs
deterministically; enforces RRset owner, type, class, and authoritative-zone
shape; and tries every relevant RRSIG/DNSKEY pair within the shared budget.
Direct-owner signatures are attempted before wildcard-reconstructed
signatures because only the former can complete a positive path without a
separate denial proof.
Signatures for a different owner, class, covered type, signer, algorithm, or
key tag do not become false cryptographic failures for an unrelated pair.

Consistent with RFC 6840, any supported valid candidate is sufficient even if
another offered candidate is invalid or unsupported. If no candidate
validates, an applicable indeterminate condition takes precedence over an
invalid candidate so an unsupported local capability cannot be reported as a
definitive bogus signature. That fallback is preserved while a supported
DS-matched key attempts DNSKEY self-authentication; a failing supported path
cannot erase another path that the local profile cannot evaluate. Unknown-key
signatures with no applicable authenticated key are ignored; absence of any
usable applicable signature is reported as missing required RRSIG evidence.
Limit exhaustion always remains `INDETERMINATE`.

### One bounded validation budget

`DnssecValidationBudget` is shared by the complete graph. It charges each DS
or DNSKEY lookup before dispatch, each accepted client-visible CNAME hop, and
the deepest authenticated delegation path. Its embedded `DnssecCryptoBudget`
charges DS input bytes, signature input bytes, and verification attempts.
Existing immutable limits also cap RRset, DNSKEY, DS, and RRSIG counts and key
sizes. Reaching any bound produces `VALIDATION_LIMIT_EXCEEDED`; it never
restarts with an unbounded budget or downgrades the answer to unsigned success.

The answer list must form one ordered chain from the original QNAME. Every
CNAME owner and target is checked, cycles and extra or misplaced terminal data
are rejected, every cross-zone target must name an authenticated authoritative
zone, and the final RRset must match the concrete QTYPE. The
`secure-cross-zone-cname` fixture proves a signed alias in `example.test.` can
lead to a separately authenticated signed terminal RRset in `other.test.`.

### Scope boundary

The positive-chain validator is an offline-evidence library. It does not change
`IterativeResolverEngine`, which continues to use ordinary `DO=0`/`CD=0`
queries. It does not introduce a runtime mode, set client `AD`, consume client
`CD` or `DO`, attach validation state to caches, or make a network validation
subquery. Generated client responses remain unauthenticated and clear `AD`.

Authenticated insecure-delegation proofs, wildcard denial proofs, NSEC and
NSEC3 denial and opt-out handling, validation-aware cache provenance and
expiry, and complete client `AD`/`CD`/`DO` projection land in DNSSEC denial/cache/presentation. Real
transport and warm-cache evidence, fuzz and adversarial gates, telemetry,
alerts, dashboards, and the anchor-operations runbook remain DNSSEC runtime evidence integration.

### Deterministic acceptance evidence

The offline hierarchy now exercises complete positive-chain outcomes for a
secure answer, signed cross-zone CNAME, tampered signature, DS mismatch,
missing RRSIG, expired and not-yet-valid signatures, unsupported algorithm,
and two-anchor rollover. Boundary tests distinguish authoritative DNSKEY
absence from unavailable evidence, prove exact subquery and delegation-depth
limits, reject an ancestor-signed leaf that skips declared delegations, prefer
a direct-owner signature under a one-attempt budget, preserve unsupported
candidate fallback, and ensure a valid wildcard signature remains
indeterminate before denial validation. Rollover tests cover either active
anchor alone, a failing candidate beside a valid anchor, and no active anchor.
Candidate tests cover deterministic permutations and the RFC 6840
any-valid-candidate rule.

These tests use synthetic test-only keys. The production manifest contains
public trust-anchor material and provenance only; no fixture private key enters
a production resource or artifact.

## Consequences

Later runtime integration has an explicit source contract and a fail-closed,
bounded positive-chain implementation instead of having to infer validation
from record presence. Manual, multi-anchor overlap is reproducible and
reviewable, and secure results carry the earliest cryptographic expiry needed
by the future cache layer.

The resolver is still non-validating in production. The denial and cache layer adds the denial,
cache, and client-projection components, but they remain disconnected from the
iterative resolver until the DNSSEC runtime evidence integration live-evidence gate is complete.

## References

- [RFC 4034: Resource Records for the DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc4034.html)
- [RFC 4035: Protocol Modifications for DNSSEC](https://www.rfc-editor.org/rfc/rfc4035.html)
- [RFC 6840: DNSSEC Implementation Notes](https://www.rfc-editor.org/rfc/rfc6840.html)
- [RFC 9718: DNSSEC Trust Anchor Publication for the Root Zone](https://www.rfc-editor.org/rfc/rfc9718.html)
- [IANA root trust anchors and rollover status](https://www.iana.org/dnssec/files)
