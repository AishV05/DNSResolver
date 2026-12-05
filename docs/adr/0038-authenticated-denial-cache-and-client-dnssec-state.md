# ADR 0038: Authenticate denial and preserve DNSSEC state through cache and presentation

## Status

Accepted

## Context

[ADR 0037](0037-pinned-trust-anchors-and-positive-dnssec-chains.md) can
authenticate positive RRsets through a pinned root trust anchor, but a
validator also needs authenticated nonexistence before it can accept
`NXDOMAIN`, `NODATA`, a wildcard expansion, or an insecure delegation. Record
presence is insufficient: the relevant NSEC or NSEC3 RRset must be signed by
an authenticated zone key, prove the exact negative statement, and expire no
later than every signature in its chain.

DNSSEC state must also survive caching without becoming a mutable flag. An
ordinary cache hit cannot later be relabeled secure, and a cryptographic proof
must never outlive its signature merely because the data TTL is longer.
Finally, client `AD`, `CD`, and EDNS `DO` affect presentation and failure
handling; none authorizes trust in an upstream `AD` bit.

## Decision

### Bounded authenticated denial

`DnssecDenialValidator` accepts one explicit denial purpose:

- `NXDOMAIN`;
- exact-name `NODATA`;
- positive wildcard expansion;
- wildcard `NODATA`; or
- authenticated insecure delegation.

Every supplied proof is represented as an RRset plus its RRSIG records. The
validator checks the proof owner, class, authoritative zone, bounded record
counts, signature, and expiration against an already authenticated zone
DNSKEY RRset before interpreting its bitmap or interval.

For NSEC, an exact-name no-data proof must exclude the requested type and
`CNAME`. Name error requires authenticated coverage of the missing name, an
exact closest encloser, and authenticated coverage of the corresponding
wildcard. Wildcard expansion requires coverage of the next-closer name;
wildcard no-data additionally requires the exact wildcard bitmap. A proof is
not allowed to cross an ancestor delegation or DNAME boundary. Authenticated
insecurity requires a delegation bitmap containing `NS` and excluding both
`DS` and `SOA`.

For NSEC3, all proofs selected for one path use the same algorithm,
iterations, and salt. The initial profile supports SHA-1 algorithm 1 and the
configured iteration ceiling, which defaults to zero extra iterations.
Owner hashes use strict 32-digit base32hex encoding and 20-byte SHA-1 values.
Closest-encloser, next-closer, wildcard, and exact-type rules mirror the NSEC
rules. Opt-Out can establish only an explicitly observed insecure delegation;
it cannot establish a generic secure name error or wildcard result.

Each SHA-1 invocation is charged before it runs against the request-wide
`maxNsec3Hashes` budget. Hashes of the same canonical name under one parameter
set are memoized without refunding earlier work. Unsupported authenticated
parameters or exhausted work yield `INDETERMINATE`, not unsigned success.

`DnssecDenialChainValidator` first authenticates the denial zone's DNSKEY
RRset through the same pinned-anchor DS-to-DNSKEY chain used for positive
answers. It then checks the denial proof under the same request budget and one
captured evaluation time. The returned expiry is the earliest of the zone
chain and selected denial signatures. A successful no-data, name-error, or
wildcard proof is `SECURE`; only a proved no-DS delegation is `INSECURE`.

When an RRSIG reconstructs a wildcard owner in a positive chain,
`DnssecPositiveChainValidator` requires the matching authenticated wildcard
denial request in the same validation transaction. A valid wildcard signature
without that proof remains `INDETERMINATE` and never becomes `SECURE`.

### Cache provenance and expiry

Positive and negative caches retain an immutable `DnssecCacheProvenance`
only through their validation-specific insertion APIs. It contains only a
cacheable `SECURE` or authenticated-`INSECURE` state, a finite proof kind, and
the absolute cryptographic expiry. `BOGUS` and `INDETERMINATE` cannot be
converted to provenance.

Validated positive entries expire at the earliest ordinary RRset TTL,
configured positive cap, and cryptographic expiry. Validated negative entries
also require the relevant SOA, a matching NSEC or NSEC3 denial record, and an
RRSIG. They retain and age those Authority proof records. Their lifetime is
the minimum of the RFC 2308 SOA lifetime, configured negative cap, every
retained proof TTL, and cryptographic expiry. Monotonic time controls cache
aging; the absolute proof expiry is used only when the entry is committed.

Legacy cache APIs remain for `DISABLED` compatibility, but validated lookup
APIs never return a legacy entry. Failed validation does not mutate either
cache. CNAME-bearing negative answers remain deliberately uncacheable until
the final-name negative transaction is represented by the live resolver
adapter.

The provenance and projection value types are not cryptographic capabilities:
trusted resolver code can construct them and can pair them with arbitrary
messages. They are therefore transaction components, not an authority
boundary on their own. DNSSEC runtime evidence integration must pass only the exact records selected by
the same validation transaction; negative-cache insertion additionally drops
denial RRsets that lack a matching retained RRSIG.

### Client response projection

`DnssecResponseProjector` applies the local result after ordinary response
sanitization:

| Client/result | Projection |
| --- | --- |
| `CD=0`, `SECURE` | Return the validated response. Set `AD` only when the client signaled DNSSEC awareness with EDNS `DO=1` or query `AD=1`. |
| `CD=0`, `INSECURE` | Return the authenticated-insecure response with `AD=0`. |
| `CD=0`, `BOGUS` or `INDETERMINATE` | Return an empty sanitized `SERVFAIL`; disclose no failed data. |
| `CD=1` | Return otherwise safe data with `AD=0`; this does not authorize a cache insertion. |
| `DISABLED` | Preserve non-validating behavior and clear `AD`. |

When client `DO=0`, DS, RRSIG, NSEC, DNSKEY, NSEC3, NSEC3PARAM, CDS, and
CDNSKEY records are removed from presentation unless the question explicitly
requests that DNSSEC type. Client `DO` changes presentation, not whether
`REQUIRED` validation occurs. Upstream `AD` remains untrusted and is never
copied.

### Runtime boundary

These are bounded validation, cache, and response-projection components.
`IterativeResolverEngine` still does not retain a per-exchange DNSSEC evidence
graph, still selects the ordinary `DO=0`/`CD=0` query factory, and does not
invoke these validators or the projector. Consequently the shipped listener
still operates in its pre-DNSSEC non-validating mode and never asserts `AD`.

DNSSEC runtime evidence integration owns the real UDP/TCP evidence adapter, runtime mode/configuration,
complete CNAME-to-negative transaction assembly, warm-cache parity, fixed
cardinality telemetry, fuzz/adversarial operation gates, and the anchor
maintenance runbook. Runtime activation is prohibited until those pieces can
prove that validation, cache commit, and presentation are one transaction.

## Consequences

The repository can now classify signed NSEC/NSEC3 denial and authenticated
insecurity without trusting record presence, can combine wildcard signatures
with their required nonexistence proof, and can represent cache and
client-projection state without accepting `BOGUS` or `INDETERMINATE` as a
cacheable result. Work and expiry remain bounded across the complete offline
chain. The future runtime adapter remains responsible for binding that result
to the exact response records it validated.

The cost is an explicit evidence model and separate validated-cache APIs. The
current algorithm profile remains deliberately incomplete, automatic RFC 5011
anchor maintenance remains out of scope, and none of this is a production
DNSSEC claim before DNSSEC runtime evidence integration activates and exercises the live path.

## References

- [RFC 4035: Protocol Modifications for DNSSEC](https://www.rfc-editor.org/rfc/rfc4035.html)
- [RFC 5155: DNSSEC Hashed Authenticated Denial of Existence](https://www.rfc-editor.org/rfc/rfc5155.html)
- [RFC 6840: DNSSEC Implementation Notes](https://www.rfc-editor.org/rfc/rfc6840.html)
- [RFC 9276: Guidance for NSEC3 Parameter Settings](https://www.rfc-editor.org/rfc/rfc9276.html)
