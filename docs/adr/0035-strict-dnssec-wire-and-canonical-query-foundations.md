# ADR 0035: Establish strict DNSSEC wire and canonical-query foundations

## Status

Accepted

## Context

[ADR 0034](0034-dnssec-validation-contract.md) fixes the eventual DNSSEC
validation states, limits, flag behavior, and delivery boundaries. DNSSEC contract does
not, however, give production code a safe representation of DNSSEC RDATA or
the canonical bytes that later cryptographic checks must consume.

DS, DNSKEY, RRSIG, NSEC, and NSEC3 records cross the same untrusted wire
boundary as every other DNS record. Their length-prefixed fields, embedded
names, type bit maps, and opaque cryptographic material must be bounded before
later code can reason about them. At the same time, rejecting an unknown
algorithm number during structural decoding would make algorithm agility a
parser concern and could turn a supported future identifier into malformed
DNS.

The resolver also needs a way to request DNSSEC material without accidentally
activating validation early. Setting `CD=1` is safe only when the returned data
will be validated before it is trusted. Connecting that query shape to the
ordinary iterative path before chain validation exists would expose raw bogus
data to code that still treats structurally valid answers as usable.

## Decision

### Strict, immutable DNSSEC wire models

The wire/canonical foundation adds structural models for DNS RR types 43 (DS), 46 (RRSIG), 47
(NSEC), 48 (DNSKEY), and 50 (NSEC3). Decoding consumes exactly the declared
RDLENGTH, represents every numeric wire field as an unsigned value in a Java
type that can hold it, and defensively owns every variable-length byte field.
Encoding a decoded value produces the same structural RDATA without retaining
packet-relative offsets.

The models preserve unknown DNSSEC algorithm, digest, NSEC3 hash, and DNSKEY
protocol values as their numeric wire values. Structural decoding does not
consult the future IANA-derived supported-algorithm profile and does not ask a
JCA provider whether it recognizes an identifier. DNSKEY protocol values other
than 3 are structurally representable but are unusable for signature
verification; The cryptographic layer must reject or skip such keys. NSEC3's defined flag mask
and generic wire-field bounds remain structural checks. Algorithm-specific
digest, key, and signature formats or lengths, plus cryptographic support
decisions, also belong to DNSSEC cryptographic primitives. Thus an unknown algorithm can carry an
empty opaque field through this structural layer and will eventually produce
an explicit `INDETERMINATE` result rather than a wire-format error.

RRSIG Signer's Name and NSEC Next Domain Name are decoded as complete,
root-terminated names inside their RDATA. Compression pointers are rejected in
both fields as required by RFC 4034. Truncation, a reserved label form, an
overlong label or name, a name that does not terminate inside RDLENGTH, an
impossible length, or bytes not consumed by the complete record layout produces
a bounded format failure rather than a partial model.

NSEC and NSEC3 share the type-bit-map block rules but not the same empty-field
rule. Each present block has a strictly increasing window number, a length from
1 through 32, enough bytes for that declared length, at least one set type, and
no trailing zero octet. Bits for type zero, QTYPEs, and meta-types are retained
for structural round-trip but omitted from the semantic zone-data set.
Programmatic encoders cannot introduce them. NSEC requires at least one block.
RFC 6840 section 6.4 corrects RFC 5155 so an NSEC3 record for an empty
non-terminal may have no type-bit-map blocks; the decoder therefore accepts an
empty NSEC3 bitmap. NSEC3 still requires a next-hash length from 1 through 255,
exact salt and hash lengths, and zero for every undefined flag bit.

These five record types are structurally checked at the general packet/RDATA
boundary rather than only after a validation mode is selected. Consequently,
a packet containing malformed DNSSEC RDATA that was formerly carried as an
opaque byte string can now be rejected even though the resolver remains
non-validating. This is a deliberate, narrow parsing hardening: it does not
authenticate a record, select an algorithm, follow a proof, change a security
state, or make a cache entry eligible. Structurally valid DNSSEC records with
unknown algorithms remain parseable. `DISABLED` compatibility means the
ordinary resolution behavior for structurally valid traffic remains unchanged;
it is not a promise to preserve acceptance of malformed known record formats.

### Canonical names and RRsets

Canonical DNS names are derived from wire labels, not locale-sensitive strings
or Unicode transformations. They are fully expanded and root-terminated;
only octets for ASCII `A` through `Z` are folded to lowercase. Canonical name
ordering compares labels from the root toward the owner, compares label octets
as unsigned values, and sorts an absent octet before a zero octet.

Canonical RRset construction requires a non-empty set with one canonical owner
name, type, and class. It rejects mixed identities and duplicate canonical
RDATA. Records are ordered by canonical RDATA as left-justified unsigned octet
sequences, and every emitted RR uses the covering RRSIG's Original TTL supplied
by the caller rather than a received or cache-aged TTL. Embedded names in
known name-bearing RDATA are expanded and ASCII-folded where the DNSSEC
canonical-form rules require it.

RFC 6840 section 5.1 corrects the older canonical type list: the RRSIG Signer's
Name is folded to lowercase, HINFO contains no domain name to fold, and the
NSEC Next Domain Name is left in its received case in canonical RDATA. The NSEC
name is still interpreted case-insensitively when used in canonical DNS name
ordering. Wildcard owner reconstruction from the RRSIG Labels field is
deliberately absent; The cryptographic layer owns that signature-input rule.

Canonicalization is deterministic for every input ordering and does not
perform hashing, key-tag calculation, DS matching, signature verification,
signature-time evaluation, denial proof evaluation, or trust-chain building.
The canonical RRset exposes the concatenated RR wire sequence that forms the
RRset portion of a later RRSIG digest input; it does not include the RRSIG
metadata prefix or perform the digest itself.

### Bounded work at the structural boundary

Every variable-length field is bounds-checked before it is copied or retained.
Malformed-input tests cut each record at field boundaries and exercise bad
lengths, forbidden pointers, label limits, bitmap window ordering, zero and
oversized bitmap lengths, truncated blocks, trailing zero octets, NSEC3 salt
and hash overruns, reserved flags, duplicate RRsets, and defensive-copy
behavior. Unknown identifier cases are positive structural controls.

The immutable limits accepted in DNSSEC contract remain the ceilings for later
request-wide validation work. the wire/canonical foundation's decoders and canonicalizer expose
bounded, deterministic units that can be charged before cryptographic work;
they do not create a second unbounded retry or allocation budget. DNSSEC cryptographic primitives-D
must charge records, bytes, signature attempts, key material, and subqueries
to one request before performing the corresponding work. Exhaustion will map
to `VALIDATION_LIMIT_EXCEEDED`, not to an unsigned success.

### Opt-in validating-query shape and upstream assertions

`ResolverQueryFactory.create(DnsQuestion)` retains the existing ordinary query
shape: `RD=0`, `CD=0`, `AD=0`, EDNS version 0 with a 1,232-byte UDP payload,
`DO=0`, and no EDNS options.

`ResolverQueryFactory.createForDnssecValidation(DnsQuestion)` is a separate,
opt-in primitive. It sets exactly `CD=1` in the DNS header and exactly `DO=1`
in the EDNS flags while retaining `RD=0`, `AD=0`, EDNS version 0, the
1,232-byte UDP payload, and no options. Serialized-wire tests, rather than only
object-field tests, fix this contract.

`UpstreamDnsClient` continues to correlate and validate the complete UDP or
TCP response, then clears an upstream `AD` bit before returning the
`DnsMessage`. It preserves the other accepted header flags, sections, and EDNS
state. The upstream `DO` value is never treated as validation evidence.

The `IterativeResolverEngine` continues to call only the ordinary query
factory. No runtime mode selects the validating factory, no resolver branch
consumes the typed records as proof, and no client-response or cache behavior
changes in DNSSEC wire/canonical foundations. The new factory is not enabled
until all returned material can be validated before trusting it.

### Scope boundary

The wire/canonical foundation establishes representation, canonicalization, malformed-input
rejection, and query primitives only. In particular, it does not implement:

- DS digest generation or comparison, DNSKEY key tags or algorithm-specific
  key decoding;
- RRSIG cryptography, serial-time windows, key selection, or wildcard owner
  reconstruction, which belong to DNSSEC cryptographic primitives;
- trust anchors, positive chain construction, bounded key discovery, CNAME
  chain validation, or rollover processing, which belong to DNSSEC positive-chain validation;
- authenticated NSEC/NSEC3 denial, opt-out decisions, validation-aware cache
  provenance, or client `AD`/`CD`/`DO` behavior, which belong to DNSSEC denial/cache/presentation; or
- the real-transport, warm-cache, fuzz, telemetry, alert, dashboard, and
  runbook evidence reserved for DNSSEC runtime evidence integration.

## Consequences

Later cryptographic code receives deterministic, immutable, compression-free
inputs and cannot confuse an unknown identifier with malformed framing.
Canonical RRset bytes have one documented duplicate and TTL policy, and
validating queries cannot be selected accidentally through a boolean hidden in
the ordinary factory API.

The general parser becomes stricter for malformed DNSSEC RDATA even while the
runtime is non-validating. That compatibility change is limited to structural
invalidity and is covered by deterministic rejection tests. It is not evidence
of source authentication. Until DNSSEC cryptographic primitives-E connect cryptography, chains,
denial, cache provenance, and client flags, all resolver answers remain
unauthenticated and generated client responses keep `AD=0`.

## References

- [RFC 4034: Resource Records for the DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc4034.html)
- [RFC 4035: Protocol Modifications for the DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc4035.html)
- [RFC 5155: DNS Security (DNSSEC) Hashed Authenticated Denial of Existence](https://www.rfc-editor.org/rfc/rfc5155.html)
- [RFC 6840: DNSSEC Implementation Notes](https://www.rfc-editor.org/rfc/rfc6840.html)
- [RFC 6891: Extension Mechanisms for DNS (EDNS(0))](https://www.rfc-editor.org/rfc/rfc6891.html)
- [IANA DNSSEC algorithm registries](https://www.iana.org/assignments/dns-sec-alg-numbers)
