# DNS data-plane threat model

## Purpose and status

This document defines the security boundary and acceptance contract for the
DNS data plane. It describes the supported controls and their evidence. The
wire decoder, exchange correlation, resolver semantics, cache integrity, and
adversarial operations are covered by the corresponding sections below.
The cache and alias-policy integrity controls complete the cache boundary;
adversarial operations complete the proof, interoperability, and privacy-safe
operational evidence.

The DNSSEC validation target extends this model. The DNSSEC contract accepts
the modes, states, flag behavior, resource-bound categories, anchor lifecycle,
and deterministic signed fixtures only. The wire/canonical foundation provides the structural
foundation: strict DNSSEC RDATA models, canonical names and RRsets, an opt-in
validating-query shape, and upstream `AD` stripping. It does not connect those
pieces to recursive validation. The cryptographic layer provides bounded primitives
and a versioned algorithm subset without selecting keys, building a chain, or
changing resolver behavior. The positive-chain validator uses a reviewed, manually pinned IANA root
anchor set and bounded positive-chain validation over an injected authoritative
evidence graph. Authenticated denial, validation-aware caching, and client
DNSSEC projection remain bounded components; incomplete evidence is rejected.
The live adapter and operational proof are described separately below.

The service remains a private educational resolver. It must be protected by a
firewall or ACL and must not be exposed as a public open resolver. The model
assumes that transport allow-lists reduce who can send traffic; they do not
make the bytes sent by an allowed client trustworthy.

## Security objectives and assets

The resolver protects the following assets:

- **Availability:** every accepted packet consumes bounded CPU, memory, stack,
  sockets, and worker time.
- **Answer integrity:** a reply is derived only from the matching client query,
  a validated upstream exchange, or validated cache state.
- **Cache integrity:** malformed, mismatched, out-of-bailiwick, or semantically
  unrelated records never become cache entries.
- **Policy integrity:** a blocked client question cannot reach cache or
  recursion, and policy state remains outside the DNS wire trust boundary.
- **Confidentiality:** tokens, client addresses, queried names, packet bodies,
  and arbitrary parser errors do not enter health output or metric labels.

Runtime DNSSEC validation is not currently activated. Strict parsing,
response correlation, delegation checks, and the isolated cryptographic
candidate checks reduce ambiguity at their respective boundaries. The positive-chain validator's
offline validator can establish a positive path to a pinned trust anchor for a
complete injected evidence graph. The denial validator can also authenticate signed denial
and carry successful state into cache and presentation objects. There is still
no runtime data-source adapter, so these components cannot authenticate the
resolver's live answers. None of them may be described as providing production
DNSSEC authentication.

## Trust boundaries

| Boundary | Input classification | Required treatment |
| --- | --- | --- |
| Client to UDP/TCP listeners | Untrusted, including allow-listed clients | Apply transport size/deadline/admission bounds, then perform bounded parsing before policy, cache, or recursion |
| Wire bytes to protocol objects | Untrusted structured input | Check every read, count, label, compression pointer, name length, RDLENGTH, and OPT invariant before constructing a usable message |
| Resolver to an upstream server | Untrusted network exchange | Use a fresh transaction, bounded attempts and deadlines, and exact response correlation |
| Upstream bytes to resolver state | Untrusted even when source and ID match | Parse and validate structure and semantics before following a referral, accepting an answer, or deriving a negative result |
| DNSSEC RDATA to structural models and canonical RRsets | Untrusted structured input; DNSSEC wire/canonical foundations bounds this layer without authenticating it | Decode exact DS/DNSKEY/RRSIG/NSEC/NSEC3 layouts, forbid compression where required, preserve unknown identifiers, reject malformed bit maps and duplicate RRsets, and use the covering RRSIG Original TTL in canonical output |
| Structural DNSSEC data to a primitive cryptographic check | Untrusted candidate key, digest, signature, name, and time input | Apply the versioned cryptographic layer profile and shared crypto budget; distinguish valid, not-applicable, invalid, and indeterminate candidates without claiming an overall validation state |
| Pinned root trust-anchor manifest to validator | Reviewed configuration derived outside the query path | Verify the complete manifest digest and strict schema; retain RFC 9718/IANA XML, CMS, and CA-bundle provenance; filter validity with an injected clock; support reviewed multi-anchor overlap; and change it only through a versioned release |
| Authoritative DNSSEC evidence graph to positive validation result | Untrusted DS, DNSKEY, RRSIG, zone-link, CNAME, and answer evidence | Preserve the authoritative zone and typed lookup outcome; authenticate parent DS before child DNSKEY; try all relevant candidates within one request budget; validate every alias and terminal RRset; and never downgrade unavailable, unsupported, malformed, or exhausted work to unsigned success |
| Denial proof and positive result to runtime decision | Validated state derived from bounded evidence | Authenticate the proof zone through the pinned chain; verify exact NSEC/NSEC3 semantics and expiry; attach finite provenance; and apply the local client flag matrix only after a complete result |
| Validated response to cache | Derived state, not an independent authority; provenance is not an unforgeable capability | Bind the exact records selected by one validation transaction before cache insertion; then retain only understood roles with RRset-specific bounded TTLs and proof-expiry caps |
| Policy snapshot to query path | Authenticated and fully validated by the separate control-plane contract | Read only the active immutable evaluator; perform no database, HTTP, or file I/O on a query thread |
| Cache to client response | Previously validated but potentially expired state | Recheck expiry and preserve the current client ID, flags, question, transport, and EDNS response contract |
| Runtime to operators | Sensitive operational state | Export fixed-cardinality counters and sanitized health state, never packet-derived labels or exception text |

The cache is inside the process boundary, but cache entries are trustworthy only
because of their validation provenance. A record does not become safe merely
because it has crossed into an in-memory object.

## Adversaries and failure assumptions

The design accounts for:

- a buggy or malicious private client sending truncated packets, hostile
  header counts, compression cycles, invalid pointers, oversized names, or
  connection-fragmentation patterns;
- a forged, delayed, duplicated, or unrelated UDP response, including an
  off-path sender guessing part of a transaction;
- a malicious, compromised, or misconfigured authoritative server returning
  malformed records, unrelated questions, unsafe glue, referral loops, CNAME
  loops, inconsistent RRsets, or abusive TTLs;
- an on-path party able to observe or modify classic DNS traffic; and
- accidental corruption and implementation bugs that exercise the same paths.

Network ACLs, connected UDP sockets, source-port entropy, transaction IDs, and
exact question matching are defense in depth. None is a substitute for DNSSEC
against an on-path attacker. Volumetric DDoS absorption, a compromised host or
JVM, and malicious platform administrators remain outside the project scope.
Cryptographic DNS data authentication is outside the completed DNS data-plane baseline
milestone and remains absent at runtime until the later DNSSEC validation work gates land.

## Supported protocol profile

This is the DNS data-plane baseline completion contract. The second column records the baseline
observed at the start of initial safety baseline so that documentation does not imply that the
target controls already exist.

| Area | initial safety baseline baseline | DNS data-plane baseline completion gate |
| --- | --- | --- |
| Client transport | Private UDP and DNS-over-TCP with admission and size limits | Preserve both transports; all parsing and failure semantics remain transport-neutral above framing |
| Message shape | The server rejects response-shaped, zero-question, and multi-question messages after parsing | Accept exactly one standard `QUERY`; return bounded protocol errors before policy, cache, or upstream work |
| Opcode | Non-zero opcodes return `NOTIMP` | Continue to support opcode 0 only |
| Question class | Numeric QCLASS values can reach recursion | Recursively process `IN` only; return `NOTIMP` for other classes and never cache or forward them. OPT's CLASS field remains the EDNS UDP payload size, not QCLASS |
| Question type | A numeric QTYPE is carried without an explicit support boundary | Carry ordinary single-response QTYPE values. Return `NOTIMP` for `AXFR` and `IXFR`. Structurally validate and normalize every RDATA form that can contain compressed names before reserialization. wire decoder covers the common `NS`, `CNAME`, `PTR`, `MX`, `SOA`, `DNAME`, and `SRV` layouts plus legacy name-bearing RFC 3597-era layouts (`MD`, `MF`, `MB`, `MG`, `MR`, `MINFO`, `RP`, `AFSDB`, `RT`, `SIG`, `PX`, `NXT`, `NAPTR`, `KX`, and `A6`), and validates fixed-size `A`/`AAAA` plus the `OPT` pseudo-record. Newer unknown RDATA is opaque under the RFC 3597 no-compression contract and never drives referrals, aliases, or negative caching |
| EDNS | One root-owned OPT and EDNS version handling exist | Accept at most one root-owned OPT in Additional, negotiate version 0, bound its complete option area, return `BADVERS` for other versions, and never copy client options blindly into a response |
| Name compression | Names are decoded, but pointer cycles and expanded-name limits are not yet a proven invariant | Check pointer targets, track visited offsets or an equivalent strict hop bound, reject cycles and reserved label forms, enforce label length 63 and expanded wire-name length 255, and terminate in bounded work |
| Upstream correlation | Transaction ID and QR are checked; UDP waits past a wrong ID | Send iterative queries with `RD=0`; use a fresh unpredictable transaction ID and source port; require source endpoint, QR, opcode, a clear reserved bit, supported EDNS/RCODE state, and exactly one echoed question matching QNAME case-insensitively plus QTYPE and QCLASS. A mismatch is never accepted or cached |
| Delegation | The first Additional `A` record can be used as glue | Select the closest strict-descending delegation for the question. Accept only linked `A`/`AAAA` glue for in-bailiwick NS targets, skip an in-bailiwick target with no glue, ignore Additional addresses for out-of-bailiwick targets, and resolve those targets independently from the roots under shared bounds |
| Aliases | A non-empty Answer section is treated as terminal | Require authoritative, owner/type/class-relevant answers. Follow and return the complete relevant CNAME chain with visited-name and hop bounds, restart split-chain target resolution from the roots, and reject loops, conflicts, and unrelated terminal answers |
| Cache | A response can be cached using the first answer TTL | Cache only validated RRsets with their own effective TTLs; derive negative entries only from a validated SOA and never cache data from a failed transaction |
| DNSSEC | The EDNS DO flag can be represented, but the resolver does not validate DNSSEC | The default remains explicitly non-validating. The runtime contract is fail-closed; structural parsing, bounded cryptographic checks, pinned anchors, denial proofs, cache provenance, and client projection are separate controls. The iterative engine uses ordinary `DO=0`/`CD=0` queries by default, never asserts client `AD` without validation, and rejects incomplete evidence |

This profile does not add zone transfer, dynamic update, DNS-over-TLS,
DNS-over-HTTPS, public-recursive service, or authoritative service.

## DNSSEC target contract

The future DNSSEC runtime has two modes. `DISABLED` preserves the current
non-validating behavior and always clears response `AD`. `REQUIRED` validates
all data covered by a configured trust anchor and fails closed when a client
with `CD=0` cannot receive an accepted result. DNSSEC contract introduces only
framework-free contract values and offline fixtures. The wire/canonical foundation adds strict
structural and canonical representations plus non-runtime query primitives; it
does not introduce a runtime setting or make either mode active. The cryptographic layer adds
only cryptographic candidate primitives. It still does not introduce a runtime
setting, choose a trust anchor, or make either mode active. The positive-chain validator adds a
manually pinned anchor set and can classify a complete injected positive
evidence graph, but it has no resolver data-source adapter and still does not
make either runtime mode active. The denial and cache layer adds chain-authenticated NSEC/NSEC3
denial, proof-aware cache APIs, and the response-projection matrix without
activating the live path.

Every validation attempt has one explicit state:

| State | Target meaning |
| --- | --- |
| `SECURE` | Every relevant RRset and proof has a complete cryptographic path to a configured trust anchor |
| `INSECURE` | A validated parent NSEC/NSEC3 proof establishes a real delegation with no DS RRset |
| `BOGUS` | Data expected to validate fails a required digest, signature, name, time, or denial-proof check |
| `INDETERMINATE` | The local supported profile or finite work budget cannot produce a definitive secure/insecure decision |

Missing DS data alone is not an insecure-delegation proof. Neither are missing
signatures, an unsupported algorithm, a high-cost NSEC3 parameter, or resource
exhaustion. This project deliberately classifies those unprovable cases as
`BOGUS` or `INDETERMINATE` rather than allowing an implementation gap to
downgrade a signed chain.

The wire/canonical foundation's opt-in validating-query factory sets `DO=1` and `CD=1`, keeps
`RD=0` and `AD=0`, and emits EDNS version 0 with the existing 1,232-byte UDP
payload and no options. The ordinary iterative engine does not call it.
`UpstreamDnsClient` clears upstream `AD` after either UDP or TCP completion;
that assertion is never validation evidence. When later integration connects the
factory, the resolver will validate locally. Client `DO` controls whether
DNSSEC authentication records are presented, not whether `REQUIRED` validation
occurs. A client response may set `AD` only when all relevant Answer RRsets and
Authority proofs are authentic and the request indicated DNSSEC awareness by
setting `DO` or `AD`.

The The wire/canonical foundation boundary owns immutable DS, DNSKEY, RRSIG, NSEC, and NSEC3
models. Unknown algorithm, digest, and hash identifiers survive structural
decoding so later profile logic can classify them explicitly. RRSIG Signer's
Name and NSEC Next Domain Name reject compression. Present type-bit-map blocks
must use increasing windows, lengths from 1 through 32, exact bounds, and no
trailing zero octet; NSEC requires a block, while RFC 6840 permits an empty
NSEC3 bitmap for an empty non-terminal. Canonical names use expanded wire
labels, ASCII-only case folding, and root-outward ordering. Canonical RRsets
reject mixed identities and duplicates, sort unsigned canonical RDATA, and use
the covering signature's Original TTL. Per RFC 6840, RRSIG Signer's Name is
folded but NSEC Next Domain Name is not folded in canonical RDATA.

Those formats are checked by the general packet parser. A malformed DNSSEC
record can therefore fail structural parsing even while validation is not
active, instead of passing through as opaque data. This hardening does not
select an algorithm, verify a signature, establish a denial proof, assign a
validation state, or authorize a cache mutation.

the cryptographic layer's immutable `dnssec-crypto-v1` profile enables only algorithms 8
(RSA/SHA-256), 13 (ECDSA P-256/SHA-256), and 15 (Ed25519), plus DS digest
types 2 (SHA-256) and 4 (SHA-384). It deliberately omits current IANA
implementation requirements and reports that incompleteness through the
profile API. Unsupported identifiers produce an indeterminate primitive
outcome; malformed supported key, digest, or signature encodings produce an
invalid outcome. Exact registry provenance, source hashes, JCA mappings, wire
lengths, and omissions are recorded in the
[v1 algorithm manifest](dnssec-algorithm-profile-v1.md).

DNSKEY key tags and DS input follow RFC 4034. DS comparison requires matching
candidate metadata and a constant-time digest comparison. Signature time uses
an injected clock, unsigned 32-bit serial arithmetic, and symmetric bounded
skew. RRSIG verification reconstructs the wildcard owner when required by the
Labels field and reports the owner it actually checked. One shared crypto
budget charges digest bytes plus signature bytes and attempts before work.
DNSSEC positive-chain validation wraps it in one request budget for validation subqueries, CNAME hops,
and delegation depth. Its candidate selector applies deterministic ordering,
tries every relevant authenticated key within that budget, and accepts any
supported valid candidate. A valid primitive outcome alone does not establish
`SECURE`, and wildcard signature validity does not replace the denial validator's
authenticated closest-encloser and next-closer proof.

The required-mode response matrix is:

| Client request and result | Target response and cache effect |
| --- | --- |
| `CD=0`, `SECURE` | Return validated data; `AD` follows the complete-authentication and DNSSEC-awareness rule |
| `CD=0`, `INSECURE` | Return the authenticated-insecure data with `AD=0` |
| `CD=0`, `BOGUS` or `INDETERMINATE` | Return `SERVFAIL`; return no unvalidated answer and mutate no cache |
| `CD=1` | Attempt to return otherwise safe raw data with `AD=0`; failed or indeterminate validation is never inserted into the ordinary cache |

`CD=1` never bypasses structural parsing, correlation, bailiwick, policy, or
finite-work checks. Secure and authenticated-insecure cache entries carry
their validation state, proof provenance, and an expiry no later than the
earliest ordinary TTL or required signature expiration. DNSSEC denial/cache/presentation implements
those cache and client-response components. DNSSEC runtime evidence integration must connect them
atomically to live resolution before they become runtime claims.

Validation work is charged to one request across every alias, delegation,
key lookup, proof, and retry. Immutable limits cover DNSKEY/DS subqueries,
DNSKEY/DS/RRSIG record counts, signature attempts, aggregate DNSSEC bytes,
decoded key sizes, CNAME/delegation depth, clock skew, NSEC3 hashes, and NSEC3
extra iterations. Exhaustion yields `INDETERMINATE` and zero partial cache
state. Time checks use an injected clock. The initial NSEC3 profile accepts
zero extra iterations; a larger authenticated value follows RFC 9276's bounded
failure option and never silently becomes insecure.

The DNSSEC cryptographic algorithm profile is versioned from retrieved
[IANA registries](dnssec-algorithm-profile-v1.md#registry-provenance), the
canonical requirements source under RFC 9904. Its checked-in manifest records
the exact sources, retrieval and registry-update dates, source digests,
enabled identifiers, provider mappings, encoding lengths, and unsupported
requirements. The checked-in root-anchor manifest is separately derived from
IANA's signed `root-anchors.xml` publication. It records the source URLs,
retrieval and XML last-modified times, exact XML/CMS/CA-bundle digests,
successful detached-CMS verification, validity windows, and optional
DNSKEY-to-DS equivalence. The strict loader verifies the complete manifest pin
before parsing and, at the injected evaluation instant, returns the active
KSK-2017 and KSK-2024 anchors. No anchor is copied from memory, read from a
caller-selected path, or refreshed on a query thread. Automatic RFC 5011
updates are outside DNSSEC validation work. The lifecycle and scope boundaries are specified
in [ADR 0034](../adr/0034-dnssec-validation-contract.md),
[ADR 0036](../adr/0036-bounded-dnssec-cryptographic-primitives.md),
[ADR 0037](../adr/0037-pinned-trust-anchors-and-positive-dnssec-chains.md), and
[ADR 0038](../adr/0038-authenticated-denial-cache-and-client-dnssec-state.md).

One immutable policy view is captured for a client request before cache or
recursion. The original QNAME and every client-visible CNAME target are checked
against that same view before lookup, return, or cache insertion. Cache hits
repeat the target checks against the view captured for the new request, so a
snapshot update cannot be bypassed by an older cached chain. Out-of-bailiwick
nameserver-address queries and any aliases needed solely to locate that
infrastructure are deliberately exempt from client policy.

The resolver-semantics layer traversal budget is request-local and shared by the original
question, CNAME continuations, and nameserver-address lookups: at most 16
referral levels, 16 CNAME links, 64 upstream exchanges, 16 NS targets per
referral, 8 addresses per NS target, 32 candidate addresses per referral, and
16 out-of-bailiwick nameserver-address lookups. Strict delegation descent and
active CNAME/nameserver-name sets reject cycles earlier when possible.

The resolver never caches referrals, nameserver-address intermediates, failed
branches, or policy-denied chains. Positive cache keys use canonical wire-label
identity, including ASCII case folding and terminal-root equivalence without
collapsing an escaped dot into a label separator. Each RRset is normalized to
its smallest member TTL, capped at 86,400 seconds by default, and aged
independently with a monotonic clock. The complete outcome expires when its
first required RRset expires; zero or RFC 2181 high-bit TTLs are not retained.

NXDOMAIN and NODATA entries require an answer-empty validated result and a
relevant SOA. Their lifetime is the minimum of SOA TTL, SOA.MINIMUM, and the
configured 10,800-second default cap, and the returned SOA TTL ages on every
hit. NXDOMAIN keys are name-and-class wide; NODATA remains QTYPE-specific.
CNAME-bearing negative outcomes are returned but deliberately not cached until
final-name negative provenance is represented explicitly. Positive and
negative stores default to 1,024 entries each and evict deterministically by
least-recent use.

## Failure contract

All paths below must complete within configured parser, recursion, network, and
transport bounds. “Retry” always means a finite attempt against an eligible
server within the existing request deadline.

| Event | Client-visible result | Upstream and cache behavior |
| --- | --- | --- |
| Client packet is truncated, structurally malformed, contains an invalid count/RDLENGTH, or has an invalid/cyclic name | `FORMERR`; recover the transaction ID from the first two bytes when available, otherwise use zero; echo no unvalidated question | No policy evaluation, upstream traffic, or cache mutation |
| Parseable client message is response-shaped or does not contain exactly one question | `FORMERR` | No upstream traffic or cache mutation |
| Client opcode or QCLASS is unsupported, or QTYPE is `AXFR`/`IXFR` | `NOTIMP` | No policy evaluation, upstream traffic, or cache mutation |
| OPT is duplicated, misplaced, has a non-root owner, or has malformed option framing | `FORMERR` | No upstream traffic or cache mutation |
| EDNS version is unsupported | `BADVERS` with a sanitized version-zero response OPT | No upstream traffic or cache mutation |
| Required policy has no active snapshot | `SERVFAIL` | No upstream traffic or cache mutation |
| Active policy blocks the requested QNAME | `REFUSED` | No upstream traffic; existing resolver cache is neither read nor changed |
| Upstream packet is malformed or exceeds a structural bound | Discard/reject that attempt; after eligible retries are exhausted, `SERVFAIL` | Never follow, return, or cache any data from that packet |
| Upstream source, ID, QR, opcode, or echoed question does not match | For UDP, discard and continue receiving until the attempt deadline; for TCP, reject the exchange. Retry within bounds, then `SERVFAIL` | Never follow, return, or cache the mismatched message |
| Upstream response has a reserved header bit, incompatible EDNS state, or a full RCODE other than `NOERROR`/`NXDOMAIN` | Treat it as a bounded upstream failure; retry within the configured one-to-five attempts, then `SERVFAIL` | Never follow or cache records from the rejected response |
| UDP response has valid correlation and `TC=1` | Retry the same query over bounded DNS-over-TCP; failure after eligible retries becomes `SERVFAIL` | Cache only the complete, validated TCP response |
| Referral has unrelated, out-of-bailiwick, malformed, or otherwise unusable glue | Ignore the unsafe address and try another eligible target/path. Skip an in-bailiwick target without glue; resolve an out-of-bailiwick target independently from the roots. Exhaustion becomes `SERVFAIL` | Unsafe glue is never queried merely because it is in Additional and is never cached as authoritative data |
| Referral loop, CNAME cycle, or configured depth/work bound is reached | `SERVFAIL` | Do not cache data derived from the failed chain |
| Validated authoritative `NXDOMAIN` or `NODATA` result | Return the validated response | Negative-cache only with a valid relevant SOA and a bounded RFC 2308 lifetime |
| Policy permits the query and the validated answer exceeds the negotiated UDP payload | UDP returns a valid `TC=1` response; the client may retry over TCP | Do not alter cache semantics because the client transport truncated the presentation |

Malformed client input is a client protocol error. Malformed or unrelated
upstream input is not reflected as `FORMERR` to the client because the client
did not create it; it is an upstream failure that ultimately becomes
`SERVFAIL` after bounded alternatives are exhausted.

## Adversarial acceptance model

The repository keeps deterministic raw-packet fixtures for at least:

- a header or fixed field truncated at every relevant boundary;
- impossible section counts in a short packet;
- an out-of-range compression pointer, a pointer cycle, and excessive pointer
  indirection;
- reserved label forms, a label longer than 63 octets, and an expanded name
  longer than 255 wire octets;
- RDLENGTH larger than the remaining packet and truncated type-specific RDATA;
- duplicate or malformed OPT records; and
- upstream responses with a wrong ID, source, QR/opcode, question name, QTYPE,
  or QCLASS.

Fixtures contain fixed bytes and expected dispositions. They must not depend on
public DNS, wall-clock races, or random corruption. A deterministic scripted
root, TLD, and authoritative hierarchy provides valid control traffic and can
inject one adversarial response at a named hop. wire decoder activates the complete
structural corpus, including compression-cycle and excessive-indirection
fixtures, as deadline-bounded parser rejection tests. exchange-correlation layer adds
deterministic UDP and TCP exchanges that reject malformed, wrong-ID,
wrong-`QR`, wrong-opcode, wrong-question, wrong-QTYPE, and wrong-QCLASS
responses before accepting a correlated control response. It also exercises
UDP-to-TCP fallback and framed TCP deadline behavior without public DNS. The
resolver-semantics coverage extends the scripted hierarchy with unsafe glue, nameserver failover,
out-of-bailiwick no-glue resolution, irrelevant-answer, CNAME-chain, and
traversal-exhaustion cases that assert both the result and the upstream route.

Regression tests must prove both outcome and non-effect: the expected RCODE,
no unintended upstream call, no cache insertion from a rejected exchange, and
completion within a test deadline. Fuzzing may supplement this corpus, but a
random seed is not the only record of a regression; every discovered crash or
hang becomes a deterministic fixture.

The DNSSEC validation work adds a separate offline signed hierarchy rooted in synthetic test-only
keys and evaluated with an injected fixed clock. Its stable cases cover a
secure positive answer, a signed cross-zone CNAME chain, an authenticated
unsigned delegation, tampered signature, DS mismatch, missing RRSIG, expired
and not-yet-valid signatures, wildcard reconstruction, NSEC and NSEC3 denial,
an unsupported-algorithm path, and two-anchor rollover. Separate framework-free
contract tests cover the validation-limit result. Fixture private keys remain
test-only and must not enter production resources, application artifacts,
container images, release bundles, logs, or operational evidence. Fixture
presence in DNSSEC contract defines inputs and expected states. The cryptographic layer reuses the
RSA/SHA-256 and SHA-256 DS evidence to test primitive valid, invalid,
not-applicable, and indeterminate outcomes, time failures, rollover candidates,
and wildcard reconstruction. The positive-chain validator projects the eligible positive fixtures
into typed authoritative evidence and proves complete DS-to-DNSKEY paths,
every CNAME hop, the terminal RRset, candidate rollover, and the earliest
cryptographic expiry. The insecure-delegation and denial fixtures remain
outside the positive validator, and none of these offline checks show that the
production resolver validates its live answers.

## Delivery status

| Capability | Status | Required evidence |
| --- | --- | --- |
| initial safety baseline | Complete | This threat model and ADR, the versioned malicious-packet corpus, and a deterministic fake root/TLD/authoritative hierarchy |
| wire decoder | Complete | Bounds-checked reads and names, explicit protocol parse failures, immutable parsed data, detached name-bearing RDATA, and time-bounded rejection of every structural corpus case |
| exchange-correlation layer | Complete | Full-range unpredictable transaction IDs, iterative `RD=0` queries, connected UDP source filtering, exact shared UDP/TCP correlation, absolute receive/frame deadlines plus a 16-datagram discard cap, validated UDP-to-TCP fallback, and sanitized client response flags |
| resolver-semantics layer | Complete | `IN`-only recursive query gate with `AXFR`/`IXFR` rejection, label-aware bailiwick referral selection, linked glue, bounded out-of-bailiwick nameserver lookup, candidate failover, authoritative relevant-answer checks, complete bounded CNAME chains, and shared traversal limits |
| cache-integrity layer | Complete | Canonical finite LRU caches, per-RRset TTL normalization/aging and caps, SOA-derived negative aging, zero-TTL rejection, failed-transaction isolation, request-scoped CNAME target policy, warm-cache re-evaluation, and nameserver-infrastructure separation |
| adversarial-operations layer | Complete | Deterministic UDP/TCP adversarial coverage, a bounded standalone Jazzer gate, dnsjava interoperability checks, privacy-safe fixed-cardinality resolver/cache telemetry, tested alerts, dashboard and runbook updates, and the complete DNS data-plane baseline acceptance gate |

The DNSSEC extension has its own independent gates:

| Capability | Status | Required evidence |
| --- | --- | --- |
| DNSSEC contract | Accepted (contract only) | Accepted ADR and threat-model extension, explicit framework-free modes/states/results/limits, fixed-clock offline signed fixtures, and no runtime behavior change |
| DNSSEC wire/canonical foundations | Complete (foundation only) | Immutable strict DS/DNSKEY/RRSIG/NSEC/NSEC3 structural models, pointer-forbidden embedded names, RFC 6840-correct bit maps and canonical RDATA, canonical name/RRset ordering with duplicate rejection and Original TTL, serialized opt-in `DO=1`/`CD=1` queries, upstream `AD` stripping across UDP/TCP, bounded malformed-input rejection, and no iterative-engine validation wiring |
| DNSSEC cryptographic primitives | Complete (primitives only) | Versioned non-IANA-complete algorithm manifest and code allow-list, DNSKEY key tags, bounded DS digests/matching and public-key decoding, RFC 1982 signature-time checks, wildcard reconstruction, shared crypto byte/attempt accounting, per-candidate RRSIG verification, published vectors, and deterministic fixture/tamper rejection without runtime wiring |
| DNSSEC positive-chain validation | Complete (positive chains only) | Strict pinned RFC 9718/IANA root-anchor manifest and active-anchor filtering, parent-DS-to-child-DNSKEY authentication, deterministic any-valid candidate aggregation, one shared validation budget, complete signed positive/CNAME chains, typed absence versus unavailable evidence, earliest proof expiry, and manual multi-anchor rollover rehearsal without resolver wiring |
| DNSSEC denial/cache/presentation | Complete (denial/cache/presentation only) | Signed NSEC/NSEC3 denial and constrained Opt-Out validation, request-wide NSEC3 work accounting, wildcard-proof composition, validation-aware positive and negative cache provenance with cryptographic-expiry caps, and complete client `AD`/`CD`/`DO` projection without resolver wiring |
| DNSSEC runtime evidence integration | Not implemented | Real UDP/TCP and warm-cache evidence, fuzz/adversarial gates, fixed-cardinality metrics, alerts, dashboards, and anchor operations runbook |

## References

- [RFC 1035: Domain Names - Implementation and Specification](https://www.rfc-editor.org/rfc/rfc1035.html)
- [RFC 2308: Negative Caching of DNS Queries](https://www.rfc-editor.org/rfc/rfc2308.html)
- [RFC 5452: Measures for Making DNS More Resilient against Forged Answers](https://www.rfc-editor.org/rfc/rfc5452.html)
- [RFC 6891: Extension Mechanisms for DNS (EDNS(0))](https://www.rfc-editor.org/rfc/rfc6891.html)
- [RFC 4033: DNS Security Introduction and Requirements](https://www.rfc-editor.org/rfc/rfc4033.html)
- [RFC 4034: Resource Records for the DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc4034.html)
- [RFC 4035: Protocol Modifications for the DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc4035.html)
- [RFC 5155: DNS Security (DNSSEC) Hashed Authenticated Denial of Existence](https://www.rfc-editor.org/rfc/rfc5155.html)
- [RFC 6840: DNSSEC Implementation Notes](https://www.rfc-editor.org/rfc/rfc6840.html)
- [RFC 9276: Guidance for NSEC3 Parameter Settings](https://www.rfc-editor.org/rfc/rfc9276.html)
- [RFC 9718: DNSSEC Trust Anchor Publication for the Root Zone](https://www.rfc-editor.org/rfc/rfc9718.html)
- [RFC 9904: DNSSEC Cryptographic Algorithm Recommendation Update Process](https://www.rfc-editor.org/rfc/rfc9904.html)
- [RFC 9267: Common Implementation Anti-Patterns Related to DNS Resource Record Processing](https://www.rfc-editor.org/rfc/rfc9267.html)
- [RFC 9471: DNS Glue Requirements in Referral Responses](https://www.rfc-editor.org/rfc/rfc9471.html)
- [IANA DNSSEC algorithm registries](https://www.iana.org/assignments/dns-sec-alg-numbers)
- [IANA root trust anchors and rollover status](https://www.iana.org/dnssec/files)

The exchange-correlation layer exchange decision is recorded in
[ADR 0022](../adr/0022-correlated-upstream-dns-exchanges.md), and the resolver-semantics layer
referral/alias decision is recorded in
[ADR 0023](../adr/0023-bailiwick-referrals-and-bounded-aliases.md). The cache
and alias-policy decision is recorded in
[ADR 0024](../adr/0024-bounded-cache-and-alias-policy-integrity.md). None of
these controls constitute DNSSEC validation. The final adversarial-proof and
observability decision is recorded in
[ADR 0025](../adr/0025-adversarial-proof-and-privacy-safe-observability.md).
The DNSSEC contract are recorded
in [ADR 0034](../adr/0034-dnssec-validation-contract.md). The DNSSEC wire/canonical foundations
structural/canonical boundary and query behavior are recorded in
[ADR 0035](../adr/0035-strict-dnssec-wire-and-canonical-query-foundations.md).
The cryptographic algorithm profile, time, wildcard, budget, and per-candidate
cryptographic decisions are recorded in
[ADR 0036](../adr/0036-bounded-dnssec-cryptographic-primitives.md).
The The pinned-anchor lifecycle, evidence contract, candidate aggregation,
and positive-chain decision are recorded in
[ADR 0037](../adr/0037-pinned-trust-anchors-and-positive-dnssec-chains.md).
