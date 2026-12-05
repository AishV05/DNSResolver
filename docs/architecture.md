# Platform Architecture

The platform separates the DNS data plane from the operational entry points.

```text
DNS clients
    |
    v
dns-server  --->  dns-core  --->  authoritative DNS servers
    |
    +-- admission control, configuration, health, metrics
    |
    +-- private /metrics --> Prometheus --> Grafana

Platform operators
    |
    | Authorization: Bearer <opaque-token>
    v
admin-api  --->  dns-core
    |
    +-- stateless authentication, RBAC, policy-control API, Flyway migrations
    |
    v
admin database (policy records, admin identities, token hashes)
    +-- H2 for local development; PostgreSQL for deployment

integration-tests
    +-- exercises dns-server and dns-core together over loopback sockets
```

`dns-core` owns DNS names, messages, cache entries, recursive resolution, and
upstream transport. It must not depend on `dns-server`, a web framework, a
database, or a deployment tool. `dns-server` owns process lifecycle plus UDP
and TCP client transports and depends on `dns-core`.

DNS wire data crosses an explicit trust boundary at both client and upstream
parsers. The DNS data-plane baseline contract requires bounded decoding, exact upstream
correlation, delegation and alias validation, and cache provenance before
packet-derived state is reused. initial safety baseline establishes the threat model,
malicious-packet corpus, and deterministic hierarchy. wire decoder enforces the
wire-structure boundary with checked reads, bounded and reversible name
decoding, exact section consumption, immutable parsed state, and canonical
uncompressed RDATA for supported record types whose data contains names. The
exchange-correlation layer gives each upstream query a full-range unpredictable transaction ID, sends
iterative queries with `RD=0`, uses connected UDP source filtering, applies the
same exact question correlation to UDP and TCP, bounds receives and framed TCP
reads with absolute deadlines plus a fixed UDP discard budget, and sanitizes
flags before producing a client response. resolver-semantics layer rejects non-`IN` recursion
and zone-transfer question types, selects only strict-descending
bailiwick-relevant delegations, links glue to in-bailiwick NS targets, resolves
out-of-bailiwick nameservers independently from the roots, fails over across
eligible candidates, and follows only relevant authoritative CNAME/terminal
answers under request-wide bounds. cache-integrity layer stores only complete validated
outcomes in finite LRU caches, normalizes TTLs per RRset, ages each RRset from
a monotonic clock, derives negative lifetimes from a relevant SOA, and applies
one captured policy view to every client-visible CNAME hop, including cache
hits. adversarial-operations layer completes the adversarial evidence with a bounded standalone
Jazzer gate, dnsjava interoperability checks, and fixed-cardinality parser,
cache, upstream-rejection, failover, and alias-loop telemetry. See [the DNS data-plane
threat model](security/dns-threat-model.md),
[ADR 0020](adr/0020-dns-wire-trust-boundary.md),
[ADR 0021](adr/0021-bounded-dns-wire-decoding.md),
[ADR 0022](adr/0022-correlated-upstream-dns-exchanges.md),
[ADR 0023](adr/0023-bailiwick-referrals-and-bounded-aliases.md),
[ADR 0024](adr/0024-bounded-cache-and-alias-policy-integrity.md), and
[ADR 0025](adr/0025-adversarial-proof-and-privacy-safe-observability.md).

The DNSSEC contract adds a framework-free DNSSEC contract above this existing wire and
resolver boundary. It names `DISABLED` and fail-closed `REQUIRED` modes,
explicit `SECURE`, `INSECURE`, `BOGUS`, and `INDETERMINATE` outcomes, finite
validation-work categories, an IANA-derived manual trust-anchor lifecycle, and
an offline signed fixture hierarchy. The DNSSEC wire/canonical foundation adds immutable structural models
for DS, DNSKEY, RRSIG, NSEC, and NSEC3; pointer-forbidden decoding for the
embedded RRSIG and NSEC names; strict type bit maps; canonical DNS names and
RRsets; and a separate validating-query shape with `DO=1` and `CD=1`.
`UpstreamDnsClient` removes an upstream `AD` assertion after either UDP or TCP
correlation. The ordinary `IterativeResolverEngine` still selects only its
existing `DO=0`/`CD=0` factory, so these are offline validation foundations,
not runtime validation. The DNSSEC cryptographic layer adds a versioned curated algorithm profile,
strict public-key decoding, key-tag and DS checks, serial-time evaluation,
wildcard reconstruction, and per-candidate RRSIG checks. A shareable crypto
budget charges input bytes and signature attempts before each operation. These
primitives alone do not establish a path to a trust anchor. The positive-chain validator adds the
strict `IanaRootTrustAnchorLoader` for one reviewed classpath manifest and a
bounded `DnssecPositiveChainValidator`. The loader verifies pinned RFC
9718/IANA provenance, returns only time-active root anchors, and supports the
reviewed KSK-2017/KSK-2024 overlap without network or RFC 5011 updates. The
validator consumes a typed authoritative evidence graph, authenticates parent
DS before matching and authenticating each child DNSKEY RRset, aggregates
competing signatures with an any-valid-candidate rule, and verifies every
bounded CNAME hop and terminal RRset. One `DnssecValidationBudget` covers key
lookups, CNAME and delegation depth, and the existing cryptographic work.
Secure results carry the earliest required chain expiry.

The denial validator authenticates the denial zone
through the same trust chain, verifies signed NSEC/NSEC3 exact-name,
name-error, wildcard, and no-DS proofs, and charges every NSEC3 hash to the
shared request budget. Positive wildcard chains require the matching denial
before becoming secure. Validation-specific positive and negative cache APIs
retain finite proof provenance and cap ordinary TTLs at cryptographic expiry;
`DnssecResponseProjector` implements the fail-closed `AD`/`CD`/`DO` matrix.

DNSSEC runtime evidence integration now supplies a bounded authoritative evidence adapter, wires the
positive-chain validator behind the resolver's explicit `REQUIRED` mode, and
projects `AD`/`CD`/`DO` from one request-local validation result. The default
`DISABLED` path is unchanged. Negative responses, CNAME-to-negative assembly,
and selected-signature cache normalization remain fail-closed and are not
claimed as runtime `SECURE`; malformed or incomplete evidence yields
`SERVFAIL` for checking clients. The contract and foundations are described by
[ADR 0034](adr/0034-dnssec-validation-contract.md),
[ADR 0035](adr/0035-strict-dnssec-wire-and-canonical-query-foundations.md),
[ADR 0036](adr/0036-bounded-dnssec-cryptographic-primitives.md),
[ADR 0037](adr/0037-pinned-trust-anchors-and-positive-dnssec-chains.md),
[ADR 0038](adr/0038-authenticated-denial-cache-and-client-dnssec-state.md), and
the
[v1 algorithm manifest](security/dnssec-algorithm-profile-v1.md).

The DNS packet parser now treats those five known DNSSEC RDATA formats as
structured untrusted input. It can therefore reject malformed fields that the
pre-validation parser carried opaquely, even though validation is not enabled.
Unknown numeric algorithm, digest, and hash identifiers remain representable.
This global check supplies bounded, compression-independent objects to later
boundaries; it does not choose an algorithm, interpret a proof, or authenticate an
answer.

After parsing and EDNS-version handling, `dns-server` accepts exactly one
standard class-`IN` question for recursive work. Other QCLASS values and
`AXFR`/`IXFR` return `NOTIMP` before policy, cache, or upstream I/O. The policy
snapshot evaluator is captured once for the complete request. The original
client QNAME and every accepted CNAME target on the client answer chain are
checked against that view before lookup, return, or cache insertion. Warm cache
hits recheck their CNAME targets. Resolver-created nameserver-address lookups
use a separate infrastructure scope and do not pass through the client policy.

The DNS process has a second operational HTTP listener for
Prometheus-format metrics. It derives a fixed set of counters and a successful
handling-duration sum/count from the existing thread-safe `ServerMetrics`
snapshot. The listener defaults to loopback-only access and is independent of
the DNS request path; it does not add query-time I/O, database calls, or labels
containing DNS names, client addresses, tokens, or exception messages. The
readiness endpoint remains `/health`, while metrics use `/metrics`.

The monitoring stack is intentionally outside the DNS
request path. In Compose, Prometheus scrapes `dns-server:9091/metrics`
over `observability` and the authenticated Admin fleet aggregate over the
separate `admin-observability` network. The DNS metrics port is not published to
the host; the listener is reachable by trusted containers on any network
attached to DNS, including its egress and policy-distribution networks. Those
networks must therefore remain tightly scoped. Prometheus and Grafana UIs are
mapped only to host loopback. Grafana uses a versioned, provisioned DNS operations dashboard, and
Prometheus evaluates versioned alert rules. No Alertmanager or notification
receiver is included yet, so monitoring failure cannot delay DNS traffic and
alerts remain local to the Prometheus UI.

The Admin API's only anonymous operational endpoint remains health. Its
curated fleet scrape requires `FLEET_METRICS_READER` or `ADMIN`; Prometheus
uses the dedicated reader and receives no management, policy, or resolver-agent
authority.

`admin-api` is a separate Spring Boot management-plane module. It depends on
`dns-core`, while `dns-core` depends on neither process. `dns-server` polls one
authenticated snapshot endpoint in a background
thread, but the Admin API and its database never sit on the DNS query path.
The Admin API does not claim to expose the resolver's live root-server or
runtime configuration; operational truth for the data plane is exported by
the DNS process itself.

The management plane uses stateless opaque Bearer tokens.
An authenticated principal has one or more persisted roles: `VIEWER` may read
operational and policy data, `POLICY_EDITOR` may also mutate policies, and
`ADMIN` may manage administrators and token lifecycle. The raw token is only
returned at issuance; the database stores its hash and metadata, allowing
immediate revocation without storing recoverable credentials.

`GET /actuator/health` is the sole anonymous endpoint and returns minimal probe
status. All other endpoints require a valid Bearer token and an explicitly
authorized role. Any unlisted route, including unlisted actuator routes, is
denied rather than becoming authenticated merely because it exists.

Docker Compose packages the services for local operation. PostgreSQL and
the `admin-api` share a dedicated `control-plane` network; PostgreSQL has no
published host port. The Admin API listens on all interfaces inside its
container so Docker can probe it, but Compose publishes it only to
`127.0.0.1` on the host. The `dns-server` is deliberately separate from the
control-plane network because recursive resolution needs outbound connectivity
to authoritative DNS servers. A separate internal network is shared
only by DNS and the Admin API for authenticated snapshot polling; DNS still has
no database access and no management I/O on its query threads.

The Compose configuration consumes a local ignored environment file for
database and bootstrap credentials. It is a development/deployment baseline,
not a production secret-management solution: a shared environment should use
TLS, a platform secret store, controlled ingress, and a managed PostgreSQL
service or equivalent backup/restore plan.

The CI and supply-chain boundary is outside every runtime
request path. GitHub Actions uses the checked-in Maven Wrapper to run unit and
integration tests, records a JaCoCo baseline, validates Compose configuration,
and builds/scans the two application images without pushing them. Separate
gates review changed dependencies and analyze Java plus GitHub Actions
workflows. The longer Compose smoke test runs only for trusted `main`,
scheduled, and manual events. None of these workflows deploys a service,
publishes a DNS endpoint, reads `config/local.env`, or receives production
credentials. See [the CI runbook](operations/ci.md) and
[ADR 0007](adr/0007-ci-and-supply-chain-gates.md).

The release trust chain is also outside the runtime path: deterministic JARs,
digest-addressed GHCR images, reproducible image SBOMs, keyless provenance, and
an immutable GitHub Release. Private staging consumes that chain and generates
a secret-free deployment bundle whose
application image references come directly from the verified release receipt;
the staging host cannot rebuild source or select a mutable alias.
The staging workflow is dispatched from protected `main`. It treats the
selected release tag as immutable data and sends the persistent host a separate
minimal tooling handoff bound to the workflow commit. That tooling artifact is
created and uploaded in an isolated hosted job before a different runner
uses the same trusted-main verifier and assembler to read only allowlisted blobs
from the historical release tree; no release-tag script is executed. The
Docker-capable host does not check out either repository source or the
historical release tag. A
second hosted job verifies the host's canonical, checksummed operation
assertion. See [ADR 0032](adr/0032-trusted-staging-promotion.md).

Private staging uses five networks. `dns-egress` is the DNS server's only
non-internal network and permits recursive upstream traffic. The internal
`control-plane` contains Admin API and PostgreSQL, while the internal
`observability` network contains DNS server, Prometheus, and Grafana. The
internal `policy-distribution` network contains only DNS and Admin API. The
internal `admin-observability` network contains only Admin API and Prometheus;
PostgreSQL cannot join either. UDP and TCP DNS share an explicit loopback/RFC1918 host address and port. Admin API,
Prometheus, and Grafana map to host loopback; PostgreSQL, DNS health, and DNS
metrics have no host publication. File-backed secret sources use exact `0444`
modes inside an owner-only `0700` host directory so non-root services can read
their individual bind mounts without exposing the source paths to other host
users. They are granted only to relevant containers and never enter the
deterministic deployment bundle.

```mermaid
flowchart LR
    client["Allow-listed DNS client"] -->|"private UDP/TCP 5354"| dns["DNS server"]
    dns -->|"UDP/TCP 53"| authorities["Authoritative DNS servers"]

    operator["Operator tunnel"] -->|"loopback 8081"| admin["Admin API"]
    operator -->|"loopback 9090"| prometheus["Prometheus"]
    operator -->|"loopback 3000"| grafana["Grafana"]

    admin -->|"internal control-plane"| postgres["PostgreSQL"]
    dns -->|"authenticated snapshot poll"| admin
    prometheus -->|"internal metrics scrape"| dns
    prometheus -->|"authenticated fleet scrape"| admin
    grafana -->|"internal datasource"| prometheus
```

See [the staging runbook](operations/staging.md) and
[ADR 0012](adr/0012-private-single-host-staging.md).

Client-facing DNS is transport-neutral above the socket boundary.
UDP applies the client's negotiated payload limit and may return `TC=1`; TCP
uses the DNS two-byte length prefix and returns the complete encoded response.
Both listeners must bind before the process is ready, share per-client request
admission, and expose fixed-cardinality transport telemetry. TCP resources are
bounded by global/per-client connection limits, a finite queue, read/write
deadlines, and a maximum number of sequential queries per connection. See
[ADR 0013](adr/0013-client-facing-dns-over-tcp.md).

Policy records are durable, but the DNS server never connects to the admin
database. `dns-core` defines immutable policy snapshots, canonical label-aware
matching, and the `DnsResolver` interface without HTTP, database, filesystem,
or framework dependencies. See
[ADR 0014](adr/0014-framework-free-policy-evaluation.md).

On the control plane, a singleton database row serializes policy changes and
holds the global publication revision. A successful mutation advances that
revision in the same transaction; snapshot reads take the same lock before
loading enabled rules. Stored publication time and deterministic rule ordering
make each revision a stable representation with a strong ETag. The
`GET /api/v1/internal/policy-snapshot` route accepts
`POLICY_SNAPSHOT_READER`, the resolver-bound `RESOLVER_AGENT`, and `ADMIN`.
Neither machine role has management-plane permissions. See
[ADR 0015](adr/0015-transactional-policy-snapshot-publication.md).

The DNS process polls that endpoint on a single background thread. `REQUIRED`
mode reads its token from a mounted regular file, rejects redirects, and places
strict limits on HTTP time, response size, and rule count. The JSON parser
rejects unknown or duplicate fields, unsupported values, malformed names, and
incomplete representations. It uses ETags, accepts a matching `304`, and
rejects revision rollback or a changed representation that reuses a revision.
One `AtomicReference` exposes the complete snapshot/evaluator pair to query
threads. See
[ADR 0016](adr/0016-authenticated-policy-snapshot-synchronization.md).

The shared UDP/TCP processor evaluates one standard DNS question before it can
reach cache, recursion, or upstream transport. A block returns `REFUSED`, with
no answer or authority records and only a sanitized negotiated OPT when EDNS
was present. A new revision takes effect without a restart or cache flush.
`DISABLED` mode bypasses evaluation; `REQUIRED` mode remains unavailable until
its first snapshot and keeps the last-known-good evaluator after subsequent
sync failures. See
[ADR 0017](adr/0017-enforce-active-policy-snapshots.md).

Policy metrics read revision, rule count, and publication time from the same
atomic value used for enforcement. A separate immutable record tracks the last
attempt, last valid `200`/`304`, and consecutive failures. Required startup is
fail-closed; after a successful load, a control-plane failure is fail-static
and appears as `DEGRADED` or `STALE` without taking DNS readiness down. Metrics
avoid labels for names, clients, revisions, endpoints, tokens, or exceptions.
The DNS process reports its active policy state through a boot-scoped,
server-fenced background session. It holds one immutable report payload across
ambiguous retries, rereads its file-mounted resolver-agent token for rotation,
and never performs reporting work on a query thread. Reporting failure is
observable but does not change DNS readiness or last-known-good enforcement.
The Admin API computes aggregate convergence from enabled registrations and
server-received current-session reports. A non-empty expected fleet converges
only when every member is fresh, required, ready, loaded, and reports the exact
published revision and enabled-rule count. DNS readiness remains independent
of that management-plane aggregate. See
[ADR 0018](adr/0018-observe-policy-runtime-state.md) and
[ADR 0029](adr/0029-compute-resolver-fleet-policy-convergence.md).

Both Compose topologies run DNS in `REQUIRED` mode with separate
`POLICY_SNAPSHOT_READER` and resolver-agent tokens mounted only into DNS, plus
a fleet-metrics token mounted only into Prometheus. Bootstrap starts PostgreSQL
and the Admin API first, creates or validates all three machine identities,
writes verified tokens atomically without a trailing newline, and then starts
the full stack. Plain HTTP is allowed only on internal networks and requires an
explicit opt-in for DNS clients. No token enters a deployment bundle,
environment variable, resolved Compose file, or application log. See
[ADR 0019](adr/0019-secure-policy-distribution-deployment.md).

`dns-core` defines the version-one values for resolver
acknowledgements: an identity-free session request, a server-issued resolver
identity/session lease, and an ordered policy runtime report. The server clock,
not a client timestamp, will establish receipt freshness. Session generation
and sequence fence restarted or replayed processes, and the runtime state
matrix distinguishes an unloaded initial state from a valid loaded revision
zero. The Admin API receive side binds one `RESOLVER_AGENT` principal to each
registered resolver, persists session history and the latest report, and uses
database row locks for restart fencing and idempotent sequence acceptance. The
DNS service sends those reports automatically. The control plane evaluates
them against an explicit server-clock freshness threshold and its locked policy
publication target. Enabled registrations are the expected fleet; disabled
registrations are retained as excluded diagnostics. A minimal permanent boot
ledger preserves restart fencing independently of the detailed session rows;
bounded cleanup removes only superseded detail older than its retention cutoff.
See
[ADR 0026](adr/0026-resolver-identity-and-policy-acknowledgement.md).
See also [ADR 0027](adr/0027-persist-authenticated-resolver-reports.md).
See also [ADR 0028](adr/0028-background-resolver-runtime-reporting.md).
See also [ADR 0029](adr/0029-compute-resolver-fleet-policy-convergence.md).
See also [ADR 0030](adr/0030-authenticated-fleet-prometheus-metrics.md).
See also [ADR 0031](adr/0031-retain-resolver-boot-fences.md).

The admin service binds to loopback by default. If deployed beyond localhost,
TLS termination, network allow-lists, private database access, and ingress-side
rate limits are part of the trust boundary. Bearer tokens must never traverse
an untrusted plain-HTTP connection or be written to application, proxy, or
audit logs.
