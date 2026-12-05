# DNSSEC cryptographic algorithm profile v1

## Profile identity and status

| Field | Value |
| --- | --- |
| Profile ID | `dnssec-crypto-v1` |
| Profile version | 1 |
| Runtime status | Cryptographic primitives only; not connected to recursive resolution |
| Interoperability status | Curated subset; not IANA implementation-requirement complete |
| Minimum project Java version | Java 17 |

This file is the review manifest for the immutable algorithm allow-list exposed
by `DnssecAlgorithmProfile.current()`. A JCA implementation being present does
not enable an identifier that is absent from this manifest and the matching
source allow-list.

## Registry provenance

The following artifacts were downloaded directly over HTTPS and hashed as
received. The digests can be reproduced with `shasum -a 256 <file>`.

| Registry artifact | Registry updated | Retrieved (UTC) | Bytes | SHA-256 |
| --- | --- | --- | ---: | --- |
| [IANA DNS Security Algorithm Numbers XML](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xml) | 2026-08-10 | 2026-11-28 | 15,218 | `5809e908acadd1113f2a877d14c83ecddd9621baa6d55dcecf7203e8d972aa15` |
| [IANA Delegation Signer Digest Algorithms XML](https://www.iana.org/assignments/ds-rr-types/ds-rr-types.xml) | 2026-01-13 | 2026-11-28 | 4,924 | `87e51021198e634d4d960d339fbd307be71014616ef2f5a0273096a5cea260e8` |

The XML files are provenance inputs, not files loaded at runtime. Profile
changes require a new retrieval record and digest, review of the registry's
implementation-requirement columns, deterministic vectors, and a new profile
identifier when the enabled sets or encoding contract changes.

## Enabled signature algorithms

| DNSSEC ID | DNSSEC name | JCA key factory | JCA signature | DNSKEY public-key wire form | RRSIG signature wire form |
| ---: | --- | --- | --- | --- | --- |
| 8 | RSA/SHA-256 | `RSA` | `SHA256withRSA` | RFC 3110 exponent-length, exponent, and modulus; bounded by `maxKeyBytes` | PKCS#1 v1.5 signature whose length equals the RSA modulus length |
| 13 | ECDSA P-256/SHA-256 | `EC` on `secp256r1` | `SHA256withECDSAinP1363Format` | Exactly 64 octets: unsigned 32-octet X followed by unsigned 32-octet Y | Exactly 64 octets: unsigned 32-octet R followed by unsigned 32-octet S, passed through the Java 17 P1363 signature interface |
| 15 | Ed25519 | `Ed25519` | `Ed25519` | Exactly 32 octets in RFC 8080 form | Exactly 64 octets |

Provider selection uses the Java security provider order; production code does
not pin a provider by name. The acceptance environment is OpenJDK 17 or newer,
where the standard providers expose these algorithms. If an otherwise enabled
algorithm is absent from the active provider set, the primitive returns an
explicit unsupported-algorithm outcome. It does not enable a substitute or
fall back to unsigned data.

The Ed25519 acceptance vector is the corrected example from
[verified RFC 8080 Erratum 4935](https://www.rfc-editor.org/rfc/inline-errata/rfc8080.html),
not the invalid original RRSIG text. RSA/SHA-256 and ECDSA P-256/SHA-256 use
the published RFC 5702 and RFC 6605 examples respectively.

## Enabled DS digest algorithms

| DS ID | Digest | JCA message digest | Required digest length |
| ---: | --- | --- | ---: |
| 2 | SHA-256 | `SHA-256` | 32 octets |
| 4 | SHA-384 | `SHA-384` | 48 octets |

DS input is the canonical owner name followed by the complete DNSKEY RDATA.
Matching also requires the candidate DNSKEY algorithm and calculated key tag
to equal the DS fields. Digest comparison is constant-time.

## Deliberately unsupported registry requirements

The retrieved registries mark more validation algorithms as implementation
requirements than this primitive profile enables. The omissions are explicit:

| Registry classification | Unsupported in v1 |
| --- | --- |
| Signature validation `MUST` | 5 (RSA/SHA-1), 7 (RSASHA1-NSEC3-SHA1), 10 (RSA/SHA-512) |
| Signature validation `RECOMMENDED` | 14 (ECDSA P-384/SHA-384), 16 (Ed448) |
| DS validation `MUST` | 1 (SHA-1) |

Identifiers 8 and 13 satisfy two signature-validation `MUST` entries; 15 is a
`RECOMMENDED` entry. DS identifier 2 is a `MUST` entry and identifier 4 is a
`RECOMMENDED` entry. All other identifiers, including private-use values, are
unsupported by policy even if a provider could process them.

Consequently this profile must not be advertised as generally interoperable
DNSSEC validation. An unsupported identifier produces `INDETERMINATE` with
`ALGORITHM_UNSUPPORTED` or `DIGEST_UNSUPPORTED`. Expanding the runtime to
`REQUIRED` mode needs either a profile that meets the intended interoperability
requirements or a separately reviewed availability policy that accepts these
omissions.

## Scope boundary

This manifest controls only DNSSEC cryptographic primitives primitive key decoding, DS calculation,
and RRSIG verification. It is not a trust-anchor manifest and does not decide
which DNSKEY, DS, or RRSIG candidate should be selected. Trust anchors,
positive-chain construction, shared validation orchestration, and rollover
selection are supplied by DNSSEC positive-chain validation. Authenticated denial and wildcard proof
validation are supplied by DNSSEC denial/cache/presentation. Runtime activation remains a DNSSEC runtime evidence integration
boundary.
