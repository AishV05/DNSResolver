package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.xbill.DNS.Type;

import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.FixtureCase;
import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.SignedRrset;
import com.ayushman.dns.protocol.DnsRecord;

class DnssecDenialValidatorTest {

    private static final DnssecAlgorithmProfile PROFILE =
            DnssecAlgorithmProfile.current();

    @Test
    void validatesSignedNsecNameErrorAndNoData() {
        FixtureCase fixture = fixture("secure-nsec-nxdomain");
        List<DnssecRrsetEvidence> proof = evidence(
                fixture,
                "nsec-nxdomain-proof"
        );

        DnssecValidationResult nameError = validate(
                fixture,
                request(
                        DnssecDenialType.NXDOMAIN,
                        "example.test.",
                        "absent.example.test.",
                        Type.A,
                        Optional.empty(),
                        List.of(),
                        proof
                ),
                "example-dnskey",
                DnssecValidationLimits.defaults(),
                new DnssecValidationBudget(DnssecValidationLimits.defaults())
        );
        DnssecValidationResult noData = validate(
                fixture,
                request(
                        DnssecDenialType.NODATA,
                        "example.test.",
                        "example.test.",
                        Type.A,
                        Optional.empty(),
                        List.of(),
                        proof
                ),
                "example-dnskey",
                DnssecValidationLimits.defaults(),
                new DnssecValidationBudget(DnssecValidationLimits.defaults())
        );

        assertSecure(nameError);
        assertSecure(noData);
    }

    @Test
    void validatesZeroIterationNsec3NameErrorAndNoData() {
        FixtureCase fixture = fixture("secure-nsec3-nxdomain");
        List<DnssecRrsetEvidence> proofs = evidence(
                fixture,
                "nsec3-closest-encloser-proof",
                "nsec3-next-closer-proof",
                "nsec3-wildcard-proof"
        );
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();
        DnssecValidationBudget nameErrorBudget = new DnssecValidationBudget(
                limits
        );

        DnssecValidationResult nameError = validate(
                fixture,
                request(
                        DnssecDenialType.NXDOMAIN,
                        "example.test.",
                        "absent.example.test.",
                        Type.A,
                        Optional.empty(),
                        List.of(),
                        proofs
                ),
                "example-dnskey",
                limits,
                nameErrorBudget
        );
        DnssecValidationResult noData = validate(
                fixture,
                request(
                        DnssecDenialType.NODATA,
                        "example.test.",
                        "example.test.",
                        Type.A,
                        Optional.empty(),
                        List.of(),
                        evidence(fixture, "nsec3-closest-encloser-proof")
                ),
                "example-dnskey",
                limits,
                new DnssecValidationBudget(limits)
        );

        assertSecure(nameError);
        assertSecure(noData);
        assertTrue(nameErrorBudget.nsec3Hashes() > 0);
        assertTrue(nameErrorBudget.nsec3Hashes()
                <= nameErrorBudget.maximumNsec3Hashes());
    }

    @Test
    void wildcardAnswerRequiresAuthenticatedNextCloserProof() {
        FixtureCase fixture = fixture("secure-wildcard");
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();
        DnssecDenialValidationRequest request = request(
                DnssecDenialType.WILDCARD_POSITIVE,
                "example.test.",
                "host.example.test.",
                Type.A,
                Optional.of(name("*.example.test.")),
                List.of(),
                evidence(fixture, "wildcard-next-closer-proof")
        );

        DnssecValidationResult result = validate(
                fixture,
                request,
                "example-dnskey",
                limits,
                new DnssecValidationBudget(limits)
        );
        DnssecValidationResult missing = validate(
                fixture,
                new DnssecDenialValidationRequest(
                        request.type(),
                        request.authoritativeZone(),
                        request.dnsClass(),
                        request.questionName(),
                        request.questionType(),
                        request.wildcardSourceName(),
                        request.delegationNameServers(),
                        evidence(fixture, "example-dnskey")
                ),
                "example-dnskey",
                limits,
                new DnssecValidationBudget(limits)
        );

        assertSecure(result);
        assertEquals(DnssecStatus.BOGUS, missing.status());
    }

    @Test
    void rejectsSignedNsecWildcardNoDataAtADnameBoundary() {
        FixtureCase fixture = fixture("secure-wildcard");
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();

        DnssecValidationResult result = validate(
                fixture,
                request(
                        DnssecDenialType.WILDCARD_NODATA,
                        "example.test.",
                        "host.example.test.",
                        Type.A,
                        Optional.of(name("*.example.test.")),
                        List.of(),
                        evidence(fixture, "wildcard-dname-nodata-proof")
                ),
                "example-dnskey",
                limits,
                new DnssecValidationBudget(limits)
        );

        assertEquals(DnssecStatus.BOGUS, result.status());
        assertEquals(
                DnssecFailureReason.DENIAL_PROOF_INVALID,
                result.failureReason()
        );
    }

    @Test
    void rejectsSignedNsec3WildcardNoDataAtADnameBoundary() {
        FixtureCase fixture = fixture("secure-nsec3-nxdomain");
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();

        DnssecValidationResult result = validate(
                fixture,
                request(
                        DnssecDenialType.WILDCARD_NODATA,
                        "example.test.",
                        "host.example.test.",
                        Type.A,
                        Optional.of(name("*.example.test.")),
                        List.of(),
                        evidence(
                                fixture,
                                "nsec3-wildcard-dname-nodata-proof",
                                "nsec3-wildcard-dname-next-closer-proof"
                        )
                ),
                "example-dnskey",
                limits,
                new DnssecValidationBudget(limits)
        );

        assertEquals(DnssecStatus.BOGUS, result.status());
        assertEquals(
                DnssecFailureReason.DENIAL_PROOF_INVALID,
                result.failureReason()
        );
    }

    @Test
    void rejectsOptOutOnTheNsec3NameErrorWildcardCover() {
        FixtureCase fixture = fixture("secure-nsec3-nxdomain");
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();

        DnssecValidationResult result = validate(
                fixture,
                request(
                        DnssecDenialType.NXDOMAIN,
                        "example.test.",
                        "q0.example.test.",
                        Type.A,
                        Optional.empty(),
                        List.of(),
                        evidence(
                                fixture,
                                "nsec3-closest-encloser-proof",
                                "nsec3-distinct-next-closer-proof",
                                "nsec3-optout-wildcard-proof"
                        )
                ),
                "example-dnskey",
                limits,
                new DnssecValidationBudget(limits)
        );

        assertEquals(DnssecStatus.BOGUS, result.status());
        assertEquals(
                DnssecFailureReason.DENIAL_PROOF_INVALID,
                result.failureReason()
        );
    }

    @Test
    void signedParentNoDsProofIsAuthenticatedInsecurity() {
        FixtureCase fixture = fixture(
                "authenticated-insecure-delegation"
        );
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();
        List<DnsRecord> delegation = records(
                signed(fixture, "unsigned-delegation-ns")
        );
        DnssecDenialValidationRequest request = request(
                DnssecDenialType.INSECURE_DELEGATION,
                "test.",
                "unsigned.test.",
                Type.DS,
                Optional.empty(),
                delegation,
                evidence(fixture, "authenticated-no-ds-proof")
        );

        DnssecValidationResult result = validate(
                fixture,
                request,
                "test-dnskey",
                limits,
                new DnssecValidationBudget(limits)
        );

        assertEquals(DnssecStatus.INSECURE, result.status());
        assertEquals(DnssecFailureReason.NONE, result.failureReason());
        assertEquals(
                SignedDnssecHierarchyFixture.VALIDATION_INSTANT
                        .plusSeconds(86_400),
                result.cryptographicExpiry().orElseThrow()
        );
    }

    @Test
    void nsec3HashBudgetFailsClosedAtOneBelowRequiredWork() {
        FixtureCase fixture = fixture("secure-nsec3-nxdomain");
        List<DnssecRrsetEvidence> proofs = evidence(
                fixture,
                "nsec3-closest-encloser-proof",
                "nsec3-next-closer-proof",
                "nsec3-wildcard-proof"
        );
        DnssecValidationLimits generous = DnssecValidationLimits.defaults();
        DnssecValidationBudget measured = new DnssecValidationBudget(generous);
        DnssecDenialValidationRequest request = request(
                DnssecDenialType.NXDOMAIN,
                "example.test.",
                "absent.example.test.",
                Type.A,
                Optional.empty(),
                List.of(),
                proofs
        );
        assertSecure(validate(
                fixture,
                request,
                "example-dnskey",
                generous,
                measured
        ));

        DnssecValidationLimits constrained = limitsWithNsec3Hashes(
                measured.nsec3Hashes() - 1
        );
        DnssecValidationResult exhausted = validate(
                fixture,
                request,
                "example-dnskey",
                constrained,
                new DnssecValidationBudget(constrained)
        );

        assertEquals(DnssecStatus.INDETERMINATE, exhausted.status());
        assertEquals(
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                exhausted.failureReason()
        );
    }

    @Test
    void rejectsOversizedProofSetsBeforeCryptographicWork() {
        FixtureCase fixture = fixture("secure-nsec-nxdomain");
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();
        DnssecRrsetEvidence proof = evidence(
                fixture,
                "nsec-nxdomain-proof"
        ).get(0);
        List<DnssecRrsetEvidence> oversized = new ArrayList<>();
        for (int index = 0;
                index <= limits.maxRecordsPerRrset();
                index++) {
            oversized.add(proof);
        }
        DnssecValidationBudget budget = new DnssecValidationBudget(limits);

        DnssecValidationResult result = validate(
                fixture,
                request(
                        DnssecDenialType.NXDOMAIN,
                        "example.test.",
                        "absent.example.test.",
                        Type.A,
                        Optional.empty(),
                        List.of(),
                        oversized
                ),
                "example-dnskey",
                limits,
                budget
        );

        assertEquals(DnssecStatus.INDETERMINATE, result.status());
        assertEquals(
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                result.failureReason()
        );
        assertEquals(0, budget.cryptoBudget().signatureVerifications());
    }

    @Test
    void rejectsABudgetMorePermissiveThanItsValidator() {
        FixtureCase fixture = fixture("secure-nsec3-nxdomain");
        DnssecValidationLimits strict = limitsWithNsec3Hashes(1);
        DnssecDenialValidationRequest request = request(
                DnssecDenialType.NXDOMAIN,
                "example.test.",
                "absent.example.test.",
                Type.A,
                Optional.empty(),
                List.of(),
                evidence(
                        fixture,
                        "nsec3-closest-encloser-proof",
                        "nsec3-next-closer-proof",
                        "nsec3-wildcard-proof"
                )
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> validate(
                        fixture,
                        request,
                        "example-dnskey",
                        strict,
                        new DnssecValidationBudget(
                                DnssecValidationLimits.defaults()
                        )
                )
        );
    }

    @Test
    void rejectsARequestedTypeThatTheAuthenticatedBitmapContains() {
        FixtureCase fixture = fixture("secure-nsec-nxdomain");
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();

        DnssecValidationResult result = validate(
                fixture,
                request(
                        DnssecDenialType.NODATA,
                        "example.test.",
                        "example.test.",
                        Type.SOA,
                        Optional.empty(),
                        List.of(),
                        evidence(fixture, "nsec-nxdomain-proof")
                ),
                "example-dnskey",
                limits,
                new DnssecValidationBudget(limits)
        );

        assertEquals(DnssecStatus.BOGUS, result.status());
        assertEquals(
                DnssecFailureReason.DENIAL_PROOF_INVALID,
                result.failureReason()
        );
    }

    @Test
    void rejectsAProofWhoseSignatureWasTampered() {
        FixtureCase fixture = fixture("secure-nsec-nxdomain");
        DnssecRrsetEvidence original = evidence(
                fixture,
                "nsec-nxdomain-proof"
        ).get(0);
        DnsRecord signature = original.signatures().get(0);
        byte[] changed = signature.rdata();
        changed[changed.length - 1] ^= 1;
        DnssecRrsetEvidence tampered = new DnssecRrsetEvidence(
                original.authoritativeZone(),
                original.records(),
                List.of(new DnsRecord(
                        signature.name(),
                        signature.type(),
                        signature.qclass(),
                        signature.ttl(),
                        changed
                ))
        );
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();

        DnssecValidationResult result = validate(
                fixture,
                request(
                        DnssecDenialType.NXDOMAIN,
                        "example.test.",
                        "absent.example.test.",
                        Type.A,
                        Optional.empty(),
                        List.of(),
                        List.of(tampered)
                ),
                "example-dnskey",
                limits,
                new DnssecValidationBudget(limits)
        );

        assertEquals(DnssecStatus.BOGUS, result.status());
        assertEquals(
                DnssecFailureReason.SIGNATURE_INVALID,
                result.failureReason()
        );
    }

    @Test
    void capturesOneEvaluationInstantForAllDenialSignatures() {
        FixtureCase fixture = fixture("secure-nsec3-nxdomain");
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();
        CountingClock clock = new CountingClock(
                SignedDnssecHierarchyFixture.VALIDATION_INSTANT
        );

        DnssecValidationResult result = new DnssecDenialValidator(
                PROFILE,
                clock,
                limits
        ).validate(
                request(
                        DnssecDenialType.NXDOMAIN,
                        "example.test.",
                        "absent.example.test.",
                        Type.A,
                        Optional.empty(),
                        List.of(),
                        evidence(
                                fixture,
                                "nsec3-closest-encloser-proof",
                                "nsec3-next-closer-proof",
                                "nsec3-wildcard-proof"
                        )
                ),
                records(signed(fixture, "example-dnskey")),
                new DnssecValidationBudget(limits)
        );

        assertSecure(result);
        assertEquals(1, clock.reads());
    }

    private static DnssecValidationResult validate(
            FixtureCase fixture,
            DnssecDenialValidationRequest request,
            String dnskeyRole,
            DnssecValidationLimits limits,
            DnssecValidationBudget budget
    ) {
        return new DnssecDenialValidator(
                PROFILE,
                fixture.validationClock(),
                limits
        ).validate(
                request,
                records(signed(fixture, dnskeyRole)),
                budget
        );
    }

    private static DnssecDenialValidationRequest request(
            DnssecDenialType type,
            String zone,
            String question,
            int questionType,
            Optional<DnssecCanonicalName> wildcard,
            List<DnsRecord> nameservers,
            List<DnssecRrsetEvidence> proofs
    ) {
        return new DnssecDenialValidationRequest(
                type,
                name(zone),
                1,
                name(question),
                questionType,
                wildcard,
                nameservers,
                proofs
        );
    }

    private static List<DnssecRrsetEvidence> evidence(
            FixtureCase fixture,
            String... roles
    ) {
        List<DnssecRrsetEvidence> result = new ArrayList<>();
        for (String role : roles) {
            SignedRrset signed = signed(fixture, role);
            List<DnsRecord> signatures = signed.signature() == null
                    ? List.of()
                    : List.of(record(signed.signature()));
            result.add(new DnssecRrsetEvidence(
                    signed.signature() == null
                            ? name(signed.signingKey().getName().toString())
                            : name(signed.signature().getSigner().toString()),
                    records(signed),
                    signatures
            ));
        }
        return List.copyOf(result);
    }

    private static List<DnsRecord> records(SignedRrset signed) {
        List<DnsRecord> result = new ArrayList<>();
        for (org.xbill.DNS.Record value : signed.records().rrs()) {
            result.add(record(value));
        }
        return List.copyOf(result);
    }

    private static DnsRecord record(org.xbill.DNS.Record value) {
        return new DnsRecord(
                value.getName().toString(),
                value.getType(),
                value.getDClass(),
                value.getTTL(),
                value.rdataToWireCanonical()
        );
    }

    private static SignedRrset signed(FixtureCase fixture, String role) {
        return fixture.evidence().stream()
                .filter(value -> value.role().equals(role))
                .findFirst()
                .orElseThrow();
    }

    private static FixtureCase fixture(String id) {
        return SignedDnssecHierarchyFixture.cases().stream()
                .filter(value -> value.id().equals(id))
                .findFirst()
                .orElseThrow();
    }

    private static DnssecCanonicalName name(String value) {
        return DnssecCanonicalName.fromPresentation(value);
    }

    private static DnssecValidationLimits limitsWithNsec3Hashes(int hashes) {
        DnssecValidationLimits defaults = DnssecValidationLimits.defaults();
        return new DnssecValidationLimits(
                defaults.maxValidationSubqueries(),
                defaults.maxRecordsPerRrset(),
                defaults.maxDnskeyRecordsPerRrset(),
                defaults.maxDsRecordsPerRrset(),
                defaults.maxRrsigRecordsPerRrset(),
                defaults.maxSignatureVerifications(),
                defaults.maxDnssecBytes(),
                defaults.maxKeyBytes(),
                defaults.maxCnameDepth(),
                defaults.maxDelegationDepth(),
                hashes,
                defaults.maxNsec3Iterations(),
                Duration.ofSeconds(defaults.clockSkew().toSeconds())
        );
    }

    private static void assertSecure(DnssecValidationResult result) {
        assertEquals(DnssecStatus.SECURE, result.status());
        assertEquals(DnssecFailureReason.NONE, result.failureReason());
        Instant expiry = result.cryptographicExpiry().orElseThrow();
        assertTrue(expiry.isAfter(
                SignedDnssecHierarchyFixture.VALIDATION_INSTANT
        ));
    }

    private static final class CountingClock extends Clock {
        private final Instant instant;
        private int reads;

        private CountingClock(Instant instant) {
            this.instant = instant;
        }

        @Override
        public ZoneId getZone() {
            return ZoneId.of("UTC");
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            reads++;
            return instant;
        }

        private int reads() {
            return reads;
        }
    }
}
