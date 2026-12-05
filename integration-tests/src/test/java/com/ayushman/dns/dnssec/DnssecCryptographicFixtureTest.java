package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.xbill.DNS.DNSKEYRecord;
import org.xbill.DNS.RRSIGRecord;

import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.DsBinding;
import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.FixtureCase;
import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.SignatureExpectation;
import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.SignedRrset;
import com.ayushman.dns.protocol.DnsRecord;

class DnssecCryptographicFixtureTest {

    private static final DnssecAlgorithmProfile PROFILE =
            DnssecAlgorithmProfile.current();

    @Test
    void classifiesEveryPresentFixtureSignatureWithOneSharedBudget() {
        for (FixtureCase fixture : SignedDnssecHierarchyFixture.cases()) {
            DnssecValidationLimits limits = DnssecValidationLimits.defaults();
            DnssecCryptoBudget budget = new DnssecCryptoBudget(limits);
            DnssecSignatureVerifier verifier = new DnssecSignatureVerifier(
                    PROFILE,
                    fixture.validationClock(),
                    limits
            );

            for (SignedRrset evidence : fixture.evidence()) {
                String message = fixture.id() + ":" + evidence.role();
                if (evidence.expectation() == SignatureExpectation.MISSING
                        || evidence.expectation()
                                == SignatureExpectation.UNSIGNED_BY_CONTRACT) {
                    assertNull(evidence.signature(), message);
                    continue;
                }

                DnssecSignatureVerification result = verifier.verify(
                        projectRecords(evidence),
                        projectSignature(evidence.signature()),
                        projectRecord(evidence.signingKey()),
                        budget
                );
                assertSignatureExpectation(
                        evidence.expectation(),
                        result,
                        message
                );
            }

            assertTrue(
                    budget.signatureVerifications()
                            <= limits.maxSignatureVerifications(),
                    fixture.id()
            );
            assertTrue(
                    budget.chargedBytes() <= limits.maxDnssecBytes(),
                    fixture.id()
            );
        }
    }

    @Test
    void classifiesEveryFixtureDsCandidateWithoutConflatingSelection() {
        for (FixtureCase fixture : SignedDnssecHierarchyFixture.cases()) {
            DnssecCryptoBudget budget = new DnssecCryptoBudget(
                    DnssecValidationLimits.defaults()
            );
            for (DsBinding binding : fixture.dsBindings()) {
                String message = fixture.id() + ":" + binding.role();
                DnssecCheckResult result = DnssecDsDigest.check(
                        projectRecord(binding.ds()),
                        projectRecord(binding.childKey()),
                        PROFILE,
                        budget
                );

                if (!binding.expectedToMatch()) {
                    assertEquals(
                            DnssecCheckStatus.NOT_APPLICABLE,
                            result.status(),
                            message
                    );
                } else if (!PROFILE.supportsSignatureAlgorithm(
                        binding.childKey().getAlgorithm()
                )) {
                    assertEquals(
                            DnssecFailureReason.ALGORITHM_UNSUPPORTED,
                            result.failureReason(),
                            message
                    );
                } else {
                    assertTrue(result.valid(), message + ":" + result);
                }
            }
        }
    }

    @Test
    void verifiesWildcardSignatureAgainstTheReconstructedOwner() {
        FixtureCase fixture = SignedDnssecHierarchyFixture.cases().stream()
                .filter(value -> value.id().equals("secure-wildcard"))
                .findFirst()
                .orElseThrow();
        SignedRrset answer = fixture.evidence().stream()
                .filter(value -> value.role().equals("wildcard-answer"))
                .findFirst()
                .orElseThrow();
        DnssecSignatureVerification result = new DnssecSignatureVerifier(
                PROFILE,
                fixture.validationClock(),
                DnssecValidationLimits.defaults()
        ).verify(
                projectRecords(answer),
                projectSignature(answer.signature()),
                projectRecord(answer.signingKey())
        );

        assertTrue(result.valid(), result::toString);
        assertTrue(result.wildcardReconstructed());
        assertEquals(
                DnssecCanonicalName.fromPresentation("*.example.test."),
                result.signedOwner().orElseThrow()
        );
        assertFalse(
                result.signedOwner().orElseThrow().equals(
                        DnssecCanonicalName.fromPresentation(
                                fixture.questionName().toString()
                        )
                )
        );
    }

    @Test
    void prefersAValidDirectOwnerSignatureToAValidWildcardSignature() {
        List<SignedRrset> candidates = SignedDnssecHierarchyFixture
                .mixedDirectAndWildcardCandidates();
        SignedRrset first = candidates.get(0);
        List<DnsRecord> signatures = candidates.stream()
                .map(SignedRrset::signature)
                .map(DnssecCryptographicFixtureTest::projectRecord)
                .toList();
        DnssecRrsetEvidence evidence = new DnssecRrsetEvidence(
                DnssecCanonicalName.fromPresentation(
                        SignedDnssecHierarchyFixture.EXAMPLE.toString()
                ),
                projectRecords(first),
                signatures
        );
        DnssecValidationLimits defaults = DnssecValidationLimits.defaults();
        DnssecValidationLimits limits = new DnssecValidationLimits(
                defaults.maxValidationSubqueries(),
                defaults.maxRecordsPerRrset(),
                defaults.maxDnskeyRecordsPerRrset(),
                defaults.maxDsRecordsPerRrset(),
                defaults.maxRrsigRecordsPerRrset(),
                1,
                defaults.maxDnssecBytes(),
                defaults.maxKeyBytes(),
                defaults.maxCnameDepth(),
                defaults.maxDelegationDepth(),
                defaults.maxNsec3Hashes(),
                defaults.maxNsec3Iterations(),
                Duration.ofSeconds(defaults.clockSkew().toSeconds())
        );
        DnssecValidationBudget budget = new DnssecValidationBudget(limits);

        DnssecRrsetValidation result = new DnssecRrsetValidator(
                PROFILE,
                SignedDnssecHierarchyFixture.VALIDATION_CLOCK,
                limits
        ).validate(
                evidence,
                List.of(projectRecord(first.signingKey())),
                budget
        );

        assertTrue(result.valid(), result::toString);
        assertFalse(result.wildcardReconstructed());
        assertEquals(1, budget.cryptoBudget().signatureVerifications());
    }

    private static void assertSignatureExpectation(
            SignatureExpectation expectation,
            DnssecSignatureVerification result,
            String message
    ) {
        switch (expectation) {
            case VALID_AT_CLOCK -> assertTrue(
                    result.valid(),
                    message + ":" + result
            );
            case INVALID_SIGNATURE -> assertEquals(
                    DnssecFailureReason.SIGNATURE_INVALID,
                    result.check().failureReason(),
                    message
            );
            case EXPIRED -> assertEquals(
                    DnssecFailureReason.SIGNATURE_EXPIRED,
                    result.check().failureReason(),
                    message
            );
            case NOT_YET_VALID -> assertEquals(
                    DnssecFailureReason.SIGNATURE_NOT_YET_VALID,
                    result.check().failureReason(),
                    message
            );
            case UNSUPPORTED_ALGORITHM -> assertEquals(
                    DnssecFailureReason.ALGORITHM_UNSUPPORTED,
                    result.check().failureReason(),
                    message
            );
            case MISSING, UNSIGNED_BY_CONTRACT -> throw new AssertionError(
                    "absent signatures must be handled before verification"
            );
        }
    }

    private static List<DnsRecord> projectRecords(SignedRrset evidence) {
        List<DnsRecord> records = new ArrayList<>();
        for (org.xbill.DNS.Record record : evidence.records().rrs()) {
            records.add(projectRecord(record));
        }
        return List.copyOf(records);
    }

    private static RrsigRecordData projectSignature(RRSIGRecord signature) {
        return (RrsigRecordData) DnssecRdataCodec.decode(
                RrsigRecordData.RECORD_TYPE,
                signature.rdataToWireCanonical()
        );
    }

    private static DnsRecord projectRecord(org.xbill.DNS.Record record) {
        return new DnsRecord(
                record.getName().toString(),
                record.getType(),
                record.getDClass(),
                record.getTTL(),
                record.rdataToWireCanonical()
        );
    }

    private static DnsRecord projectRecord(DNSKEYRecord record) {
        return projectRecord((org.xbill.DNS.Record) record);
    }
}
