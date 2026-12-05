package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.xbill.DNS.DNSKEYRecord;
import org.xbill.DNS.DNSSEC;
import org.xbill.DNS.DSRecord;
import org.xbill.DNS.NSEC3Record;
import org.xbill.DNS.NSECRecord;
import org.xbill.DNS.RRSIGRecord;
import org.xbill.DNS.Type;

import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.DenialKind;
import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.DsBinding;
import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.ExpectedReason;
import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.ExpectedStatus;
import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.FixtureCase;
import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.SignatureExpectation;
import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.SignedRrset;

/** Contract checks for the test-only, offline DNSSEC catalog. */
class SignedDnssecHierarchyFixtureTest {

    @Test
    void catalogCoversEveryContractStateAndRequiredScenario() {
        Map<String, ExpectedOutcome> expected = new LinkedHashMap<>();
        expected.put(
                "secure-positive",
                outcome(ExpectedStatus.SECURE, ExpectedReason.NONE)
        );
        expected.put(
                "secure-cross-zone-cname",
                outcome(ExpectedStatus.SECURE, ExpectedReason.NONE)
        );
        expected.put(
                "authenticated-insecure-delegation",
                outcome(
                        ExpectedStatus.INSECURE,
                        ExpectedReason.AUTHENTICATED_UNSIGNED_DELEGATION
                )
        );
        expected.put(
                "tampered-signature",
                outcome(
                        ExpectedStatus.BOGUS,
                        ExpectedReason.SIGNATURE_VERIFICATION_FAILED
                )
        );
        expected.put(
                "ds-mismatch",
                outcome(
                        ExpectedStatus.BOGUS,
                        ExpectedReason.DS_DIGEST_MISMATCH
                )
        );
        expected.put(
                "missing-rrsig",
                outcome(
                        ExpectedStatus.BOGUS,
                        ExpectedReason.MISSING_SIGNATURE
                )
        );
        expected.put(
                "expired-rrsig",
                outcome(
                        ExpectedStatus.BOGUS,
                        ExpectedReason.SIGNATURE_EXPIRED
                )
        );
        expected.put(
                "not-yet-valid-rrsig",
                outcome(
                        ExpectedStatus.BOGUS,
                        ExpectedReason.SIGNATURE_NOT_YET_VALID
                )
        );
        expected.put(
                "secure-wildcard",
                outcome(ExpectedStatus.SECURE, ExpectedReason.NONE)
        );
        expected.put(
                "secure-nsec-nxdomain",
                outcome(ExpectedStatus.SECURE, ExpectedReason.NONE)
        );
        expected.put(
                "secure-nsec3-nxdomain",
                outcome(ExpectedStatus.SECURE, ExpectedReason.NONE)
        );
        expected.put(
                "two-anchor-rollover",
                outcome(ExpectedStatus.SECURE, ExpectedReason.NONE)
        );
        expected.put(
                "unsupported-algorithm",
                outcome(
                        ExpectedStatus.INDETERMINATE,
                        ExpectedReason.UNSUPPORTED_ALGORITHM
                )
        );

        Map<String, ExpectedOutcome> actual = new LinkedHashMap<>();
        for (FixtureCase fixture : cases()) {
            assertNull(
                    actual.put(
                            fixture.id(),
                            outcome(
                                    fixture.expectedStatus(),
                                    fixture.expectedReason()
                            )
                    ),
                    "duplicate fixture id: " + fixture.id()
            );
        }

        assertEquals(expected, actual);
        assertEquals(
                List.of(
                        ExpectedStatus.SECURE,
                        ExpectedStatus.INSECURE,
                        ExpectedStatus.BOGUS,
                        ExpectedStatus.INDETERMINATE
                ),
                Arrays.stream(ExpectedStatus.values()).toList()
        );
    }

    @Test
    void fixtureStatesMapExactlyToTheProductionContractVocabulary() {
        for (FixtureCase fixture : cases()) {
            DnssecStatus status = DnssecStatus.valueOf(
                    fixture.expectedStatus().name()
            );
            DnssecFailureReason reason = contractReason(
                    fixture.expectedReason()
            );
            DnssecValidationResult result = switch (status) {
                case SECURE -> DnssecValidationResult.secure(
                        SignedDnssecHierarchyFixture.VALIDATION_INSTANT
                                .plusSeconds(300)
                );
                case INSECURE -> DnssecValidationResult.insecure(
                        SignedDnssecHierarchyFixture.VALIDATION_INSTANT
                                .plusSeconds(300)
                );
                case BOGUS -> DnssecValidationResult.bogus(reason);
                case INDETERMINATE ->
                        DnssecValidationResult.indeterminate(reason);
            };

            assertEquals(status, result.status(), fixture.id());
            assertEquals(reason, result.failureReason(), fixture.id());
        }
    }

    @Test
    void dnsjavaIndependentlyVerifiesEveryExpectedSignatureOutcome() {
        for (FixtureCase fixture : cases()) {
            Instant validationInstant = fixture.validationClock().instant();
            for (SignedRrset evidence : fixture.evidence()) {
                String message = fixture.id() + ":" + evidence.role();
                switch (evidence.expectation()) {
                    case VALID_AT_CLOCK -> assertDoesNotThrow(
                            () -> DNSSEC.verify(
                                    evidence.records(),
                                    evidence.signature(),
                                    evidence.signingKey(),
                                    validationInstant
                            ),
                            message
                    );
                    case INVALID_SIGNATURE -> assertThrows(
                            DNSSEC.SignatureVerificationException.class,
                            () -> DNSSEC.verify(
                                    evidence.records(),
                                    evidence.signature(),
                                    evidence.signingKey(),
                                    validationInstant
                            ),
                            message
                    );
                    case EXPIRED -> assertThrows(
                            DNSSEC.SignatureExpiredException.class,
                            () -> DNSSEC.verify(
                                    evidence.records(),
                                    evidence.signature(),
                                    evidence.signingKey(),
                                    validationInstant
                            ),
                            message
                    );
                    case NOT_YET_VALID -> assertThrows(
                            DNSSEC.SignatureNotYetValidException.class,
                            () -> DNSSEC.verify(
                                    evidence.records(),
                                    evidence.signature(),
                                    evidence.signingKey(),
                                    validationInstant
                            ),
                            message
                    );
                    case MISSING, UNSIGNED_BY_CONTRACT -> {
                        assertNull(evidence.signature(), message);
                        assertNotNull(evidence.records(), message);
                    }
                    case UNSUPPORTED_ALGORITHM -> {
                        assertNotNull(evidence.signature(), message);
                        assertEquals(
                                DNSSEC.Algorithm.PRIVATEDNS,
                                evidence.signingKey().getAlgorithm(),
                                message
                        );
                        assertEquals(
                                DNSSEC.Algorithm.PRIVATEDNS,
                                evidence.signature().getAlgorithm(),
                                message
                        );
                        assertEquals(
                                evidence.signingKey().getFootprint(),
                                evidence.signature().getFootprint(),
                                message
                        );
                        assertPrivateAlgorithmPayload(
                                evidence.signingKey().getKey(),
                                message + ":DNSKEY"
                        );
                        assertPrivateAlgorithmPayload(
                                evidence.signature().getSignature(),
                                message + ":RRSIG"
                        );
                    }
                }
            }
        }
    }

    @Test
    void dsBindingsEitherMatchOrDeliberatelyMismatchTheirChildKey() {
        for (FixtureCase fixture : cases()) {
            for (DsBinding binding : fixture.dsBindings()) {
                DSRecord expected = new DSRecord(
                        binding.ds().getName(),
                        binding.ds().getDClass(),
                        binding.ds().getTTL(),
                        binding.ds().getDigestID(),
                        binding.childKey()
                );
                boolean matches = binding.ds().getFootprint()
                        == expected.getFootprint()
                        && binding.ds().getAlgorithm()
                        == expected.getAlgorithm()
                        && Arrays.equals(
                                binding.ds().getDigest(),
                                expected.getDigest()
                        );
                assertEquals(
                        binding.expectedToMatch(),
                        matches,
                        fixture.id() + ":" + binding.role()
                );
            }
        }
    }

    @Test
    void unsupportedAlgorithmIsAuthenticatedWireEvidence() {
        FixtureCase fixture = fixture("unsupported-algorithm");
        SignedRrset dnskeyEvidence = evidence(
                fixture,
                "unsupported-example-dnskey"
        );
        SignedRrset answerEvidence = evidence(
                fixture,
                "unsupported-algorithm-answer"
        );
        DNSKEYRecord dnskey = assertInstanceOf(
                DNSKEYRecord.class,
                dnskeyEvidence.records().first()
        );
        DsBinding binding = fixture.dsBindings().stream()
                .filter(candidate -> candidate.role().equals(
                        "test-to-unsupported-example"
                ))
                .findFirst()
                .orElseThrow();

        assertEquals(ExpectedStatus.INDETERMINATE, fixture.expectedStatus());
        assertEquals(ExpectedReason.UNSUPPORTED_ALGORITHM,
                fixture.expectedReason());
        assertEquals(DNSSEC.Algorithm.PRIVATEDNS, dnskey.getAlgorithm());
        assertEquals(dnskey, dnskeyEvidence.signingKey());
        assertEquals(dnskey, binding.childKey());
        assertTrue(binding.expectedToMatch());
        assertEquals(
                Type.DNSKEY,
                dnskeyEvidence.signature().getTypeCovered()
        );
        assertEquals(Type.A, answerEvidence.signature().getTypeCovered());
        assertEquals(
                dnskey.getFootprint(),
                dnskeyEvidence.signature().getFootprint()
        );
        assertEquals(
                dnskey.getFootprint(),
                answerEvidence.signature().getFootprint()
        );
        assertPrivateAlgorithmPayload(
                dnskey.getKey(),
                "unsupported-algorithm:DNSKEY"
        );
        assertPrivateAlgorithmPayload(
                dnskeyEvidence.signature().getSignature(),
                "unsupported-algorithm:DNSKEY-RRSIG"
        );
        assertPrivateAlgorithmPayload(
                answerEvidence.signature().getSignature(),
                "unsupported-algorithm:A-RRSIG"
        );
    }

    @Test
    void authenticatedInsecureDelegationProvesDsAbsence() {
        FixtureCase fixture = fixture("authenticated-insecure-delegation");
        SignedRrset proof = evidence(fixture, "authenticated-no-ds-proof");
        NSECRecord nsec = assertInstanceOf(
                NSECRecord.class,
                proof.records().first()
        );

        assertEquals(ExpectedStatus.INSECURE, fixture.expectedStatus());
        assertEquals(DenialKind.NSEC, fixture.denialKind());
        assertTrue(nsec.hasType(Type.NS));
        assertFalse(nsec.hasType(Type.DS));
        assertEquals(
                SignatureExpectation.UNSIGNED_BY_CONTRACT,
                evidence(fixture, "unsigned-child-answer").expectation()
        );
    }

    @Test
    void denialFixturesContainSignedNsecAndZeroIterationNsec3Proofs()
            throws Exception {
        FixtureCase nsecFixture = fixture("secure-nsec-nxdomain");
        NSECRecord nsec = assertInstanceOf(
                NSECRecord.class,
                evidence(nsecFixture, "nsec-nxdomain-proof")
                        .records()
                        .first()
        );
        assertEquals(DenialKind.NSEC, nsecFixture.denialKind());
        assertEquals(SignedDnssecHierarchyFixture.WWW, nsec.getNext());
        assertTrue(SignedDnssecHierarchyFixture.nsecCovers(
                nsec,
                SignedDnssecHierarchyFixture.ABSENT
        ));
        assertTrue(SignedDnssecHierarchyFixture.nsecCovers(
                nsec,
                SignedDnssecHierarchyFixture.WILDCARD
        ));

        FixtureCase nsec3Fixture = fixture("secure-nsec3-nxdomain");
        NSEC3Record closestEncloser = assertInstanceOf(
                NSEC3Record.class,
                evidence(nsec3Fixture, "nsec3-closest-encloser-proof")
                        .records()
                        .first()
        );
        NSEC3Record nextCloser = assertInstanceOf(
                NSEC3Record.class,
                evidence(nsec3Fixture, "nsec3-next-closer-proof")
                        .records()
                        .first()
        );
        NSEC3Record wildcard = assertInstanceOf(
                NSEC3Record.class,
                evidence(nsec3Fixture, "nsec3-wildcard-proof")
                        .records()
                        .first()
        );
        assertEquals(DenialKind.NSEC3, nsec3Fixture.denialKind());
        for (NSEC3Record proof
                : List.of(closestEncloser, nextCloser, wildcard)) {
            assertEquals(
                    NSEC3Record.SHA1_DIGEST_ID,
                    proof.getHashAlgorithm()
            );
            assertEquals(0, proof.getIterations());
            assertArrayEquals(new byte[] {0x12, 0x34}, proof.getSalt());
        }
        assertArrayEquals(
                SignedDnssecHierarchyFixture.nsec3Hash(
                        SignedDnssecHierarchyFixture.EXAMPLE
                ),
                SignedDnssecHierarchyFixture.nsec3OwnerHash(
                        closestEncloser
                )
        );
        assertTrue(SignedDnssecHierarchyFixture.nsec3Covers(
                nextCloser,
                SignedDnssecHierarchyFixture.nsec3Hash(
                        SignedDnssecHierarchyFixture.ABSENT
                )
        ));
        assertTrue(SignedDnssecHierarchyFixture.nsec3Covers(
                wildcard,
                SignedDnssecHierarchyFixture.nsec3Hash(
                        SignedDnssecHierarchyFixture.WILDCARD
                )
        ));
    }

    @Test
    void wildcardAndRolloverMetadataRemainExplicit() {
        FixtureCase wildcard = fixture("secure-wildcard");
        SignedRrset wildcardAnswer = evidence(wildcard, "wildcard-answer");
        NSECRecord nextCloserProof = assertInstanceOf(
                NSECRecord.class,
                evidence(wildcard, "wildcard-next-closer-proof")
                        .records()
                        .first()
        );
        assertTrue(wildcard.wildcard());
        assertEquals(DenialKind.NSEC, wildcard.denialKind());
        assertEquals(
                wildcard.questionName(),
                wildcardAnswer.records().getName()
        );
        assertEquals(
                wildcard.questionName(),
                wildcardAnswer.signature().getName()
        );
        assertFalse(wildcardAnswer.records().getName().isWild());
        assertTrue(
                wildcardAnswer.signature().getLabels()
                        < wildcardAnswer.records().getName().labels() - 1
        );
        assertTrue(SignedDnssecHierarchyFixture.nsecCovers(
                nextCloserProof,
                wildcard.questionName()
        ));
        assertEquals(
                SignedDnssecHierarchyFixture.WILDCARD,
                nextCloserProof.getName()
        );
        assertTrue(nextCloserProof.hasType(Type.A));
        assertTrue(nextCloserProof.hasType(Type.RRSIG));
        assertTrue(nextCloserProof.hasType(Type.NSEC));
        assertFalse(SignedDnssecHierarchyFixture.nsecCovers(
                nextCloserProof,
                SignedDnssecHierarchyFixture.WILDCARD
        ));

        FixtureCase rollover = fixture("two-anchor-rollover");
        assertEquals(2, rollover.trustAnchors().size());
        assertNotEquals(
                rollover.trustAnchors().get(0).getFootprint(),
                rollover.trustAnchors().get(1).getFootprint()
        );
        assertEquals(
                2,
                evidence(rollover, "rollover-root-dnskey-current")
                        .records()
                        .size()
        );
        assertNotNull(evidence(
                rollover,
                "rollover-root-dnskey-next"
        ).signature());
    }

    @Test
    void generatedEvidenceUsesItsDeclaredAlgorithmProfile() {
        for (FixtureCase fixture : cases()) {
            for (DNSKEYRecord anchor : fixture.trustAnchors()) {
                assertEquals(
                        DNSSEC.Algorithm.RSASHA256,
                        anchor.getAlgorithm(),
                        fixture.id()
                );
            }
            for (SignedRrset evidence : fixture.evidence()) {
                if (evidence.signature() == null) {
                    continue;
                }
                int expectedAlgorithm = evidence.expectation()
                        == SignatureExpectation.UNSUPPORTED_ALGORITHM
                        ? DNSSEC.Algorithm.PRIVATEDNS
                        : DNSSEC.Algorithm.RSASHA256;
                assertEquals(
                        expectedAlgorithm,
                        evidence.signature().getAlgorithm(),
                        fixture.id() + ":" + evidence.role()
                );
            }
        }
    }

    @Test
    void fixedClockAndRsaSignaturesAreReproducibleAcrossRebuilds() {
        List<FixtureCase> first = cases();
        List<FixtureCase> second = cases();

        assertEquals(
                SignedDnssecHierarchyFixture.VALIDATION_INSTANT,
                SignedDnssecHierarchyFixture.VALIDATION_CLOCK.instant()
        );
        assertEquals(
                SignedDnssecHierarchyFixture.VALIDATION_CLOCK.instant(),
                SignedDnssecHierarchyFixture.VALIDATION_CLOCK.instant()
        );
        assertEquals(first.size(), second.size());

        for (int caseIndex = 0; caseIndex < first.size(); caseIndex++) {
            FixtureCase firstCase = first.get(caseIndex);
            FixtureCase secondCase = second.get(caseIndex);
            assertEquals(firstCase.id(), secondCase.id());
            assertEquals(
                    Clock.fixed(
                            SignedDnssecHierarchyFixture.VALIDATION_INSTANT,
                            firstCase.validationClock().getZone()
                    ),
                    firstCase.validationClock()
            );
            assertEquals(
                    firstCase.evidence().size(),
                    secondCase.evidence().size()
            );
            for (int evidenceIndex = 0;
                    evidenceIndex < firstCase.evidence().size();
                    evidenceIndex++) {
                RRSIGRecord firstSignature = firstCase.evidence()
                        .get(evidenceIndex)
                        .signature();
                RRSIGRecord secondSignature = secondCase.evidence()
                        .get(evidenceIndex)
                        .signature();
                if (firstSignature == null || secondSignature == null) {
                    assertEquals(firstSignature, secondSignature);
                } else {
                    assertArrayEquals(
                            firstSignature.getSignature(),
                            secondSignature.getSignature(),
                            firstCase.id() + ":"
                                    + firstCase.evidence()
                                            .get(evidenceIndex)
                                            .role()
                    );
                }
            }
        }
    }

    @Test
    void testPrivateKeysAreAbsentFromProductionAndReleaseAssets()
            throws Exception {
        Path repository = repositoryRoot();
        List<Path> scanRoots = Stream.concat(
                Stream.of(
                        "dns-core",
                        "dns-server",
                        "admin-api",
                        "integration-tests"
                ).map(module -> repository
                        .resolve(module)
                        .resolve("src/main")),
                Stream.of(repository.resolve("release"))
        ).filter(Files::exists).toList();

        assertFalse(scanRoots.isEmpty(), "no production assets were scanned");
        for (Path scanRoot : scanRoots) {
            try (Stream<Path> paths = Files.walk(scanRoot)) {
                for (Path path : paths.filter(Files::isRegularFile).toList()) {
                    byte[] content = Files.readAllBytes(path);
                    String compactText = new String(
                            content,
                            StandardCharsets.ISO_8859_1
                    ).replaceAll("\\s", "");
                    for (byte[] privateKey
                            : SignedDnssecHierarchyFixture
                                    .privateKeyEncodings()) {
                        assertFalse(
                                contains(content, privateKey),
                                "test private key bytes found in " + path
                        );
                        assertFalse(
                                compactText.contains(
                                        Base64.getEncoder()
                                                .encodeToString(privateKey)
                                ),
                                "test private key text found in " + path
                        );
                    }
                }
            }
        }
    }

    private static DnssecFailureReason contractReason(
            ExpectedReason reason
    ) {
        return switch (reason) {
            case NONE, AUTHENTICATED_UNSIGNED_DELEGATION ->
                    DnssecFailureReason.NONE;
            case SIGNATURE_VERIFICATION_FAILED ->
                    DnssecFailureReason.SIGNATURE_INVALID;
            case DS_DIGEST_MISMATCH -> DnssecFailureReason.DS_MISMATCH;
            case MISSING_SIGNATURE -> DnssecFailureReason.RRSIG_MISSING;
            case SIGNATURE_EXPIRED ->
                    DnssecFailureReason.SIGNATURE_EXPIRED;
            case SIGNATURE_NOT_YET_VALID ->
                    DnssecFailureReason.SIGNATURE_NOT_YET_VALID;
            case UNSUPPORTED_ALGORITHM ->
                    DnssecFailureReason.ALGORITHM_UNSUPPORTED;
        };
    }

    private static ExpectedOutcome outcome(
            ExpectedStatus status,
            ExpectedReason reason
    ) {
        return new ExpectedOutcome(status, reason);
    }

    private static List<FixtureCase> cases() {
        return SignedDnssecHierarchyFixture.cases();
    }

    private static FixtureCase fixture(String id) {
        return cases().stream()
                .filter(candidate -> candidate.id().equals(id))
                .findFirst()
                .orElseThrow(() -> new AssertionError(
                        "missing fixture: " + id
                ));
    }

    private static SignedRrset evidence(
            FixtureCase fixture,
            String role
    ) {
        return fixture.evidence().stream()
                .filter(candidate -> candidate.role().equals(role))
                .findFirst()
                .orElseThrow(() -> new AssertionError(
                        "missing evidence: " + fixture.id() + ":" + role
                ));
    }

    private static Path repositoryRoot() throws IOException {
        Path current = Path.of("").toAbsolutePath().normalize();
        while (current != null) {
            if (Files.isRegularFile(current.resolve("pom.xml"))
                    && Files.isRegularFile(
                            current.resolve("dns-core/pom.xml")
                    )
                    && Files.isRegularFile(
                            current.resolve("integration-tests/pom.xml")
                    )) {
                return current;
            }
            current = current.getParent();
        }
        throw new IOException("could not locate repository root");
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || needle.length > haystack.length) {
            return false;
        }
        for (int start = 0; start <= haystack.length - needle.length; start++) {
            boolean match = true;
            for (int offset = 0; offset < needle.length; offset++) {
                if (haystack[start + offset] != needle[offset]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return true;
            }
        }
        return false;
    }

    private static void assertPrivateAlgorithmPayload(
            byte[] payload,
            String message
    ) {
        byte[] identifier = SignedDnssecHierarchyFixture
                .privateAlgorithmIdentifierWire();
        assertTrue(
                payload.length > identifier.length,
                message + " must include opaque algorithm data"
        );
        assertArrayEquals(
                identifier,
                Arrays.copyOf(payload, identifier.length),
                message + " must use the fixture.invalid. identifier"
        );
    }

    private record ExpectedOutcome(
            ExpectedStatus status,
            ExpectedReason reason
    ) {
    }
}
