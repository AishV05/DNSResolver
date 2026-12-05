package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.xbill.DNS.DNSKEYRecord;
import org.xbill.DNS.Type;

import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.FixtureCase;
import com.ayushman.dns.dnssec.SignedDnssecHierarchyFixture.SignedRrset;
import com.ayushman.dns.protocol.DnsRecord;

class DnssecPositiveChainValidatorTest {

    private static final DnssecAlgorithmProfile PROFILE =
            DnssecAlgorithmProfile.current();

    @Test
    void validatesEligibleFixtureChainsEndToEnd() {
        Map<String, Expected> expected = Map.of(
                "secure-positive",
                new Expected(DnssecStatus.SECURE, DnssecFailureReason.NONE),
                "secure-cross-zone-cname",
                new Expected(DnssecStatus.SECURE, DnssecFailureReason.NONE),
                "tampered-signature",
                new Expected(
                        DnssecStatus.BOGUS,
                        DnssecFailureReason.SIGNATURE_INVALID
                ),
                "ds-mismatch",
                new Expected(
                        DnssecStatus.BOGUS,
                        DnssecFailureReason.DS_MISMATCH
                ),
                "missing-rrsig",
                new Expected(
                        DnssecStatus.BOGUS,
                        DnssecFailureReason.RRSIG_MISSING
                ),
                "expired-rrsig",
                new Expected(
                        DnssecStatus.BOGUS,
                        DnssecFailureReason.SIGNATURE_EXPIRED
                ),
                "not-yet-valid-rrsig",
                new Expected(
                        DnssecStatus.BOGUS,
                        DnssecFailureReason.SIGNATURE_NOT_YET_VALID
                ),
                "unsupported-algorithm",
                new Expected(
                        DnssecStatus.INDETERMINATE,
                        DnssecFailureReason.ALGORITHM_UNSUPPORTED
                ),
                "two-anchor-rollover",
                new Expected(DnssecStatus.SECURE, DnssecFailureReason.NONE)
        );

        for (FixtureCase fixture : SignedDnssecHierarchyFixture.cases()) {
            Expected outcome = expected.get(fixture.id());
            if (outcome == null) {
                continue;
            }
            Projection projection = project(fixture, null);
            DnssecValidationBudget budget = new DnssecValidationBudget(
                    DnssecValidationLimits.defaults()
            );
            DnssecValidationResult result = validator(
                    fixture,
                    DnssecValidationLimits.defaults()
            ).validate(
                    projection.request(),
                    projection.source(),
                    budget
            );

            assertEquals(outcome.status(), result.status(), fixture.id());
            assertEquals(
                    outcome.reason(),
                    result.failureReason(),
                    fixture.id()
            );
            assertTrue(
                    budget.subqueries()
                            <= budget.maximumSubqueries(),
                    fixture.id()
            );
        }
    }

    @Test
    void validatesEveryCrossZoneCnameHopAndTerminalRrset() {
        FixtureCase fixture = fixture("secure-cross-zone-cname");
        Projection projection = project(fixture, null);
        DnssecValidationBudget budget = new DnssecValidationBudget(
                DnssecValidationLimits.defaults()
        );

        DnssecValidationResult result = validator(
                fixture,
                DnssecValidationLimits.defaults()
        ).validate(projection.request(), projection.source(), budget);

        assertEquals(DnssecStatus.SECURE, result.status());
        assertEquals(1, budget.cnameHops());
        assertEquals(2, budget.observedDelegationDepth());
        assertEquals(7, budget.subqueries());
        assertEquals(
                SignedDnssecHierarchyFixture.VALIDATION_INSTANT
                        .plusSeconds(86_400),
                result.cryptographicExpiry().orElseThrow()
        );
    }

    @Test
    void exactSubqueryAndDelegationLimitsSucceedAndOneLessFails() {
        FixtureCase fixture = fixture("secure-positive");
        Projection projection = project(fixture, null);

        DnssecValidationResult exact = validator(
                fixture,
                limits(5, 2)
        ).validate(
                projection.request(),
                projection.source(),
                new DnssecValidationBudget(limits(5, 2))
        );
        DnssecValidationResult subqueryExceeded = validator(
                fixture,
                limits(4, 2)
        ).validate(
                projection.request(),
                projection.source(),
                new DnssecValidationBudget(limits(4, 2))
        );
        DnssecValidationResult depthExceeded = validator(
                fixture,
                limits(5, 1)
        ).validate(
                projection.request(),
                projection.source(),
                new DnssecValidationBudget(limits(5, 1))
        );

        assertEquals(DnssecStatus.SECURE, exact.status());
        assertLimit(subqueryExceeded);
        assertLimit(depthExceeded);
    }

    @Test
    void authoritativeAbsenceAndOperationalFailureRemainDistinct() {
        FixtureCase fixture = fixture("secure-positive");
        Projection projection = project(fixture, null);
        LookupKey exampleKeys = new LookupKey(
                DnssecCanonicalName.fromPresentation("example.test."),
                DnssecCanonicalName.fromPresentation("example.test."),
                Type.DNSKEY,
                1
        );

        DnssecValidationResult absent = validator(
                fixture,
                DnssecValidationLimits.defaults()
        ).validate(
                projection.request(),
                sourceWithOverride(
                        projection.lookups(),
                        exampleKeys,
                        DnssecLookupResult.authoritativeAbsent()
                )
        );
        DnssecValidationResult unavailable = validator(
                fixture,
                DnssecValidationLimits.defaults()
        ).validate(
                projection.request(),
                sourceWithOverride(
                        projection.lookups(),
                        exampleKeys,
                        DnssecLookupResult.unavailable()
                )
        );

        assertEquals(DnssecStatus.BOGUS, absent.status());
        assertEquals(
                DnssecFailureReason.DNSKEY_MISSING,
                absent.failureReason()
        );
        assertEquals(DnssecStatus.INDETERMINATE, unavailable.status());
        assertEquals(
                DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE,
                unavailable.failureReason()
        );
    }

    @Test
    void wildcardPrimitiveNeverBecomesSecureBeforeDenialValidation() {
        FixtureCase fixture = fixture("secure-wildcard");
        Projection projection = project(fixture, "wildcard-answer");

        DnssecValidationResult result = validator(
                fixture,
                DnssecValidationLimits.defaults()
        ).validate(projection.request(), projection.source());

        assertEquals(DnssecStatus.INDETERMINATE, result.status());
        assertEquals(
                DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE,
                result.failureReason()
        );
    }

    @Test
    void wildcardAnswerBecomesSecureOnlyWithItsAuthenticatedDenial() {
        FixtureCase fixture = fixture("secure-wildcard");
        Projection projection = project(fixture, "wildcard-answer");
        SignedRrset proof = signed(fixture, "wildcard-next-closer-proof");
        DnssecDenialValidationRequest denial =
                new DnssecDenialValidationRequest(
                        DnssecDenialType.WILDCARD_POSITIVE,
                        DnssecCanonicalName.fromPresentation(
                                "example.test."
                        ),
                        1,
                        DnssecCanonicalName.fromPresentation(
                                "host.example.test."
                        ),
                        Type.A,
                        Optional.of(DnssecCanonicalName.fromPresentation(
                                "*.example.test."
                        )),
                        List.of(),
                        List.of(new DnssecRrsetEvidence(
                                authority(proof),
                                projectRecords(proof),
                                List.of(projectRecord(proof.signature()))
                        ))
                );
        DnssecPositiveValidationRequest request =
                new DnssecPositiveValidationRequest(
                        projection.request().anchorZone(),
                        projection.request().dnsClass(),
                        projection.request().questionName(),
                        projection.request().questionType(),
                        projection.request().trustAnchors(),
                        projection.request().zoneLinks(),
                        projection.request().answerChain(),
                        List.of(denial)
                );

        DnssecValidationResult result = validator(
                fixture,
                DnssecValidationLimits.defaults()
        ).validate(request, projection.source());

        assertEquals(DnssecStatus.SECURE, result.status());
        assertEquals(
                SignedDnssecHierarchyFixture.VALIDATION_INSTANT
                        .plusSeconds(86_400),
                result.cryptographicExpiry().orElseThrow()
        );
    }

    @Test
    void authenticatesDenialZoneKeysFromTheTrustAnchor() {
        FixtureCase chain = fixture("secure-positive");
        FixtureCase denialFixture = fixture("secure-nsec-nxdomain");
        Projection projection = project(chain, null);
        DnssecDenialValidationRequest denial =
                new DnssecDenialValidationRequest(
                        DnssecDenialType.NXDOMAIN,
                        DnssecCanonicalName.fromPresentation(
                                "example.test."
                        ),
                        1,
                        DnssecCanonicalName.fromPresentation(
                                "absent.example.test."
                        ),
                        Type.A,
                        Optional.empty(),
                        List.of(),
                        List.of(evidence(
                                denialFixture,
                                "nsec-nxdomain-proof"
                        ))
                );
        DnssecDenialChainValidationRequest request =
                new DnssecDenialChainValidationRequest(
                        projection.request().anchorZone(),
                        projection.request().dnsClass(),
                        projection.request().trustAnchors(),
                        projection.request().zoneLinks(),
                        denial
                );

        DnssecValidationResult result = new DnssecDenialChainValidator(
                PROFILE,
                denialFixture.validationClock(),
                DnssecValidationLimits.defaults()
        ).validate(request, projection.source());

        assertEquals(DnssecStatus.SECURE, result.status());
        assertEquals(
                SignedDnssecHierarchyFixture.VALIDATION_INSTANT
                        .plusSeconds(86_400),
                result.cryptographicExpiry().orElseThrow()
        );
    }

    @Test
    void authenticatesAnInsecureDelegationFromItsSecureParent() {
        FixtureCase chain = fixture("secure-positive");
        FixtureCase denialFixture = fixture(
                "authenticated-insecure-delegation"
        );
        Projection projection = project(chain, null);
        SignedRrset delegation = signed(
                denialFixture,
                "unsigned-delegation-ns"
        );
        DnssecDenialValidationRequest denial =
                new DnssecDenialValidationRequest(
                        DnssecDenialType.INSECURE_DELEGATION,
                        DnssecCanonicalName.fromPresentation("test."),
                        1,
                        DnssecCanonicalName.fromPresentation(
                                "unsigned.test."
                        ),
                        Type.DS,
                        Optional.empty(),
                        projectRecords(delegation),
                        List.of(evidence(
                                denialFixture,
                                "authenticated-no-ds-proof"
                        ))
                );
        DnssecDenialChainValidationRequest request =
                new DnssecDenialChainValidationRequest(
                        projection.request().anchorZone(),
                        projection.request().dnsClass(),
                        projection.request().trustAnchors(),
                        projection.request().zoneLinks(),
                        denial
                );

        DnssecValidationResult result = new DnssecDenialChainValidator(
                PROFILE,
                denialFixture.validationClock(),
                DnssecValidationLimits.defaults()
        ).validate(request, projection.source());

        assertEquals(DnssecStatus.INSECURE, result.status());
        assertEquals(DnssecFailureReason.NONE, result.failureReason());
    }

    @Test
    void rejectsOversizedAnswerGraphsBeforeValidationWork() {
        FixtureCase fixture = fixture("secure-positive");
        Projection projection = project(fixture, null);
        DnssecValidationLimits defaults = DnssecValidationLimits.defaults();
        List<DnssecRrsetEvidence> oversized = new ArrayList<>();
        for (int index = 0; index < defaults.maxCnameDepth() + 2; index++) {
            oversized.add(projection.request().answerChain().get(0));
        }
        DnssecPositiveValidationRequest request =
                new DnssecPositiveValidationRequest(
                        projection.request().anchorZone(),
                        projection.request().dnsClass(),
                        projection.request().questionName(),
                        projection.request().questionType(),
                        projection.request().trustAnchors(),
                        projection.request().zoneLinks(),
                        oversized
                );
        DnssecValidationBudget budget = new DnssecValidationBudget(defaults);

        DnssecValidationResult result = validator(fixture, defaults).validate(
                request,
                projection.source(),
                budget
        );

        assertLimit(result);
        assertEquals(0, budget.subqueries());
        assertEquals(0, budget.cryptoBudget().chargedBytes());
    }

    @Test
    void rejectsABudgetMorePermissiveThanValidatorLimits() {
        FixtureCase fixture = fixture("secure-positive");
        Projection projection = project(fixture, null);

        assertThrows(
                IllegalArgumentException.class,
                () -> validator(fixture, limits(5, 2)).validate(
                        projection.request(),
                        projection.source(),
                        new DnssecValidationBudget(
                                DnssecValidationLimits.defaults()
                        )
                )
        );
    }

    @Test
    void capturesOneEvaluationInstantForTheWholeChain() {
        FixtureCase fixture = fixture("secure-cross-zone-cname");
        Projection projection = project(fixture, null);
        CountingClock clock = new CountingClock(
                SignedDnssecHierarchyFixture.VALIDATION_INSTANT
        );
        DnssecPositiveChainValidator validator =
                new DnssecPositiveChainValidator(
                        PROFILE,
                        clock,
                        DnssecValidationLimits.defaults()
                );

        DnssecValidationResult result = validator.validate(
                projection.request(),
                projection.source()
        );

        assertEquals(DnssecStatus.SECURE, result.status());
        assertEquals(1, clock.reads());
    }

    @Test
    void preservesUnsupportedFallbackWhenASupportedDnskeyPathFails() {
        FixtureCase fixture = fixture("secure-positive");
        Projection projection = project(fixture, null);
        DnssecCanonicalName root = DnssecCanonicalName.fromPresentation(".");
        LookupKey rootKeys = new LookupKey(root, root, Type.DNSKEY, 1);
        DnssecRrsetEvidence original = projection.lookups().get(rootKeys);
        DnssecRrsetEvidence tampered = new DnssecRrsetEvidence(
                original.authoritativeZone(),
                original.records(),
                original.signatures().stream()
                        .map(DnssecPositiveChainValidatorTest::tamperRdata)
                        .toList()
        );
        DnssecTrustAnchor unsupported = new DnssecTrustAnchor(
                "unsupported-root-candidate",
                root,
                1,
                new DsRecordData(
                        0,
                        253,
                        DnssecAlgorithmProfile.DS_SHA256,
                        new byte[32]
                ),
                SignedDnssecHierarchyFixture.VALIDATION_INSTANT
                        .minusSeconds(1),
                Optional.empty(),
                Optional.empty()
        );
        List<DnssecTrustAnchor> anchors = new ArrayList<>(
                projection.request().trustAnchors()
        );
        anchors.add(unsupported);

        DnssecValidationResult result = validator(
                fixture,
                DnssecValidationLimits.defaults()
        ).validate(
                withAnchors(projection.request(), anchors),
                sourceWithOverride(
                        projection.lookups(),
                        rootKeys,
                        DnssecLookupResult.found(tampered)
                )
        );

        assertEquals(DnssecStatus.INDETERMINATE, result.status());
        assertEquals(
                DnssecFailureReason.ALGORITHM_UNSUPPORTED,
                result.failureReason()
        );
    }

    @Test
    void acceptsAnyValidRolloverAnchorAndRejectsNoActiveAnchor() {
        FixtureCase fixture = fixture("two-anchor-rollover");
        Projection projection = project(fixture, null);

        for (DnssecTrustAnchor anchor
                : projection.request().trustAnchors()) {
            DnssecValidationResult result = validator(
                    fixture,
                    DnssecValidationLimits.defaults()
            ).validate(
                    withAnchors(
                            projection.request(),
                            List.of(anchor)
                    ),
                    projection.source()
            );
            assertEquals(DnssecStatus.SECURE, result.status(), anchor.id());
        }

        DnssecTrustAnchor good = projection.request().trustAnchors().get(1);
        DnssecTrustAnchor original = projection.request().trustAnchors().get(0);
        byte[] wrongDigest = original.digest();
        wrongDigest[0] ^= 1;
        DnssecTrustAnchor failing = new DnssecTrustAnchor(
                "a-failing-rollover-anchor",
                original.zone(),
                original.dnsClass(),
                new DsRecordData(
                        original.keyTag(),
                        original.algorithm(),
                        original.digestType(),
                        wrongDigest
                ),
                original.validFrom(),
                original.validUntil(),
                Optional.empty()
        );
        DnssecValidationResult fallback = validator(
                fixture,
                DnssecValidationLimits.defaults()
        ).validate(
                withAnchors(
                        projection.request(),
                        List.of(failing, good)
                ),
                projection.source()
        );
        assertEquals(DnssecStatus.SECURE, fallback.status());

        Instant evaluationTime = fixture.validationClock().instant();
        DnssecTrustAnchor inactive = new DnssecTrustAnchor(
                "inactive-rollover-anchor",
                good.zone(),
                good.dnsClass(),
                good.ds(),
                evaluationTime.minusSeconds(2),
                Optional.of(evaluationTime),
                good.dnskey()
        );
        DnssecValidationBudget budget = new DnssecValidationBudget(
                DnssecValidationLimits.defaults()
        );
        DnssecValidationResult unavailable = validator(
                fixture,
                DnssecValidationLimits.defaults()
        ).validate(
                withAnchors(
                        projection.request(),
                        List.of(inactive)
                ),
                projection.source(),
                budget
        );
        assertEquals(DnssecStatus.INDETERMINATE, unavailable.status());
        assertEquals(
                DnssecFailureReason.TRUST_ANCHOR_UNAVAILABLE,
                unavailable.failureReason()
        );
        assertEquals(0, budget.subqueries());
    }

    @Test
    void cannotBypassDeclaredDelegationsWithARootSignedLeafAnswer() {
        FixtureCase fixture = fixture("secure-positive");
        Projection projection = project(fixture, null);
        SignedRrset signed = SignedDnssecHierarchyFixture
                .rootSignedLeafAnswer();
        DnssecRrsetEvidence forgedAuthority = new DnssecRrsetEvidence(
                DnssecCanonicalName.fromPresentation("."),
                projectRecords(signed),
                List.of(projectRecord(signed.signature()))
        );
        DnssecPositiveValidationRequest request =
                new DnssecPositiveValidationRequest(
                        projection.request().anchorZone(),
                        projection.request().dnsClass(),
                        projection.request().questionName(),
                        projection.request().questionType(),
                        projection.request().trustAnchors(),
                        projection.request().zoneLinks(),
                        List.of(forgedAuthority)
                );
        DnssecValidationBudget budget = new DnssecValidationBudget(
                DnssecValidationLimits.defaults()
        );

        DnssecValidationResult result = validator(
                fixture,
                DnssecValidationLimits.defaults()
        ).validate(request, projection.source(), budget);

        assertEquals(DnssecStatus.BOGUS, result.status());
        assertEquals(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                result.failureReason()
        );
        assertEquals(0, budget.subqueries());
    }

    private static DnssecPositiveChainValidator validator(
            FixtureCase fixture,
            DnssecValidationLimits limits
    ) {
        return new DnssecPositiveChainValidator(
                PROFILE,
                fixture.validationClock(),
                limits
        );
    }

    private static DnssecPositiveValidationRequest withAnchors(
            DnssecPositiveValidationRequest request,
            List<DnssecTrustAnchor> anchors
    ) {
        return new DnssecPositiveValidationRequest(
                request.anchorZone(),
                request.dnsClass(),
                request.questionName(),
                request.questionType(),
                anchors,
                request.zoneLinks(),
                request.answerChain()
        );
    }

    private static DnsRecord tamperRdata(DnsRecord record) {
        byte[] rdata = record.rdata();
        rdata[rdata.length - 1] ^= 1;
        return new DnsRecord(
                record.name(),
                record.type(),
                record.qclass(),
                record.ttl(),
                rdata
        );
    }

    private static SignedRrset signed(
            FixtureCase fixture,
            String role
    ) {
        return fixture.evidence().stream()
                .filter(value -> value.role().equals(role))
                .findFirst()
                .orElseThrow();
    }

    private static DnssecRrsetEvidence evidence(
            FixtureCase fixture,
            String role
    ) {
        SignedRrset signed = signed(fixture, role);
        return new DnssecRrsetEvidence(
                authority(signed),
                projectRecords(signed),
                List.of(projectRecord(signed.signature()))
        );
    }

    private static Projection project(
            FixtureCase fixture,
            String onlyAnswerRole
    ) {
        Map<LookupKey, MutableEvidence> lookupBuilders =
                new LinkedHashMap<>();
        List<DnssecRrsetEvidence> answers = new ArrayList<>();
        Set<DnssecZoneLink> links = new LinkedHashSet<>();

        for (SignedRrset signed : fixture.evidence()) {
            int type = signed.records().getType();
            DnssecCanonicalName owner = DnssecCanonicalName.fromPresentation(
                    signed.records().getName().toString()
            );
            DnssecCanonicalName authority = authority(signed);
            List<DnsRecord> records = projectRecords(signed);
            List<DnsRecord> signatures = signed.signature() == null
                    ? List.of()
                    : List.of(projectRecord(signed.signature()));
            DnssecRrsetEvidence evidence = new DnssecRrsetEvidence(
                    authority,
                    records,
                    signatures
            );

            if (type == Type.DNSKEY || type == Type.DS) {
                LookupKey key = new LookupKey(
                        authority,
                        owner,
                        type,
                        records.get(0).qclass()
                );
                lookupBuilders.computeIfAbsent(
                        key,
                        ignored -> new MutableEvidence(
                                authority,
                                records,
                                new ArrayList<>()
                        )
                ).signatures().addAll(signatures);
                if (type == Type.DS) {
                    links.add(new DnssecZoneLink(authority, owner));
                }
                continue;
            }
            if (fixture.denialKind()
                    != SignedDnssecHierarchyFixture.DenialKind.NONE
                    && onlyAnswerRole == null) {
                continue;
            }
            if (onlyAnswerRole == null || signed.role().equals(onlyAnswerRole)) {
                answers.add(evidence);
            }
        }

        Map<LookupKey, DnssecRrsetEvidence> lookups = new LinkedHashMap<>();
        for (Map.Entry<LookupKey, MutableEvidence> entry
                : lookupBuilders.entrySet()) {
            MutableEvidence value = entry.getValue();
            lookups.put(
                    entry.getKey(),
                    new DnssecRrsetEvidence(
                            value.authority(),
                            value.records(),
                            value.signatures()
                    )
            );
        }

        List<DnssecTrustAnchor> anchors = fixture.trustAnchors().stream()
                .map(key -> anchor(fixture, key))
                .toList();
        DnssecPositiveValidationRequest request =
                new DnssecPositiveValidationRequest(
                        DnssecCanonicalName.fromPresentation("."),
                        1,
                        DnssecCanonicalName.fromPresentation(
                                fixture.questionName().toString()
                        ),
                        Type.A,
                        anchors,
                        List.copyOf(links),
                        answers
                );
        return new Projection(request, lookups, source(lookups));
    }

    private static DnssecTrustAnchor anchor(
            FixtureCase fixture,
            DNSKEYRecord keyRecord
    ) {
        DnskeyRecordData key = (DnskeyRecordData) DnssecRdataCodec.decode(
                Type.DNSKEY,
                keyRecord.rdataToWireCanonical()
        );
        byte[] digest = DnssecDsDigest.compute(
                keyRecord.getName().toString(),
                key,
                DnssecAlgorithmProfile.DS_SHA256,
                PROFILE
        );
        return new DnssecTrustAnchor(
                "fixture-" + keyRecord.getFootprint(),
                DnssecCanonicalName.fromPresentation(
                        keyRecord.getName().toString()
                ),
                keyRecord.getDClass(),
                new DsRecordData(
                        keyRecord.getFootprint(),
                        keyRecord.getAlgorithm(),
                        DnssecAlgorithmProfile.DS_SHA256,
                        digest
                ),
                fixture.validationClock().instant().minusSeconds(86_400),
                Optional.empty(),
                Optional.of(key)
        );
    }

    private static DnssecValidationDataSource source(
            Map<LookupKey, DnssecRrsetEvidence> lookups
    ) {
        return (authority, owner, type, dnsClass) -> {
            DnssecRrsetEvidence evidence = lookups.get(new LookupKey(
                    authority,
                    owner,
                    type,
                    dnsClass
            ));
            return evidence == null
                    ? DnssecLookupResult.authoritativeAbsent()
                    : DnssecLookupResult.found(evidence);
        };
    }

    private static DnssecValidationDataSource sourceWithOverride(
            Map<LookupKey, DnssecRrsetEvidence> lookups,
            LookupKey overridden,
            DnssecLookupResult replacement
    ) {
        return (authority, owner, type, dnsClass) -> {
            LookupKey key = new LookupKey(
                    authority,
                    owner,
                    type,
                    dnsClass
            );
            if (key.equals(overridden)) {
                return replacement;
            }
            DnssecRrsetEvidence evidence = lookups.get(key);
            return evidence == null
                    ? DnssecLookupResult.authoritativeAbsent()
                    : DnssecLookupResult.found(evidence);
        };
    }

    private static DnssecCanonicalName authority(SignedRrset evidence) {
        if (evidence.signature() != null) {
            return DnssecCanonicalName.fromPresentation(
                    evidence.signature().getSigner().toString()
            );
        }
        return DnssecCanonicalName.fromPresentation(
                evidence.signingKey().getName().toString()
        );
    }

    private static List<DnsRecord> projectRecords(SignedRrset evidence) {
        List<DnsRecord> records = new ArrayList<>();
        for (org.xbill.DNS.Record record : evidence.records().rrs()) {
            records.add(projectRecord(record));
        }
        return List.copyOf(records);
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

    private static FixtureCase fixture(String id) {
        return SignedDnssecHierarchyFixture.cases().stream()
                .filter(value -> value.id().equals(id))
                .findFirst()
                .orElseThrow();
    }

    private static DnssecValidationLimits limits(
            int subqueries,
            int delegationDepth
    ) {
        DnssecValidationLimits defaults = DnssecValidationLimits.defaults();
        return new DnssecValidationLimits(
                subqueries,
                defaults.maxRecordsPerRrset(),
                defaults.maxDnskeyRecordsPerRrset(),
                defaults.maxDsRecordsPerRrset(),
                defaults.maxRrsigRecordsPerRrset(),
                defaults.maxSignatureVerifications(),
                defaults.maxDnssecBytes(),
                defaults.maxKeyBytes(),
                defaults.maxCnameDepth(),
                delegationDepth,
                defaults.maxNsec3Hashes(),
                defaults.maxNsec3Iterations(),
                Duration.ofSeconds(defaults.clockSkew().toSeconds())
        );
    }

    private static void assertLimit(DnssecValidationResult result) {
        assertEquals(DnssecStatus.INDETERMINATE, result.status());
        assertEquals(
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                result.failureReason()
        );
    }

    private record Expected(
            DnssecStatus status,
            DnssecFailureReason reason
    ) {
    }

    private record LookupKey(
            DnssecCanonicalName authority,
            DnssecCanonicalName owner,
            int type,
            int dnsClass
    ) {
    }

    private record MutableEvidence(
            DnssecCanonicalName authority,
            List<DnsRecord> records,
            List<DnsRecord> signatures
    ) {
    }

    private record Projection(
            DnssecPositiveValidationRequest request,
            Map<LookupKey, DnssecRrsetEvidence> lookups,
            DnssecValidationDataSource source
    ) {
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
