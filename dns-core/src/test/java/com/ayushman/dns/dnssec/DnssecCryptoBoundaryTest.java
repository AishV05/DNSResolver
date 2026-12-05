package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import com.ayushman.dns.protocol.DnsFormatException;
import com.ayushman.dns.protocol.DnsRecord;

class DnssecCryptoBoundaryTest {

    private static final DnssecAlgorithmProfile PROFILE =
            DnssecAlgorithmProfile.current();

    @Test
    void evaluatesSignatureTimesAcrossTheUnsignedSerialRollover() {
        long now = 0x1_0000_0005L;
        RrsigRecordData signature = signature(
                0xFFFF_FFF0L,
                0x0000_0010L,
                2
        );

        DnssecCheckResult result = DnssecSignatureTime.check(
                signature,
                fixed(now),
                Duration.ZERO
        );

        assertTrue(result.valid());
        assertEquals(
                Optional.of(Instant.ofEpochSecond(0x1_0000_0010L)),
                result.cryptographicExpiry()
        );
    }

    @Test
    void acceptsExactSkewBoundariesAndRejectsOutsideThem() {
        RrsigRecordData signature = signature(1_000, 2_000, 2);
        Duration skew = Duration.ofSeconds(5);

        assertTrue(DnssecSignatureTime.check(
                signature,
                fixed(995),
                skew
        ).valid());
        assertTrue(DnssecSignatureTime.check(
                signature,
                fixed(2_005),
                skew
        ).valid());
        assertEquals(
                DnssecFailureReason.SIGNATURE_NOT_YET_VALID,
                DnssecSignatureTime.check(
                        signature,
                        fixed(994),
                        skew
                ).failureReason()
        );
        assertEquals(
                DnssecFailureReason.SIGNATURE_EXPIRED,
                DnssecSignatureTime.check(
                        signature,
                        fixed(2_006),
                        skew
                ).failureReason()
        );
    }

    @Test
    void rejectsAmbiguousSerialIntervalsAndClockReferencePoints() {
        assertEquals(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                DnssecSignatureTime.check(
                        signature(0, 0x8000_0000L, 2),
                        fixed(1),
                        Duration.ZERO
                ).failureReason()
        );
        assertEquals(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                DnssecSignatureTime.check(
                        signature(0x8000_0000L, 0x8000_0001L, 2),
                        fixed(0),
                        Duration.ZERO
                ).failureReason()
        );
    }

    @Test
    void reconstructsWildcardOwnersAtLabelBoundaries() {
        DnssecCanonicalName owner = DnssecCanonicalName.fromPresentation(
                "host.deep.example.test."
        );

        assertEquals(
                DnssecCanonicalName.fromPresentation("*.example.test."),
                DnssecWildcard.reconstruct(owner, 2)
        );
        assertEquals(owner, DnssecWildcard.reconstruct(owner, 4));
        assertThrows(
                DnsFormatException.class,
                () -> DnssecWildcard.reconstruct(owner, 5)
        );
    }

    @Test
    void enforcesLabelAwareSignerZoneContainment() {
        DnssecCanonicalName zone = DnssecCanonicalName.fromPresentation(
                "example.test."
        );

        assertTrue(DnssecCanonicalName.fromPresentation(
                "www.example.test."
        ).isAtOrBelow(zone));
        assertTrue(zone.isAtOrBelow(zone));
        assertFalse(DnssecCanonicalName.fromPresentation(
                "badexample.test."
        ).isAtOrBelow(zone));
        assertFalse(zone.isAtOrBelow(DnssecCanonicalName.fromPresentation(
                "www.example.test."
        )));
    }

    @Test
    void rejectsMalformedKeysBeforeProviderWork() {
        DnssecCryptoException wrongProtocol = assertThrows(
                DnssecCryptoException.class,
                () -> DnssecPublicKeyDecoder.decode(
                        new DnskeyRecordData(
                                257,
                                2,
                                DnssecAlgorithmProfile.ED25519,
                                new byte[32]
                        ),
                        PROFILE,
                        DnssecValidationLimits.defaults()
                )
        );
        DnssecCryptoException nonCanonicalExponent = assertThrows(
                DnssecCryptoException.class,
                () -> DnssecPublicKeyDecoder.decode(
                        new DnskeyRecordData(
                                257,
                                3,
                                DnssecAlgorithmProfile.RSA_SHA256,
                                new byte[] {0, 0, 1, 3, 1, 1}
                        ),
                        PROFILE,
                        DnssecValidationLimits.defaults()
                )
        );
        DnssecCryptoException wrongEd25519Length = assertThrows(
                DnssecCryptoException.class,
                () -> DnssecPublicKeyDecoder.decode(
                        new DnskeyRecordData(
                                257,
                                3,
                                DnssecAlgorithmProfile.ED25519,
                                new byte[31]
                        ),
                        PROFILE,
                        DnssecValidationLimits.defaults()
                )
        );
        DnssecCryptoException offCurveP256 = assertThrows(
                DnssecCryptoException.class,
                () -> DnssecPublicKeyDecoder.decode(
                        new DnskeyRecordData(
                                257,
                                3,
                                DnssecAlgorithmProfile.ECDSA_P256_SHA256,
                                new byte[64]
                        ),
                        PROFILE,
                        DnssecValidationLimits.defaults()
                )
        );

        assertEquals(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                wrongProtocol.failureReason()
        );
        assertEquals(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                nonCanonicalExponent.failureReason()
        );
        assertEquals(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                wrongEd25519Length.failureReason()
        );
        assertEquals(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                offCurveP256.failureReason()
        );
    }

    @Test
    void boundsDirectAndRecordBasedDsCandidatesBeforeKeyWork() {
        DnssecValidationLimits limits = limits(1, 1_024, 32);
        DnssecCryptoBudget directBudget = new DnssecCryptoBudget(limits);
        DnskeyRecordData oversized = new DnskeyRecordData(
                257,
                3,
                DnssecAlgorithmProfile.ED25519,
                new byte[33]
        );
        DsRecordData ds = new DsRecordData(
                0,
                DnssecAlgorithmProfile.ED25519,
                DnssecAlgorithmProfile.DS_SHA256,
                new byte[32]
        );

        DnssecCheckResult direct = DnssecDsDigest.check(
                "example.test.",
                ds,
                oversized,
                PROFILE,
                directBudget
        );
        DnssecCheckResult recordBased = DnssecDsDigest.check(
                new DnsRecord(
                        "example.test.",
                        DsRecordData.RECORD_TYPE,
                        1,
                        300,
                        DnssecRdataCodec.encode(ds)
                ),
                new DnsRecord(
                        "example.test.",
                        DnskeyRecordData.RECORD_TYPE,
                        1,
                        300,
                        DnssecRdataCodec.encode(oversized)
                ),
                PROFILE,
                new DnssecCryptoBudget(limits)
        );

        assertEquals(
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                direct.failureReason()
        );
        assertEquals(
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                recordBased.failureReason()
        );
        assertEquals(0, directBudget.chargedBytes());
    }

    @Test
    void preservesUnsupportedAndMalformedDsOutcomes() {
        DnskeyRecordData key = new DnskeyRecordData(
                257,
                3,
                DnssecAlgorithmProfile.ED25519,
                new byte[32]
        );
        int keyTag = DnssecKeyTag.calculate(key);
        DsRecordData unsupported = new DsRecordData(
                keyTag,
                key.algorithm(),
                1,
                new byte[20]
        );
        DsRecordData malformed = new DsRecordData(
                keyTag,
                key.algorithm(),
                DnssecAlgorithmProfile.DS_SHA256,
                new byte[31]
        );

        assertEquals(
                DnssecFailureReason.DIGEST_UNSUPPORTED,
                DnssecDsDigest.check(
                        "example.test.",
                        unsupported,
                        key,
                        PROFILE
                ).failureReason()
        );
        assertEquals(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                DnssecDsDigest.check(
                        "example.test.",
                        malformed,
                        key,
                        PROFILE
                ).failureReason()
        );
    }

    @Test
    void cryptoBudgetNeverOverspendsOrRefundsFailedCharges() {
        DnssecCryptoBudget budget = new DnssecCryptoBudget(
                limits(1, 64, 32)
        );

        assertTrue(budget.tryChargeSignatureVerification(60));
        assertFalse(budget.tryChargeSignatureVerification(1));
        assertFalse(budget.tryChargeBytes(5));
        assertTrue(budget.tryChargeBytes(4));
        assertEquals(1, budget.signatureVerifications());
        assertEquals(64, budget.chargedBytes());
        assertThrows(
                IllegalArgumentException.class,
                () -> budget.tryChargeBytes(-1)
        );
    }

    @Test
    void nonApplicableSignatureCannotClaimAnAuthenticatedOwner() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new DnssecSignatureVerification(
                        DnssecCheckResult.notApplicable(),
                        Optional.of(DnssecCanonicalName.fromPresentation(
                                "example.test."
                        )),
                        false
                )
        );
    }

    @Test
    void recordBasedSignatureChecksTheSharedBudgetBeforeKeyDecode() {
        DnssecValidationLimits verifierLimits = limits(1, 1_024, 64);
        DnssecSignatureVerifier verifier = new DnssecSignatureVerifier(
                PROFILE,
                fixed(1_500),
                verifierLimits
        );
        DnsRecord answer = new DnsRecord(
                "www.example.test.",
                1,
                1,
                300,
                new byte[] {1, 2, 3, 4}
        );
        DnsRecord oversizedForBudget = new DnsRecord(
                "example.test.",
                DnskeyRecordData.RECORD_TYPE,
                1,
                300,
                DnssecRdataCodec.encode(new DnskeyRecordData(
                        257,
                        3,
                        DnssecAlgorithmProfile.ED25519,
                        new byte[33]
                ))
        );

        DnssecSignatureVerification bounded = verifier.verify(
                List.of(answer),
                signature(1_000, 2_000, 3),
                oversizedForBudget,
                new DnssecCryptoBudget(limits(1, 1_024, 32))
        );

        assertEquals(
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                bounded.check().failureReason()
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> verifier.verify(
                        List.of(answer),
                        signature(1_000, 2_000, 3),
                        oversizedForBudget,
                        new DnssecCryptoBudget(limits(2, 2_048, 128))
                )
        );
    }

    @Test
    void oversizedRrsetsAreRejectedBeforeWorkIsCharged() {
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();
        DnssecCryptoBudget budget = new DnssecCryptoBudget(limits);
        DnsRecord answer = new DnsRecord(
                "www.example.test.",
                1,
                1,
                300,
                new byte[] {1, 2, 3, 4}
        );
        List<DnsRecord> oversized = IntStream.rangeClosed(
                0,
                limits.maxRecordsPerRrset()
        ).mapToObj(ignored -> answer).toList();

        DnssecSignatureVerification result = new DnssecSignatureVerifier(
                PROFILE,
                fixed(1_500),
                limits
        ).verify(
                oversized,
                signature(1_000, 2_000, 3),
                "example.test.",
                1,
                new DnskeyRecordData(
                        257,
                        3,
                        DnssecAlgorithmProfile.ED25519,
                        new byte[32]
                ),
                budget
        );

        assertEquals(
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                result.check().failureReason()
        );
        assertEquals(0, budget.signatureVerifications());
        assertEquals(0, budget.chargedBytes());
    }

    private static Clock fixed(long epochSecond) {
        return Clock.fixed(
                Instant.ofEpochSecond(epochSecond),
                ZoneOffset.UTC
        );
    }

    private static RrsigRecordData signature(
            long inception,
            long expiration,
            int labels
    ) {
        return new RrsigRecordData(
                1,
                DnssecAlgorithmProfile.RSA_SHA256,
                labels,
                300,
                expiration,
                inception,
                1,
                "example.test.",
                new byte[64]
        );
    }

    private static DnssecValidationLimits limits(
            int signatureVerifications,
            int dnssecBytes,
            int keyBytes
    ) {
        return new DnssecValidationLimits(
                32,
                64,
                16,
                16,
                32,
                signatureVerifications,
                dnssecBytes,
                keyBytes,
                16,
                16,
                32,
                0,
                Duration.ofMinutes(5)
        );
    }
}
