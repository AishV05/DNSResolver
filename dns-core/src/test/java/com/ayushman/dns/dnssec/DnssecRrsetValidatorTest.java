package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.ayushman.dns.protocol.DnsRecord;

class DnssecRrsetValidatorTest {

    private static final int CLASS_IN = 1;
    private static final int TYPE_A = 1;
    private static final long TTL = 3_600;
    private static final String ZONE = "example.net.";
    private static final String OWNER = "www.example.net.";
    private static final Clock CLOCK = Clock.fixed(
            Instant.parse("2020-01-01T00:00:00Z"),
            ZoneOffset.UTC
    );
    private static final DnssecAlgorithmProfile PROFILE =
            DnssecAlgorithmProfile.current();

    @Test
    void acceptsAValidCandidateAfterAnInvalidOneInEitherInputOrder() {
        DnsRecord valid = signatureRecord(validSignature());
        DnsRecord invalid = signatureRecord(tamperedBefore(validSignature()));

        for (List<DnsRecord> signatures : List.of(
                List.of(invalid, valid),
                List.of(valid, invalid)
        )) {
            Attempt attempt = validate(
                    defaultLimits(),
                    evidence(List.of(answer()), signatures),
                    List.of(keyRecord(validKey()))
            );

            assertTrue(attempt.result().valid(), () -> attempt.toString());
            assertSame(
                    valid,
                    attempt.result().validatingSignature().orElseThrow()
            );
            assertEquals(
                    validSignature().originalTtl(),
                    attempt.result().originalTtl().orElseThrow()
            );
            assertEquals(2, attempt.budget().cryptoBudget()
                    .signatureVerifications());
        }
    }

    @Test
    void ignoresAnRrsigWhoseKeyTagHasNoAuthenticatedKey() {
        RrsigRecordData signature = validSignature();
        RrsigRecordData unknownKey = copySignature(
                signature,
                signature.algorithm(),
                signature.keyTag() + 1,
                signature.signature()
        );

        Attempt attempt = validate(
                defaultLimits(),
                evidence(
                        List.of(answer()),
                        List.of(signatureRecord(unknownKey))
                ),
                List.of(keyRecord(validKey()))
        );

        assertFailure(
                attempt,
                DnssecCheckStatus.INVALID,
                DnssecFailureReason.RRSIG_MISSING
        );
        assertEquals(0, attempt.budget().cryptoBudget()
                .signatureVerifications());
        assertEquals(0, attempt.budget().cryptoBudget().chargedBytes());
    }

    @Test
    void prefersUnsupportedViableCandidateToSupportedInvalidCandidate() {
        DnskeyRecordData unsupportedKey = new DnskeyRecordData(
                256,
                DnskeyRecordData.DNSSEC_PROTOCOL,
                10,
                new byte[64]
        );
        RrsigRecordData unsupportedSignature = copySignature(
                validSignature(),
                unsupportedKey.algorithm(),
                DnssecKeyTag.calculate(unsupportedKey),
                new byte[64]
        );
        Attempt attempt = validate(
                defaultLimits(),
                evidence(
                        List.of(answer()),
                        List.of(
                                signatureRecord(tamperedBefore(
                                        validSignature()
                                )),
                                signatureRecord(unsupportedSignature)
                        )
                ),
                List.of(
                        keyRecord(validKey()),
                        keyRecord(unsupportedKey)
                )
        );

        assertFailure(
                attempt,
                DnssecCheckStatus.INDETERMINATE,
                DnssecFailureReason.ALGORITHM_UNSUPPORTED
        );
        assertEquals(1, attempt.budget().cryptoBudget()
                .signatureVerifications());
    }

    @Test
    void enforcesRecordSignatureAndKeyCountsBeforeCryptoWork() {
        DnsRecord signature = signatureRecord(validSignature());
        DnsRecord key = keyRecord(validKey());

        Attempt tooManyRecords = validate(
                limits(1, 1, 1, 2, 1_048_576, 1_024),
                evidence(
                        List.of(
                                answer(),
                                new DnsRecord(
                                        OWNER,
                                        TYPE_A,
                                        CLASS_IN,
                                        TTL,
                                        new byte[] {(byte) 192, 0, 2, 92}
                                )
                        ),
                        List.of(signature)
                ),
                List.of(key)
        );
        Attempt tooManySignatures = validate(
                limits(2, 1, 1, 2, 1_048_576, 1_024),
                evidence(
                        List.of(answer()),
                        List.of(signature, signature)
                ),
                List.of(key)
        );
        Attempt tooManyKeys = validate(
                limits(2, 1, 2, 2, 1_048_576, 1_024),
                evidence(List.of(answer()), List.of(signature)),
                List.of(key, key)
        );

        for (Attempt attempt : List.of(
                tooManyRecords,
                tooManySignatures,
                tooManyKeys
        )) {
            assertFailure(
                    attempt,
                    DnssecCheckStatus.INDETERMINATE,
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
            );
            assertEquals(0, attempt.budget().cryptoBudget()
                    .signatureVerifications());
            assertEquals(0, attempt.budget().cryptoBudget().chargedBytes());
        }
    }

    @Test
    void acceptsExactAttemptAndByteBudgetsAndRejectsOneLess() {
        DnssecRrsetEvidence evidence = evidence(
                List.of(answer()),
                List.of(
                        signatureRecord(tamperedBefore(validSignature())),
                        signatureRecord(validSignature())
                )
        );
        List<DnsRecord> keys = List.of(keyRecord(validKey()));
        Attempt measured = validate(defaultLimits(), evidence, keys);
        int exactBytes = measured.budget().cryptoBudget().chargedBytes();

        assertTrue(measured.result().valid());
        assertEquals(2, measured.budget().cryptoBudget()
                .signatureVerifications());

        Attempt exact = validate(
                limits(64, 16, 32, 2, exactBytes, 128),
                evidence,
                keys
        );
        Attempt oneLessAttempt = validate(
                limits(64, 16, 32, 1, exactBytes, 128),
                evidence,
                keys
        );
        Attempt oneLessByte = validate(
                limits(64, 16, 32, 2, exactBytes - 1, 128),
                evidence,
                keys
        );

        assertTrue(exact.result().valid(), () -> exact.toString());
        assertEquals(2, exact.budget().cryptoBudget()
                .signatureVerifications());
        assertEquals(exactBytes, exact.budget().cryptoBudget().chargedBytes());
        assertFailure(
                oneLessAttempt,
                DnssecCheckStatus.INDETERMINATE,
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
        );
        assertFailure(
                oneLessByte,
                DnssecCheckStatus.INDETERMINATE,
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
        );
    }

    private static Attempt validate(
            DnssecValidationLimits limits,
            DnssecRrsetEvidence evidence,
            List<DnsRecord> keys
    ) {
        DnssecValidationBudget budget = new DnssecValidationBudget(limits);
        DnssecRrsetValidation result = new DnssecRrsetValidator(
                PROFILE,
                CLOCK,
                limits
        ).validate(evidence, keys, budget);
        return new Attempt(result, budget);
    }

    private static void assertFailure(
            Attempt attempt,
            DnssecCheckStatus status,
            DnssecFailureReason reason
    ) {
        assertFalse(attempt.result().valid());
        assertTrue(attempt.result().validatingSignature().isEmpty());
        assertTrue(attempt.result().originalTtl().isEmpty());
        assertEquals(status, attempt.result().check().status());
        assertEquals(reason, attempt.result().check().failureReason());
    }

    private static DnssecRrsetEvidence evidence(
            List<DnsRecord> records,
            List<DnsRecord> signatures
    ) {
        return new DnssecRrsetEvidence(
                DnssecCanonicalName.fromPresentation(ZONE),
                records,
                signatures
        );
    }

    private static DnsRecord answer() {
        return new DnsRecord(
                OWNER,
                TYPE_A,
                CLASS_IN,
                TTL,
                new byte[] {(byte) 192, 0, 2, 91}
        );
    }

    private static DnsRecord keyRecord(DnskeyRecordData key) {
        return new DnsRecord(
                ZONE,
                DnskeyRecordData.RECORD_TYPE,
                CLASS_IN,
                TTL,
                DnssecRdataCodec.encode(key)
        );
    }

    private static DnsRecord signatureRecord(RrsigRecordData signature) {
        return new DnsRecord(
                OWNER,
                RrsigRecordData.RECORD_TYPE,
                CLASS_IN,
                TTL,
                DnssecRdataCodec.encode(signature)
        );
    }

    private static DnskeyRecordData validKey() {
        return new DnskeyRecordData(
                256,
                DnskeyRecordData.DNSSEC_PROTOCOL,
                DnssecAlgorithmProfile.RSA_SHA256,
                base64("AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGc"
                        + "nUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=")
        );
    }

    private static RrsigRecordData validSignature() {
        return new RrsigRecordData(
                TYPE_A,
                DnssecAlgorithmProfile.RSA_SHA256,
                3,
                TTL,
                epoch("2030-01-01T00:00:00Z"),
                epoch("2000-01-01T00:00:00Z"),
                9_033,
                ZONE,
                base64("kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teY"
                        + "p5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==")
        );
    }

    private static RrsigRecordData tamperedBefore(
            RrsigRecordData signature
    ) {
        byte[] bytes = signature.signature();
        bytes[0] = (byte) (Byte.toUnsignedInt(bytes[0]) - 1);
        return copySignature(
                signature,
                signature.algorithm(),
                signature.keyTag(),
                bytes
        );
    }

    private static RrsigRecordData copySignature(
            RrsigRecordData source,
            int algorithm,
            int keyTag,
            byte[] signature
    ) {
        return new RrsigRecordData(
                source.typeCovered(),
                algorithm,
                source.labels(),
                source.originalTtl(),
                source.signatureExpiration(),
                source.signatureInception(),
                keyTag,
                source.signerName(),
                signature
        );
    }

    private static DnssecValidationLimits defaultLimits() {
        return DnssecValidationLimits.defaults();
    }

    private static DnssecValidationLimits limits(
            int records,
            int keys,
            int signatures,
            int signatureVerifications,
            int dnssecBytes,
            int keyBytes
    ) {
        return new DnssecValidationLimits(
                32,
                records,
                keys,
                Math.min(keys, records),
                signatures,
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

    private static byte[] base64(String value) {
        return Base64.getDecoder().decode(value);
    }

    private static long epoch(String value) {
        return Instant.parse(value).getEpochSecond();
    }

    private record Attempt(
            DnssecRrsetValidation result,
            DnssecValidationBudget budget
    ) {
    }
}
