package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.ayushman.dns.protocol.DnsRecord;

class DnssecCryptoPublishedVectorTest {

    private static final int CLASS_IN = 1;
    private static final long TTL = 3_600;
    private static final DnssecAlgorithmProfile PROFILE =
            DnssecAlgorithmProfile.current();

    @Test
    void verifiesRfc5702RsaSha256Vector() {
        Vector vector = rfc5702();

        assertEquals(9_033, DnssecKeyTag.calculate(vector.dnskey()));
        assertVerified(vector);
    }

    @Test
    void verifiesRfc6605P256VectorAndDsDigest() {
        Vector vector = rfc6605();

        assertEquals(55_648, DnssecKeyTag.calculate(vector.dnskey()));
        assertArrayEquals(
                hex("b4c8c1fe2e7477127b27115656ad6256"
                        + "f424625bf5c1e2770ce6d6e37df61d17"),
                DnssecDsDigest.compute(
                        "example.net.",
                        vector.dnskey(),
                        DnssecAlgorithmProfile.DS_SHA256,
                        PROFILE
                )
        );
        assertVerified(vector);
    }

    @Test
    void verifiesRfc8080Erratum4935Ed25519VectorAndDsDigest() {
        Vector vector = rfc8080();

        assertEquals(3_613, DnssecKeyTag.calculate(vector.dnskey()));
        assertArrayEquals(
                hex("3aa5ab37efce57f737fc1627013fee07"
                        + "bdf241bd10f3b1964ab55c78e79a304b"),
                DnssecDsDigest.compute(
                        "example.com.",
                        vector.dnskey(),
                        DnssecAlgorithmProfile.DS_SHA256,
                        PROFILE
                )
        );
        assertVerified(vector);
    }

    @Test
    void rejectsTamperingAndKeepsSelectorMismatchesRetryable() {
        Vector vector = rfc5702();
        byte[] tamperedBytes = vector.rrsig().signature();
        tamperedBytes[tamperedBytes.length - 1] ^= 1;
        RrsigRecordData tampered = copySignature(
                vector.rrsig(),
                vector.rrsig().keyTag(),
                tamperedBytes
        );
        RrsigRecordData otherKey = copySignature(
                vector.rrsig(),
                vector.rrsig().keyTag() + 1,
                vector.rrsig().signature()
        );
        DnssecSignatureVerifier verifier = verifier(vector.clock());
        DnssecCryptoBudget budget = new DnssecCryptoBudget(
                DnssecValidationLimits.defaults()
        );

        DnssecSignatureVerification invalid = verifier.verify(
                vector.records(),
                tampered,
                vector.keyOwner(),
                CLASS_IN,
                vector.dnskey(),
                budget
        );
        DnssecSignatureVerification skipped = verifier.verify(
                vector.records(),
                otherKey,
                vector.keyOwner(),
                CLASS_IN,
                vector.dnskey(),
                budget
        );

        assertEquals(DnssecCheckStatus.INVALID, invalid.check().status());
        assertEquals(
                DnssecFailureReason.SIGNATURE_INVALID,
                invalid.check().failureReason()
        );
        assertEquals(DnssecCheckStatus.NOT_APPLICABLE, skipped.check().status());
        assertTrue(skipped.signedOwner().isEmpty());
        assertEquals(1, budget.signatureVerifications());
    }

    @Test
    void rejectsWrongLengthSignaturesAsMalformedSupportedData() {
        Vector vector = rfc8080();
        RrsigRecordData shortSignature = copySignature(
                vector.rrsig(),
                vector.rrsig().keyTag(),
                Arrays.copyOf(vector.rrsig().signature(), 63)
        );

        DnssecSignatureVerification result = verifier(vector.clock()).verify(
                vector.records(),
                shortSignature,
                vector.keyOwner(),
                CLASS_IN,
                vector.dnskey()
        );

        assertEquals(DnssecCheckStatus.INVALID, result.check().status());
        assertEquals(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                result.check().failureReason()
        );
    }

    @Test
    void rejectsUnrelatedSignerZonesBeforeCryptographicWork() {
        Vector vector = rfc5702();
        RrsigRecordData unrelated = copySignature(
                vector.rrsig(),
                vector.rrsig().keyTag(),
                "example.org.",
                vector.rrsig().signature()
        );
        DnssecCryptoBudget budget = new DnssecCryptoBudget(
                DnssecValidationLimits.defaults()
        );

        DnssecSignatureVerification result = verifier(vector.clock()).verify(
                vector.records(),
                unrelated,
                "example.org.",
                CLASS_IN,
                vector.dnskey(),
                budget
        );

        assertEquals(DnssecCheckStatus.INVALID, result.check().status());
        assertEquals(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                result.check().failureReason()
        );
        assertEquals(0, budget.signatureVerifications());
        assertEquals(0, budget.chargedBytes());
    }

    @Test
    void enforcesOneSharedAttemptBudgetWithoutRefundingWork() {
        Vector vector = rfc5702();
        DnssecValidationLimits limits = limits(1, 1_048_576, 1_024);
        DnssecSignatureVerifier verifier = new DnssecSignatureVerifier(
                PROFILE,
                vector.clock(),
                limits
        );
        DnssecCryptoBudget budget = new DnssecCryptoBudget(limits);

        DnssecSignatureVerification first = verifier.verify(
                vector.records(),
                vector.rrsig(),
                vector.keyOwner(),
                CLASS_IN,
                vector.dnskey(),
                budget
        );
        int chargedAfterFirst = budget.chargedBytes();
        DnssecSignatureVerification second = verifier.verify(
                vector.records(),
                vector.rrsig(),
                vector.keyOwner(),
                CLASS_IN,
                vector.dnskey(),
                budget
        );

        assertTrue(first.valid());
        assertEquals(
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                second.check().failureReason()
        );
        assertEquals(1, budget.signatureVerifications());
        assertEquals(chargedAfterFirst, budget.chargedBytes());
    }

    @Test
    void rejectsOversizedSignatureInputBeforeCanonicalAllocation() {
        Vector vector = rfc5702();
        DnssecValidationLimits limits = limits(1, 128, 128);
        DnssecCryptoBudget budget = new DnssecCryptoBudget(limits);
        DnssecSignatureVerifier verifier = new DnssecSignatureVerifier(
                PROFILE,
                vector.clock(),
                limits
        );

        DnssecSignatureVerification result = verifier.verify(
                vector.records(),
                vector.rrsig(),
                vector.keyOwner(),
                CLASS_IN,
                vector.dnskey(),
                budget
        );

        assertEquals(
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                result.check().failureReason()
        );
        assertEquals(0, budget.signatureVerifications());
        assertEquals(0, budget.chargedBytes());
    }

    @Test
    void matchesDsInConstantTimePathAndClassifiesMismatch() {
        Vector vector = rfc8080();
        byte[] digest = DnssecDsDigest.compute(
                vector.keyOwner(),
                vector.dnskey(),
                DnssecAlgorithmProfile.DS_SHA256,
                PROFILE
        );
        DsRecordData matching = new DsRecordData(
                DnssecKeyTag.calculate(vector.dnskey()),
                vector.dnskey().algorithm(),
                DnssecAlgorithmProfile.DS_SHA256,
                digest
        );
        digest[0] ^= 1;
        DsRecordData mismatch = new DsRecordData(
                matching.keyTag(),
                matching.algorithm(),
                matching.digestType(),
                digest
        );

        assertTrue(DnssecDsDigest.check(
                vector.keyOwner(),
                matching,
                vector.dnskey(),
                PROFILE
        ).valid());
        DnssecCheckResult failed = DnssecDsDigest.check(
                vector.keyOwner(),
                mismatch,
                vector.dnskey(),
                PROFILE
        );
        assertFalse(failed.valid());
        assertEquals(DnssecFailureReason.DS_MISMATCH, failed.failureReason());
    }

    private static void assertVerified(Vector vector) {
        DnssecCryptoBudget budget = new DnssecCryptoBudget(
                DnssecValidationLimits.defaults()
        );
        DnssecSignatureVerification result = verifier(vector.clock()).verify(
                vector.records(),
                vector.rrsig(),
                vector.keyOwner(),
                CLASS_IN,
                vector.dnskey(),
                budget
        );

        assertTrue(result.valid(), () -> result.toString());
        assertEquals(DnssecCheckStatus.VALID, result.check().status());
        assertEquals(
                DnssecCanonicalName.fromPresentation(
                        vector.records().get(0).name()
                ),
                result.signedOwner().orElseThrow()
        );
        assertFalse(result.wildcardReconstructed());
        assertEquals(1, budget.signatureVerifications());
        assertTrue(budget.chargedBytes() > vector.rrsig().signature().length);
    }

    private static DnssecSignatureVerifier verifier(Clock clock) {
        return new DnssecSignatureVerifier(
                PROFILE,
                clock,
                DnssecValidationLimits.defaults()
        );
    }

    private static Vector rfc5702() {
        DnskeyRecordData key = new DnskeyRecordData(
                256,
                3,
                DnssecAlgorithmProfile.RSA_SHA256,
                base64("AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGc"
                        + "nUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=")
        );
        RrsigRecordData rrsig = new RrsigRecordData(
                1,
                DnssecAlgorithmProfile.RSA_SHA256,
                3,
                TTL,
                epoch("2030-01-01T00:00:00Z"),
                epoch("2000-01-01T00:00:00Z"),
                9_033,
                "example.net.",
                base64("kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teY"
                        + "p5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==")
        );
        return new Vector(
                "example.net.",
                key,
                rrsig,
                List.of(new DnsRecord(
                        "www.example.net.",
                        1,
                        CLASS_IN,
                        TTL,
                        new byte[] {(byte) 192, 0, 2, 91}
                )),
                fixed("2020-01-01T00:00:00Z")
        );
    }

    private static Vector rfc6605() {
        DnskeyRecordData key = new DnskeyRecordData(
                257,
                3,
                DnssecAlgorithmProfile.ECDSA_P256_SHA256,
                base64("GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb"
                        + "krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==")
        );
        RrsigRecordData rrsig = new RrsigRecordData(
                1,
                DnssecAlgorithmProfile.ECDSA_P256_SHA256,
                3,
                TTL,
                epoch("2010-09-09T10:04:39Z"),
                epoch("2010-08-12T10:04:39Z"),
                55_648,
                "example.net.",
                base64("qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXA"
                        + "yGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==")
        );
        return new Vector(
                "example.net.",
                key,
                rrsig,
                List.of(new DnsRecord(
                        "www.example.net.",
                        1,
                        CLASS_IN,
                        TTL,
                        new byte[] {(byte) 192, 0, 2, 1}
                )),
                fixed("2010-08-20T00:00:00Z")
        );
    }

    private static Vector rfc8080() {
        DnskeyRecordData key = new DnskeyRecordData(
                257,
                3,
                DnssecAlgorithmProfile.ED25519,
                base64("l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=")
        );
        RrsigRecordData rrsig = new RrsigRecordData(
                15,
                DnssecAlgorithmProfile.ED25519,
                2,
                TTL,
                1_440_021_600L,
                1_438_207_200L,
                3_613,
                "example.com.",
                base64("oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeR"
                        + "AvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==")
        );
        return new Vector(
                "example.com.",
                key,
                rrsig,
                List.of(new DnsRecord(
                        "example.com.",
                        15,
                        CLASS_IN,
                        TTL,
                        mxRdata(10, "mail.example.com.")
                )),
                Clock.fixed(
                        Instant.ofEpochSecond(1_439_000_000L),
                        ZoneOffset.UTC
                )
        );
    }

    private static RrsigRecordData copySignature(
            RrsigRecordData source,
            int keyTag,
            byte[] signature
    ) {
        return copySignature(
                source,
                keyTag,
                source.signerName(),
                signature
        );
    }

    private static RrsigRecordData copySignature(
            RrsigRecordData source,
            int keyTag,
            String signerName,
            byte[] signature
    ) {
        return new RrsigRecordData(
                source.typeCovered(),
                source.algorithm(),
                source.labels(),
                source.originalTtl(),
                source.signatureExpiration(),
                source.signatureInception(),
                keyTag,
                signerName,
                signature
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

    private static byte[] mxRdata(int preference, String exchange) {
        byte[] name = DnssecCanonicalName.fromPresentation(exchange).wireData();
        return ByteBuffer.allocate(2 + name.length)
                .putShort((short) preference)
                .put(name)
                .array();
    }

    private static byte[] base64(String value) {
        return Base64.getDecoder().decode(value);
    }

    private static byte[] hex(String value) {
        return java.util.HexFormat.of().parseHex(value);
    }

    private static long epoch(String value) {
        return Instant.parse(value).getEpochSecond();
    }

    private static Clock fixed(String value) {
        return Clock.fixed(Instant.parse(value), ZoneOffset.UTC);
    }

    private record Vector(
            String keyOwner,
            DnskeyRecordData dnskey,
            RrsigRecordData rrsig,
            List<DnsRecord> records,
            Clock clock
    ) {
    }
}
