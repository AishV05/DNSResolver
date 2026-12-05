package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Test;

class DnssecValidationLimitsTest {

    private static final int MAX_DNSSEC_BYTES = 16 * 1_024 * 1_024;

    @Test
    void exposesConservativeFiniteDefaults() {
        DnssecValidationLimits limits = DnssecValidationLimits.defaults();

        assertEquals(32, limits.maxValidationSubqueries());
        assertEquals(64, limits.maxRecordsPerRrset());
        assertEquals(16, limits.maxDnskeyRecordsPerRrset());
        assertEquals(16, limits.maxDsRecordsPerRrset());
        assertEquals(32, limits.maxRrsigRecordsPerRrset());
        assertEquals(64, limits.maxSignatureVerifications());
        assertEquals(1_048_576, limits.maxDnssecBytes());
        assertEquals(1_024, limits.maxKeyBytes());
        assertEquals(16, limits.maxCnameDepth());
        assertEquals(16, limits.maxDelegationDepth());
        assertEquals(32, limits.maxNsec3Hashes());
        assertEquals(0, limits.maxNsec3Iterations());
        assertEquals(Duration.ofMinutes(5), limits.clockSkew());
    }

    @Test
    void acceptsEveryLowerBoundary() {
        DnssecValidationLimits limits = new DnssecValidationLimits(
                1,
                1,
                1,
                1,
                1,
                1,
                32,
                32,
                1,
                1,
                1,
                0,
                Duration.ZERO
        );

        assertEquals(1, limits.maxValidationSubqueries());
        assertEquals(Duration.ZERO, limits.clockSkew());
    }

    @Test
    void acceptsEveryUpperBoundary() {
        DnssecValidationLimits limits = new DnssecValidationLimits(
                256,
                256,
                128,
                128,
                128,
                1_024,
                MAX_DNSSEC_BYTES,
                8_192,
                64,
                64,
                1_024,
                10,
                Duration.ofHours(1)
        );

        assertEquals(256, limits.maxValidationSubqueries());
        assertEquals(Duration.ofHours(1), limits.clockSkew());
    }

    @Test
    void rejectsEveryNumericValueOutsideItsHardBound() {
        List<InvalidValue> invalidValues = List.of(
                new InvalidValue(0, 0),
                new InvalidValue(0, 257),
                new InvalidValue(1, 0),
                new InvalidValue(1, 257),
                new InvalidValue(2, 0),
                new InvalidValue(2, 129),
                new InvalidValue(3, 0),
                new InvalidValue(3, 129),
                new InvalidValue(4, 0),
                new InvalidValue(4, 129),
                new InvalidValue(5, 0),
                new InvalidValue(5, 1_025),
                new InvalidValue(6, 0),
                new InvalidValue(6, MAX_DNSSEC_BYTES + 1),
                new InvalidValue(7, 31),
                new InvalidValue(7, 8_193),
                new InvalidValue(8, 0),
                new InvalidValue(8, 65),
                new InvalidValue(9, 0),
                new InvalidValue(9, 65),
                new InvalidValue(10, 0),
                new InvalidValue(10, 1_025),
                new InvalidValue(11, -1),
                new InvalidValue(11, 11)
        );

        for (InvalidValue invalid : invalidValues) {
            assertThrows(
                    IllegalArgumentException.class,
                    () -> limitsWith(invalid.fieldIndex(), invalid.value()),
                    () -> "field index " + invalid.fieldIndex()
                            + " accepted " + invalid.value()
            );
        }
    }

    @Test
    void rejectsInvalidClockSkew() {
        assertThrows(
                NullPointerException.class,
                () -> limitsWithClockSkew(null)
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> limitsWithClockSkew(Duration.ofSeconds(-1))
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> limitsWithClockSkew(Duration.ofHours(1).plusSeconds(1))
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> limitsWithClockSkew(Duration.ofNanos(1))
        );
    }

    @Test
    void rejectsTypedRecordLimitsAboveOverallRrsetLimit() {
        assertThrows(
                IllegalArgumentException.class,
                () -> limitsWithRecordCounts(32, 33, 16, 32)
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> limitsWithRecordCounts(32, 16, 33, 32)
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> limitsWithRecordCounts(32, 16, 16, 33)
        );
    }

    @Test
    void rejectsKeyLimitAboveTotalDnssecByteLimit() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new DnssecValidationLimits(
                        32,
                        64,
                        16,
                        16,
                        32,
                        64,
                        1_000,
                        1_024,
                        16,
                        16,
                        32,
                        0,
                        Duration.ofMinutes(5)
                )
        );
    }

    private static DnssecValidationLimits limitsWith(
            int fieldIndex,
            int value
    ) {
        int[] values = {
                32,
                64,
                16,
                16,
                32,
                64,
                1_048_576,
                1_024,
                16,
                16,
                32,
                0
        };
        values[fieldIndex] = value;
        return new DnssecValidationLimits(
                values[0],
                values[1],
                values[2],
                values[3],
                values[4],
                values[5],
                values[6],
                values[7],
                values[8],
                values[9],
                values[10],
                values[11],
                Duration.ofMinutes(5)
        );
    }

    private static DnssecValidationLimits limitsWithClockSkew(Duration skew) {
        return new DnssecValidationLimits(
                32,
                64,
                16,
                16,
                32,
                64,
                1_048_576,
                1_024,
                16,
                16,
                32,
                0,
                skew
        );
    }

    private static DnssecValidationLimits limitsWithRecordCounts(
            int overall,
            int dnskey,
            int ds,
            int rrsig
    ) {
        return new DnssecValidationLimits(
                32,
                overall,
                dnskey,
                ds,
                rrsig,
                64,
                1_048_576,
                1_024,
                16,
                16,
                32,
                0,
                Duration.ofMinutes(5)
        );
    }

    private record InvalidValue(int fieldIndex, int value) {
    }
}
