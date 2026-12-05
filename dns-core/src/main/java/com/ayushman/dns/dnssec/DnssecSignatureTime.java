package com.ayushman.dns.dnssec;

import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/** RFC 1982 serial-time checks for an RRSIG inception and expiration. */
public final class DnssecSignatureTime {

    private static final long SERIAL_MASK = 0xFFFF_FFFFL;
    private static final long SERIAL_MODULUS = 0x1_0000_0000L;
    private static final long SERIAL_HALF_RANGE = 0x8000_0000L;
    private static final Duration MAXIMUM_CLOCK_SKEW = Duration.ofHours(1);

    private DnssecSignatureTime() {
    }

    public static DnssecCheckResult check(
            RrsigRecordData rrsig,
            Clock clock,
            Duration clockSkew
    ) {
        Objects.requireNonNull(rrsig, "rrsig");
        Objects.requireNonNull(clock, "clock");
        Objects.requireNonNull(clockSkew, "clockSkew");
        if (clockSkew.isNegative()
                || clockSkew.getNano() != 0
                || clockSkew.compareTo(MAXIMUM_CLOCK_SKEW) > 0) {
            throw new IllegalArgumentException(
                    "clockSkew must be a whole-second duration from PT0S"
                            + " through " + MAXIMUM_CLOCK_SKEW
            );
        }

        long inceptionSerial = rrsig.signatureInception();
        long expirationSerial = rrsig.signatureExpiration();
        long interval = forwardDistance(inceptionSerial, expirationSerial);
        if (interval >= SERIAL_HALF_RANGE) {
            return DnssecCheckResult.invalid(
                    DnssecFailureReason.DNSSEC_DATA_MALFORMED
            );
        }

        Instant now = clock.instant();
        long nowSeconds = now.getEpochSecond();
        long inceptionSeconds = resolveNear(nowSeconds, inceptionSerial);
        if (inceptionSeconds == Long.MIN_VALUE) {
            return DnssecCheckResult.invalid(
                    DnssecFailureReason.DNSSEC_DATA_MALFORMED
            );
        }

        try {
            long expirationSeconds = Math.addExact(inceptionSeconds, interval);
            Instant inception = Instant.ofEpochSecond(inceptionSeconds);
            Instant expiration = Instant.ofEpochSecond(expirationSeconds);
            if (now.plus(clockSkew).isBefore(inception)) {
                return DnssecCheckResult.invalid(
                        DnssecFailureReason.SIGNATURE_NOT_YET_VALID
                );
            }
            if (now.minus(clockSkew).isAfter(expiration)) {
                return DnssecCheckResult.invalid(
                        DnssecFailureReason.SIGNATURE_EXPIRED
                );
            }
            return DnssecCheckResult.successUntil(expiration);
        } catch (ArithmeticException | DateTimeException exception) {
            return DnssecCheckResult.invalid(
                    DnssecFailureReason.DNSSEC_DATA_MALFORMED
            );
        }
    }

    private static long resolveNear(long referenceSeconds, long serial) {
        long referenceSerial = referenceSeconds & SERIAL_MASK;
        long forward = forwardDistance(referenceSerial, serial);
        if (forward == SERIAL_HALF_RANGE) {
            return Long.MIN_VALUE;
        }
        try {
            if (forward < SERIAL_HALF_RANGE) {
                return Math.addExact(referenceSeconds, forward);
            }
            return Math.subtractExact(
                    referenceSeconds,
                    SERIAL_MODULUS - forward
            );
        } catch (ArithmeticException exception) {
            return Long.MIN_VALUE;
        }
    }

    private static long forwardDistance(long from, long to) {
        return (to - from) & SERIAL_MASK;
    }
}
