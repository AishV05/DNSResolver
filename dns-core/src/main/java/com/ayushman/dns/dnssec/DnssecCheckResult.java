package com.ayushman.dns.dnssec;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Result of one bounded DNSSEC primitive check.
 *
 * <p>This is deliberately not an overall validation result. A validator may
 * need to try several colliding key tags or signatures before classifying an
 * RRset.</p>
 */
public record DnssecCheckResult(
        DnssecCheckStatus status,
        DnssecFailureReason failureReason,
        Optional<Instant> cryptographicExpiry
) {

    public DnssecCheckResult {
        status = Objects.requireNonNull(status, "status");
        failureReason = Objects.requireNonNull(
                failureReason,
                "failureReason"
        );
        cryptographicExpiry = Objects.requireNonNull(
                cryptographicExpiry,
                "cryptographicExpiry"
        );

        boolean valid = switch (status) {
            case VALID -> failureReason == DnssecFailureReason.NONE;
            case NOT_APPLICABLE -> failureReason == DnssecFailureReason.NONE
                    && cryptographicExpiry.isEmpty();
            case INVALID -> failureReason.appliesTo(DnssecStatus.BOGUS)
                    && cryptographicExpiry.isEmpty();
            case INDETERMINATE -> failureReason.appliesTo(
                    DnssecStatus.INDETERMINATE
            ) && cryptographicExpiry.isEmpty();
        };
        if (!valid) {
            throw new IllegalArgumentException(
                    "DNSSEC check status, reason, and expiry are inconsistent"
            );
        }
    }

    public static DnssecCheckResult success() {
        return new DnssecCheckResult(
                DnssecCheckStatus.VALID,
                DnssecFailureReason.NONE,
                Optional.empty()
        );
    }

    public static DnssecCheckResult successUntil(Instant expiry) {
        return new DnssecCheckResult(
                DnssecCheckStatus.VALID,
                DnssecFailureReason.NONE,
                Optional.of(Objects.requireNonNull(expiry, "expiry"))
        );
    }

    public static DnssecCheckResult notApplicable() {
        return new DnssecCheckResult(
                DnssecCheckStatus.NOT_APPLICABLE,
                DnssecFailureReason.NONE,
                Optional.empty()
        );
    }

    public static DnssecCheckResult invalid(DnssecFailureReason reason) {
        return new DnssecCheckResult(
                DnssecCheckStatus.INVALID,
                Objects.requireNonNull(reason, "reason"),
                Optional.empty()
        );
    }

    public static DnssecCheckResult indeterminate(
            DnssecFailureReason reason
    ) {
        return new DnssecCheckResult(
                DnssecCheckStatus.INDETERMINATE,
                Objects.requireNonNull(reason, "reason"),
                Optional.empty()
        );
    }

    static DnssecCheckResult failure(DnssecFailureReason reason) {
        Objects.requireNonNull(reason, "reason");
        if (reason.appliesTo(DnssecStatus.BOGUS)) {
            return invalid(reason);
        }
        if (reason.appliesTo(DnssecStatus.INDETERMINATE)) {
            return indeterminate(reason);
        }
        throw new IllegalArgumentException(
                "failure result requires a non-success reason"
        );
    }

    public boolean valid() {
        return status == DnssecCheckStatus.VALID;
    }

    public boolean applicable() {
        return status != DnssecCheckStatus.NOT_APPLICABLE;
    }
}
