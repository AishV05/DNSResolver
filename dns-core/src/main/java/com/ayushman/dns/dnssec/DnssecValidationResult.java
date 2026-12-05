package com.ayushman.dns.dnssec;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable DNSSEC classification with explicit failure and expiry semantics.
 *
 * <p>Secure and authenticated-insecure results carry the expiry of the
 * cryptographic proof on which the classification depends. Unsuccessful
 * results carry a bounded reason and deliberately have no trusted expiry.</p>
 */
public record DnssecValidationResult(
        DnssecStatus status,
        DnssecFailureReason failureReason,
        Optional<Instant> cryptographicExpiry
) {

    public DnssecValidationResult {
        status = Objects.requireNonNull(status, "status must not be null");
        failureReason = Objects.requireNonNull(
                failureReason,
                "failureReason must not be null"
        );
        cryptographicExpiry = Objects.requireNonNull(
                cryptographicExpiry,
                "cryptographicExpiry must not be null"
        );

        boolean valid = switch (status) {
            case SECURE, INSECURE -> failureReason == DnssecFailureReason.NONE
                    && cryptographicExpiry.isPresent();
            case BOGUS, INDETERMINATE -> failureReason.appliesTo(status)
                    && cryptographicExpiry.isEmpty();
        };
        if (!valid) {
            throw new IllegalArgumentException(
                    "DNSSEC status, reason, and expiry do not form a valid result"
            );
        }
    }

    public static DnssecValidationResult secure(Instant expiry) {
        return successful(DnssecStatus.SECURE, expiry);
    }

    public static DnssecValidationResult insecure(Instant proofExpiry) {
        return successful(DnssecStatus.INSECURE, proofExpiry);
    }

    public static DnssecValidationResult bogus(DnssecFailureReason reason) {
        return unsuccessful(DnssecStatus.BOGUS, reason);
    }

    public static DnssecValidationResult indeterminate(
            DnssecFailureReason reason
    ) {
        return unsuccessful(DnssecStatus.INDETERMINATE, reason);
    }

    /** Whether the answer data itself is DNSSEC-authenticated. */
    public boolean authenticated() {
        return status == DnssecStatus.SECURE;
    }

    /** Whether this result may be considered for cache insertion. */
    public boolean cacheable() {
        return status == DnssecStatus.SECURE
                || status == DnssecStatus.INSECURE;
    }

    private static DnssecValidationResult successful(
            DnssecStatus status,
            Instant expiry
    ) {
        return new DnssecValidationResult(
                status,
                DnssecFailureReason.NONE,
                Optional.of(Objects.requireNonNull(
                        expiry,
                        "cryptographic expiry must not be null"
                ))
        );
    }

    private static DnssecValidationResult unsuccessful(
            DnssecStatus status,
            DnssecFailureReason reason
    ) {
        return new DnssecValidationResult(
                status,
                Objects.requireNonNull(reason, "failure reason must not be null"),
                Optional.empty()
        );
    }
}
