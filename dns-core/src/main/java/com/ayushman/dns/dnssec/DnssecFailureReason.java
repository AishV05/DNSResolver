package com.ayushman.dns.dnssec;

/**
 * Bounded reason vocabulary for a DNSSEC result.
 *
 * <p>{@link #NONE} is reserved for successful secure or authenticated-
 * insecure classifications. Every other reason belongs to exactly one
 * unsuccessful status so callers cannot silently reinterpret a validation
 * failure.</p>
 */
public enum DnssecFailureReason {
    NONE(null),

    DNSKEY_MISSING(DnssecStatus.BOGUS),
    RRSIG_MISSING(DnssecStatus.BOGUS),
    DS_MISMATCH(DnssecStatus.BOGUS),
    SIGNATURE_INVALID(DnssecStatus.BOGUS),
    SIGNATURE_EXPIRED(DnssecStatus.BOGUS),
    SIGNATURE_NOT_YET_VALID(DnssecStatus.BOGUS),
    DENIAL_PROOF_INVALID(DnssecStatus.BOGUS),
    DNSSEC_DATA_MALFORMED(DnssecStatus.BOGUS),

    TRUST_ANCHOR_UNAVAILABLE(DnssecStatus.INDETERMINATE),
    ALGORITHM_UNSUPPORTED(DnssecStatus.INDETERMINATE),
    DIGEST_UNSUPPORTED(DnssecStatus.INDETERMINATE),
    NSEC3_PARAMETERS_UNSUPPORTED(DnssecStatus.INDETERMINATE),
    VALIDATION_LIMIT_EXCEEDED(DnssecStatus.INDETERMINATE),
    VALIDATION_DATA_UNAVAILABLE(DnssecStatus.INDETERMINATE);

    private final DnssecStatus applicableStatus;

    DnssecFailureReason(DnssecStatus applicableStatus) {
        this.applicableStatus = applicableStatus;
    }

    boolean appliesTo(DnssecStatus status) {
        return applicableStatus == status;
    }
}
