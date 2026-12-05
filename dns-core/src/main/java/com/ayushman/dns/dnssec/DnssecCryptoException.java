package com.ayushman.dns.dnssec;

import java.util.Objects;

/** A classified failure while preparing a DNSSEC cryptographic primitive. */
public final class DnssecCryptoException extends RuntimeException {

    private final DnssecFailureReason failureReason;

    public DnssecCryptoException(
            DnssecFailureReason failureReason,
            String message
    ) {
        this(failureReason, message, null);
    }

    public DnssecCryptoException(
            DnssecFailureReason failureReason,
            String message,
            Throwable cause
    ) {
        super(message, cause);
        this.failureReason = Objects.requireNonNull(
                failureReason,
                "failureReason"
        );
        if (failureReason == DnssecFailureReason.NONE) {
            throw new IllegalArgumentException(
                    "a cryptographic exception requires a failure reason"
            );
        }
    }

    public DnssecFailureReason failureReason() {
        return failureReason;
    }
}
