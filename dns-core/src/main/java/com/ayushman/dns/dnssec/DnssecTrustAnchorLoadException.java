package com.ayushman.dns.dnssec;

/** Signals that the pinned trust-anchor resource could not be trusted. */
public final class DnssecTrustAnchorLoadException
        extends IllegalStateException {

    public DnssecTrustAnchorLoadException(String message) {
        super(message);
    }

    public DnssecTrustAnchorLoadException(
            String message,
            Throwable cause
    ) {
        super(message, cause);
    }
}
