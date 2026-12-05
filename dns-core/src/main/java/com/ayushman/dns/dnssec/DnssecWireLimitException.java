package com.ayushman.dns.dnssec;

/**
 * Indicates that structurally valid DNSSEC data exceeds a configured local
 * decoding or canonicalization limit. Callers must not classify this
 * condition as malformed data.
 */
public final class DnssecWireLimitException extends RuntimeException {

    public DnssecWireLimitException(String message) {
        super(message);
    }
}
