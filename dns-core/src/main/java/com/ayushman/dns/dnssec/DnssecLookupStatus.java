package com.ayushman.dns.dnssec;

/** Finite outcome of one validation-data lookup. */
public enum DnssecLookupStatus {
    FOUND,
    AUTHORITATIVE_ABSENT,
    UNAVAILABLE
}
