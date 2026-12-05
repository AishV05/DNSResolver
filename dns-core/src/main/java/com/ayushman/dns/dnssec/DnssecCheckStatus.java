package com.ayushman.dns.dnssec;

/** Outcome of one DNSSEC cryptographic candidate check. */
public enum DnssecCheckStatus {
    VALID,
    NOT_APPLICABLE,
    INVALID,
    INDETERMINATE
}
