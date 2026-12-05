package com.ayushman.dns.dnssec;

/** Security classification produced by DNSSEC validation. */
public enum DnssecStatus {
    SECURE,
    INSECURE,
    BOGUS,
    INDETERMINATE
}
