package com.ayushman.dns.dnssec;

/** Stable, non-secret provenance attached to validated cache entries. */
public enum DnssecProofKind {
    POSITIVE_CHAIN,
    NSEC_DENIAL,
    NSEC3_DENIAL,
    NSEC_INSECURE_DELEGATION,
    NSEC3_INSECURE_DELEGATION
}
