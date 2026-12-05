package com.ayushman.dns.dnssec;

/** The authenticated absence statement a denial proof must establish. */
public enum DnssecDenialType {
    NXDOMAIN,
    NODATA,
    WILDCARD_POSITIVE,
    WILDCARD_NODATA,
    INSECURE_DELEGATION
}
