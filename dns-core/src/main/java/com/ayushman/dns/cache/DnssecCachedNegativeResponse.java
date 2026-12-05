package com.ayushman.dns.cache;

import java.util.Objects;

import com.ayushman.dns.dnssec.DnssecCacheProvenance;
import com.ayushman.dns.protocol.DnsMessage;

/** Aged negative response plus its authenticated denial provenance. */
public record DnssecCachedNegativeResponse(
        DnsMessage response,
        DnssecCacheProvenance provenance
) {
    public DnssecCachedNegativeResponse {
        response = Objects.requireNonNull(response, "response");
        provenance = Objects.requireNonNull(provenance, "provenance");
    }
}
