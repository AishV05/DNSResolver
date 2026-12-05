package com.ayushman.dns.cache;

import java.util.Objects;

import com.ayushman.dns.dnssec.DnssecCacheProvenance;

/** Aged cache data plus the immutable DNSSEC proof that authorized it. */
public record DnssecCachedData(
        CachedDnsData data,
        DnssecCacheProvenance provenance
) {
    public DnssecCachedData {
        data = Objects.requireNonNull(data, "data");
        provenance = Objects.requireNonNull(provenance, "provenance");
    }
}
