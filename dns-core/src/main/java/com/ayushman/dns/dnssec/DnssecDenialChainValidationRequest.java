package com.ayushman.dns.dnssec;

import java.util.List;
import java.util.Objects;

/** Trust-chain and denial evidence for one negative or insecure outcome. */
public record DnssecDenialChainValidationRequest(
        DnssecCanonicalName anchorZone,
        int dnsClass,
        List<DnssecTrustAnchor> trustAnchors,
        List<DnssecZoneLink> zoneLinks,
        DnssecDenialValidationRequest denial
) implements DnssecChainEvidence {

    public DnssecDenialChainValidationRequest {
        anchorZone = Objects.requireNonNull(anchorZone, "anchorZone");
        denial = Objects.requireNonNull(denial, "denial");
        if (dnsClass < 0 || dnsClass > 0xFFFF) {
            throw new IllegalArgumentException(
                    "dnsClass must be an unsigned 16-bit value"
            );
        }
        trustAnchors = immutable(trustAnchors, "trustAnchors");
        zoneLinks = immutable(zoneLinks, "zoneLinks");
        if (denial.dnsClass() != dnsClass
                || !denial.authoritativeZone().isAtOrBelow(anchorZone)) {
            throw new IllegalArgumentException(
                    "denial proof must share the chain class and anchor tree"
            );
        }
    }

    private static <T> List<T> immutable(List<T> values, String field) {
        Objects.requireNonNull(values, field);
        for (T value : values) {
            Objects.requireNonNull(value, field + " must not contain null");
        }
        return List.copyOf(values);
    }
}
