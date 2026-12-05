package com.ayushman.dns.dnssec;

import java.util.Objects;

/** A parent-to-child signed delegation that must be authenticated. */
public record DnssecZoneLink(
        DnssecCanonicalName parentZone,
        DnssecCanonicalName childZone
) {

    public DnssecZoneLink {
        parentZone = Objects.requireNonNull(parentZone, "parentZone");
        childZone = Objects.requireNonNull(childZone, "childZone");
        if (parentZone.equals(childZone)
                || !childZone.isAtOrBelow(parentZone)) {
            throw new IllegalArgumentException(
                    "childZone must be strictly below parentZone"
            );
        }
    }
}
