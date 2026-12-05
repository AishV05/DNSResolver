package com.ayushman.dns.dnssec;

import java.util.List;

/** Common trust-chain fields shared by positive and denial validation. */
interface DnssecChainEvidence {

    DnssecCanonicalName anchorZone();

    int dnsClass();

    List<DnssecTrustAnchor> trustAnchors();

    List<DnssecZoneLink> zoneLinks();
}
