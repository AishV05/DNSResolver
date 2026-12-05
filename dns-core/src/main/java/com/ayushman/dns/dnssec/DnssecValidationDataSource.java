package com.ayushman.dns.dnssec;

import java.util.Optional;

/**
 * Supplies one validation RRset after the caller has charged its subquery.
 *
 * <p>The interface deliberately has no network implementation in DNSSEC positive-chain validation.
 * The adapter must retain authoritative exchange provenance instead of
 * reconstructing it from a combined client response.</p>
 */
@FunctionalInterface
public interface DnssecValidationDataSource {

    DnssecLookupResult load(
            DnssecCanonicalName authoritativeZone,
            DnssecCanonicalName owner,
            int recordType,
            int dnsClass
    );

    /**
     * Returns the exact authoritative proof retained for a prior absent
     * lookup. Implementations that cannot preserve it fail closed by
     * returning an empty value.
     */
    default Optional<DnssecAuthoritativeAbsenceEvidence> absenceEvidence(
            DnssecCanonicalName authoritativeZone,
            DnssecCanonicalName owner,
            int recordType,
            int dnsClass
    ) {
        return Optional.empty();
    }
}
