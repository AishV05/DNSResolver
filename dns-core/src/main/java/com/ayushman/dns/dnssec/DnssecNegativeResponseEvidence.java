package com.ayushman.dns.dnssec;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Exact terminal evidence for one authoritative NXDOMAIN or NODATA response.
 *
 * <p>The SOA and denial RRsets retain their covering RRSIG records.  This is
 * an immutable evidence envelope, not a validation result.</p>
 */
public record DnssecNegativeResponseEvidence(
        int responseCode,
        DnssecCanonicalName questionName,
        int questionType,
        DnssecCanonicalName authoritativeZone,
        DnssecRrsetEvidence soa,
        List<DnssecRrsetEvidence> denialProofs,
        Optional<DnssecCanonicalName> wildcardSourceName
) {

    public DnssecNegativeResponseEvidence {
        if (responseCode != 0 && responseCode != 3) {
            throw new IllegalArgumentException(
                    "negative response code must be NOERROR or NXDOMAIN"
            );
        }
        questionName = Objects.requireNonNull(questionName, "questionName");
        authoritativeZone = Objects.requireNonNull(
                authoritativeZone,
                "authoritativeZone"
        );
        soa = Objects.requireNonNull(soa, "soa");
        wildcardSourceName = Objects.requireNonNull(
                wildcardSourceName,
                "wildcardSourceName"
        );
        if (questionType <= 0 || questionType >= 0xFFFF) {
            throw new IllegalArgumentException(
                    "negative response requires one concrete QTYPE"
            );
        }
        if (!questionName.isAtOrBelow(authoritativeZone)
                || !soa.authoritativeZone().equals(authoritativeZone)
                || soa.records().get(0).type() != 6) {
            throw new IllegalArgumentException(
                    "negative SOA and question must belong to the proof zone"
            );
        }
        denialProofs = immutable(denialProofs);
        if (denialProofs.isEmpty()) {
            throw new IllegalArgumentException(
                    "negative response must retain NSEC or NSEC3 evidence"
            );
        }
        for (DnssecRrsetEvidence proof : denialProofs) {
            int type = proof.records().get(0).type();
            if (!proof.authoritativeZone().equals(authoritativeZone)
                    || (type != 47 && type != 50)) {
                throw new IllegalArgumentException(
                        "negative proofs must be NSEC or NSEC3 in one zone"
                );
            }
        }
    }

    private static List<DnssecRrsetEvidence> immutable(
            List<DnssecRrsetEvidence> source
    ) {
        Objects.requireNonNull(source, "denialProofs");
        for (DnssecRrsetEvidence evidence : source) {
            Objects.requireNonNull(
                    evidence,
                    "denialProofs must not contain null"
            );
        }
        return List.copyOf(source);
    }
}
