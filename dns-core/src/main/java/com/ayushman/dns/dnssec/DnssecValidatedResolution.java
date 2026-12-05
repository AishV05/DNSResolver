package com.ayushman.dns.dnssec;

import java.util.Objects;

import com.ayushman.dns.protocol.DnsMessage;

/**
 * A response assembled exclusively from records selected by one validation
 * transaction.
 */
public record DnssecValidatedResolution(
        DnsMessage response,
        DnssecValidationResult validation,
        DnssecProofKind proofKind
) {

    public DnssecValidatedResolution {
        response = Objects.requireNonNull(response, "response");
        validation = Objects.requireNonNull(validation, "validation");
        proofKind = Objects.requireNonNull(proofKind, "proofKind");
        if (!validation.cacheable()) {
            throw new IllegalArgumentException(
                    "validated resolution requires SECURE or INSECURE proof"
            );
        }
    }

    public DnssecCacheProvenance provenance() {
        return DnssecCacheProvenance.from(validation, proofKind);
    }
}
