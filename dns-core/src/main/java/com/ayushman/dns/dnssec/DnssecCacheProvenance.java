package com.ayushman.dns.dnssec;

import java.time.Instant;
import java.util.Objects;

/** DNSSEC state and proof expiry retained with one cache outcome. */
public record DnssecCacheProvenance(
        DnssecStatus status,
        DnssecProofKind proofKind,
        Instant cryptographicExpiry
) {

    public DnssecCacheProvenance {
        status = Objects.requireNonNull(status, "status");
        proofKind = Objects.requireNonNull(proofKind, "proofKind");
        cryptographicExpiry = Objects.requireNonNull(
                cryptographicExpiry,
                "cryptographicExpiry"
        );
        if (status != DnssecStatus.SECURE
                && status != DnssecStatus.INSECURE) {
            throw new IllegalArgumentException(
                    "only secure or authenticated-insecure data is cacheable"
            );
        }
        boolean insecureProof = proofKind
                == DnssecProofKind.NSEC_INSECURE_DELEGATION
                || proofKind
                        == DnssecProofKind.NSEC3_INSECURE_DELEGATION;
        if ((status == DnssecStatus.INSECURE) != insecureProof) {
            throw new IllegalArgumentException(
                    "cache status and DNSSEC proof kind are inconsistent"
            );
        }
    }

    public static DnssecCacheProvenance from(
            DnssecValidationResult result,
            DnssecProofKind proofKind
    ) {
        Objects.requireNonNull(result, "result");
        if (!result.cacheable()) {
            throw new IllegalArgumentException(
                    "unsuccessful DNSSEC results cannot become provenance"
            );
        }
        return new DnssecCacheProvenance(
                result.status(),
                proofKind,
                result.cryptographicExpiry().orElseThrow()
        );
    }

    public DnssecValidationResult validationResult() {
        return status == DnssecStatus.SECURE
                ? DnssecValidationResult.secure(cryptographicExpiry)
                : DnssecValidationResult.insecure(cryptographicExpiry);
    }
}
