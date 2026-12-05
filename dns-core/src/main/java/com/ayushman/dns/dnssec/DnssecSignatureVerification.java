package com.ayushman.dns.dnssec;

import java.util.Objects;
import java.util.Optional;

/** One RRSIG/DNSKEY candidate result and the owner actually signed. */
public record DnssecSignatureVerification(
        DnssecCheckResult check,
        Optional<DnssecCanonicalName> signedOwner,
        boolean wildcardReconstructed
) {

    public DnssecSignatureVerification {
        check = Objects.requireNonNull(check, "check");
        signedOwner = Objects.requireNonNull(signedOwner, "signedOwner");
        if (!check.applicable() && signedOwner.isPresent()) {
            throw new IllegalArgumentException(
                    "a non-applicable candidate must not claim a signed owner"
            );
        }
        if (wildcardReconstructed && signedOwner.isEmpty()) {
            throw new IllegalArgumentException(
                    "wildcard reconstruction requires a signed owner"
            );
        }
    }

    public boolean valid() {
        return check.valid();
    }
}
