package com.ayushman.dns.dnssec;

import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

import com.ayushman.dns.protocol.DnsRecord;

/** Aggregated outcome after trying every relevant RRSIG/DNSKEY candidate. */
public record DnssecRrsetValidation(
        DnssecCheckResult check,
        Optional<DnssecCanonicalName> signedOwner,
        boolean wildcardReconstructed,
        Optional<DnsRecord> validatingSignature,
        OptionalLong originalTtl
) {

    public DnssecRrsetValidation {
        check = Objects.requireNonNull(check, "check");
        signedOwner = Objects.requireNonNull(signedOwner, "signedOwner");
        validatingSignature = Objects.requireNonNull(
                validatingSignature,
                "validatingSignature"
        );
        originalTtl = Objects.requireNonNull(originalTtl, "originalTtl");

        boolean hasValidationEvidence = signedOwner.isPresent()
                && validatingSignature.isPresent()
                && originalTtl.isPresent();
        if (check.valid() != hasValidationEvidence) {
            throw new IllegalArgumentException(
                    "valid results require a signed owner, the validating "
                            + "RRSIG, and its Original TTL"
            );
        }
        if (!check.valid() && (signedOwner.isPresent()
                || validatingSignature.isPresent()
                || originalTtl.isPresent())) {
            throw new IllegalArgumentException(
                    "failed results must not retain validation evidence"
            );
        }
        if (validatingSignature.isPresent()
                && validatingSignature.orElseThrow().type()
                        != RrsigRecordData.RECORD_TYPE) {
            throw new IllegalArgumentException(
                    "validatingSignature must be an RRSIG record"
            );
        }
        if (wildcardReconstructed && !check.valid()) {
            throw new IllegalArgumentException(
                    "only a valid signature can establish a wildcard owner"
            );
        }
    }

    /**
     * Compatibility constructor for failed outcomes created by older callers.
     * A successful outcome must use the canonical constructor so it can name
     * the exact RRSIG that established validity.
     */
    public DnssecRrsetValidation(
            DnssecCheckResult check,
            Optional<DnssecCanonicalName> signedOwner,
            boolean wildcardReconstructed
    ) {
        this(
                check,
                signedOwner,
                wildcardReconstructed,
                Optional.empty(),
                OptionalLong.empty()
        );
    }

    public boolean valid() {
        return check.valid();
    }
}
