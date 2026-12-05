package com.ayushman.dns.dnssec;

import java.util.Objects;
import java.util.Optional;

/** A validation lookup that distinguishes absence from transport failure. */
public record DnssecLookupResult(
        DnssecLookupStatus status,
        Optional<DnssecRrsetEvidence> evidence
) {

    public DnssecLookupResult {
        status = Objects.requireNonNull(status, "status");
        evidence = Objects.requireNonNull(evidence, "evidence");
        if ((status == DnssecLookupStatus.FOUND) != evidence.isPresent()) {
            throw new IllegalArgumentException(
                    "only FOUND lookup results may carry evidence"
            );
        }
    }

    public static DnssecLookupResult found(DnssecRrsetEvidence evidence) {
        return new DnssecLookupResult(
                DnssecLookupStatus.FOUND,
                Optional.of(Objects.requireNonNull(evidence, "evidence"))
        );
    }

    public static DnssecLookupResult authoritativeAbsent() {
        return empty(DnssecLookupStatus.AUTHORITATIVE_ABSENT);
    }

    public static DnssecLookupResult unavailable() {
        return empty(DnssecLookupStatus.UNAVAILABLE);
    }

    private static DnssecLookupResult empty(DnssecLookupStatus status) {
        return new DnssecLookupResult(status, Optional.empty());
    }
}
