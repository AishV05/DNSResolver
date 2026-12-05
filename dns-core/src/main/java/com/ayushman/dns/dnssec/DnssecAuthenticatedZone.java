package com.ayushman.dns.dnssec;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

import com.ayushman.dns.protocol.DnsRecord;

/** Package-private result of authenticating one zone DNSKEY RRset. */
record DnssecAuthenticatedZone(
        List<DnsRecord> keys,
        Instant cryptographicExpiry,
        Instant evaluationTime,
        DnssecFailureReason failure
) {

    DnssecAuthenticatedZone {
        keys = List.copyOf(Objects.requireNonNull(keys, "keys"));
        evaluationTime = Objects.requireNonNull(
                evaluationTime,
                "evaluationTime"
        );
        boolean valid = failure == null;
        if (valid != (!keys.isEmpty() && cryptographicExpiry != null)) {
            throw new IllegalArgumentException(
                    "authenticated-zone result is inconsistent"
            );
        }
    }

    static DnssecAuthenticatedZone valid(
            List<DnsRecord> keys,
            Instant expiry,
            Instant evaluationTime
    ) {
        return new DnssecAuthenticatedZone(
                keys,
                Objects.requireNonNull(expiry, "expiry"),
                evaluationTime,
                null
        );
    }

    static DnssecAuthenticatedZone failed(
            DnssecFailureReason reason,
            Instant evaluationTime
    ) {
        return new DnssecAuthenticatedZone(
                List.of(),
                null,
                evaluationTime,
                Objects.requireNonNull(reason, "reason")
        );
    }

    boolean valid() {
        return failure == null;
    }
}
