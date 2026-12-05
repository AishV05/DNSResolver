package com.ayushman.dns.dnssec;

import java.util.List;
import java.util.Objects;

import com.ayushman.dns.protocol.DnsRecord;

/**
 * One received RRset and the RRSIG records offered for that RRset.
 *
 * <p>The object is only an immutable transport boundary. Cryptographic and
 * same-owner/type/class checks remain the validator's responsibility because
 * all of the contained records are untrusted input.</p>
 */
public record DnssecRrsetEvidence(
        DnssecCanonicalName authoritativeZone,
        List<DnsRecord> records,
        List<DnsRecord> signatures
) {

    public DnssecRrsetEvidence {
        authoritativeZone = Objects.requireNonNull(
                authoritativeZone,
                "authoritativeZone"
        );
        records = immutableRecords(records, "records");
        signatures = immutableRecords(signatures, "signatures");
        if (records.isEmpty()) {
            throw new IllegalArgumentException("records must not be empty");
        }
    }

    private static List<DnsRecord> immutableRecords(
            List<DnsRecord> source,
            String field
    ) {
        Objects.requireNonNull(source, field);
        for (DnsRecord record : source) {
            Objects.requireNonNull(record, field + " must not contain null");
        }
        return List.copyOf(source);
    }
}
