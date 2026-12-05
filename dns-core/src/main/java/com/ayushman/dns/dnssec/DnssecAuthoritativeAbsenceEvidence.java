package com.ayushman.dns.dnssec;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.ayushman.dns.protocol.DnsRecord;

/** Exact signed material retained for an authoritative absent RRset lookup. */
public record DnssecAuthoritativeAbsenceEvidence(
        DnssecCanonicalName authoritativeZone,
        DnssecCanonicalName owner,
        int recordType,
        int dnsClass,
        List<DnsRecord> delegationNameServers,
        Optional<DnssecRrsetEvidence> soa,
        List<DnssecRrsetEvidence> denialProofs
) {

    public DnssecAuthoritativeAbsenceEvidence {
        authoritativeZone = Objects.requireNonNull(
                authoritativeZone,
                "authoritativeZone"
        );
        owner = Objects.requireNonNull(owner, "owner");
        soa = Objects.requireNonNull(soa, "soa");
        if (recordType <= 0 || recordType > 0xFFFF
                || dnsClass < 0 || dnsClass > 0xFFFF
                || !owner.isAtOrBelow(authoritativeZone)) {
            throw new IllegalArgumentException(
                    "absence lookup must be a concrete name inside its zone"
            );
        }
        delegationNameServers = immutable(
                delegationNameServers,
                "delegationNameServers"
        );
        denialProofs = immutable(denialProofs, "denialProofs");
        if (denialProofs.isEmpty()) {
            throw new IllegalArgumentException(
                    "authoritative absence requires retained denial proofs"
            );
        }
    }

    private static <T> List<T> immutable(List<T> source, String field) {
        Objects.requireNonNull(source, field);
        for (T value : source) {
            Objects.requireNonNull(value, field + " must not contain null");
        }
        return List.copyOf(source);
    }
}
