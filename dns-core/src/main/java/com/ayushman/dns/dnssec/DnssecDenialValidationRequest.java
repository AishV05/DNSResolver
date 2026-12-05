package com.ayushman.dns.dnssec;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.ayushman.dns.protocol.DnsRecord;

/** Immutable authenticated-denial input for one authoritative zone. */
public record DnssecDenialValidationRequest(
        DnssecDenialType type,
        DnssecCanonicalName authoritativeZone,
        int dnsClass,
        DnssecCanonicalName questionName,
        int questionType,
        Optional<DnssecCanonicalName> wildcardSourceName,
        List<DnsRecord> delegationNameServers,
        List<DnssecRrsetEvidence> proofs
) {

    private static final int TYPE_NS = 2;
    private static final int TYPE_DS = 43;

    public DnssecDenialValidationRequest {
        type = Objects.requireNonNull(type, "type");
        authoritativeZone = Objects.requireNonNull(
                authoritativeZone,
                "authoritativeZone"
        );
        questionName = Objects.requireNonNull(questionName, "questionName");
        wildcardSourceName = Objects.requireNonNull(
                wildcardSourceName,
                "wildcardSourceName"
        );
        requireUnsigned16(dnsClass, "dnsClass");
        requireUnsigned16(questionType, "questionType");
        if (questionType == 0 || questionType == 255) {
            throw new IllegalArgumentException(
                    "denial validation requires one concrete QTYPE"
            );
        }
        if (!questionName.isAtOrBelow(authoritativeZone)) {
            throw new IllegalArgumentException(
                    "questionName must be inside authoritativeZone"
            );
        }

        delegationNameServers = immutable(
                delegationNameServers,
                "delegationNameServers"
        );
        proofs = immutable(proofs, "proofs");
        if (proofs.isEmpty()) {
            throw new IllegalArgumentException("proofs must not be empty");
        }

        boolean wildcard = type == DnssecDenialType.WILDCARD_POSITIVE
                || type == DnssecDenialType.WILDCARD_NODATA;
        if (wildcard != wildcardSourceName.isPresent()) {
            throw new IllegalArgumentException(
                    "wildcard denials require exactly one wildcard source"
            );
        }
        if (wildcardSourceName.isPresent()) {
            DnssecCanonicalName source = wildcardSourceName.orElseThrow();
            DnssecCanonicalName closest = DnssecNameHierarchy
                    .wildcardClosestEncloser(source);
            if (!questionName.isAtOrBelow(closest)
                    || !source.isAtOrBelow(authoritativeZone)
                    || closest.equals(questionName)) {
                throw new IllegalArgumentException(
                        "wildcard source must identify a strict enclosing"
                                + " wildcard inside the zone"
                );
            }
        }

        if (type != DnssecDenialType.INSECURE_DELEGATION
                && !delegationNameServers.isEmpty()) {
            throw new IllegalArgumentException(
                    "delegation NS records apply only to insecure delegation"
            );
        }
        if (type == DnssecDenialType.INSECURE_DELEGATION
                && questionType != TYPE_DS) {
            throw new IllegalArgumentException(
                    "insecure delegation validation requires QTYPE DS"
            );
        }
        for (DnsRecord record : delegationNameServers) {
            if (record.type() != TYPE_NS
                    || record.qclass() != dnsClass
                    || !DnssecCanonicalName.fromPresentation(record.name())
                            .equals(questionName)) {
                throw new IllegalArgumentException(
                        "delegationNameServers must be NS records for QNAME"
                );
            }
        }
    }

    private static <T> List<T> immutable(List<T> source, String field) {
        Objects.requireNonNull(source, field);
        for (T value : source) {
            Objects.requireNonNull(value, field + " must not contain null");
        }
        return List.copyOf(source);
    }

    private static void requireUnsigned16(int value, String field) {
        if (value < 0 || value > 0xFFFF) {
            throw new IllegalArgumentException(
                    field + " must be an unsigned 16-bit value"
            );
        }
    }
}
