package com.ayushman.dns.dnssec;

import java.util.List;
import java.util.Objects;

/** Immutable positive-answer evidence graph for one client question. */
public record DnssecPositiveValidationRequest(
        DnssecCanonicalName anchorZone,
        int dnsClass,
        DnssecCanonicalName questionName,
        int questionType,
        List<DnssecTrustAnchor> trustAnchors,
        List<DnssecZoneLink> zoneLinks,
        List<DnssecRrsetEvidence> answerChain,
        List<DnssecDenialValidationRequest> wildcardDenials
) implements DnssecChainEvidence {

    public DnssecPositiveValidationRequest(
            DnssecCanonicalName anchorZone,
            int dnsClass,
            DnssecCanonicalName questionName,
            int questionType,
            List<DnssecTrustAnchor> trustAnchors,
            List<DnssecZoneLink> zoneLinks,
            List<DnssecRrsetEvidence> answerChain
    ) {
        this(
                anchorZone,
                dnsClass,
                questionName,
                questionType,
                trustAnchors,
                zoneLinks,
                answerChain,
                List.of()
        );
    }

    public DnssecPositiveValidationRequest {
        anchorZone = Objects.requireNonNull(anchorZone, "anchorZone");
        questionName = Objects.requireNonNull(questionName, "questionName");
        requireUnsigned16(dnsClass, "dnsClass");
        requireUnsigned16(questionType, "questionType");
        if (questionType == 0 || questionType == 255) {
            throw new IllegalArgumentException(
                    "positive chain validation requires one concrete QTYPE"
            );
        }
        trustAnchors = immutable(trustAnchors, "trustAnchors");
        zoneLinks = immutable(zoneLinks, "zoneLinks");
        answerChain = immutable(answerChain, "answerChain");
        wildcardDenials = immutable(wildcardDenials, "wildcardDenials");
        if (answerChain.isEmpty()) {
            throw new IllegalArgumentException(
                    "answerChain must not be empty"
            );
        }
        for (DnssecDenialValidationRequest denial : wildcardDenials) {
            if (denial.type() != DnssecDenialType.WILDCARD_POSITIVE) {
                throw new IllegalArgumentException(
                        "positive chains accept only wildcard-positive denial"
                );
            }
        }
    }

    private static <T> List<T> immutable(List<T> values, String field) {
        Objects.requireNonNull(values, field);
        for (T value : values) {
            Objects.requireNonNull(value, field + " must not contain null");
        }
        return List.copyOf(values);
    }

    private static void requireUnsigned16(int value, String field) {
        if (value < 0 || value > 0xFFFF) {
            throw new IllegalArgumentException(
                    field + " must be an unsigned 16-bit value"
            );
        }
    }
}
