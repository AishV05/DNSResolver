package com.ayushman.dns.dnssec;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.ayushman.dns.protocol.DnsMessage;
import com.ayushman.dns.protocol.DnsQuestion;

/**
 * Request-local evidence selected by iterative resolution before validation.
 *
 * <p>The safe response is assembled from the same selected exchanges.  It is
 * suitable only for checking-disabled presentation until the evidence has
 * produced a {@link DnssecValidatedResolution}.</p>
 */
public record DnssecResolutionEvidence(
        DnsQuestion question,
        List<DnssecZoneLink> zoneLinks,
        List<DnssecRrsetEvidence> answerChain,
        Optional<DnssecNegativeResponseEvidence> negative,
        DnsMessage safeResponse
) {

    public DnssecResolutionEvidence {
        question = Objects.requireNonNull(question, "question");
        zoneLinks = immutable(zoneLinks, "zoneLinks");
        answerChain = immutable(answerChain, "answerChain");
        negative = Objects.requireNonNull(negative, "negative");
        safeResponse = Objects.requireNonNull(safeResponse, "safeResponse");
        if (safeResponse.questions().size() != 1
                || safeResponse.questions().get(0).type() != question.type()
                || safeResponse.questions().get(0).qclass()
                        != question.qclass()) {
            throw new IllegalArgumentException(
                    "safe response must echo the evidence question"
            );
        }
        if (answerChain.isEmpty() && negative.isEmpty()) {
            throw new IllegalArgumentException(
                    "resolution evidence must contain an answer or denial"
            );
        }
    }

    public boolean negativeResponse() {
        return negative.isPresent();
    }

    private static <T> List<T> immutable(List<T> source, String field) {
        Objects.requireNonNull(source, field);
        for (T value : source) {
            Objects.requireNonNull(value, field + " must not contain null");
        }
        return List.copyOf(source);
    }
}
