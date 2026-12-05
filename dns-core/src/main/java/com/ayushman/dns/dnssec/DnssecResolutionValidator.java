package com.ayushman.dns.dnssec;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import com.ayushman.dns.protocol.DnsHeader;
import com.ayushman.dns.protocol.DnsMessage;
import com.ayushman.dns.protocol.DnsRecord;

/**
 * Atomic validation boundary for evidence captured by one resolver request.
 *
 * <p>This first runtime slice accepts positive chains. Negative and
 * CNAME-to-negative assembly deliberately remain fail-closed until their SOA
 * and denial proof are represented in the same evidence envelope.</p>
 */
public final class DnssecResolutionValidator {

    private final DnssecPositiveChainValidator positiveValidator;
    private final DnssecValidationLimits limits;

    public DnssecResolutionValidator(
            DnssecAlgorithmProfile profile,
            Clock clock,
            DnssecValidationLimits limits
    ) {
        positiveValidator = new DnssecPositiveChainValidator(
                Objects.requireNonNull(profile, "profile"),
                Objects.requireNonNull(clock, "clock"),
                Objects.requireNonNull(limits, "limits")
        );
        this.limits = limits;
    }

    public DnssecResolutionValidation validate(
            DnssecResolutionEvidence evidence,
            List<DnssecTrustAnchor> trustAnchors,
            DnssecValidationDataSource source
    ) {
        Objects.requireNonNull(evidence, "evidence");
        Objects.requireNonNull(trustAnchors, "trustAnchors");
        Objects.requireNonNull(source, "source");
        if (evidence.negativeResponse()) {
            return DnssecResolutionValidation.failed(
                    DnssecValidationResult.indeterminate(
                            DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE
                    )
            );
        }
        if (evidence.question().type() == 255
                || evidence.question().type() == 0
                || evidence.answerChain().isEmpty()
                || trustAnchors.isEmpty()) {
            return DnssecResolutionValidation.failed(
                    DnssecValidationResult.indeterminate(
                            DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE
                    )
            );
        }
        DnssecCanonicalName anchorZone = trustAnchors.get(0).zone();
        DnssecPositiveValidationRequest request;
        try {
            request = new DnssecPositiveValidationRequest(
                    anchorZone,
                    evidence.question().qclass(),
                    DnssecCanonicalName.fromPresentation(
                            evidence.question().name()
                    ),
                    evidence.question().type(),
                    trustAnchors,
                    evidence.zoneLinks(),
                    evidence.answerChain()
            );
        } catch (RuntimeException malformed) {
            return DnssecResolutionValidation.failed(
                    DnssecValidationResult.bogus(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    )
            );
        }
        DnssecValidationResult result = positiveValidator.validate(
                request,
                source,
                new DnssecValidationBudget(limits)
        );
        if (!result.cacheable()) {
            return DnssecResolutionValidation.failed(result);
        }
        DnsMessage response = exactPositiveResponse(
                evidence.safeResponse(),
                evidence.answerChain()
        );
        DnssecProofKind proofKind = result.status() == DnssecStatus.INSECURE
                ? DnssecProofKind.NSEC_INSECURE_DELEGATION
                : DnssecProofKind.POSITIVE_CHAIN;
        return DnssecResolutionValidation.accepted(
                new DnssecValidatedResolution(response, result, proofKind)
        );
    }

    private static DnsMessage exactPositiveResponse(
            DnsMessage safeResponse,
            List<DnssecRrsetEvidence> answerChain
    ) {
        List<DnsRecord> answers = new ArrayList<>();
        for (DnssecRrsetEvidence evidence : answerChain) {
            answers.addAll(evidence.records());
        }
        int flags = safeResponse.header().flags();
        return new DnsMessage(
                new DnsHeader(
                        safeResponse.header().id(),
                        flags,
                        1,
                        answers.size(),
                        0,
                        0
                ),
                safeResponse.questions(),
                answers,
                List.of(),
                List.of()
        );
    }
}
