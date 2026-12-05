package com.ayushman.dns.dnssec;

import java.time.Clock;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

import com.ayushman.dns.protocol.DnsRecord;

/** Tries all relevant RRSIG/DNSKEY candidates for one received RRset. */
public final class DnssecRrsetValidator {

    private static final int TYPE_RRSIG = RrsigRecordData.RECORD_TYPE;

    private static final Comparator<DnsRecord> RECORD_ORDER = (left, right) -> {
        int comparison = left.name().compareTo(right.name());
        if (comparison != 0) {
            return comparison;
        }
        comparison = Integer.compare(left.type(), right.type());
        if (comparison != 0) {
            return comparison;
        }
        comparison = Integer.compare(left.qclass(), right.qclass());
        if (comparison != 0) {
            return comparison;
        }
        return compareUnsigned(left.rdata(), right.rdata());
    };

    private final DnssecValidationLimits limits;
    private final DnssecSignatureVerifier signatureVerifier;

    public DnssecRrsetValidator(
            DnssecAlgorithmProfile profile,
            Clock clock,
            DnssecValidationLimits limits
    ) {
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(clock, "clock");
        this.limits = Objects.requireNonNull(limits, "limits");
        signatureVerifier = new DnssecSignatureVerifier(
                profile,
                clock,
                limits
        );
    }

    public DnssecRrsetValidation validate(
            DnssecRrsetEvidence evidence,
            List<DnsRecord> authenticatedDnskeys,
            DnssecValidationBudget budget
    ) {
        Objects.requireNonNull(evidence, "evidence");
        Objects.requireNonNull(authenticatedDnskeys, "authenticatedDnskeys");
        Objects.requireNonNull(budget, "budget");

        DnssecFailureReason countFailure = countFailure(
                evidence.records().get(0).type(),
                evidence.records().size(),
                evidence.signatures().size(),
                authenticatedDnskeys.size()
        );
        if (countFailure != null) {
            return failure(countFailure);
        }
        Shape shape = shape(evidence);
        if (shape.failure() != null) {
            return failure(shape.failure());
        }
        if (authenticatedDnskeys.isEmpty()) {
            return failure(DnssecFailureReason.DNSKEY_MISSING);
        }
        if (evidence.signatures().isEmpty()) {
            return failure(DnssecFailureReason.RRSIG_MISSING);
        }

        List<DnsRecord> signatures = signaturesDirectFirst(
                evidence.signatures(),
                shape.owner().labelCount()
        );
        List<DnsRecord> keys = sorted(authenticatedDnskeys);
        DnssecFailureReason indeterminate = null;
        DnssecFailureReason invalid = null;
        boolean applicable = false;
        ValidCandidate validWildcard = null;

        for (DnsRecord signatureRecord : signatures) {
            if (!isSignatureFor(shape, signatureRecord)) {
                continue;
            }

            RrsigRecordData signature;
            try {
                signature = (RrsigRecordData) DnssecRdataCodec.decode(
                        TYPE_RRSIG,
                        signatureRecord.rdata(),
                        limits
                );
            } catch (DnssecWireLimitException exception) {
                indeterminate = preferIndeterminate(
                        indeterminate,
                        DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                );
                break;
            } catch (RuntimeException exception) {
                invalid = preferInvalid(
                        invalid,
                        DnssecFailureReason.DNSSEC_DATA_MALFORMED
                );
                continue;
            }
            if (signature.typeCovered() != shape.type()) {
                continue;
            }

            for (DnsRecord key : keys) {
                DnssecSignatureVerification candidate = signatureVerifier
                        .verify(
                                evidence.records(),
                                signature,
                                key,
                                budget.cryptoBudget()
                        );
                if (!candidate.check().applicable()) {
                    continue;
                }
                applicable = true;
                if (candidate.valid()) {
                    if (!candidate.wildcardReconstructed()) {
                        return success(
                                candidate,
                                signatureRecord,
                                signature.originalTtl()
                        );
                    }
                    if (validWildcard == null) {
                        validWildcard = new ValidCandidate(
                                candidate,
                                signatureRecord,
                                signature.originalTtl()
                        );
                    }
                    continue;
                }
                DnssecFailureReason reason = candidate.check().failureReason();
                if (candidate.check().status()
                        == DnssecCheckStatus.INDETERMINATE) {
                    indeterminate = preferIndeterminate(
                            indeterminate,
                            reason
                    );
                    if (reason
                            == DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED) {
                        break;
                    }
                } else {
                    invalid = preferInvalid(invalid, reason);
                }
            }
            if (indeterminate
                    == DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED) {
                break;
            }
        }

        if (validWildcard != null) {
            return success(
                    validWildcard.verification(),
                    validWildcard.signatureRecord(),
                    validWildcard.originalTtl()
            );
        }
        if (indeterminate != null) {
            return failure(indeterminate);
        }
        if (invalid != null) {
            return failure(invalid);
        }
        return failure(applicable
                ? DnssecFailureReason.SIGNATURE_INVALID
                : DnssecFailureReason.RRSIG_MISSING);
    }

    private Shape shape(DnssecRrsetEvidence evidence) {
        DnsRecord first = evidence.records().get(0);
        DnssecCanonicalName owner;
        try {
            owner = DnssecCanonicalName.fromPresentation(first.name());
        } catch (RuntimeException exception) {
            return Shape.failed(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
        }
        if (!owner.isAtOrBelow(evidence.authoritativeZone())) {
            return Shape.failed(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
        }
        for (DnsRecord record : evidence.records()) {
            try {
                if (!owner.equals(DnssecCanonicalName.fromPresentation(
                        record.name()
                ))
                        || record.type() != first.type()
                        || record.qclass() != first.qclass()
                        || record.type() == TYPE_RRSIG) {
                    return Shape.failed(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    );
                }
            } catch (RuntimeException exception) {
                return Shape.failed(
                        DnssecFailureReason.DNSSEC_DATA_MALFORMED
                );
            }
        }
        return new Shape(
                owner,
                first.type(),
                first.qclass(),
                null
        );
    }

    private static boolean isSignatureFor(
            Shape shape,
            DnsRecord signature
    ) {
        if (signature.type() != TYPE_RRSIG
                || signature.qclass() != shape.dnsClass()) {
            return false;
        }
        try {
            return shape.owner().equals(
                    DnssecCanonicalName.fromPresentation(signature.name())
            );
        } catch (RuntimeException exception) {
            return false;
        }
    }

    private DnssecFailureReason countFailure(
            int type,
            int records,
            int signatures,
            int keys
    ) {
        int maximumRecords = switch (type) {
            case DnskeyRecordData.RECORD_TYPE ->
                    limits.maxDnskeyRecordsPerRrset();
            case DsRecordData.RECORD_TYPE -> limits.maxDsRecordsPerRrset();
            default -> limits.maxRecordsPerRrset();
        };
        if (records > maximumRecords
                || signatures > limits.maxRrsigRecordsPerRrset()
                || keys > limits.maxDnskeyRecordsPerRrset()) {
            return DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED;
        }
        return null;
    }

    private static List<DnsRecord> sorted(List<DnsRecord> records) {
        List<DnsRecord> sorted = new ArrayList<>(records);
        sorted.sort(RECORD_ORDER);
        return List.copyOf(sorted);
    }

    private static List<DnsRecord> signaturesDirectFirst(
            List<DnsRecord> signatures,
            int ownerLabels
    ) {
        List<DnsRecord> direct = new ArrayList<>();
        List<DnsRecord> other = new ArrayList<>();
        for (DnsRecord signature : sorted(signatures)) {
            byte[] rdata = signature.rdata();
            if (rdata.length > 3
                    && Byte.toUnsignedInt(rdata[3]) == ownerLabels) {
                direct.add(signature);
            } else {
                other.add(signature);
            }
        }
        direct.addAll(other);
        return List.copyOf(direct);
    }

    private static DnssecRrsetValidation failure(
            DnssecFailureReason reason
    ) {
        return new DnssecRrsetValidation(
                DnssecCheckResult.failure(reason),
                java.util.Optional.empty(),
                false
        );
    }

    private static DnssecRrsetValidation success(
            DnssecSignatureVerification verification,
            DnsRecord signatureRecord,
            long originalTtl
    ) {
        return new DnssecRrsetValidation(
                verification.check(),
                verification.signedOwner(),
                verification.wildcardReconstructed(),
                Optional.of(signatureRecord),
                OptionalLong.of(originalTtl)
        );
    }

    private static DnssecFailureReason preferIndeterminate(
            DnssecFailureReason current,
            DnssecFailureReason candidate
    ) {
        if (current == null
                || indeterminatePriority(candidate)
                        < indeterminatePriority(current)) {
            return candidate;
        }
        return current;
    }

    private static int indeterminatePriority(DnssecFailureReason reason) {
        return switch (reason) {
            case VALIDATION_LIMIT_EXCEEDED -> 0;
            case VALIDATION_DATA_UNAVAILABLE -> 1;
            case ALGORITHM_UNSUPPORTED -> 2;
            case DIGEST_UNSUPPORTED -> 3;
            case TRUST_ANCHOR_UNAVAILABLE -> 4;
            case NSEC3_PARAMETERS_UNSUPPORTED -> 5;
            default -> 6;
        };
    }

    private static DnssecFailureReason preferInvalid(
            DnssecFailureReason current,
            DnssecFailureReason candidate
    ) {
        if (current == null
                || invalidPriority(candidate) < invalidPriority(current)) {
            return candidate;
        }
        return current;
    }

    private static int invalidPriority(DnssecFailureReason reason) {
        return switch (reason) {
            case DNSSEC_DATA_MALFORMED -> 0;
            case SIGNATURE_NOT_YET_VALID -> 1;
            case SIGNATURE_EXPIRED -> 2;
            case SIGNATURE_INVALID -> 3;
            case DS_MISMATCH -> 4;
            case DNSKEY_MISSING -> 5;
            case RRSIG_MISSING -> 6;
            case DENIAL_PROOF_INVALID -> 7;
            default -> 8;
        };
    }

    private static int compareUnsigned(byte[] left, byte[] right) {
        int common = Math.min(left.length, right.length);
        for (int index = 0; index < common; index++) {
            int comparison = Integer.compare(
                    left[index] & 0xFF,
                    right[index] & 0xFF
            );
            if (comparison != 0) {
                return comparison;
            }
        }
        return Integer.compare(left.length, right.length);
    }

    private record Shape(
            DnssecCanonicalName owner,
            int type,
            int dnsClass,
            DnssecFailureReason failure
    ) {

        private static Shape failed(DnssecFailureReason reason) {
            return new Shape(null, -1, -1, reason);
        }
    }

    private record ValidCandidate(
            DnssecSignatureVerification verification,
            DnsRecord signatureRecord,
            long originalTtl
    ) {
    }
}
