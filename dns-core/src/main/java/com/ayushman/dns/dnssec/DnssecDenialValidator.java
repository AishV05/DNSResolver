package com.ayushman.dns.dnssec;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.ayushman.dns.protocol.DnsFormatException;
import com.ayushman.dns.protocol.DnsRecord;

/**
 * Authenticates bounded NSEC and NSEC3 denial statements with zone DNSKEYs.
 *
 * <p>The caller supplies an already-authenticated DNSKEY RRset for the proof
 * zone. Every selected NSEC or NSEC3 RRset is still signature-checked here;
 * record presence alone is never treated as an authenticated denial.</p>
 */
public final class DnssecDenialValidator {

    private static final int TYPE_NS = 2;
    private static final int TYPE_CNAME = 5;
    private static final int TYPE_SOA = 6;
    private static final int TYPE_DNAME = 39;
    private static final int TYPE_DS = 43;
    private static final int TYPE_NSEC = 47;
    private static final int TYPE_NSEC3 = 50;
    private static final int NSEC3_SHA1 = 1;
    private static final int SHA1_BYTES = 20;

    private final DnssecAlgorithmProfile profile;
    private final Clock clock;
    private final DnssecValidationLimits limits;

    public DnssecDenialValidator(
            DnssecAlgorithmProfile profile,
            Clock clock,
            DnssecValidationLimits limits
    ) {
        this.profile = Objects.requireNonNull(profile, "profile");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.limits = Objects.requireNonNull(limits, "limits");
    }

    public DnssecValidationResult validate(
            DnssecDenialValidationRequest request,
            List<DnsRecord> authenticatedZoneKeys,
            DnssecValidationBudget budget
    ) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(authenticatedZoneKeys, "authenticatedZoneKeys");
        Objects.requireNonNull(budget, "budget");
        requireCompatibleBudget(budget);
        if (request.proofs().size() > limits.maxRecordsPerRrset()
                || authenticatedZoneKeys.size()
                        > limits.maxDnskeyRecordsPerRrset()) {
            return DnssecValidationResult.indeterminate(
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
            );
        }
        if (authenticatedZoneKeys.isEmpty()) {
            return DnssecValidationResult.bogus(
                    DnssecFailureReason.DNSKEY_MISSING
            );
        }

        DnssecRrsetValidator rrsetValidator = new DnssecRrsetValidator(
                profile,
                Clock.fixed(clock.instant(), ZoneOffset.UTC),
                limits
        );

        ProofCollection collection = authenticateProofs(
                request,
                authenticatedZoneKeys,
                budget,
                rrsetValidator
        );
        Attempt nsec = evaluateNsec(request, collection.nsec());
        Attempt nsec3 = evaluateNsec3(request, collection.nsec3(), budget);

        Attempt success = firstSuccess(nsec, nsec3);
        if (success != null) {
            return success.insecure()
                    ? DnssecValidationResult.insecure(success.expiry())
                    : DnssecValidationResult.secure(success.expiry());
        }

        DnssecFailureReason indeterminate = preferIndeterminate(
                collection.indeterminate(),
                nsec.indeterminateReason(),
                nsec3.indeterminateReason()
        );
        if (indeterminate != null) {
            return DnssecValidationResult.indeterminate(indeterminate);
        }

        DnssecFailureReason invalid = preferInvalid(
                collection.invalid(),
                nsec.invalidReason(),
                nsec3.invalidReason()
        );
        return DnssecValidationResult.bogus(
                invalid == null
                        ? DnssecFailureReason.DENIAL_PROOF_INVALID
                        : invalid
        );
    }

    private void requireCompatibleBudget(DnssecValidationBudget budget) {
        DnssecCryptoBudget crypto = budget.cryptoBudget();
        if (budget.maximumSubqueries() > limits.maxValidationSubqueries()
                || budget.maximumCnameDepth() > limits.maxCnameDepth()
                || budget.maximumDelegationDepth()
                        > limits.maxDelegationDepth()
                || budget.maximumNsec3Hashes() > limits.maxNsec3Hashes()
                || crypto.maximumSignatureVerifications()
                        > limits.maxSignatureVerifications()
                || crypto.maximumBytes() > limits.maxDnssecBytes()
                || crypto.maximumKeyBytes() > limits.maxKeyBytes()) {
            throw new IllegalArgumentException(
                    "validation budget must not be more permissive than limits"
            );
        }
    }

    private ProofCollection authenticateProofs(
            DnssecDenialValidationRequest request,
            List<DnsRecord> keys,
            DnssecValidationBudget budget,
            DnssecRrsetValidator rrsetValidator
    ) {
        List<DnssecRrsetEvidence> ordered = new ArrayList<>(request.proofs());
        ordered.sort(Comparator
                .comparing(this::evidenceOwner, Comparator.nullsLast(
                        Comparator.naturalOrder()))
                .thenComparingInt(this::evidenceType));

        List<AuthenticatedNsec> nsec = new ArrayList<>();
        List<AuthenticatedNsec3> nsec3 = new ArrayList<>();
        DnssecFailureReason indeterminate = null;
        DnssecFailureReason invalid = null;

        for (DnssecRrsetEvidence evidence : ordered) {
            Shape shape = shape(request, evidence);
            if (!shape.valid()) {
                invalid = preferInvalid(invalid, shape.failure());
                continue;
            }

            DnssecRrsetValidation validation = rrsetValidator.validate(
                    evidence,
                    keys,
                    budget
            );
            if (!validation.valid()) {
                DnssecFailureReason reason = validation.check().failureReason();
                if (validation.check().status()
                        == DnssecCheckStatus.INDETERMINATE) {
                    indeterminate = preferIndeterminate(
                            indeterminate,
                            reason
                    );
                } else if (validation.check().status()
                        == DnssecCheckStatus.INVALID) {
                    invalid = preferInvalid(invalid, reason);
                }
                continue;
            }

            Instant expiry = validation.check().cryptographicExpiry()
                    .orElse(null);
            if (expiry == null) {
                invalid = preferInvalid(
                        invalid,
                        DnssecFailureReason.DNSSEC_DATA_MALFORMED
                );
                continue;
            }

            for (DnsRecord record : evidence.records()) {
                try {
                    DnssecRdata decoded = DnssecRdataCodec.decode(
                            record.type(),
                            record.rdata()
                    );
                    if (decoded instanceof NsecRecordData value) {
                        nsec.add(new AuthenticatedNsec(
                                shape.owner(),
                                value,
                                expiry
                        ));
                    } else if (decoded instanceof Nsec3RecordData value) {
                        nsec3.add(new AuthenticatedNsec3(
                                shape.owner(),
                                value,
                                expiry
                        ));
                    } else {
                        invalid = preferInvalid(
                                invalid,
                                DnssecFailureReason.DNSSEC_DATA_MALFORMED
                        );
                    }
                } catch (DnsFormatException
                        | IllegalArgumentException malformed) {
                    invalid = preferInvalid(
                            invalid,
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    );
                }
            }
        }

        nsec.sort(Comparator.comparing(AuthenticatedNsec::owner));
        nsec3.sort(Comparator.comparing(AuthenticatedNsec3::owner));
        return new ProofCollection(
                List.copyOf(nsec),
                List.copyOf(nsec3),
                indeterminate,
                invalid
        );
    }

    private Shape shape(
            DnssecDenialValidationRequest request,
            DnssecRrsetEvidence evidence
    ) {
        if (!evidence.authoritativeZone().equals(request.authoritativeZone())) {
            return Shape.failed(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
        }
        DnsRecord first = evidence.records().get(0);
        if ((first.type() != TYPE_NSEC && first.type() != TYPE_NSEC3)
                || first.qclass() != request.dnsClass()
                || (first.type() == TYPE_NSEC
                        && evidence.records().size() != 1)) {
            return Shape.failed(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
        }
        try {
            DnssecCanonicalName owner = DnssecCanonicalName.fromPresentation(
                    first.name()
            );
            if (!owner.isAtOrBelow(request.authoritativeZone())) {
                return Shape.failed(
                        DnssecFailureReason.DNSSEC_DATA_MALFORMED
                );
            }
            for (DnsRecord record : evidence.records()) {
                if (record.type() != first.type()
                        || record.qclass() != first.qclass()
                        || !owner.equals(
                                DnssecCanonicalName.fromPresentation(
                                        record.name()
                                )
                        )) {
                    return Shape.failed(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    );
                }
            }
            return new Shape(owner, null);
        } catch (IllegalArgumentException malformed) {
            return Shape.failed(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
        }
    }

    private Attempt evaluateNsec(
            DnssecDenialValidationRequest request,
            List<AuthenticatedNsec> proofs
    ) {
        if (proofs.isEmpty()) {
            return Attempt.none();
        }
        List<NsecProof> usable = new ArrayList<>();
        for (AuthenticatedNsec proof : proofs) {
            try {
                DnssecCanonicalName next = DnssecCanonicalName
                        .fromPresentation(proof.data().nextDomainName());
                if (!next.isAtOrBelow(request.authoritativeZone())) {
                    return Attempt.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    );
                }
                usable.add(new NsecProof(
                        proof.owner(),
                        next,
                        proof.data().types(),
                        proof.expiry()
                ));
            } catch (IllegalArgumentException malformed) {
                return Attempt.invalid(
                        DnssecFailureReason.DNSSEC_DATA_MALFORMED
                );
            }
        }

        return switch (request.type()) {
            case NODATA -> nsecNoData(request, usable);
            case NXDOMAIN -> nsecNameError(request, usable);
            case WILDCARD_POSITIVE -> nsecWildcardPositive(request, usable);
            case WILDCARD_NODATA -> nsecWildcardNoData(request, usable);
            case INSECURE_DELEGATION -> nsecInsecureDelegation(
                    request,
                    usable
            );
        };
    }

    private Attempt nsecNoData(
            DnssecDenialValidationRequest request,
            List<NsecProof> proofs
    ) {
        NsecProof exact = exactNsec(proofs, request.questionName());
        if (exact == null
                || exact.types().contains(request.questionType())
                || exact.types().contains(TYPE_CNAME)
                || isDelegation(exact.types())) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        return Attempt.secure(exact.expiry());
    }

    private Attempt nsecNameError(
            DnssecDenialValidationRequest request,
            List<NsecProof> proofs
    ) {
        if (exactNsec(proofs, request.questionName()) != null) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        NsecProof nameCover = coveringNsec(proofs, request.questionName());
        if (nameCover == null || unsafeBelow(nameCover, request.questionName())) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }

        NsecProof closestProof = null;
        DnssecCanonicalName closest = null;
        for (DnssecCanonicalName ancestor : DnssecNameHierarchy
                .ancestorsThroughZone(
                        DnssecNameHierarchy.parent(request.questionName()),
                        request.authoritativeZone()
                )) {
            NsecProof exact = exactNsec(proofs, ancestor);
            if (exact != null && !unsafeBelow(exact, request.questionName())) {
                closest = ancestor;
                closestProof = exact;
                break;
            }
        }
        if (closest == null) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }

        DnssecCanonicalName wildcard = DnssecNameHierarchy
                .prependWildcard(closest);
        if (exactNsec(proofs, wildcard) != null) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        NsecProof wildcardCover = coveringNsec(proofs, wildcard);
        if (wildcardCover == null || unsafeBelow(wildcardCover, wildcard)) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        return Attempt.secure(earliest(
                nameCover.expiry(),
                closestProof.expiry(),
                wildcardCover.expiry()
        ));
    }

    private Attempt nsecWildcardPositive(
            DnssecDenialValidationRequest request,
            List<NsecProof> proofs
    ) {
        DnssecCanonicalName closest = wildcardClosest(request);
        DnssecCanonicalName nextCloser = DnssecNameHierarchy.nextCloser(
                request.questionName(),
                closest
        );
        NsecProof cover = coveringNsec(proofs, nextCloser);
        if (cover == null || unsafeBelow(cover, nextCloser)) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        return Attempt.secure(cover.expiry());
    }

    private Attempt nsecWildcardNoData(
            DnssecDenialValidationRequest request,
            List<NsecProof> proofs
    ) {
        DnssecCanonicalName wildcard = request.wildcardSourceName()
                .orElseThrow();
        NsecProof exact = exactNsec(proofs, wildcard);
        if (exact == null
                || exact.types().contains(request.questionType())
                || exact.types().contains(TYPE_CNAME)
                || exact.types().contains(TYPE_DNAME)) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        Attempt nextCloser = nsecWildcardPositive(request, proofs);
        if (!nextCloser.success()) {
            return nextCloser;
        }
        return Attempt.secure(earliest(exact.expiry(), nextCloser.expiry()));
    }

    private Attempt nsecInsecureDelegation(
            DnssecDenialValidationRequest request,
            List<NsecProof> proofs
    ) {
        NsecProof exact = exactNsec(proofs, request.questionName());
        if (exact == null
                || !exact.types().contains(TYPE_NS)
                || exact.types().contains(TYPE_DS)
                || exact.types().contains(TYPE_SOA)) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        return Attempt.insecure(exact.expiry());
    }

    private Attempt evaluateNsec3(
            DnssecDenialValidationRequest request,
            List<AuthenticatedNsec3> proofs,
            DnssecValidationBudget budget
    ) {
        if (proofs.isEmpty()) {
            return Attempt.none();
        }

        Map<Nsec3Parameters, List<AuthenticatedNsec3>> groups =
                new LinkedHashMap<>();
        DnssecFailureReason indeterminate = null;
        DnssecFailureReason invalid = null;
        for (AuthenticatedNsec3 proof : proofs) {
            Nsec3RecordData data = proof.data();
            if (data.hashAlgorithm() != NSEC3_SHA1
                    || data.iterations() > limits.maxNsec3Iterations()) {
                indeterminate = preferIndeterminate(
                        indeterminate,
                        DnssecFailureReason.NSEC3_PARAMETERS_UNSUPPORTED
                );
                continue;
            }
            Nsec3Parameters parameters = new Nsec3Parameters(
                    data.hashAlgorithm(),
                    data.iterations(),
                    data.salt()
            );
            groups.computeIfAbsent(parameters, ignored -> new ArrayList<>())
                    .add(proof);
        }

        for (Map.Entry<Nsec3Parameters, List<AuthenticatedNsec3>> entry
                : groups.entrySet()) {
            Attempt attempt = evaluateNsec3Group(
                    request,
                    entry.getKey(),
                    entry.getValue(),
                    budget
            );
            if (attempt.success()) {
                return attempt;
            }
            indeterminate = preferIndeterminate(
                    indeterminate,
                    attempt.indeterminateReason()
            );
            invalid = preferInvalid(invalid, attempt.invalidReason());
        }
        if (indeterminate != null) {
            return Attempt.indeterminate(indeterminate);
        }
        return invalid == null ? Attempt.none() : Attempt.invalid(invalid);
    }

    private Attempt evaluateNsec3Group(
            DnssecDenialValidationRequest request,
            Nsec3Parameters parameters,
            List<AuthenticatedNsec3> source,
            DnssecValidationBudget budget
    ) {
        List<Nsec3Proof> proofs = new ArrayList<>();
        try {
            for (AuthenticatedNsec3 proof : source) {
                if (!DnssecNameHierarchy.hasSingleLabelBeforeZone(
                        proof.owner(),
                        request.authoritativeZone()
                )) {
                    return Attempt.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    );
                }
                byte[] ownerHash = decodeSha1Base32Hex(
                        DnssecNameHierarchy.asciiLabel(
                                DnssecNameHierarchy.firstLabel(proof.owner())
                        )
                );
                byte[] nextHash = proof.data().nextHashedOwnerName();
                if (nextHash.length != SHA1_BYTES) {
                    return Attempt.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    );
                }
                proofs.add(new Nsec3Proof(
                        ownerHash,
                        nextHash,
                        proof.data(),
                        proof.expiry()
                ));
            }
        } catch (IllegalArgumentException malformed) {
            return Attempt.invalid(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
        }
        proofs.sort((left, right) -> compareUnsigned(
                left.ownerHash(),
                right.ownerHash()
        ));

        Nsec3Hasher hasher;
        try {
            hasher = new Nsec3Hasher(parameters, budget);
        } catch (NoSuchAlgorithmException unavailable) {
            return Attempt.indeterminate(
                    DnssecFailureReason.NSEC3_PARAMETERS_UNSUPPORTED
            );
        }

        try {
            return switch (request.type()) {
                case NODATA -> nsec3NoData(request, proofs, hasher);
                case NXDOMAIN -> nsec3NameError(request, proofs, hasher);
                case WILDCARD_POSITIVE -> nsec3WildcardPositive(
                        request,
                        proofs,
                        hasher
                );
                case WILDCARD_NODATA -> nsec3WildcardNoData(
                        request,
                        proofs,
                        hasher
                );
                case INSECURE_DELEGATION -> nsec3InsecureDelegation(
                        request,
                        proofs,
                        hasher
                );
            };
        } catch (HashLimitExceeded exhausted) {
            return Attempt.indeterminate(
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
            );
        }
    }

    private Attempt nsec3NoData(
            DnssecDenialValidationRequest request,
            List<Nsec3Proof> proofs,
            Nsec3Hasher hasher
    ) throws HashLimitExceeded {
        Nsec3Proof exact = exactNsec3(proofs, hasher.hash(
                request.questionName()
        ));
        if (exact == null
                || exact.data().types().contains(request.questionType())
                || exact.data().types().contains(TYPE_CNAME)
                || isDelegation(exact.data().types())) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        return Attempt.secure(exact.expiry());
    }

    private Attempt nsec3NameError(
            DnssecDenialValidationRequest request,
            List<Nsec3Proof> proofs,
            Nsec3Hasher hasher
    ) throws HashLimitExceeded {
        ClosestProof closest = closestProof(request, proofs, hasher);
        if (closest == null || closest.nextCover().optOut()) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        byte[] wildcardHash = hasher.hash(
                DnssecNameHierarchy.prependWildcard(closest.name())
        );
        if (exactNsec3(proofs, wildcardHash) != null) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        Nsec3Proof wildcardCover = coveringNsec3(proofs, wildcardHash);
        if (wildcardCover == null || wildcardCover.optOut()) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        return Attempt.secure(earliest(
                closest.exact().expiry(),
                closest.nextCover().expiry(),
                wildcardCover.expiry()
        ));
    }

    private Attempt nsec3WildcardPositive(
            DnssecDenialValidationRequest request,
            List<Nsec3Proof> proofs,
            Nsec3Hasher hasher
    ) throws HashLimitExceeded {
        DnssecCanonicalName closest = wildcardClosest(request);
        byte[] nextHash = hasher.hash(DnssecNameHierarchy.nextCloser(
                request.questionName(),
                closest
        ));
        Nsec3Proof cover = coveringNsec3(proofs, nextHash);
        if (cover == null || cover.optOut()) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        return Attempt.secure(cover.expiry());
    }

    private Attempt nsec3WildcardNoData(
            DnssecDenialValidationRequest request,
            List<Nsec3Proof> proofs,
            Nsec3Hasher hasher
    ) throws HashLimitExceeded {
        DnssecCanonicalName wildcard = request.wildcardSourceName()
                .orElseThrow();
        Nsec3Proof exact = exactNsec3(proofs, hasher.hash(wildcard));
        if (exact == null
                || exact.data().types().contains(request.questionType())
                || exact.data().types().contains(TYPE_CNAME)
                || exact.data().types().contains(TYPE_DNAME)) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        Attempt next = nsec3WildcardPositive(request, proofs, hasher);
        if (!next.success()) {
            return next;
        }
        return Attempt.secure(earliest(exact.expiry(), next.expiry()));
    }

    private Attempt nsec3InsecureDelegation(
            DnssecDenialValidationRequest request,
            List<Nsec3Proof> proofs,
            Nsec3Hasher hasher
    ) throws HashLimitExceeded {
        byte[] questionHash = hasher.hash(request.questionName());
        Nsec3Proof exact = exactNsec3(proofs, questionHash);
        if (exact != null) {
            DnssecTypeBitmap types = exact.data().types();
            if (!types.contains(TYPE_NS)
                    || types.contains(TYPE_DS)
                    || types.contains(TYPE_SOA)) {
                return Attempt.invalid(
                        DnssecFailureReason.DENIAL_PROOF_INVALID
                );
            }
            return Attempt.insecure(exact.expiry());
        }

        if (request.delegationNameServers().isEmpty()) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        ClosestProof closest = closestProof(request, proofs, hasher);
        if (closest == null || !closest.nextCover().optOut()) {
            return Attempt.invalid(DnssecFailureReason.DENIAL_PROOF_INVALID);
        }
        return Attempt.insecure(earliest(
                closest.exact().expiry(),
                closest.nextCover().expiry()
        ));
    }

    private ClosestProof closestProof(
            DnssecDenialValidationRequest request,
            List<Nsec3Proof> proofs,
            Nsec3Hasher hasher
    ) throws HashLimitExceeded {
        for (DnssecCanonicalName candidate : DnssecNameHierarchy
                .ancestorsThroughZone(
                        request.questionName(),
                        request.authoritativeZone()
                )) {
            byte[] candidateHash = hasher.hash(candidate);
            Nsec3Proof exact = exactNsec3(proofs, candidateHash);
            if (exact == null) {
                continue;
            }
            if (candidate.equals(request.questionName())
                    || unsafeClosestEncloser(exact.data().types())) {
                return null;
            }
            DnssecCanonicalName nextCloser = DnssecNameHierarchy.nextCloser(
                    request.questionName(),
                    candidate
            );
            byte[] nextHash = hasher.hash(nextCloser);
            Nsec3Proof cover = coveringNsec3(proofs, nextHash);
            return cover == null ? null : new ClosestProof(
                    candidate,
                    exact,
                    cover
            );
        }
        return null;
    }

    private DnssecCanonicalName wildcardClosest(
            DnssecDenialValidationRequest request
    ) {
        return DnssecNameHierarchy.wildcardClosestEncloser(
                request.wildcardSourceName().orElseThrow()
        );
    }

    private NsecProof exactNsec(
            List<NsecProof> proofs,
            DnssecCanonicalName name
    ) {
        return proofs.stream()
                .filter(proof -> proof.owner().equals(name))
                .findFirst()
                .orElse(null);
    }

    private NsecProof coveringNsec(
            List<NsecProof> proofs,
            DnssecCanonicalName name
    ) {
        return proofs.stream()
                .filter(proof -> covers(proof.owner(), proof.next(), name))
                .findFirst()
                .orElse(null);
    }

    private Nsec3Proof exactNsec3(List<Nsec3Proof> proofs, byte[] hash) {
        return proofs.stream()
                .filter(proof -> Arrays.equals(proof.ownerHash(), hash))
                .findFirst()
                .orElse(null);
    }

    private Nsec3Proof coveringNsec3(
            List<Nsec3Proof> proofs,
            byte[] hash
    ) {
        return proofs.stream()
                .filter(proof -> covers(
                        proof.ownerHash(),
                        proof.nextHash(),
                        hash
                ))
                .findFirst()
                .orElse(null);
    }

    private boolean unsafeBelow(NsecProof proof, DnssecCanonicalName target) {
        return !proof.owner().equals(target)
                && target.isAtOrBelow(proof.owner())
                && unsafeClosestEncloser(proof.types());
    }

    private boolean unsafeClosestEncloser(DnssecTypeBitmap types) {
        return types.contains(TYPE_DNAME) || isDelegation(types);
    }

    private boolean isDelegation(DnssecTypeBitmap types) {
        return types.contains(TYPE_NS) && !types.contains(TYPE_SOA);
    }

    private boolean covers(
            DnssecCanonicalName owner,
            DnssecCanonicalName next,
            DnssecCanonicalName target
    ) {
        if (target.equals(owner) || target.equals(next)) {
            return false;
        }
        int ownerToNext = owner.compareTo(next);
        if (ownerToNext < 0) {
            return owner.compareTo(target) < 0
                    && target.compareTo(next) < 0;
        }
        if (ownerToNext > 0) {
            return owner.compareTo(target) < 0
                    || target.compareTo(next) < 0;
        }
        return true;
    }

    private boolean covers(byte[] owner, byte[] next, byte[] target) {
        if (Arrays.equals(target, owner) || Arrays.equals(target, next)) {
            return false;
        }
        int ownerToNext = compareUnsigned(owner, next);
        if (ownerToNext < 0) {
            return compareUnsigned(owner, target) < 0
                    && compareUnsigned(target, next) < 0;
        }
        if (ownerToNext > 0) {
            return compareUnsigned(owner, target) < 0
                    || compareUnsigned(target, next) < 0;
        }
        return true;
    }

    private int compareUnsigned(byte[] left, byte[] right) {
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

    private byte[] decodeSha1Base32Hex(String encoded) {
        if (encoded.length() != 32) {
            throw new IllegalArgumentException(
                    "SHA-1 NSEC3 owner hash must contain 32 base32hex digits"
            );
        }
        byte[] decoded = new byte[SHA1_BYTES];
        int accumulator = 0;
        int bits = 0;
        int output = 0;
        for (int index = 0; index < encoded.length(); index++) {
            int value = base32HexValue(encoded.charAt(index));
            if (value < 0) {
                throw new IllegalArgumentException(
                        "NSEC3 owner hash is not base32hex"
                );
            }
            accumulator = (accumulator << 5) | value;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                decoded[output++] = (byte) (accumulator >>> bits);
                accumulator &= (1 << bits) - 1;
            }
        }
        if (output != decoded.length || bits != 0) {
            throw new IllegalArgumentException("NSEC3 owner hash is malformed");
        }
        return decoded;
    }

    private int base32HexValue(char value) {
        if (value >= '0' && value <= '9') {
            return value - '0';
        }
        if (value >= 'a' && value <= 'v') {
            return value - 'a' + 10;
        }
        if (value >= 'A' && value <= 'V') {
            return value - 'A' + 10;
        }
        return -1;
    }

    private Instant earliest(Instant... values) {
        Instant earliest = Objects.requireNonNull(values[0], "expiry");
        for (int index = 1; index < values.length; index++) {
            Instant candidate = Objects.requireNonNull(values[index], "expiry");
            if (candidate.isBefore(earliest)) {
                earliest = candidate;
            }
        }
        return earliest;
    }

    private Attempt firstSuccess(Attempt... attempts) {
        for (Attempt attempt : attempts) {
            if (attempt.success()) {
                return attempt;
            }
        }
        return null;
    }

    private DnssecCanonicalName evidenceOwner(DnssecRrsetEvidence evidence) {
        if (evidence.records().isEmpty()) {
            return null;
        }
        try {
            return DnssecCanonicalName.fromPresentation(
                    evidence.records().get(0).name()
            );
        } catch (IllegalArgumentException malformed) {
            return null;
        }
    }

    private int evidenceType(DnssecRrsetEvidence evidence) {
        return evidence.records().isEmpty()
                ? Integer.MAX_VALUE
                : evidence.records().get(0).type();
    }

    private DnssecFailureReason preferIndeterminate(
            DnssecFailureReason... reasons
    ) {
        DnssecFailureReason selected = null;
        for (DnssecFailureReason reason : reasons) {
            if (reason == null) {
                continue;
            }
            if (selected == null
                    || indeterminatePriority(reason)
                            < indeterminatePriority(selected)) {
                selected = reason;
            }
        }
        return selected;
    }

    private int indeterminatePriority(DnssecFailureReason reason) {
        return switch (reason) {
            case VALIDATION_LIMIT_EXCEEDED -> 0;
            case VALIDATION_DATA_UNAVAILABLE -> 1;
            case NSEC3_PARAMETERS_UNSUPPORTED -> 2;
            case ALGORITHM_UNSUPPORTED -> 3;
            case DIGEST_UNSUPPORTED -> 4;
            case TRUST_ANCHOR_UNAVAILABLE -> 5;
            default -> Integer.MAX_VALUE;
        };
    }

    private DnssecFailureReason preferInvalid(
            DnssecFailureReason... reasons
    ) {
        DnssecFailureReason selected = null;
        for (DnssecFailureReason reason : reasons) {
            if (reason == null) {
                continue;
            }
            if (selected == null || invalidPriority(reason)
                    < invalidPriority(selected)) {
                selected = reason;
            }
        }
        return selected;
    }

    private int invalidPriority(DnssecFailureReason reason) {
        return switch (reason) {
            case DNSSEC_DATA_MALFORMED -> 0;
            case SIGNATURE_INVALID -> 1;
            case SIGNATURE_EXPIRED -> 2;
            case SIGNATURE_NOT_YET_VALID -> 3;
            case RRSIG_MISSING -> 4;
            case DENIAL_PROOF_INVALID -> 5;
            default -> 6;
        };
    }

    private record Shape(
            DnssecCanonicalName owner,
            DnssecFailureReason failure
    ) {
        private boolean valid() {
            return failure == null;
        }

        private static Shape failed(DnssecFailureReason reason) {
            return new Shape(null, reason);
        }
    }

    private record ProofCollection(
            List<AuthenticatedNsec> nsec,
            List<AuthenticatedNsec3> nsec3,
            DnssecFailureReason indeterminate,
            DnssecFailureReason invalid
    ) {
    }

    private record AuthenticatedNsec(
            DnssecCanonicalName owner,
            NsecRecordData data,
            Instant expiry
    ) {
    }

    private record AuthenticatedNsec3(
            DnssecCanonicalName owner,
            Nsec3RecordData data,
            Instant expiry
    ) {
    }

    private record NsecProof(
            DnssecCanonicalName owner,
            DnssecCanonicalName next,
            DnssecTypeBitmap types,
            Instant expiry
    ) {
    }

    private record Nsec3Proof(
            byte[] ownerHash,
            byte[] nextHash,
            Nsec3RecordData data,
            Instant expiry
    ) {
        private Nsec3Proof {
            ownerHash = ownerHash.clone();
            nextHash = nextHash.clone();
        }

        @Override
        public byte[] ownerHash() {
            return ownerHash.clone();
        }

        @Override
        public byte[] nextHash() {
            return nextHash.clone();
        }

        private boolean optOut() {
            return (data.flags() & Nsec3RecordData.OPT_OUT_FLAG) != 0;
        }
    }

    private record ClosestProof(
            DnssecCanonicalName name,
            Nsec3Proof exact,
            Nsec3Proof nextCover
    ) {
    }

    private static final class Nsec3Parameters {

        private final int algorithm;
        private final int iterations;
        private final byte[] salt;

        private Nsec3Parameters(int algorithm, int iterations, byte[] salt) {
            this.algorithm = algorithm;
            this.iterations = iterations;
            this.salt = salt.clone();
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Nsec3Parameters value
                    && algorithm == value.algorithm
                    && iterations == value.iterations
                    && Arrays.equals(salt, value.salt);
        }

        @Override
        public int hashCode() {
            return Objects.hash(
                    algorithm,
                    iterations,
                    Arrays.hashCode(salt)
            );
        }
    }

    private static final class Nsec3Hasher {

        private final Nsec3Parameters parameters;
        private final DnssecValidationBudget budget;
        private final MessageDigest digest;
        private final Map<DnssecCanonicalName, byte[]> cache = new HashMap<>();

        private Nsec3Hasher(
                Nsec3Parameters parameters,
                DnssecValidationBudget budget
        ) throws NoSuchAlgorithmException {
            this.parameters = parameters;
            this.budget = budget;
            digest = MessageDigest.getInstance("SHA-1");
        }

        private byte[] hash(DnssecCanonicalName name)
                throws HashLimitExceeded {
            byte[] cached = cache.get(name);
            if (cached != null) {
                return cached.clone();
            }

            byte[] value = name.wireData();
            for (int iteration = 0;
                    iteration <= parameters.iterations;
                    iteration++) {
                if (!budget.tryChargeNsec3Hash()) {
                    throw new HashLimitExceeded();
                }
                digest.reset();
                digest.update(value);
                value = digest.digest(parameters.salt);
            }
            cache.put(name, value.clone());
            return value;
        }
    }

    private static final class HashLimitExceeded extends Exception {
        private static final long serialVersionUID = 1L;
    }

    private record Attempt(
            boolean success,
            boolean insecure,
            Instant expiry,
            DnssecFailureReason indeterminateReason,
            DnssecFailureReason invalidReason
    ) {
        private static Attempt secure(Instant expiry) {
            return new Attempt(true, false, expiry, null, null);
        }

        private static Attempt insecure(Instant expiry) {
            return new Attempt(true, true, expiry, null, null);
        }

        private static Attempt indeterminate(DnssecFailureReason reason) {
            return new Attempt(false, false, null, reason, null);
        }

        private static Attempt invalid(DnssecFailureReason reason) {
            return new Attempt(false, false, null, null, reason);
        }

        private static Attempt none() {
            return new Attempt(false, false, null, null, null);
        }
    }
}
