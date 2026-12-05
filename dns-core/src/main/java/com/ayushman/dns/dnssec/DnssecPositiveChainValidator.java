package com.ayushman.dns.dnssec;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.ayushman.dns.protocol.DnsRecord;

/**
 * Validates a positive DNSSEC chain over an injected, provenance-aware source.
 *
 * <p>The validator consumes request-local evidence retained by the iterative
 * resolver and never treats incomplete evidence as an unsigned success.</p>
 */
public final class DnssecPositiveChainValidator {

    private static final int TYPE_CNAME = 5;
    private static final int TYPE_DS = DsRecordData.RECORD_TYPE;
    private static final int TYPE_DNSKEY = DnskeyRecordData.RECORD_TYPE;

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

    private final DnssecAlgorithmProfile profile;
    private final Clock clock;
    private final DnssecValidationLimits limits;

    public DnssecPositiveChainValidator(
            DnssecAlgorithmProfile profile,
            Clock clock,
            DnssecValidationLimits limits
    ) {
        this.profile = Objects.requireNonNull(profile, "profile");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.limits = Objects.requireNonNull(limits, "limits");
    }

    public DnssecValidationResult validate(
            DnssecPositiveValidationRequest request,
            DnssecValidationDataSource source
    ) {
        return validate(
                request,
                source,
                new DnssecValidationBudget(limits)
        );
    }

    public DnssecValidationResult validate(
            DnssecPositiveValidationRequest request,
            DnssecValidationDataSource source,
            DnssecValidationBudget budget
    ) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(budget, "budget");
        requireCompatibleBudget(budget);
        if (request.trustAnchors().size() > limits.maxDsRecordsPerRrset()
                || request.zoneLinks().size()
                        > limits.maxValidationSubqueries()
                || request.answerChain().size()
                        > limits.maxCnameDepth() + 1
                || request.wildcardDenials().size()
                        > request.answerChain().size()) {
            return indeterminate(
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
            );
        }

        Instant evaluationTime = clock.instant();
        DnssecRrsetValidator rrsetValidator = new DnssecRrsetValidator(
                profile,
                Clock.fixed(evaluationTime, ZoneOffset.UTC),
                limits
        );
        LinkIndex linkIndex = indexLinks(request);
        if (linkIndex.failure() != null) {
            return unsuccessful(linkIndex.failure());
        }

        List<DnssecCanonicalName> answerZones = new ArrayList<>(
                request.answerChain().size()
        );
        for (DnssecRrsetEvidence evidence : request.answerChain()) {
            DnssecCanonicalName owner = evidenceOwner(evidence);
            if (owner == null) {
                return bogus(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
            }
            DnssecCanonicalName expectedZone = deepestKnownZone(
                    owner,
                    request.anchorZone(),
                    linkIndex.links().keySet()
            );
            if (!evidence.authoritativeZone().equals(expectedZone)) {
                return bogus(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
            }
            answerZones.add(expectedZone);
        }

        Map<DnssecCanonicalName, ZoneState> zones = new HashMap<>();
        ChainStep anchor = authenticateAnchor(
                request,
                source,
                budget,
                rrsetValidator,
                evaluationTime
        );
        if (!anchor.valid()) {
            return unsuccessful(anchor.failure());
        }
        zones.put(request.anchorZone(), anchor.zone());

        Set<DnssecCanonicalName> visiting = new HashSet<>();
        for (DnssecCanonicalName expectedZone : answerZones) {
            ChainStep zone = authenticateZone(
                    expectedZone,
                    request,
                    source,
                    budget,
                    linkIndex.links(),
                    zones,
                    visiting,
                    rrsetValidator
            );
            if (!zone.valid()) {
                return unsuccessful(zone.failure());
            }
        }

        return validateAnswer(
                request,
                budget,
                zones,
                linkIndex.links().keySet(),
                rrsetValidator,
                new DnssecDenialValidator(
                        profile,
                        Clock.fixed(evaluationTime, ZoneOffset.UTC),
                        limits
                )
        );
    }

    DnssecAuthenticatedZone authenticateZoneFor(
            DnssecChainEvidence request,
            DnssecCanonicalName targetZone,
            DnssecValidationDataSource source,
            DnssecValidationBudget budget
    ) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(targetZone, "targetZone");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(budget, "budget");
        requireCompatibleBudget(budget);
        Instant evaluationTime = clock.instant();
        if (request.trustAnchors().size() > limits.maxDsRecordsPerRrset()
                || request.zoneLinks().size()
                        > limits.maxValidationSubqueries()) {
            return DnssecAuthenticatedZone.failed(
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                    evaluationTime
            );
        }
        if (!targetZone.isAtOrBelow(request.anchorZone())) {
            return DnssecAuthenticatedZone.failed(
                    DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                    evaluationTime
            );
        }
        LinkIndex linkIndex = indexLinks(request);
        if (linkIndex.failure() != null) {
            return DnssecAuthenticatedZone.failed(
                    linkIndex.failure(),
                    evaluationTime
            );
        }
        if (!targetZone.equals(request.anchorZone())
                && !linkIndex.links().containsKey(targetZone)) {
            return DnssecAuthenticatedZone.failed(
                    DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE,
                    evaluationTime
            );
        }

        DnssecRrsetValidator rrsetValidator = new DnssecRrsetValidator(
                profile,
                Clock.fixed(evaluationTime, ZoneOffset.UTC),
                limits
        );
        ChainStep anchor = authenticateAnchor(
                request,
                source,
                budget,
                rrsetValidator,
                evaluationTime
        );
        if (!anchor.valid()) {
            return DnssecAuthenticatedZone.failed(
                    anchor.failure(),
                    evaluationTime
            );
        }
        Map<DnssecCanonicalName, ZoneState> zones = new HashMap<>();
        zones.put(request.anchorZone(), anchor.zone());
        ChainStep target = authenticateZone(
                targetZone,
                request,
                source,
                budget,
                linkIndex.links(),
                zones,
                new HashSet<>(),
                rrsetValidator
        );
        if (!target.valid()) {
            return DnssecAuthenticatedZone.failed(
                    target.failure(),
                    evaluationTime
            );
        }
        return DnssecAuthenticatedZone.valid(
                target.zone().keys(),
                target.zone().expiry(),
                evaluationTime
        );
    }

    private ChainStep authenticateAnchor(
            DnssecChainEvidence request,
            DnssecValidationDataSource source,
            DnssecValidationBudget budget,
            DnssecRrsetValidator rrsetValidator,
            Instant evaluationTime
    ) {
        List<DnssecTrustAnchor> active = request.trustAnchors().stream()
                .filter(anchor -> anchor.zone().equals(request.anchorZone()))
                .filter(anchor -> anchor.dnsClass() == request.dnsClass())
                .filter(anchor -> anchor.isActiveAt(evaluationTime))
                .sorted(Comparator.comparing(DnssecTrustAnchor::id))
                .toList();
        if (active.isEmpty()) {
            return ChainStep.failed(
                    DnssecFailureReason.TRUST_ANCHOR_UNAVAILABLE
            );
        }
        if (!budget.tryObserveDelegationDepth(0)) {
            return limitFailure();
        }

        EvidenceLookup keysLookup = lookup(
                source,
                request.anchorZone(),
                request.anchorZone(),
                TYPE_DNSKEY,
                request.dnsClass(),
                budget
        );
        if (!keysLookup.found()) {
            return ChainStep.failed(keysLookup.failure());
        }
        DnssecRrsetEvidence keyEvidence = keysLookup.evidence();
        DnssecFailureReason shapeFailure = requireEvidenceShape(
                keyEvidence,
                request.anchorZone(),
                request.anchorZone(),
                TYPE_DNSKEY,
                request.dnsClass()
        );
        if (shapeFailure != null) {
            return ChainStep.failed(shapeFailure);
        }

        KeySelection selection = selectAnchorKeys(
                active,
                keyEvidence.records(),
                budget
        );
        if (!selection.valid()) {
            return ChainStep.failed(selection.failure());
        }
        DnssecRrsetValidation validation = rrsetValidator.validate(
                keyEvidence,
                selection.keys(),
                budget
        );
        if (!validation.valid()) {
            return ChainStep.failed(selection.failureOrFallback(
                    validation.check().failureReason()
            ));
        }
        if (validation.wildcardReconstructed()) {
            return ChainStep.failed(
                    DnssecFailureReason.DNSSEC_DATA_MALFORMED
            );
        }

        Instant expiry = requiredExpiry(validation);
        if (selection.anchorExpiry().isPresent()) {
            expiry = earliest(expiry, selection.anchorExpiry().orElseThrow());
        }
        return ChainStep.valid(new ZoneState(
                request.anchorZone(),
                sorted(keyEvidence.records()),
                expiry,
                0
        ));
    }

    private ChainStep authenticateZone(
            DnssecCanonicalName zone,
            DnssecChainEvidence request,
            DnssecValidationDataSource source,
            DnssecValidationBudget budget,
            Map<DnssecCanonicalName, DnssecZoneLink> links,
            Map<DnssecCanonicalName, ZoneState> zones,
            Set<DnssecCanonicalName> visiting,
            DnssecRrsetValidator rrsetValidator
    ) {
        ZoneState cached = zones.get(zone);
        if (cached != null) {
            return ChainStep.valid(cached);
        }
        DnssecZoneLink link = links.get(zone);
        if (link == null) {
            return ChainStep.failed(
                    DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE
            );
        }
        if (!visiting.add(zone)) {
            return ChainStep.failed(
                    DnssecFailureReason.DNSSEC_DATA_MALFORMED
            );
        }
        try {
            ChainStep parent = authenticateZone(
                    link.parentZone(),
                    request,
                    source,
                    budget,
                    links,
                    zones,
                    visiting,
                    rrsetValidator
            );
            if (!parent.valid()) {
                return parent;
            }
            int depth;
            try {
                depth = Math.addExact(parent.zone().depth(), 1);
            } catch (ArithmeticException exception) {
                return limitFailure();
            }
            if (!budget.tryObserveDelegationDepth(depth)) {
                return limitFailure();
            }

            EvidenceLookup dsLookup = lookup(
                    source,
                    link.parentZone(),
                    link.childZone(),
                    TYPE_DS,
                    request.dnsClass(),
                    budget
            );
            if (!dsLookup.found()) {
                return ChainStep.failed(dsLookup.failure());
            }
            DnssecRrsetEvidence dsEvidence = dsLookup.evidence();
            DnssecFailureReason dsShape = requireEvidenceShape(
                    dsEvidence,
                    link.parentZone(),
                    link.childZone(),
                    TYPE_DS,
                    request.dnsClass()
            );
            if (dsShape != null) {
                return ChainStep.failed(dsShape);
            }
            DnssecRrsetValidation dsValidation = rrsetValidator.validate(
                    dsEvidence,
                    parent.zone().keys(),
                    budget
            );
            if (!dsValidation.valid()) {
                return ChainStep.failed(
                        dsValidation.check().failureReason()
                );
            }
            if (dsValidation.wildcardReconstructed()) {
                return ChainStep.failed(
                        DnssecFailureReason.DNSSEC_DATA_MALFORMED
                );
            }

            EvidenceLookup keysLookup = lookup(
                    source,
                    link.childZone(),
                    link.childZone(),
                    TYPE_DNSKEY,
                    request.dnsClass(),
                    budget
            );
            if (!keysLookup.found()) {
                return ChainStep.failed(keysLookup.failure());
            }
            DnssecRrsetEvidence keyEvidence = keysLookup.evidence();
            DnssecFailureReason keyShape = requireEvidenceShape(
                    keyEvidence,
                    link.childZone(),
                    link.childZone(),
                    TYPE_DNSKEY,
                    request.dnsClass()
            );
            if (keyShape != null) {
                return ChainStep.failed(keyShape);
            }

            KeySelection selection = selectDelegationKeys(
                    dsEvidence.records(),
                    keyEvidence.records(),
                    budget
            );
            if (!selection.valid()) {
                return ChainStep.failed(selection.failure());
            }
            DnssecRrsetValidation keyValidation = rrsetValidator.validate(
                    keyEvidence,
                    selection.keys(),
                    budget
            );
            if (!keyValidation.valid()) {
                return ChainStep.failed(selection.failureOrFallback(
                        keyValidation.check().failureReason()
                ));
            }
            if (keyValidation.wildcardReconstructed()) {
                return ChainStep.failed(
                        DnssecFailureReason.DNSSEC_DATA_MALFORMED
                );
            }

            Instant expiry = earliest(
                    parent.zone().expiry(),
                    requiredExpiry(dsValidation),
                    requiredExpiry(keyValidation)
            );
            ZoneState state = new ZoneState(
                    link.childZone(),
                    sorted(keyEvidence.records()),
                    expiry,
                    depth
            );
            zones.put(zone, state);
            return ChainStep.valid(state);
        } finally {
            visiting.remove(zone);
        }
    }

    private DnssecValidationResult validateAnswer(
            DnssecPositiveValidationRequest request,
            DnssecValidationBudget budget,
            Map<DnssecCanonicalName, ZoneState> zones,
            Set<DnssecCanonicalName> linkedZones,
            DnssecRrsetValidator rrsetValidator,
            DnssecDenialValidator denialValidator
    ) {
        DnssecCanonicalName current = request.questionName();
        Set<DnssecCanonicalName> aliases = new HashSet<>();
        aliases.add(current);
        Instant expiry = null;
        boolean terminal = false;
        Set<DnssecDenialValidationRequest> usedDenials = new HashSet<>();

        for (int index = 0; index < request.answerChain().size(); index++) {
            DnssecRrsetEvidence evidence = request.answerChain().get(index);
            DnsRecord first = evidence.records().get(0);
            DnssecCanonicalName owner;
            try {
                owner = DnssecCanonicalName.fromPresentation(first.name());
            } catch (RuntimeException exception) {
                return bogus(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
            }
            if (!owner.equals(current) || terminal) {
                return bogus(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
            }
            DnssecCanonicalName expectedZone = deepestKnownZone(
                    owner,
                    request.anchorZone(),
                    linkedZones
            );
            if (!evidence.authoritativeZone().equals(expectedZone)) {
                return bogus(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
            }
            ZoneState zone = zones.get(evidence.authoritativeZone());
            if (zone == null) {
                return indeterminate(
                        DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE
                );
            }

            DnssecRrsetValidation validation = rrsetValidator.validate(
                    evidence,
                    zone.keys(),
                    budget
            );
            if (!validation.valid()) {
                return unsuccessful(validation.check().failureReason());
            }
            if (validation.wildcardReconstructed()) {
                DnssecDenialValidationRequest denial = matchingWildcardDenial(
                        request,
                        evidence,
                        validation,
                        usedDenials
                );
                if (denial == null) {
                    return indeterminate(
                            DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE
                    );
                }
                DnssecValidationResult denialResult = denialValidator.validate(
                        denial,
                        zone.keys(),
                        budget
                );
                if (denialResult.status() != DnssecStatus.SECURE) {
                    return denialResult;
                }
                usedDenials.add(denial);
                expiry = earliest(
                        expiry,
                        denialResult.cryptographicExpiry().orElseThrow()
                );
            }
            expiry = earliest(
                    expiry,
                    zone.expiry(),
                    requiredExpiry(validation)
            );

            if (first.type() == TYPE_CNAME) {
                if (request.questionType() == TYPE_CNAME) {
                    terminal = true;
                    if (index != request.answerChain().size() - 1) {
                        return bogus(
                                DnssecFailureReason.DNSSEC_DATA_MALFORMED
                        );
                    }
                    continue;
                }
                if (!budget.tryChargeCnameHop()) {
                    return indeterminate(
                            DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                    );
                }
                DnssecCanonicalName target = cnameTarget(evidence);
                if (target == null || !aliases.add(target)) {
                    return bogus(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
                }
                current = target;
                continue;
            }

            if (first.type() != request.questionType()
                    || index != request.answerChain().size() - 1) {
                return bogus(DnssecFailureReason.DNSSEC_DATA_MALFORMED);
            }
            terminal = true;
        }

        if (!terminal || expiry == null
                || usedDenials.size() != request.wildcardDenials().size()) {
            return indeterminate(
                    DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE
            );
        }
        return DnssecValidationResult.secure(expiry);
    }

    private DnssecDenialValidationRequest matchingWildcardDenial(
            DnssecPositiveValidationRequest request,
            DnssecRrsetEvidence evidence,
            DnssecRrsetValidation validation,
            Set<DnssecDenialValidationRequest> used
    ) {
        DnsRecord record = evidence.records().get(0);
        DnssecCanonicalName owner;
        try {
            owner = DnssecCanonicalName.fromPresentation(record.name());
        } catch (RuntimeException malformed) {
            return null;
        }
        DnssecCanonicalName signedOwner = validation.signedOwner()
                .orElse(null);
        if (signedOwner == null) {
            return null;
        }

        DnssecDenialValidationRequest match = null;
        for (DnssecDenialValidationRequest candidate
                : request.wildcardDenials()) {
            if (used.contains(candidate)
                    || candidate.dnsClass() != record.qclass()
                    || candidate.questionType() != record.type()
                    || !candidate.authoritativeZone().equals(
                            evidence.authoritativeZone()
                    )
                    || !candidate.questionName().equals(owner)
                    || !candidate.wildcardSourceName()
                            .filter(signedOwner::equals)
                            .isPresent()) {
                continue;
            }
            if (match != null) {
                return null;
            }
            match = candidate;
        }
        return match;
    }

    private KeySelection selectAnchorKeys(
            List<DnssecTrustAnchor> anchors,
            List<DnsRecord> keys,
            DnssecValidationBudget budget
    ) {
        List<DnsRecord> selected = new ArrayList<>();
        DnssecFailureReason indeterminate = null;
        DnssecFailureReason invalid = null;
        Instant anchorExpiry = null;

        for (DnssecTrustAnchor anchor : anchors) {
            if (!profile.supportsSignatureAlgorithm(anchor.algorithm())) {
                indeterminate = preferIndeterminate(
                        indeterminate,
                        DnssecFailureReason.ALGORITHM_UNSUPPORTED
                );
                continue;
            }
            if (!profile.supportsDsDigestType(anchor.digestType())) {
                indeterminate = preferIndeterminate(
                        indeterminate,
                        DnssecFailureReason.DIGEST_UNSUPPORTED
                );
                continue;
            }
            for (DnsRecord key : sorted(keys)) {
                DnssecCheckResult result = checkDs(
                        anchor.zone(),
                        anchor.dnsClass(),
                        anchor.ds(),
                        key,
                        budget
                );
                if (result.valid()) {
                    addDistinct(selected, key);
                    if (anchor.validUntil().isPresent()) {
                        anchorExpiry = earliest(
                                anchorExpiry,
                                anchor.validUntil().orElseThrow()
                        );
                    }
                } else if (result.status()
                        == DnssecCheckStatus.INDETERMINATE) {
                    indeterminate = preferIndeterminate(
                            indeterminate,
                            result.failureReason()
                    );
                } else if (result.status() == DnssecCheckStatus.INVALID) {
                    invalid = preferInvalid(invalid, result.failureReason());
                }
            }
        }
        if (!selected.isEmpty()) {
            return KeySelection.valid(
                    selected,
                    anchorExpiry,
                    indeterminate
            );
        }
        if (indeterminate != null) {
            return KeySelection.failed(indeterminate);
        }
        return KeySelection.failed(invalid == null
                ? DnssecFailureReason.DS_MISMATCH
                : invalid);
    }

    private KeySelection selectDelegationKeys(
            List<DnsRecord> dsRecords,
            List<DnsRecord> keys,
            DnssecValidationBudget budget
    ) {
        if (dsRecords.size() > limits.maxDsRecordsPerRrset()
                || keys.size() > limits.maxDnskeyRecordsPerRrset()) {
            return KeySelection.failed(
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
            );
        }

        List<DnsRecord> selected = new ArrayList<>();
        DnssecFailureReason indeterminate = null;
        DnssecFailureReason invalid = null;
        boolean supportedDs = false;

        for (DnsRecord dsRecord : sorted(dsRecords)) {
            DsRecordData ds;
            try {
                ds = (DsRecordData) DnssecRdataCodec.decode(
                        TYPE_DS,
                        dsRecord.rdata(),
                        limits
                );
            } catch (DnssecWireLimitException exception) {
                indeterminate = preferIndeterminate(
                        indeterminate,
                        DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                );
                continue;
            } catch (RuntimeException exception) {
                invalid = preferInvalid(
                        invalid,
                        DnssecFailureReason.DNSSEC_DATA_MALFORMED
                );
                continue;
            }
            if (!profile.supportsSignatureAlgorithm(ds.algorithm())) {
                indeterminate = preferIndeterminate(
                        indeterminate,
                        DnssecFailureReason.ALGORITHM_UNSUPPORTED
                );
                continue;
            }
            if (!profile.supportsDsDigestType(ds.digestType())) {
                indeterminate = preferIndeterminate(
                        indeterminate,
                        DnssecFailureReason.DIGEST_UNSUPPORTED
                );
                continue;
            }
            supportedDs = true;

            DnssecCanonicalName owner;
            try {
                owner = DnssecCanonicalName.fromPresentation(dsRecord.name());
            } catch (RuntimeException exception) {
                invalid = preferInvalid(
                        invalid,
                        DnssecFailureReason.DNSSEC_DATA_MALFORMED
                );
                continue;
            }
            for (DnsRecord key : sorted(keys)) {
                DnssecCheckResult result = checkDs(
                        owner,
                        dsRecord.qclass(),
                        ds,
                        key,
                        budget
                );
                if (result.valid()) {
                    addDistinct(selected, key);
                } else if (result.status()
                        == DnssecCheckStatus.INDETERMINATE) {
                    indeterminate = preferIndeterminate(
                            indeterminate,
                            result.failureReason()
                    );
                } else if (result.status() == DnssecCheckStatus.INVALID) {
                    invalid = preferInvalid(invalid, result.failureReason());
                }
            }
        }
        if (!selected.isEmpty()) {
            return KeySelection.valid(selected, null, indeterminate);
        }
        if (indeterminate != null) {
            return KeySelection.failed(indeterminate);
        }
        if (supportedDs) {
            return KeySelection.failed(DnssecFailureReason.DS_MISMATCH);
        }
        return KeySelection.failed(invalid == null
                ? DnssecFailureReason.DS_MISMATCH
                : invalid);
    }

    private DnssecCheckResult checkDs(
            DnssecCanonicalName owner,
            int dnsClass,
            DsRecordData ds,
            DnsRecord key,
            DnssecValidationBudget budget
    ) {
        if (key.type() != TYPE_DNSKEY || key.qclass() != dnsClass) {
            return DnssecCheckResult.notApplicable();
        }
        try {
            if (!owner.equals(DnssecCanonicalName.fromPresentation(
                    key.name()
            ))) {
                return DnssecCheckResult.notApplicable();
            }
            if (key.rdataLength() >= 4
                    && key.rdataLength() - 4 > limits.maxKeyBytes()) {
                return DnssecCheckResult.indeterminate(
                        DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                );
            }
            DnskeyRecordData dnskey = (DnskeyRecordData) DnssecRdataCodec
                    .decode(TYPE_DNSKEY, key.rdata(), limits);
            return DnssecDsDigest.check(
                    owner.presentation(),
                    ds,
                    dnskey,
                    profile,
                    budget.cryptoBudget()
            );
        } catch (DnssecWireLimitException exception) {
            return DnssecCheckResult.indeterminate(
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
            );
        } catch (RuntimeException exception) {
            return DnssecCheckResult.invalid(
                    DnssecFailureReason.DNSSEC_DATA_MALFORMED
            );
        }
    }

    private static DnssecCanonicalName cnameTarget(
            DnssecRrsetEvidence evidence
    ) {
        if (evidence.records().size() != 1) {
            return null;
        }
        try {
            return DnssecCanonicalName.fromUncompressedWire(
                    evidence.records().get(0).rdata()
            );
        } catch (RuntimeException exception) {
            return null;
        }
    }

    private static DnssecCanonicalName evidenceOwner(
            DnssecRrsetEvidence evidence
    ) {
        try {
            return DnssecCanonicalName.fromPresentation(
                    evidence.records().get(0).name()
            );
        } catch (RuntimeException exception) {
            return null;
        }
    }

    private static DnssecCanonicalName deepestKnownZone(
            DnssecCanonicalName owner,
            DnssecCanonicalName anchorZone,
            Set<DnssecCanonicalName> linkedZones
    ) {
        DnssecCanonicalName selected = anchorZone;
        for (DnssecCanonicalName candidate : linkedZones) {
            if (owner.isAtOrBelow(candidate)
                    && candidate.labelCount() > selected.labelCount()) {
                selected = candidate;
            }
        }
        return selected;
    }

    private EvidenceLookup lookup(
            DnssecValidationDataSource source,
            DnssecCanonicalName authoritativeZone,
            DnssecCanonicalName owner,
            int type,
            int dnsClass,
            DnssecValidationBudget budget
    ) {
        if (!budget.tryChargeSubquery()) {
            return EvidenceLookup.failed(
                    DnssecLookupStatus.UNAVAILABLE,
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
            );
        }
        try {
            DnssecLookupResult result = source.load(
                    authoritativeZone,
                    owner,
                    type,
                    dnsClass
            );
            if (result == null) {
                return EvidenceLookup.failed(
                        DnssecLookupStatus.UNAVAILABLE,
                        DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE
                );
            }
            return switch (result.status()) {
                case FOUND -> EvidenceLookup.found(
                        result.evidence().orElseThrow()
                );
                case AUTHORITATIVE_ABSENT -> EvidenceLookup.failed(
                        result.status(),
                        type == TYPE_DNSKEY
                                ? DnssecFailureReason.DNSKEY_MISSING
                                : DnssecFailureReason
                                        .VALIDATION_DATA_UNAVAILABLE
                );
                case UNAVAILABLE -> EvidenceLookup.failed(
                        result.status(),
                        DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE
                );
            };
        } catch (RuntimeException exception) {
            return EvidenceLookup.failed(
                    DnssecLookupStatus.UNAVAILABLE,
                    DnssecFailureReason.VALIDATION_DATA_UNAVAILABLE
            );
        }
    }

    private DnssecFailureReason requireEvidenceShape(
            DnssecRrsetEvidence evidence,
            DnssecCanonicalName authoritativeZone,
            DnssecCanonicalName owner,
            int type,
            int dnsClass
    ) {
        int maximumRecords = switch (type) {
            case TYPE_DNSKEY -> limits.maxDnskeyRecordsPerRrset();
            case TYPE_DS -> limits.maxDsRecordsPerRrset();
            default -> limits.maxRecordsPerRrset();
        };
        if (evidence.records().size() > maximumRecords
                || evidence.signatures().size()
                        > limits.maxRrsigRecordsPerRrset()) {
            return DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED;
        }
        if (!evidence.authoritativeZone().equals(authoritativeZone)) {
            return DnssecFailureReason.DNSSEC_DATA_MALFORMED;
        }
        for (DnsRecord record : evidence.records()) {
            try {
                if (record.type() != type
                        || record.qclass() != dnsClass
                        || !owner.equals(
                                DnssecCanonicalName.fromPresentation(
                                        record.name()
                                )
                        )) {
                    return DnssecFailureReason.DNSSEC_DATA_MALFORMED;
                }
            } catch (RuntimeException exception) {
                return DnssecFailureReason.DNSSEC_DATA_MALFORMED;
            }
        }
        return null;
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

    private static LinkIndex indexLinks(DnssecChainEvidence request) {
        Map<DnssecCanonicalName, DnssecZoneLink> links =
                new LinkedHashMap<>();
        for (DnssecZoneLink link : request.zoneLinks()) {
            if (link.childZone().equals(request.anchorZone())
                    || links.putIfAbsent(link.childZone(), link) != null) {
                return LinkIndex.failed(
                        DnssecFailureReason.DNSSEC_DATA_MALFORMED
                );
            }
        }
        return LinkIndex.valid(Map.copyOf(links));
    }

    private static Instant requiredExpiry(
            DnssecRrsetValidation validation
    ) {
        return validation.check().cryptographicExpiry().orElseThrow(
                () -> new IllegalStateException(
                        "valid RRSIG result must carry an expiry"
                )
        );
    }

    private static DnssecValidationResult unsuccessful(
            DnssecFailureReason reason
    ) {
        if (reason.appliesTo(DnssecStatus.BOGUS)) {
            return bogus(reason);
        }
        return indeterminate(reason);
    }

    private static DnssecValidationResult bogus(DnssecFailureReason reason) {
        return DnssecValidationResult.bogus(reason);
    }

    private static DnssecValidationResult indeterminate(
            DnssecFailureReason reason
    ) {
        return DnssecValidationResult.indeterminate(reason);
    }

    private static ChainStep limitFailure() {
        return ChainStep.failed(
                DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
        );
    }

    private static Instant earliest(Instant first, Instant... others) {
        Instant selected = first;
        for (Instant candidate : others) {
            if (candidate != null
                    && (selected == null || candidate.isBefore(selected))) {
                selected = candidate;
            }
        }
        return selected;
    }

    private static List<DnsRecord> sorted(List<DnsRecord> records) {
        List<DnsRecord> copy = new ArrayList<>(records);
        copy.sort(RECORD_ORDER);
        return List.copyOf(copy);
    }

    private static void addDistinct(
            List<DnsRecord> records,
            DnsRecord candidate
    ) {
        for (DnsRecord record : records) {
            if (RECORD_ORDER.compare(record, candidate) == 0) {
                return;
            }
        }
        records.add(candidate);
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

    private record ZoneState(
            DnssecCanonicalName zone,
            List<DnsRecord> keys,
            Instant expiry,
            int depth
    ) {
    }

    private record ChainStep(
            ZoneState zone,
            DnssecFailureReason failure
    ) {

        private static ChainStep valid(ZoneState zone) {
            return new ChainStep(Objects.requireNonNull(zone, "zone"), null);
        }

        private static ChainStep failed(DnssecFailureReason failure) {
            return new ChainStep(
                    null,
                    Objects.requireNonNull(failure, "failure")
            );
        }

        private boolean valid() {
            return zone != null;
        }
    }

    private record KeySelection(
            List<DnsRecord> keys,
            Optional<Instant> anchorExpiry,
            DnssecFailureReason indeterminateFallback,
            DnssecFailureReason failure
    ) {

        private static KeySelection valid(
                List<DnsRecord> keys,
                Instant anchorExpiry,
                DnssecFailureReason indeterminateFallback
        ) {
            return new KeySelection(
                    List.copyOf(keys),
                    Optional.ofNullable(anchorExpiry),
                    indeterminateFallback,
                    null
            );
        }

        private static KeySelection failed(DnssecFailureReason failure) {
            return new KeySelection(
                    List.of(),
                    Optional.empty(),
                    null,
                    Objects.requireNonNull(failure, "failure")
            );
        }

        private boolean valid() {
            return !keys.isEmpty();
        }

        private DnssecFailureReason failureOrFallback(
                DnssecFailureReason candidateFailure
        ) {
            Objects.requireNonNull(candidateFailure, "candidateFailure");
            if (indeterminateFallback == null) {
                return candidateFailure;
            }
            if (candidateFailure.appliesTo(DnssecStatus.INDETERMINATE)) {
                return preferIndeterminate(
                        candidateFailure,
                        indeterminateFallback
                );
            }
            return indeterminateFallback;
        }
    }

    private record EvidenceLookup(
            DnssecLookupStatus status,
            DnssecRrsetEvidence evidence,
            DnssecFailureReason failure
    ) {

        private static EvidenceLookup found(DnssecRrsetEvidence evidence) {
            return new EvidenceLookup(
                    DnssecLookupStatus.FOUND,
                    Objects.requireNonNull(evidence, "evidence"),
                    null
            );
        }

        private static EvidenceLookup failed(
                DnssecLookupStatus status,
                DnssecFailureReason failure
        ) {
            return new EvidenceLookup(
                    status,
                    null,
                    Objects.requireNonNull(failure, "failure")
            );
        }

        private boolean found() {
            return evidence != null;
        }

    }

    private record LinkIndex(
            Map<DnssecCanonicalName, DnssecZoneLink> links,
            DnssecFailureReason failure
    ) {

        private static LinkIndex valid(
                Map<DnssecCanonicalName, DnssecZoneLink> links
        ) {
            return new LinkIndex(links, null);
        }

        private static LinkIndex failed(DnssecFailureReason failure) {
            return new LinkIndex(Map.of(), failure);
        }
    }
}
