package com.ayushman.dns.dnssec;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Objects;

/** Authenticates a zone chain and then its NSEC/NSEC3 denial proof. */
public final class DnssecDenialChainValidator {

    private final DnssecAlgorithmProfile profile;
    private final DnssecValidationLimits limits;
    private final DnssecPositiveChainValidator chainValidator;

    public DnssecDenialChainValidator(
            DnssecAlgorithmProfile profile,
            Clock clock,
            DnssecValidationLimits limits
    ) {
        this.profile = Objects.requireNonNull(profile, "profile");
        this.limits = Objects.requireNonNull(limits, "limits");
        chainValidator = new DnssecPositiveChainValidator(
                profile,
                Objects.requireNonNull(clock, "clock"),
                limits
        );
    }

    public DnssecValidationResult validate(
            DnssecDenialChainValidationRequest request,
            DnssecValidationDataSource source
    ) {
        return validate(
                request,
                source,
                new DnssecValidationBudget(limits)
        );
    }

    public DnssecValidationResult validate(
            DnssecDenialChainValidationRequest request,
            DnssecValidationDataSource source,
            DnssecValidationBudget budget
    ) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(budget, "budget");

        DnssecAuthenticatedZone zone = chainValidator.authenticateZoneFor(
                request,
                request.denial().authoritativeZone(),
                source,
                budget
        );
        if (!zone.valid()) {
            return unsuccessful(zone.failure());
        }

        DnssecValidationResult denial = new DnssecDenialValidator(
                profile,
                Clock.fixed(zone.evaluationTime(), ZoneOffset.UTC),
                limits
        ).validate(request.denial(), zone.keys(), budget);
        if (!denial.cacheable()) {
            return denial;
        }
        Instant expiry = denial.cryptographicExpiry().orElseThrow();
        if (zone.cryptographicExpiry().isBefore(expiry)) {
            expiry = zone.cryptographicExpiry();
        }
        return denial.status() == DnssecStatus.SECURE
                ? DnssecValidationResult.secure(expiry)
                : DnssecValidationResult.insecure(expiry);
    }

    private DnssecValidationResult unsuccessful(DnssecFailureReason reason) {
        return reason.appliesTo(DnssecStatus.BOGUS)
                ? DnssecValidationResult.bogus(reason)
                : DnssecValidationResult.indeterminate(reason);
    }
}
