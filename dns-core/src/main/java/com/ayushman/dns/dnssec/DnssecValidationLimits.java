package com.ayushman.dns.dnssec;

import java.time.Duration;
import java.util.Objects;

/** Finite work and memory limits for one DNSSEC validation. */
public record DnssecValidationLimits(
        int maxValidationSubqueries,
        int maxRecordsPerRrset,
        int maxDnskeyRecordsPerRrset,
        int maxDsRecordsPerRrset,
        int maxRrsigRecordsPerRrset,
        int maxSignatureVerifications,
        int maxDnssecBytes,
        int maxKeyBytes,
        int maxCnameDepth,
        int maxDelegationDepth,
        int maxNsec3Hashes,
        int maxNsec3Iterations,
        Duration clockSkew
) {

    public static final int DEFAULT_MAX_VALIDATION_SUBQUERIES = 32;
    public static final int DEFAULT_MAX_RECORDS_PER_RRSET = 64;
    public static final int DEFAULT_MAX_DNSKEY_RECORDS_PER_RRSET = 16;
    public static final int DEFAULT_MAX_DS_RECORDS_PER_RRSET = 16;
    public static final int DEFAULT_MAX_RRSIG_RECORDS_PER_RRSET = 32;
    public static final int DEFAULT_MAX_SIGNATURE_VERIFICATIONS = 64;
    public static final int DEFAULT_MAX_DNSSEC_BYTES = 1_048_576;
    public static final int DEFAULT_MAX_KEY_BYTES = 1_024;
    public static final int DEFAULT_MAX_CNAME_DEPTH = 16;
    public static final int DEFAULT_MAX_DELEGATION_DEPTH = 16;
    public static final int DEFAULT_MAX_NSEC3_HASHES = 32;
    public static final int DEFAULT_MAX_NSEC3_ITERATIONS = 0;
    public static final Duration DEFAULT_CLOCK_SKEW = Duration.ofMinutes(5);

    private static final int MAX_VALIDATION_SUBQUERIES_LIMIT = 256;
    private static final int MAX_RECORDS_PER_RRSET_LIMIT = 256;
    private static final int MAX_TYPED_RECORDS_PER_RRSET_LIMIT = 128;
    private static final int MAX_SIGNATURE_VERIFICATIONS_LIMIT = 1_024;
    private static final int MAX_DNSSEC_BYTES_LIMIT = 16 * 1_024 * 1_024;
    private static final int MIN_KEY_BYTES = 32;
    private static final int MAX_KEY_BYTES_LIMIT = 8_192;
    private static final int MAX_CHAIN_DEPTH_LIMIT = 64;
    private static final int MAX_NSEC3_HASHES_LIMIT = 1_024;
    private static final int MAX_NSEC3_ITERATIONS_LIMIT = 10;
    private static final Duration MAX_CLOCK_SKEW = Duration.ofHours(1);

    public DnssecValidationLimits {
        validateRange(
                maxValidationSubqueries,
                1,
                MAX_VALIDATION_SUBQUERIES_LIMIT,
                "maxValidationSubqueries"
        );
        validateRange(
                maxRecordsPerRrset,
                1,
                MAX_RECORDS_PER_RRSET_LIMIT,
                "maxRecordsPerRrset"
        );
        validateRange(
                maxDnskeyRecordsPerRrset,
                1,
                MAX_TYPED_RECORDS_PER_RRSET_LIMIT,
                "maxDnskeyRecordsPerRrset"
        );
        validateRange(
                maxDsRecordsPerRrset,
                1,
                MAX_TYPED_RECORDS_PER_RRSET_LIMIT,
                "maxDsRecordsPerRrset"
        );
        validateRange(
                maxRrsigRecordsPerRrset,
                1,
                MAX_TYPED_RECORDS_PER_RRSET_LIMIT,
                "maxRrsigRecordsPerRrset"
        );
        validateRange(
                maxSignatureVerifications,
                1,
                MAX_SIGNATURE_VERIFICATIONS_LIMIT,
                "maxSignatureVerifications"
        );
        validateRange(
                maxDnssecBytes,
                1,
                MAX_DNSSEC_BYTES_LIMIT,
                "maxDnssecBytes"
        );
        validateRange(
                maxKeyBytes,
                MIN_KEY_BYTES,
                MAX_KEY_BYTES_LIMIT,
                "maxKeyBytes"
        );
        validateRange(
                maxCnameDepth,
                1,
                MAX_CHAIN_DEPTH_LIMIT,
                "maxCnameDepth"
        );
        validateRange(
                maxDelegationDepth,
                1,
                MAX_CHAIN_DEPTH_LIMIT,
                "maxDelegationDepth"
        );
        validateRange(
                maxNsec3Hashes,
                1,
                MAX_NSEC3_HASHES_LIMIT,
                "maxNsec3Hashes"
        );
        validateRange(
                maxNsec3Iterations,
                0,
                MAX_NSEC3_ITERATIONS_LIMIT,
                "maxNsec3Iterations"
        );

        clockSkew = Objects.requireNonNull(
                clockSkew,
                "clockSkew must not be null"
        );
        if (clockSkew.isNegative()
                || clockSkew.compareTo(MAX_CLOCK_SKEW) > 0
                || clockSkew.getNano() != 0) {
            throw new IllegalArgumentException(
                    "clockSkew must be a whole-second duration between PT0S"
                            + " and " + MAX_CLOCK_SKEW
            );
        }

        requireAtMost(
                maxDnskeyRecordsPerRrset,
                maxRecordsPerRrset,
                "maxDnskeyRecordsPerRrset",
                "maxRecordsPerRrset"
        );
        requireAtMost(
                maxDsRecordsPerRrset,
                maxRecordsPerRrset,
                "maxDsRecordsPerRrset",
                "maxRecordsPerRrset"
        );
        requireAtMost(
                maxRrsigRecordsPerRrset,
                maxRecordsPerRrset,
                "maxRrsigRecordsPerRrset",
                "maxRecordsPerRrset"
        );
        requireAtMost(
                maxKeyBytes,
                maxDnssecBytes,
                "maxKeyBytes",
                "maxDnssecBytes"
        );
    }

    public static DnssecValidationLimits defaults() {
        return new DnssecValidationLimits(
                DEFAULT_MAX_VALIDATION_SUBQUERIES,
                DEFAULT_MAX_RECORDS_PER_RRSET,
                DEFAULT_MAX_DNSKEY_RECORDS_PER_RRSET,
                DEFAULT_MAX_DS_RECORDS_PER_RRSET,
                DEFAULT_MAX_RRSIG_RECORDS_PER_RRSET,
                DEFAULT_MAX_SIGNATURE_VERIFICATIONS,
                DEFAULT_MAX_DNSSEC_BYTES,
                DEFAULT_MAX_KEY_BYTES,
                DEFAULT_MAX_CNAME_DEPTH,
                DEFAULT_MAX_DELEGATION_DEPTH,
                DEFAULT_MAX_NSEC3_HASHES,
                DEFAULT_MAX_NSEC3_ITERATIONS,
                DEFAULT_CLOCK_SKEW
        );
    }

    private static void validateRange(
            int value,
            int minimum,
            int maximum,
            String field
    ) {
        if (value < minimum || value > maximum) {
            throw new IllegalArgumentException(
                    field + " must be between " + minimum + " and " + maximum
            );
        }
    }

    private static void requireAtMost(
            int value,
            int maximum,
            String field,
            String maximumField
    ) {
        if (value > maximum) {
            throw new IllegalArgumentException(
                    field + " must not exceed " + maximumField
            );
        }
    }
}
