package com.ayushman.dns.dnssec;

import java.util.Set;

/** Explicit allow-list for DNSSEC cryptographic algorithms and DS digests. */
public final class DnssecAlgorithmProfile {

    public static final int RSA_SHA256 = 8;
    public static final int ECDSA_P256_SHA256 = 13;
    public static final int ED25519 = 15;

    public static final int DS_SHA256 = 2;
    public static final int DS_SHA384 = 4;

    private static final DnssecAlgorithmProfile CURRENT =
            new DnssecAlgorithmProfile(
                    "dnssec-crypto-v1",
                    Set.of(RSA_SHA256, ECDSA_P256_SHA256, ED25519),
                    Set.of(DS_SHA256, DS_SHA384)
            );

    private static final Set<Integer> UNSUPPORTED_REQUIRED_SIGNATURES =
            Set.of(5, 7, 10);
    private static final Set<Integer> UNSUPPORTED_REQUIRED_DS_DIGESTS =
            Set.of(1);

    private final String profileId;
    private final Set<Integer> signatureAlgorithms;
    private final Set<Integer> dsDigestTypes;

    private DnssecAlgorithmProfile(
            String profileId,
            Set<Integer> signatureAlgorithms,
            Set<Integer> dsDigestTypes
    ) {
        this.profileId = profileId;
        this.signatureAlgorithms = Set.copyOf(signatureAlgorithms);
        this.dsDigestTypes = Set.copyOf(dsDigestTypes);
    }

    public static DnssecAlgorithmProfile current() {
        return CURRENT;
    }

    public String profileId() {
        return profileId;
    }

    public Set<Integer> supportedSignatureAlgorithms() {
        return signatureAlgorithms;
    }

    public Set<Integer> supportedDsDigestTypes() {
        return dsDigestTypes;
    }

    public boolean supportsSignatureAlgorithm(int algorithm) {
        return signatureAlgorithms.contains(algorithm);
    }

    public boolean supportsDsDigestType(int digestType) {
        return dsDigestTypes.contains(digestType);
    }

    /** Whether this curated profile covers every current IANA MUST validate. */
    public boolean ianaValidationRequirementsComplete() {
        return false;
    }

    public Set<Integer> unsupportedRequiredSignatureAlgorithms() {
        return UNSUPPORTED_REQUIRED_SIGNATURES;
    }

    public Set<Integer> unsupportedRequiredDsDigestTypes() {
        return UNSUPPORTED_REQUIRED_DS_DIGESTS;
    }
}
