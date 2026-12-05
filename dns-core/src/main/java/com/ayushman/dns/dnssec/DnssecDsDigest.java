package com.ayushman.dns.dnssec;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

import com.ayushman.dns.protocol.DnsRecord;

/** DS digest construction and constant-time DNSKEY matching. */
public final class DnssecDsDigest {

    private static final int ZONE_KEY_FLAG = 0x0100;

    private DnssecDsDigest() {
    }

    public static byte[] compute(
            String owner,
            DnskeyRecordData dnskey,
            int digestType,
            DnssecAlgorithmProfile profile
    ) {
        return compute(
                owner,
                dnskey,
                digestType,
                profile,
                new DnssecCryptoBudget(DnssecValidationLimits.defaults())
        );
    }

    public static byte[] compute(
            String owner,
            DnskeyRecordData dnskey,
            int digestType,
            DnssecAlgorithmProfile profile,
            DnssecCryptoBudget budget
    ) {
        Objects.requireNonNull(owner, "owner");
        Objects.requireNonNull(dnskey, "dnskey");
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(budget, "budget");

        enforceKeyLimit(dnskey, budget);

        String messageDigest = messageDigest(digestType, profile);
        byte[] ownerWire = DnssecCanonicalName.fromPresentation(owner)
                .wireData();
        int inputLength = Math.addExact(
                ownerWire.length,
                Math.addExact(4, dnskey.publicKeyLength())
        );
        if (!budget.tryChargeBytes(inputLength)) {
            throw new DnssecCryptoException(
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                    "DS digest input exceeds the DNSSEC byte budget"
            );
        }

        byte[] dnskeyWire = DnssecRdataCodec.encode(dnskey);
        ByteBuffer input = ByteBuffer.allocate(inputLength);
        input.put(ownerWire);
        input.put(dnskeyWire);
        try {
            return MessageDigest.getInstance(messageDigest).digest(input.array());
        } catch (NoSuchAlgorithmException exception) {
            throw new DnssecCryptoException(
                    DnssecFailureReason.DIGEST_UNSUPPORTED,
                    "JCA does not provide " + messageDigest,
                    exception
            );
        }
    }

    public static DnssecCheckResult check(
            String owner,
            DsRecordData ds,
            DnskeyRecordData dnskey,
            DnssecAlgorithmProfile profile
    ) {
        return check(
                owner,
                ds,
                dnskey,
                profile,
                new DnssecCryptoBudget(DnssecValidationLimits.defaults())
        );
    }

    public static DnssecCheckResult check(
            String owner,
            DsRecordData ds,
            DnskeyRecordData dnskey,
            DnssecAlgorithmProfile profile,
            DnssecCryptoBudget budget
    ) {
        Objects.requireNonNull(owner, "owner");
        Objects.requireNonNull(ds, "ds");
        Objects.requireNonNull(dnskey, "dnskey");
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(budget, "budget");

        try {
            enforceKeyLimit(dnskey, budget);
        } catch (DnssecCryptoException exception) {
            return DnssecCheckResult.failure(exception.failureReason());
        }

        int keyTag;
        try {
            keyTag = DnssecKeyTag.calculate(dnskey);
        } catch (DnssecCryptoException exception) {
            return DnssecCheckResult.failure(exception.failureReason());
        }
        if (ds.keyTag() != keyTag || ds.algorithm() != dnskey.algorithm()) {
            return DnssecCheckResult.notApplicable();
        }
        if (dnskey.protocol() != DnskeyRecordData.DNSSEC_PROTOCOL
                || (dnskey.flags() & ZONE_KEY_FLAG) == 0) {
            return DnssecCheckResult.notApplicable();
        }
        if (!profile.supportsSignatureAlgorithm(dnskey.algorithm())) {
            return DnssecCheckResult.indeterminate(
                    DnssecFailureReason.ALGORITHM_UNSUPPORTED
            );
        }
        if (!profile.supportsDsDigestType(ds.digestType())) {
            return DnssecCheckResult.indeterminate(
                    DnssecFailureReason.DIGEST_UNSUPPORTED
            );
        }

        int expectedLength = digestLength(ds.digestType());
        if (ds.digestLength() != expectedLength) {
            return DnssecCheckResult.invalid(
                    DnssecFailureReason.DNSSEC_DATA_MALFORMED
            );
        }
        if (!budget.tryChargeBytes(ds.digestLength())) {
            return DnssecCheckResult.indeterminate(
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
            );
        }
        byte[] suppliedDigest = ds.digest();

        try {
            byte[] calculated = compute(
                    owner,
                    dnskey,
                    ds.digestType(),
                    profile,
                    budget
            );
            return MessageDigest.isEqual(suppliedDigest, calculated)
                    ? DnssecCheckResult.success()
                    : DnssecCheckResult.invalid(
                            DnssecFailureReason.DS_MISMATCH
                    );
        } catch (DnssecCryptoException exception) {
            return DnssecCheckResult.failure(exception.failureReason());
        } catch (RuntimeException exception) {
            return DnssecCheckResult.invalid(
                    DnssecFailureReason.DNSSEC_DATA_MALFORMED
            );
        }
    }

    /** Checks a DS/DNSKEY candidate while also enforcing owner and class. */
    public static DnssecCheckResult check(
            DnsRecord dsRecord,
            DnsRecord dnskeyRecord,
            DnssecAlgorithmProfile profile,
            DnssecCryptoBudget budget
    ) {
        Objects.requireNonNull(dsRecord, "dsRecord");
        Objects.requireNonNull(dnskeyRecord, "dnskeyRecord");
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(budget, "budget");

        if (dsRecord.type() != DsRecordData.RECORD_TYPE
                || dnskeyRecord.type() != DnskeyRecordData.RECORD_TYPE) {
            return DnssecCheckResult.notApplicable();
        }
        DnssecCanonicalName dsOwner;
        DnssecCanonicalName keyOwner;
        try {
            dsOwner = DnssecCanonicalName.fromPresentation(dsRecord.name());
            keyOwner = DnssecCanonicalName.fromPresentation(
                    dnskeyRecord.name()
            );
        } catch (RuntimeException exception) {
            return DnssecCheckResult.invalid(
                    DnssecFailureReason.DNSSEC_DATA_MALFORMED
            );
        }
        if (!dsOwner.equals(keyOwner)
                || dsRecord.qclass() != dnskeyRecord.qclass()) {
            return DnssecCheckResult.notApplicable();
        }
        if (dnskeyRecord.rdataLength() >= 4
                && dnskeyRecord.rdataLength() - 4
                        > budget.maximumKeyBytes()) {
            return DnssecCheckResult.indeterminate(
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
            );
        }

        try {
            DsRecordData ds = (DsRecordData) DnssecRdataCodec.decode(
                    DsRecordData.RECORD_TYPE,
                    dsRecord.rdata()
            );
            DnskeyRecordData dnskey = (DnskeyRecordData) DnssecRdataCodec.decode(
                    DnskeyRecordData.RECORD_TYPE,
                    dnskeyRecord.rdata()
            );
            return check(
                    dsOwner.presentation(),
                    ds,
                    dnskey,
                    profile,
                    budget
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

    public static DnssecCheckResult check(
            DnsRecord dsRecord,
            DnsRecord dnskeyRecord,
            DnssecAlgorithmProfile profile
    ) {
        return check(
                dsRecord,
                dnskeyRecord,
                profile,
                new DnssecCryptoBudget(DnssecValidationLimits.defaults())
        );
    }

    private static String messageDigest(
            int digestType,
            DnssecAlgorithmProfile profile
    ) {
        if (!profile.supportsDsDigestType(digestType)) {
            throw new DnssecCryptoException(
                    DnssecFailureReason.DIGEST_UNSUPPORTED,
                    "DS digest type " + digestType
                            + " is outside profile " + profile.profileId()
            );
        }
        return switch (digestType) {
            case DnssecAlgorithmProfile.DS_SHA256 -> "SHA-256";
            case DnssecAlgorithmProfile.DS_SHA384 -> "SHA-384";
            default -> throw new DnssecCryptoException(
                    DnssecFailureReason.DIGEST_UNSUPPORTED,
                    "DS digest type " + digestType + " is not implemented"
            );
        };
    }

    private static int digestLength(int digestType) {
        return switch (digestType) {
            case DnssecAlgorithmProfile.DS_SHA256 -> 32;
            case DnssecAlgorithmProfile.DS_SHA384 -> 48;
            default -> throw new IllegalArgumentException(
                    "unsupported digest type: " + digestType
            );
        };
    }

    private static void enforceKeyLimit(
            DnskeyRecordData dnskey,
            DnssecCryptoBudget budget
    ) {
        int keyBytes = dnskey.publicKeyLength();
        if (keyBytes > budget.maximumKeyBytes()) {
            throw new DnssecCryptoException(
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                    "DNSKEY public key contains " + keyBytes
                            + " bytes, exceeding maxKeyBytes="
                            + budget.maximumKeyBytes()
            );
        }
    }
}
