package com.ayushman.dns.dnssec;

import java.nio.ByteBuffer;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.ayushman.dns.protocol.DnsRecord;

/** Verifies one RRSIG/DNSKEY candidate against one canonical RRset. */
public final class DnssecSignatureVerifier {

    private static final int ZONE_KEY_FLAG = 0x0100;
    private static final int RRSIG_FIXED_PREFIX_BYTES = 18;

    private final DnssecAlgorithmProfile profile;
    private final Clock clock;
    private final DnssecValidationLimits limits;

    public DnssecSignatureVerifier(
            DnssecAlgorithmProfile profile,
            Clock clock,
            DnssecValidationLimits limits
    ) {
        this.profile = Objects.requireNonNull(profile, "profile");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.limits = Objects.requireNonNull(limits, "limits");
    }

    public DnssecSignatureVerification verify(
            List<DnsRecord> records,
            RrsigRecordData rrsig,
            String dnskeyOwner,
            int dnskeyClass,
            DnskeyRecordData dnskey
    ) {
        return verify(
                records,
                rrsig,
                dnskeyOwner,
                dnskeyClass,
                dnskey,
                new DnssecCryptoBudget(limits)
        );
    }

    public DnssecSignatureVerification verify(
            List<DnsRecord> records,
            RrsigRecordData rrsig,
            String dnskeyOwner,
            int dnskeyClass,
            DnskeyRecordData dnskey,
            DnssecCryptoBudget budget
    ) {
        Objects.requireNonNull(records, "records");
        Objects.requireNonNull(rrsig, "rrsig");
        Objects.requireNonNull(dnskeyOwner, "dnskeyOwner");
        Objects.requireNonNull(dnskey, "dnskey");
        Objects.requireNonNull(budget, "budget");
        requireCompatibleBudget(budget);

        if (records.isEmpty() || records.get(0) == null) {
            return result(
                    DnssecCheckResult.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    ),
                    null,
                    false
            );
        }
        if (records.size() > maximumRecordsForType(records.get(0).type())) {
            return result(
                    DnssecCheckResult.indeterminate(
                            DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                    ),
                    null,
                    false
            );
        }

        DnssecCanonicalName rrsetOwner;
        DnssecCanonicalName signer;
        DnssecCanonicalName keyOwner;
        try {
            rrsetOwner = DnssecCanonicalName.fromPresentation(
                    records.get(0).name()
            );
            signer = DnssecCanonicalName.fromPresentation(rrsig.signerName());
            keyOwner = DnssecCanonicalName.fromPresentation(dnskeyOwner);
        } catch (RuntimeException exception) {
            return result(
                    DnssecCheckResult.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    ),
                    null,
                    false
            );
        }

        if (rrsig.typeCovered() != records.get(0).type()
                || rrsig.algorithm() != dnskey.algorithm()
                || !signer.equals(keyOwner)
                || dnskeyClass != records.get(0).qclass()
                || dnskey.protocol() != DnskeyRecordData.DNSSEC_PROTOCOL
                || (dnskey.flags() & ZONE_KEY_FLAG) == 0) {
            return result(
                    DnssecCheckResult.notApplicable(),
                    null,
                    false
            );
        }
        if (!rrsetOwner.isAtOrBelow(signer)) {
            return result(
                    DnssecCheckResult.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    ),
                    null,
                    false
            );
        }

        if (dnskey.publicKeyLength() > limits.maxKeyBytes()
                || dnskey.publicKeyLength() > budget.maximumKeyBytes()) {
            return result(
                    DnssecCheckResult.indeterminate(
                            DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                    ),
                    rrsetOwner,
                    false
            );
        }

        int keyTag;
        try {
            keyTag = DnssecKeyTag.calculate(dnskey);
        } catch (DnssecCryptoException exception) {
            return result(
                    DnssecCheckResult.failure(exception.failureReason()),
                    rrsetOwner,
                    false
            );
        }
        if (rrsig.keyTag() != keyTag) {
            return result(
                    DnssecCheckResult.notApplicable(),
                    null,
                    false
            );
        }
        if (!profile.supportsSignatureAlgorithm(rrsig.algorithm())) {
            return result(
                    DnssecCheckResult.indeterminate(
                            DnssecFailureReason.ALGORITHM_UNSUPPORTED
                    ),
                    rrsetOwner,
                    false
            );
        }

        DnssecCanonicalName signedOwner;
        try {
            signedOwner = DnssecWildcard.reconstruct(
                    rrsetOwner,
                    rrsig.labels()
            );
        } catch (RuntimeException exception) {
            return result(
                    DnssecCheckResult.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    ),
                    rrsetOwner,
                    false
            );
        }
        boolean wildcard = rrsig.labels() < rrsetOwner.labelCount();

        DnssecCheckResult time = DnssecSignatureTime.check(
                rrsig,
                clock,
                limits.clockSkew()
        );
        if (!time.valid()) {
            return result(time, signedOwner, wildcard);
        }

        int prechargedBytes;
        try {
            prechargedBytes = minimumSignatureInputBytes(
                    records,
                    rrsig,
                    signedOwner,
                    signer,
                    dnskey
            );
        } catch (ArithmeticException exception) {
            return result(
                    DnssecCheckResult.indeterminate(
                            DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                    ),
                    signedOwner,
                    wildcard
            );
        } catch (RuntimeException exception) {
            return result(
                    DnssecCheckResult.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    ),
                    signedOwner,
                    wildcard
            );
        }
        if (!budget.tryChargeSignatureVerification(prechargedBytes)) {
            return result(
                    DnssecCheckResult.indeterminate(
                            DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                    ),
                    signedOwner,
                    wildcard
            );
        }

        byte[] signedData;
        try {
            List<DnsRecord> signingRecords = records;
            if (wildcard) {
                signingRecords = withOwner(records, signedOwner.presentation());
            }
            DnssecCanonicalRrset canonical = DnssecCanonicalRrset.of(
                    signingRecords,
                    rrsig.originalTtl(),
                    limits
            );
            signedData = signatureInput(rrsig, signer, canonical.signedData());
        } catch (DnssecWireLimitException exception) {
            return result(
                    DnssecCheckResult.indeterminate(
                            DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                    ),
                    signedOwner,
                    wildcard
            );
        } catch (RuntimeException exception) {
            return result(
                    DnssecCheckResult.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    ),
                    signedOwner,
                    wildcard
            );
        }

        byte[] signatureBytes = rrsig.signature();
        int chargedBytes;
        try {
            chargedBytes = Math.addExact(
                    signedData.length,
                    Math.addExact(
                            4 + dnskey.publicKeyLength(),
                            rrsig.signatureLength()
                    )
            );
        } catch (ArithmeticException exception) {
            return result(
                    DnssecCheckResult.indeterminate(
                            DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                    ),
                    signedOwner,
                    wildcard
            );
        }
        int additionalBytes;
        try {
            additionalBytes = Math.subtractExact(
                    chargedBytes,
                    prechargedBytes
            );
            if (additionalBytes < 0) {
                throw new ArithmeticException("negative budget adjustment");
            }
        } catch (ArithmeticException exception) {
            return result(
                    DnssecCheckResult.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    ),
                    signedOwner,
                    wildcard
            );
        }
        if (!budget.tryChargeBytes(additionalBytes)) {
            return result(
                    DnssecCheckResult.indeterminate(
                            DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                    ),
                    signedOwner,
                    wildcard
            );
        }

        try {
            PublicKey publicKey = DnssecPublicKeyDecoder.decode(
                    dnskey,
                    profile,
                    limits
            );
            validateSignatureLength(
                    rrsig.algorithm(),
                    publicKey,
                    signatureBytes.length
            );
            Signature verifier = Signature.getInstance(
                    jcaSignature(rrsig.algorithm())
            );
            verifier.initVerify(publicKey);
            verifier.update(signedData);
            return result(
                    verifier.verify(signatureBytes)
                            ? time
                            : DnssecCheckResult.invalid(
                                    DnssecFailureReason.SIGNATURE_INVALID
                            ),
                    signedOwner,
                    wildcard
            );
        } catch (DnssecCryptoException exception) {
            return result(
                    DnssecCheckResult.failure(exception.failureReason()),
                    signedOwner,
                    wildcard
            );
        } catch (NoSuchAlgorithmException exception) {
            return result(
                    DnssecCheckResult.indeterminate(
                            DnssecFailureReason.ALGORITHM_UNSUPPORTED
                    ),
                    signedOwner,
                    wildcard
            );
        } catch (InvalidKeyException exception) {
            return result(
                    DnssecCheckResult.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    ),
                    signedOwner,
                    wildcard
            );
        } catch (SignatureException exception) {
            return result(
                    DnssecCheckResult.invalid(
                            DnssecFailureReason.SIGNATURE_INVALID
                    ),
                    signedOwner,
                    wildcard
            );
        }
    }

    public DnssecSignatureVerification verify(
            List<DnsRecord> records,
            RrsigRecordData rrsig,
            DnsRecord dnskeyRecord,
            DnssecCryptoBudget budget
    ) {
        Objects.requireNonNull(dnskeyRecord, "dnskeyRecord");
        Objects.requireNonNull(budget, "budget");
        requireCompatibleBudget(budget);
        if (dnskeyRecord.type() != DnskeyRecordData.RECORD_TYPE) {
            return result(DnssecCheckResult.notApplicable(), null, false);
        }
        int maximumKeyBytes = Math.min(
                limits.maxKeyBytes(),
                budget.maximumKeyBytes()
        );
        if (dnskeyRecord.rdataLength() >= 4
                && dnskeyRecord.rdataLength() - 4 > maximumKeyBytes) {
            return result(
                    DnssecCheckResult.indeterminate(
                            DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                    ),
                    null,
                    false
            );
        }
        try {
            DnskeyRecordData dnskey = (DnskeyRecordData) DnssecRdataCodec.decode(
                    DnskeyRecordData.RECORD_TYPE,
                    dnskeyRecord.rdata(),
                    limits
            );
            return verify(
                    records,
                    rrsig,
                    dnskeyRecord.name(),
                    dnskeyRecord.qclass(),
                    dnskey,
                    budget
            );
        } catch (DnssecWireLimitException exception) {
            return result(
                    DnssecCheckResult.indeterminate(
                            DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                    ),
                    null,
                    false
            );
        } catch (RuntimeException exception) {
            return result(
                    DnssecCheckResult.invalid(
                            DnssecFailureReason.DNSSEC_DATA_MALFORMED
                    ),
                    null,
                    false
            );
        }
    }

    public DnssecSignatureVerification verify(
            List<DnsRecord> records,
            RrsigRecordData rrsig,
            DnsRecord dnskeyRecord
    ) {
        return verify(
                records,
                rrsig,
                dnskeyRecord,
                new DnssecCryptoBudget(limits)
        );
    }

    private void requireCompatibleBudget(DnssecCryptoBudget budget) {
        if (budget.maximumSignatureVerifications()
                        > limits.maxSignatureVerifications()
                || budget.maximumBytes() > limits.maxDnssecBytes()
                || budget.maximumKeyBytes() > limits.maxKeyBytes()) {
            throw new IllegalArgumentException(
                    "crypto budget must not be more permissive than limits"
            );
        }
    }

    private int maximumRecordsForType(int recordType) {
        return switch (recordType) {
            case DnskeyRecordData.RECORD_TYPE ->
                    limits.maxDnskeyRecordsPerRrset();
            case DsRecordData.RECORD_TYPE -> limits.maxDsRecordsPerRrset();
            case RrsigRecordData.RECORD_TYPE ->
                    limits.maxRrsigRecordsPerRrset();
            default -> limits.maxRecordsPerRrset();
        };
    }

    private static List<DnsRecord> withOwner(
            List<DnsRecord> records,
            String owner
    ) {
        List<DnsRecord> result = new ArrayList<>(records.size());
        for (DnsRecord record : records) {
            if (record == null) {
                throw new IllegalArgumentException("RRset contains null record");
            }
            result.add(new DnsRecord(
                    owner,
                    record.type(),
                    record.qclass(),
                    record.ttl(),
                    record.rdata()
            ));
        }
        return List.copyOf(result);
    }

    private static int minimumSignatureInputBytes(
            List<DnsRecord> records,
            RrsigRecordData rrsig,
            DnssecCanonicalName signedOwner,
            DnssecCanonicalName signer,
            DnskeyRecordData dnskey
    ) {
        long bytes = RRSIG_FIXED_PREFIX_BYTES;
        bytes = Math.addExact(bytes, signer.wireData().length);
        bytes = Math.addExact(bytes, 4L + dnskey.publicKeyLength());
        bytes = Math.addExact(bytes, rrsig.signatureLength());
        int ownerLength = signedOwner.wireData().length;
        for (DnsRecord record : records) {
            Objects.requireNonNull(record, "RRset record");
            bytes = Math.addExact(
                    bytes,
                    Math.addExact(ownerLength + 10L, record.rdataLength())
            );
        }
        return Math.toIntExact(bytes);
    }

    private static byte[] signatureInput(
            RrsigRecordData rrsig,
            DnssecCanonicalName signer,
            byte[] canonicalRrset
    ) {
        byte[] signerWire = signer.wireData();
        int prefixLength = Math.addExact(
                RRSIG_FIXED_PREFIX_BYTES,
                signerWire.length
        );
        ByteBuffer result = ByteBuffer.allocate(
                Math.addExact(prefixLength, canonicalRrset.length)
        );
        result.putShort((short) rrsig.typeCovered());
        result.put((byte) rrsig.algorithm());
        result.put((byte) rrsig.labels());
        result.putInt((int) rrsig.originalTtl());
        result.putInt((int) rrsig.signatureExpiration());
        result.putInt((int) rrsig.signatureInception());
        result.putShort((short) rrsig.keyTag());
        result.put(signerWire);
        result.put(canonicalRrset);
        return result.array();
    }

    private static String jcaSignature(int algorithm) {
        return switch (algorithm) {
            case DnssecAlgorithmProfile.RSA_SHA256 -> "SHA256withRSA";
            case DnssecAlgorithmProfile.ECDSA_P256_SHA256 ->
                    "SHA256withECDSAinP1363Format";
            case DnssecAlgorithmProfile.ED25519 -> "Ed25519";
            default -> throw new DnssecCryptoException(
                    DnssecFailureReason.ALGORITHM_UNSUPPORTED,
                    "DNSSEC signature algorithm is not implemented: "
                            + algorithm
            );
        };
    }

    private static void validateSignatureLength(
            int algorithm,
            PublicKey publicKey,
            int signatureLength
    ) {
        int requiredLength = switch (algorithm) {
            case DnssecAlgorithmProfile.RSA_SHA256 -> {
                if (!(publicKey instanceof RSAPublicKey rsa)) {
                    throw malformed("RSA DNSKEY did not decode to an RSA key");
                }
                yield (rsa.getModulus().bitLength() + 7) / 8;
            }
            case DnssecAlgorithmProfile.ECDSA_P256_SHA256,
                    DnssecAlgorithmProfile.ED25519 -> 64;
            default -> throw new DnssecCryptoException(
                    DnssecFailureReason.ALGORITHM_UNSUPPORTED,
                    "DNSSEC signature algorithm is not implemented: "
                            + algorithm
            );
        };
        if (signatureLength != requiredLength) {
            throw malformed(
                    "DNSSEC algorithm " + algorithm + " requires a "
                            + requiredLength + "-byte signature"
            );
        }
    }

    private static DnssecCryptoException malformed(String message) {
        return new DnssecCryptoException(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                message
        );
    }

    private static DnssecSignatureVerification result(
            DnssecCheckResult check,
            DnssecCanonicalName signedOwner,
            boolean wildcard
    ) {
        return new DnssecSignatureVerification(
                check,
                Optional.ofNullable(signedOwner),
                wildcard
        );
    }
}
