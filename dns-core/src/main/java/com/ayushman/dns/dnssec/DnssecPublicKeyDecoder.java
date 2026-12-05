package com.ayushman.dns.dnssec;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECFieldFp;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.InvalidParameterSpecException;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Objects;

/** Decodes profile-approved DNSKEY public-key fields into JCA keys. */
public final class DnssecPublicKeyDecoder {

    private static final byte[] ED25519_X509_PREFIX = {
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65,
            0x70, 0x03, 0x21, 0x00
    };

    private DnssecPublicKeyDecoder() {
    }

    public static PublicKey decode(
            DnskeyRecordData dnskey,
            DnssecAlgorithmProfile profile,
            DnssecValidationLimits limits
    ) {
        Objects.requireNonNull(dnskey, "dnskey");
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(limits, "limits");

        if (!profile.supportsSignatureAlgorithm(dnskey.algorithm())) {
            throw new DnssecCryptoException(
                    DnssecFailureReason.ALGORITHM_UNSUPPORTED,
                    "DNSKEY algorithm " + dnskey.algorithm()
                            + " is outside profile " + profile.profileId()
            );
        }
        if (dnskey.publicKeyLength() > limits.maxKeyBytes()) {
            throw new DnssecCryptoException(
                    DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED,
                    "DNSKEY public key exceeds maxKeyBytes="
                            + limits.maxKeyBytes()
            );
        }
        byte[] keyData = dnskey.publicKey();
        if (dnskey.protocol() != DnskeyRecordData.DNSSEC_PROTOCOL) {
            throw malformed("DNSKEY protocol must be 3");
        }

        return switch (dnskey.algorithm()) {
            case DnssecAlgorithmProfile.RSA_SHA256 -> decodeRsa(keyData);
            case DnssecAlgorithmProfile.ECDSA_P256_SHA256 ->
                    decodeP256(keyData);
            case DnssecAlgorithmProfile.ED25519 -> decodeEd25519(keyData);
            default -> throw new DnssecCryptoException(
                    DnssecFailureReason.ALGORITHM_UNSUPPORTED,
                    "DNSKEY algorithm is approved but not implemented: "
                            + dnskey.algorithm()
            );
        };
    }

    private static PublicKey decodeRsa(byte[] keyData) {
        if (keyData.length < 3) {
            throw malformed("RSA DNSKEY is truncated");
        }

        int position = 0;
        int exponentLength = keyData[position++] & 0xFF;
        if (exponentLength == 0) {
            if (keyData.length < 4) {
                throw malformed("RSA DNSKEY exponent length is truncated");
            }
            exponentLength = ((keyData[position++] & 0xFF) << 8)
                    | (keyData[position++] & 0xFF);
            if (exponentLength <= 0xFF) {
                throw malformed(
                        "RSA DNSKEY uses a non-canonical exponent length"
                );
            }
        }
        int modulusLength = keyData.length - position - exponentLength;
        if (exponentLength == 0 || modulusLength <= 0) {
            throw malformed("RSA DNSKEY requires an exponent and modulus");
        }

        BigInteger exponent = positiveInteger(
                keyData,
                position,
                exponentLength,
                "RSA exponent"
        );
        BigInteger modulus = positiveInteger(
                keyData,
                position + exponentLength,
                modulusLength,
                "RSA modulus"
        );
        int modulusBits = modulus.bitLength();
        if (modulusBits < 512 || modulusBits > 4_096) {
            throw malformed("RSA modulus must contain 512 through 4096 bits");
        }
        if (exponent.bitLength() > 4_096) {
            throw malformed("RSA exponent exceeds 4096 bits");
        }
        try {
            return KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(modulus, exponent)
            );
        } catch (NoSuchAlgorithmException exception) {
            throw unavailable("RSA", exception);
        } catch (InvalidKeySpecException exception) {
            throw malformed("RSA DNSKEY is not a valid public key", exception);
        }
    }

    private static PublicKey decodeP256(byte[] keyData) {
        if (keyData.length != 64) {
            throw malformed("ECDSA P-256 DNSKEY must contain 64 bytes");
        }
        BigInteger x = unsignedInteger(keyData, 0, 32, "ECDSA x-coordinate");
        BigInteger y = unsignedInteger(keyData, 32, 32, "ECDSA y-coordinate");

        ECParameterSpec curve;
        try {
            AlgorithmParameters parameters = AlgorithmParameters.getInstance(
                    "EC"
            );
            parameters.init(new ECGenParameterSpec("secp256r1"));
            curve = parameters.getParameterSpec(ECParameterSpec.class);
        } catch (NoSuchAlgorithmException | InvalidParameterSpecException
                exception) {
            throw unavailable("EC/secp256r1", exception);
        }
        requirePointOnPrimeCurve(x, y, curve);
        try {
            return KeyFactory.getInstance("EC").generatePublic(
                    new ECPublicKeySpec(new ECPoint(x, y), curve)
            );
        } catch (NoSuchAlgorithmException exception) {
            throw unavailable("EC", exception);
        } catch (InvalidKeySpecException exception) {
            throw malformed("ECDSA DNSKEY point is not on P-256", exception);
        }
    }

    private static void requirePointOnPrimeCurve(
            BigInteger x,
            BigInteger y,
            ECParameterSpec parameters
    ) {
        if (!(parameters.getCurve().getField() instanceof ECFieldFp field)) {
            throw new DnssecCryptoException(
                    DnssecFailureReason.ALGORITHM_UNSUPPORTED,
                    "JCA secp256r1 parameters do not describe a prime field"
            );
        }
        BigInteger prime = field.getP();
        if (x.compareTo(prime) >= 0 || y.compareTo(prime) >= 0) {
            throw malformed("ECDSA DNSKEY coordinate is outside P-256");
        }

        BigInteger left = y.multiply(y).mod(prime);
        BigInteger right = x.multiply(x).multiply(x)
                .add(parameters.getCurve().getA().multiply(x))
                .add(parameters.getCurve().getB())
                .mod(prime);
        if (!left.equals(right)) {
            throw malformed("ECDSA DNSKEY point is not on P-256");
        }
    }

    private static PublicKey decodeEd25519(byte[] keyData) {
        if (keyData.length != 32) {
            throw malformed("Ed25519 DNSKEY must contain 32 bytes");
        }
        byte[] encoded = Arrays.copyOf(
                ED25519_X509_PREFIX,
                ED25519_X509_PREFIX.length + keyData.length
        );
        System.arraycopy(
                keyData,
                0,
                encoded,
                ED25519_X509_PREFIX.length,
                keyData.length
        );
        try {
            return KeyFactory.getInstance("Ed25519").generatePublic(
                    new X509EncodedKeySpec(encoded)
            );
        } catch (NoSuchAlgorithmException exception) {
            throw unavailable("Ed25519", exception);
        } catch (InvalidKeySpecException exception) {
            throw malformed("Ed25519 DNSKEY is not a valid public key", exception);
        }
    }

    private static BigInteger positiveInteger(
            byte[] source,
            int offset,
            int length,
            String field
    ) {
        if (offset < 0 || length <= 0 || offset > source.length - length) {
            throw malformed(field + " is truncated");
        }
        if (source[offset] == 0) {
            throw malformed(field + " contains a leading zero octet");
        }
        BigInteger result = new BigInteger(
                1,
                Arrays.copyOfRange(source, offset, offset + length)
        );
        if (result.signum() == 0) {
            throw malformed(field + " must not be zero");
        }
        return result;
    }

    private static BigInteger unsignedInteger(
            byte[] source,
            int offset,
            int length,
            String field
    ) {
        if (offset < 0 || length <= 0 || offset > source.length - length) {
            throw malformed(field + " is truncated");
        }
        return new BigInteger(
                1,
                Arrays.copyOfRange(source, offset, offset + length)
        );
    }

    private static DnssecCryptoException malformed(String message) {
        return new DnssecCryptoException(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                message
        );
    }

    private static DnssecCryptoException malformed(
            String message,
            Throwable cause
    ) {
        return new DnssecCryptoException(
                DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                message,
                cause
        );
    }

    private static DnssecCryptoException unavailable(
            String algorithm,
            Throwable cause
    ) {
        return new DnssecCryptoException(
                DnssecFailureReason.ALGORITHM_UNSUPPORTED,
                "JCA provider does not supply " + algorithm,
                cause
        );
    }
}
