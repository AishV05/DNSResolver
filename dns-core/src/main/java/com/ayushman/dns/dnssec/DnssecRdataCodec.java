package com.ayushman.dns.dnssec;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Objects;

import com.ayushman.dns.protocol.ByteReader;
import com.ayushman.dns.protocol.DnsFormatException;
import com.ayushman.dns.protocol.DnsNameCodec;

/** Strict, bounded codec for the DNSSEC record types used by validation. */
public final class DnssecRdataCodec {

    private static final int MAX_RDATA_BYTES = 0xFFFF;
    private static final int RRSIG_FIXED_BYTES = 18;
    private static final int MAX_NAME_WIRE_BYTES = 255;

    private DnssecRdataCodec() {
    }

    /**
     * Decodes structurally valid DNSSEC RDATA without applying a runtime work
     * budget. Algorithm, digest, and hash identifiers are intentionally opaque
     * at this layer so later profile checks can classify unsupported values.
     */
    public static DnssecRdata decode(int recordType, byte[] wireData) {
        return decodeInternal(recordType, wireData, null);
    }

    /**
     * Decodes RDATA and enforces the configured per-key byte limit for DNSKEY.
     * Aggregate bytes and RRset counts are charged by the future validation
     * context rather than this per-record codec.
     */
    public static DnssecRdata decode(
            int recordType,
            byte[] wireData,
            DnssecValidationLimits limits
    ) {
        return decodeInternal(
                recordType,
                wireData,
                Objects.requireNonNull(limits, "limits")
        );
    }

    public static byte[] encode(DnssecRdata value) {
        Objects.requireNonNull(value, "value");

        if (value instanceof DsRecordData ds) {
            byte[] digest = ds.digest();
            ByteBuffer result = ByteBuffer.allocate(4 + digest.length);
            result.putShort((short) ds.keyTag());
            result.put((byte) ds.algorithm());
            result.put((byte) ds.digestType());
            result.put(digest);
            return result.array();
        }
        if (value instanceof DnskeyRecordData dnskey) {
            byte[] publicKey = dnskey.publicKey();
            ByteBuffer result = ByteBuffer.allocate(4 + publicKey.length);
            result.putShort((short) dnskey.flags());
            result.put((byte) dnskey.protocol());
            result.put((byte) dnskey.algorithm());
            result.put(publicKey);
            return result.array();
        }
        if (value instanceof RrsigRecordData rrsig) {
            byte[] signerName = DnssecRdataSupport.encodeName(
                    rrsig.signerName()
            );
            byte[] signature = rrsig.signature();
            ByteBuffer result = ByteBuffer.allocate(
                    RRSIG_FIXED_BYTES + signerName.length + signature.length
            );
            result.putShort((short) rrsig.typeCovered());
            result.put((byte) rrsig.algorithm());
            result.put((byte) rrsig.labels());
            result.putInt((int) rrsig.originalTtl());
            result.putInt((int) rrsig.signatureExpiration());
            result.putInt((int) rrsig.signatureInception());
            result.putShort((short) rrsig.keyTag());
            result.put(signerName);
            result.put(signature);
            return result.array();
        }
        if (value instanceof NsecRecordData nsec) {
            byte[] nextDomainName = DnssecRdataSupport.encodeName(
                    nsec.nextDomainName()
            );
            byte[] types = nsec.types().wireData();
            ByteBuffer result = ByteBuffer.allocate(
                    nextDomainName.length + types.length
            );
            result.put(nextDomainName);
            result.put(types);
            return result.array();
        }
        if (value instanceof Nsec3RecordData nsec3) {
            byte[] salt = nsec3.salt();
            byte[] nextHash = nsec3.nextHashedOwnerName();
            byte[] types = nsec3.types().wireData();
            ByteBuffer result = ByteBuffer.allocate(
                    6 + salt.length + nextHash.length + types.length
            );
            result.put((byte) nsec3.hashAlgorithm());
            result.put((byte) nsec3.flags());
            result.putShort((short) nsec3.iterations());
            result.put((byte) salt.length);
            result.put(salt);
            result.put((byte) nextHash.length);
            result.put(nextHash);
            result.put(types);
            return result.array();
        }

        throw new IllegalArgumentException(
                "Unsupported DNSSEC RDATA implementation: "
                        + value.getClass().getName()
        );
    }

    public static boolean supports(int recordType) {
        return recordType == DsRecordData.RECORD_TYPE
                || recordType == DnskeyRecordData.RECORD_TYPE
                || recordType == RrsigRecordData.RECORD_TYPE
                || recordType == NsecRecordData.RECORD_TYPE
                || recordType == Nsec3RecordData.RECORD_TYPE;
    }

    private static DnssecRdata decodeInternal(
            int recordType,
            byte[] wireData,
            DnssecValidationLimits limits
    ) {
        if (!supports(recordType)) {
            throw new IllegalArgumentException(
                    "Unsupported DNSSEC record type: " + recordType
            );
        }
        if (wireData == null) {
            throw malformed(recordType, "RDATA must not be null", null);
        }
        if (wireData.length > MAX_RDATA_BYTES) {
            throw malformed(
                    recordType,
                    "RDATA exceeds the unsigned 16-bit wire length",
                    null
            );
        }
        if (limits != null) {
            if (wireData.length > limits.maxDnssecBytes()) {
                throw new DnssecWireLimitException(
                        "DNSSEC RDATA contains " + wireData.length
                                + " bytes, exceeding maxDnssecBytes="
                                + limits.maxDnssecBytes()
                );
            }
            if (recordType == DnskeyRecordData.RECORD_TYPE
                    && wireData.length >= 4
                    && wireData.length - 4 > limits.maxKeyBytes()) {
                throw new DnssecWireLimitException(
                        "DNSKEY public key contains "
                                + (wireData.length - 4)
                                + " bytes, exceeding maxKeyBytes="
                                + limits.maxKeyBytes()
                );
            }
        }

        byte[] detached = wireData.clone();
        ByteReader reader = new ByteReader(detached);

        try {
            return switch (recordType) {
                case DsRecordData.RECORD_TYPE -> decodeDs(reader);
                case DnskeyRecordData.RECORD_TYPE ->
                        decodeDnskey(reader, limits);
                case RrsigRecordData.RECORD_TYPE -> decodeRrsig(
                        reader,
                        detached
                );
                case NsecRecordData.RECORD_TYPE -> decodeNsec(
                        reader,
                        detached
                );
                case Nsec3RecordData.RECORD_TYPE -> decodeNsec3(reader);
                default -> throw new IllegalStateException(
                        "DNSSEC type dispatch is incomplete"
                );
            };
        } catch (DnssecWireLimitException exception) {
            throw exception;
        } catch (DnsFormatException exception) {
            throw malformed(recordType, exception.getMessage(), exception);
        } catch (IllegalArgumentException exception) {
            throw malformed(recordType, exception.getMessage(), exception);
        }
    }

    private static DsRecordData decodeDs(ByteReader reader) {
        int keyTag = reader.readU16();
        int algorithm = reader.readU8();
        int digestType = reader.readU8();
        byte[] digest = reader.readBytes(reader.remaining());
        return new DsRecordData(keyTag, algorithm, digestType, digest);
    }

    private static DnskeyRecordData decodeDnskey(
            ByteReader reader,
            DnssecValidationLimits limits
    ) {
        int flags = reader.readU16();
        int protocol = reader.readU8();
        int algorithm = reader.readU8();
        byte[] publicKey = reader.readBytes(reader.remaining());

        return new DnskeyRecordData(flags, protocol, algorithm, publicKey);
    }

    private static RrsigRecordData decodeRrsig(
            ByteReader reader,
            byte[] wireData
    ) {
        if (reader.remaining() < RRSIG_FIXED_BYTES) {
            throw new DnsFormatException("RRSIG fixed fields are truncated");
        }

        int typeCovered = reader.readU16();
        int algorithm = reader.readU8();
        int labels = reader.readU8();
        long originalTtl = reader.readU32();
        long expiration = reader.readU32();
        long inception = reader.readU32();
        int keyTag = reader.readU16();
        String signerName = readUncompressedName(
                reader,
                wireData,
                "RRSIG Signer's Name"
        );
        byte[] signature = reader.readBytes(reader.remaining());

        return new RrsigRecordData(
                typeCovered,
                algorithm,
                labels,
                originalTtl,
                expiration,
                inception,
                keyTag,
                signerName,
                signature
        );
    }

    private static NsecRecordData decodeNsec(
            ByteReader reader,
            byte[] wireData
    ) {
        String nextDomain = readUncompressedName(
                reader,
                wireData,
                "NSEC Next Domain Name"
        );
        byte[] bitmapWire = reader.readBytes(reader.remaining());
        return new NsecRecordData(
                nextDomain,
                DnssecTypeBitmap.decode(bitmapWire, false)
        );
    }

    private static Nsec3RecordData decodeNsec3(ByteReader reader) {
        int hashAlgorithm = reader.readU8();
        int flags = reader.readU8();
        int iterations = reader.readU16();

        int saltLength = reader.readU8();
        byte[] salt = reader.readBytes(saltLength);

        int hashLength = reader.readU8();
        byte[] nextHash = reader.readBytes(hashLength);
        byte[] bitmapWire = reader.readBytes(reader.remaining());

        return new Nsec3RecordData(
                hashAlgorithm,
                flags,
                iterations,
                salt,
                nextHash,
                DnssecTypeBitmap.decode(bitmapWire, true)
        );
    }

    private static String readUncompressedName(
            ByteReader reader,
            byte[] wireData,
            String field
    ) {
        int start = reader.position();
        int expandedLength = 1;

        while (true) {
            int labelOffset = reader.position();
            int length = reader.readU8();
            int labelForm = length & 0xC0;

            if (labelForm == 0xC0) {
                throw new DnsFormatException(
                        field + " must not use DNS name compression"
                );
            }
            if (labelForm != 0) {
                throw new DnsFormatException(
                        field + " contains a reserved label form at offset "
                                + labelOffset
                );
            }
            if (length == 0) {
                break;
            }

            expandedLength += length + 1;
            if (expandedLength > MAX_NAME_WIRE_BYTES) {
                throw new DnsFormatException(
                        field + " exceeds 255 wire bytes"
                );
            }
            reader.readBytes(length);
        }

        byte[] nameWire = Arrays.copyOfRange(
                wireData,
                start,
                reader.position()
        );
        ByteReader nameReader = new ByteReader(nameWire);
        String name = DnsNameCodec.decode(nameReader, nameWire);
        if (nameReader.remaining() != 0) {
            throw new DnsFormatException(field + " has trailing wire data");
        }
        return name;
    }

    private static DnsFormatException malformed(
            int recordType,
            String detail,
            Throwable cause
    ) {
        String message = "Malformed DNSSEC type " + recordType
                + " RDATA: " + detail;
        return cause == null
                ? new DnsFormatException(message)
                : new DnsFormatException(message, cause);
    }
}
