package com.ayushman.dns.dnssec;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

import com.ayushman.dns.protocol.DnsFormatException;
import com.ayushman.dns.protocol.DnsRdataCodec;
import com.ayushman.dns.protocol.DnsRecord;

/**
 * Immutable canonical wire representation of one DNS RRset.
 *
 * <p>The caller supplies the covering RRSIG Original TTL. Wildcard owner
 * reconstruction is intentionally not performed at this layer.</p>
 */
public final class DnssecCanonicalRrset {

    private static final long MAX_UNSIGNED_32 = 0xFFFF_FFFFL;

    private final DnssecCanonicalName owner;
    private final int type;
    private final int recordClass;
    private final long originalTtl;
    private final List<byte[]> canonicalRdata;
    private final List<byte[]> canonicalRecordWireData;
    private final byte[] signedData;

    private DnssecCanonicalRrset(
            DnssecCanonicalName owner,
            int type,
            int recordClass,
            long originalTtl,
            List<byte[]> canonicalRdata,
            List<byte[]> canonicalRecordWireData,
            byte[] signedData
    ) {
        this.owner = owner;
        this.type = type;
        this.recordClass = recordClass;
        this.originalTtl = originalTtl;
        this.canonicalRdata = deepCopy(canonicalRdata);
        this.canonicalRecordWireData = deepCopy(canonicalRecordWireData);
        this.signedData = signedData.clone();
    }

    public static DnssecCanonicalRrset of(
            List<DnsRecord> records,
            long originalTtl
    ) {
        return of(records, originalTtl, DnssecValidationLimits.defaults());
    }

    public static DnssecCanonicalRrset of(
            List<DnsRecord> records,
            long originalTtl,
            DnssecValidationLimits limits
    ) {
        Objects.requireNonNull(records, "records");
        Objects.requireNonNull(limits, "limits");
        requireUnsigned32(originalTtl, "originalTtl");
        if (records.isEmpty()) {
            throw new IllegalArgumentException("RRset must not be empty");
        }
        enforceRecordCount(records.size(), limits.maxRecordsPerRrset(), "RRset");

        DnsRecord first = Objects.requireNonNull(records.get(0), "record");
        requireUnsigned16(first.type(), "record type");
        requireUnsigned16(first.qclass(), "record class");
        requireUnsigned32(first.ttl(), "record TTL");

        DnssecCanonicalName owner = DnssecCanonicalName.fromPresentation(
                first.name()
        );
        int type = first.type();
        requireZoneDataType(type);
        int recordClass = first.qclass();
        enforceTypedRecordCount(type, records.size(), limits);

        List<byte[]> canonicalRdata = new ArrayList<>(records.size());
        byte[] ownerWire = owner.wireData();
        long projectedBytes = 0;
        for (DnsRecord record : records) {
            Objects.requireNonNull(record, "record");
            requireUnsigned16(record.type(), "record type");
            requireUnsigned16(record.qclass(), "record class");
            requireUnsigned32(record.ttl(), "record TTL");

            DnssecCanonicalName candidateOwner =
                    DnssecCanonicalName.fromPresentation(record.name());
            if (!owner.equals(candidateOwner)
                    || type != record.type()
                    || recordClass != record.qclass()) {
                throw new IllegalArgumentException(
                        "RRset records must share one canonical owner, type, and class"
                );
            }

            int rdataLength = record.rdataLength();
            if (rdataLength > 0xFFFF) {
                throw new IllegalArgumentException(
                        "RRset RDATA length must fit in 16 bits"
                );
            }
            if (type == DnskeyRecordData.RECORD_TYPE
                    && rdataLength >= 4
                    && rdataLength - 4 > limits.maxKeyBytes()) {
                throw new DnssecWireLimitException(
                        "DNSKEY public key contains " + (rdataLength - 4)
                                + " bytes, exceeding maxKeyBytes="
                                + limits.maxKeyBytes()
                );
            }
            enforceByteLimit(
                    Math.addExact(
                            projectedBytes,
                            ownerWire.length + 10L + rdataLength
                    ),
                    limits.maxDnssecBytes()
            );

            byte[] rdata = record.rdata();
            byte[] canonical = DnsRdataCodec.canonicalize(type, rdata);
            if (type == DnskeyRecordData.RECORD_TYPE) {
                DnssecRdataCodec.decode(type, canonical, limits);
            }
            projectedBytes = Math.addExact(
                    projectedBytes,
                    Math.addExact(ownerWire.length + 10, canonical.length)
            );
            enforceByteLimit(projectedBytes, limits.maxDnssecBytes());
            canonicalRdata.add(canonical);
        }

        canonicalRdata.sort(DnssecCanonicalName::compareUnsigned);
        rejectDuplicates(canonicalRdata);

        List<byte[]> canonicalRecords = new ArrayList<>(canonicalRdata.size());
        long totalBytes = 0;
        for (byte[] rdata : canonicalRdata) {
            int recordLength = Math.addExact(
                    Math.addExact(ownerWire.length, 10),
                    rdata.length
            );
            totalBytes = Math.addExact(totalBytes, recordLength);
            canonicalRecords.add(buildCanonicalRecord(
                    ownerWire,
                    type,
                    recordClass,
                    originalTtl,
                    rdata,
                    recordLength
            ));
        }

        byte[] signedData = concatenate(canonicalRecords, (int) totalBytes);
        return new DnssecCanonicalRrset(
                owner,
                type,
                recordClass,
                originalTtl,
                canonicalRdata,
                canonicalRecords,
                signedData
        );
    }

    public DnssecCanonicalName owner() {
        return owner;
    }

    public int type() {
        return type;
    }

    public int recordClass() {
        return recordClass;
    }

    public long originalTtl() {
        return originalTtl;
    }

    public int size() {
        return canonicalRdata.size();
    }

    public List<byte[]> canonicalRdata() {
        return deepCopy(canonicalRdata);
    }

    public List<byte[]> canonicalRecordWireData() {
        return deepCopy(canonicalRecordWireData);
    }

    /** Returns the concatenated RRset portion of an RRSIG digest input. */
    public byte[] signedData() {
        return signedData.clone();
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof DnssecCanonicalRrset value)) {
            return false;
        }
        return owner.equals(value.owner)
                && type == value.type
                && recordClass == value.recordClass
                && originalTtl == value.originalTtl
                && equalArrays(canonicalRdata, value.canonicalRdata);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(owner, type, recordClass, originalTtl);
        for (byte[] rdata : canonicalRdata) {
            result = 31 * result + Arrays.hashCode(rdata);
        }
        return result;
    }

    @Override
    public String toString() {
        return "DnssecCanonicalRrset[owner=" + owner
                + ", type=" + type
                + ", class=" + recordClass
                + ", originalTtl=" + originalTtl
                + ", size=" + canonicalRdata.size() + "]";
    }

    private static byte[] buildCanonicalRecord(
            byte[] ownerWire,
            int type,
            int recordClass,
            long originalTtl,
            byte[] rdata,
            int recordLength
    ) {
        ByteBuffer result = ByteBuffer.allocate(recordLength);
        result.put(ownerWire);
        result.putShort((short) type);
        result.putShort((short) recordClass);
        result.putInt((int) originalTtl);
        result.putShort((short) rdata.length);
        result.put(rdata);
        return result.array();
    }

    private static byte[] concatenate(List<byte[]> records, int totalBytes) {
        ByteBuffer result = ByteBuffer.allocate(totalBytes);
        for (byte[] record : records) {
            result.put(record);
        }
        return result.array();
    }

    private static void rejectDuplicates(List<byte[]> canonicalRdata) {
        for (int index = 1; index < canonicalRdata.size(); index++) {
            if (Arrays.equals(
                    canonicalRdata.get(index - 1),
                    canonicalRdata.get(index)
            )) {
                throw new DnsFormatException(
                        "RRset contains duplicate canonical RDATA"
                );
            }
        }
    }

    private static void enforceTypedRecordCount(
            int type,
            int count,
            DnssecValidationLimits limits
    ) {
        if (type == DnskeyRecordData.RECORD_TYPE) {
            enforceRecordCount(
                    count,
                    limits.maxDnskeyRecordsPerRrset(),
                    "DNSKEY RRset"
            );
        } else if (type == DsRecordData.RECORD_TYPE) {
            enforceRecordCount(
                    count,
                    limits.maxDsRecordsPerRrset(),
                    "DS RRset"
            );
        } else if (type == RrsigRecordData.RECORD_TYPE) {
            enforceRecordCount(
                    count,
                    limits.maxRrsigRecordsPerRrset(),
                    "RRSIG RRset"
            );
        }
    }

    private static void enforceRecordCount(
            int count,
            int maximum,
            String field
    ) {
        if (count > maximum) {
            throw new DnssecWireLimitException(
                    field + " contains " + count
                            + " records, exceeding limit " + maximum
            );
        }
    }

    private static void enforceByteLimit(long bytes, int maximum) {
        if (bytes > maximum) {
            throw new DnssecWireLimitException(
                    "Canonical RRset contains " + bytes
                            + " bytes, exceeding maxDnssecBytes=" + maximum
            );
        }
    }

    private static void requireZoneDataType(int type) {
        if (type == 0 || type == 41 || (type >= 249 && type <= 255)) {
            throw new IllegalArgumentException(
                    "DNS pseudo-type " + type
                            + " cannot form a canonical zone RRset"
            );
        }
    }

    private static void requireUnsigned16(int value, String field) {
        if (value < 0 || value > 0xFFFF) {
            throw new IllegalArgumentException(
                    field + " must be an unsigned 16-bit value"
            );
        }
    }

    private static void requireUnsigned32(long value, String field) {
        if (value < 0 || value > MAX_UNSIGNED_32) {
            throw new IllegalArgumentException(
                    field + " must be an unsigned 32-bit value"
            );
        }
    }

    private static List<byte[]> deepCopy(List<byte[]> source) {
        List<byte[]> copy = new ArrayList<>(source.size());
        for (byte[] value : source) {
            copy.add(value.clone());
        }
        return List.copyOf(copy);
    }

    private static boolean equalArrays(List<byte[]> left, List<byte[]> right) {
        if (left.size() != right.size()) {
            return false;
        }
        for (int index = 0; index < left.size(); index++) {
            if (!Arrays.equals(left.get(index), right.get(index))) {
                return false;
            }
        }
        return true;
    }
}
