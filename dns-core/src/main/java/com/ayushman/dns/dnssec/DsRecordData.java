package com.ayushman.dns.dnssec;

import java.util.Arrays;

/** Structurally validated DS RDATA. */
public final class DsRecordData implements DnssecRdata {

    public static final int RECORD_TYPE = 43;

    private final int keyTag;
    private final int algorithm;
    private final int digestType;
    private final byte[] digest;

    public DsRecordData(
            int keyTag,
            int algorithm,
            int digestType,
            byte[] digest
    ) {
        this.keyTag = DnssecRdataSupport.requireUnsigned16(keyTag, "keyTag");
        this.algorithm = DnssecRdataSupport.requireUnsigned8(
                algorithm,
                "algorithm"
        );
        this.digestType = DnssecRdataSupport.requireUnsigned8(
                digestType,
                "digestType"
        );
        this.digest = DnssecRdataSupport.requireBytes(
                digest,
                0,
                0xFFFF - 4,
                "digest"
        );
    }

    @Override
    public int recordType() {
        return RECORD_TYPE;
    }

    public int keyTag() {
        return keyTag;
    }

    public int algorithm() {
        return algorithm;
    }

    public int digestType() {
        return digestType;
    }

    public byte[] digest() {
        return digest.clone();
    }

    /** Returns the digest field length without allocating a copy. */
    public int digestLength() {
        return digest.length;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof DsRecordData value
                && keyTag == value.keyTag
                && algorithm == value.algorithm
                && digestType == value.digestType
                && Arrays.equals(digest, value.digest);
    }

    @Override
    public int hashCode() {
        int result = Integer.hashCode(keyTag);
        result = 31 * result + Integer.hashCode(algorithm);
        result = 31 * result + Integer.hashCode(digestType);
        result = 31 * result + Arrays.hashCode(digest);
        return result;
    }

    @Override
    public String toString() {
        return "DsRecordData[keyTag=" + keyTag
                + ", algorithm=" + algorithm
                + ", digestType=" + digestType
                + ", digestLength=" + digest.length + "]";
    }
}
