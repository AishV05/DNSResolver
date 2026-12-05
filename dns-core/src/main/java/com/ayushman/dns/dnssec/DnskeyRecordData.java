package com.ayushman.dns.dnssec;

import java.util.Arrays;

/** Structurally validated DNSKEY RDATA. */
public final class DnskeyRecordData implements DnssecRdata {

    public static final int RECORD_TYPE = 48;
    public static final int DNSSEC_PROTOCOL = 3;

    private final int flags;
    private final int protocol;
    private final int algorithm;
    private final byte[] publicKey;

    public DnskeyRecordData(
            int flags,
            int protocol,
            int algorithm,
            byte[] publicKey
    ) {
        this.flags = DnssecRdataSupport.requireUnsigned16(flags, "flags");
        this.protocol = DnssecRdataSupport.requireUnsigned8(
                protocol,
                "protocol"
        );
        this.algorithm = DnssecRdataSupport.requireUnsigned8(
                algorithm,
                "algorithm"
        );
        this.publicKey = DnssecRdataSupport.requireBytes(
                publicKey,
                0,
                0xFFFF - 4,
                "publicKey"
        );
    }

    @Override
    public int recordType() {
        return RECORD_TYPE;
    }

    public int flags() {
        return flags;
    }

    public int protocol() {
        return protocol;
    }

    public int algorithm() {
        return algorithm;
    }

    public byte[] publicKey() {
        return publicKey.clone();
    }

    /** Returns the public-key field length without allocating a copy. */
    public int publicKeyLength() {
        return publicKey.length;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof DnskeyRecordData value
                && flags == value.flags
                && protocol == value.protocol
                && algorithm == value.algorithm
                && Arrays.equals(publicKey, value.publicKey);
    }

    @Override
    public int hashCode() {
        int result = Integer.hashCode(flags);
        result = 31 * result + Integer.hashCode(protocol);
        result = 31 * result + Integer.hashCode(algorithm);
        result = 31 * result + Arrays.hashCode(publicKey);
        return result;
    }

    @Override
    public String toString() {
        return "DnskeyRecordData[flags=" + flags
                + ", protocol=" + protocol
                + ", algorithm=" + algorithm
                + ", publicKeyLength=" + publicKey.length + "]";
    }
}
