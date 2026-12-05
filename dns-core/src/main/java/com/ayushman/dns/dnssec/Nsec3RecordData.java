package com.ayushman.dns.dnssec;

import java.util.Arrays;
import java.util.Objects;

/** Structurally validated NSEC3 RDATA. */
public final class Nsec3RecordData implements DnssecRdata {

    public static final int RECORD_TYPE = 50;
    public static final int OPT_OUT_FLAG = 0x01;

    private final int hashAlgorithm;
    private final int flags;
    private final int iterations;
    private final byte[] salt;
    private final byte[] nextHashedOwnerName;
    private final DnssecTypeBitmap types;

    public Nsec3RecordData(
            int hashAlgorithm,
            int flags,
            int iterations,
            byte[] salt,
            byte[] nextHashedOwnerName,
            DnssecTypeBitmap types
    ) {
        this.hashAlgorithm = DnssecRdataSupport.requireUnsigned8(
                hashAlgorithm,
                "hashAlgorithm"
        );
        this.flags = DnssecRdataSupport.requireUnsigned8(flags, "flags");
        if ((flags & ~OPT_OUT_FLAG) != 0) {
            throw new IllegalArgumentException(
                    "NSEC3 flags contain reserved bits"
            );
        }
        this.iterations = DnssecRdataSupport.requireUnsigned16(
                iterations,
                "iterations"
        );
        this.salt = DnssecRdataSupport.requireBytes(salt, 0, 255, "salt");
        this.nextHashedOwnerName = DnssecRdataSupport.requireBytes(
                nextHashedOwnerName,
                1,
                255,
                "nextHashedOwnerName"
        );
        this.types = Objects.requireNonNull(types, "types");
    }

    @Override
    public int recordType() {
        return RECORD_TYPE;
    }

    public int hashAlgorithm() {
        return hashAlgorithm;
    }

    public int flags() {
        return flags;
    }

    public int iterations() {
        return iterations;
    }

    public byte[] salt() {
        return salt.clone();
    }

    public byte[] nextHashedOwnerName() {
        return nextHashedOwnerName.clone();
    }

    public DnssecTypeBitmap types() {
        return types;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Nsec3RecordData value
                && hashAlgorithm == value.hashAlgorithm
                && flags == value.flags
                && iterations == value.iterations
                && Arrays.equals(salt, value.salt)
                && Arrays.equals(
                        nextHashedOwnerName,
                        value.nextHashedOwnerName
                )
                && types.equals(value.types);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(hashAlgorithm, flags, iterations, types);
        result = 31 * result + Arrays.hashCode(salt);
        result = 31 * result + Arrays.hashCode(nextHashedOwnerName);
        return result;
    }

    @Override
    public String toString() {
        return "Nsec3RecordData[hashAlgorithm=" + hashAlgorithm
                + ", flags=" + flags
                + ", iterations=" + iterations
                + ", saltLength=" + salt.length
                + ", nextHashLength=" + nextHashedOwnerName.length
                + ", types=" + types + "]";
    }
}
