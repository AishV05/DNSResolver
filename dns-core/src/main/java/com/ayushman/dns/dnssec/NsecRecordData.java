package com.ayushman.dns.dnssec;

import java.util.Objects;

/** Structurally validated NSEC RDATA. */
public final class NsecRecordData implements DnssecRdata {

    public static final int RECORD_TYPE = 47;

    private final String nextDomainName;
    private final DnssecTypeBitmap types;

    public NsecRecordData(
            String nextDomainName,
            DnssecTypeBitmap types
    ) {
        this.nextDomainName = DnssecRdataSupport.requireName(
                nextDomainName,
                "nextDomainName"
        );
        this.types = Objects.requireNonNull(types, "types");
        if (!types.hasWireTypes()) {
            throw new IllegalArgumentException(
                    "NSEC type bitmap must contain at least one wire type"
            );
        }
    }

    @Override
    public int recordType() {
        return RECORD_TYPE;
    }

    public String nextDomainName() {
        return nextDomainName;
    }

    public DnssecTypeBitmap types() {
        return types;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof NsecRecordData value
                && nextDomainName.equals(value.nextDomainName)
                && types.equals(value.types);
    }

    @Override
    public int hashCode() {
        return Objects.hash(nextDomainName, types);
    }

    @Override
    public String toString() {
        return "NsecRecordData[nextDomainName=" + nextDomainName
                + ", types=" + types + "]";
    }
}
