package com.ayushman.dns.dnssec;

import java.util.Arrays;
import java.util.Objects;

/** Structurally validated RRSIG RDATA. */
public final class RrsigRecordData implements DnssecRdata {

    public static final int RECORD_TYPE = 46;

    private final int typeCovered;
    private final int algorithm;
    private final int labels;
    private final long originalTtl;
    private final long signatureExpiration;
    private final long signatureInception;
    private final int keyTag;
    private final String signerName;
    private final byte[] signature;

    public RrsigRecordData(
            int typeCovered,
            int algorithm,
            int labels,
            long originalTtl,
            long signatureExpiration,
            long signatureInception,
            int keyTag,
            String signerName,
            byte[] signature
    ) {
        this.typeCovered = DnssecRdataSupport.requireUnsigned16(
                typeCovered,
                "typeCovered"
        );
        this.algorithm = DnssecRdataSupport.requireUnsigned8(
                algorithm,
                "algorithm"
        );
        this.labels = DnssecRdataSupport.requireUnsigned8(labels, "labels");
        this.originalTtl = DnssecRdataSupport.requireUnsigned32(
                originalTtl,
                "originalTtl"
        );
        this.signatureExpiration = DnssecRdataSupport.requireUnsigned32(
                signatureExpiration,
                "signatureExpiration"
        );
        this.signatureInception = DnssecRdataSupport.requireUnsigned32(
                signatureInception,
                "signatureInception"
        );
        this.keyTag = DnssecRdataSupport.requireUnsigned16(keyTag, "keyTag");
        this.signerName = DnssecRdataSupport.requireName(
                signerName,
                "signerName"
        );
        int maximumSignatureLength = 0xFFFF - 18
                - DnssecRdataSupport.encodeName(signerName).length;
        this.signature = DnssecRdataSupport.requireBytes(
                signature,
                0,
                maximumSignatureLength,
                "signature"
        );
    }

    @Override
    public int recordType() {
        return RECORD_TYPE;
    }

    public int typeCovered() {
        return typeCovered;
    }

    public int algorithm() {
        return algorithm;
    }

    public int labels() {
        return labels;
    }

    public long originalTtl() {
        return originalTtl;
    }

    public long signatureExpiration() {
        return signatureExpiration;
    }

    public long signatureInception() {
        return signatureInception;
    }

    public int keyTag() {
        return keyTag;
    }

    public String signerName() {
        return signerName;
    }

    public byte[] signature() {
        return signature.clone();
    }

    /** Returns the signature field length without allocating a copy. */
    public int signatureLength() {
        return signature.length;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof RrsigRecordData value
                && typeCovered == value.typeCovered
                && algorithm == value.algorithm
                && labels == value.labels
                && originalTtl == value.originalTtl
                && signatureExpiration == value.signatureExpiration
                && signatureInception == value.signatureInception
                && keyTag == value.keyTag
                && signerName.equals(value.signerName)
                && Arrays.equals(signature, value.signature);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(
                typeCovered,
                algorithm,
                labels,
                originalTtl,
                signatureExpiration,
                signatureInception,
                keyTag,
                signerName
        );
        result = 31 * result + Arrays.hashCode(signature);
        return result;
    }

    @Override
    public String toString() {
        return "RrsigRecordData[typeCovered=" + typeCovered
                + ", algorithm=" + algorithm
                + ", labels=" + labels
                + ", originalTtl=" + originalTtl
                + ", signatureExpiration=" + signatureExpiration
                + ", signatureInception=" + signatureInception
                + ", keyTag=" + keyTag
                + ", signerName=" + signerName
                + ", signatureLength=" + signature.length + "]";
    }
}
