package com.ayushman.dns.dnssec;

import java.util.Objects;

/** RFC 4034 DNSKEY key-tag calculation. */
public final class DnssecKeyTag {

    private static final int RSA_MD5 = 1;

    private DnssecKeyTag() {
    }

    public static int calculate(DnskeyRecordData dnskey) {
        Objects.requireNonNull(dnskey, "dnskey");

        byte[] publicKey = dnskey.publicKey();
        if (dnskey.algorithm() == RSA_MD5) {
            if (publicKey.length < 3) {
                throw new DnssecCryptoException(
                        DnssecFailureReason.DNSSEC_DATA_MALFORMED,
                        "algorithm 1 DNSKEY is too short for its key tag"
                );
            }
            return ((publicKey[publicKey.length - 3] & 0xFF) << 8)
                    | (publicKey[publicKey.length - 2] & 0xFF);
        }

        byte[] wireData = DnssecRdataCodec.encode(dnskey);
        long accumulator = 0;
        for (int index = 0; index < wireData.length; index++) {
            int value = wireData[index] & 0xFF;
            accumulator += (index & 1) == 0 ? value << 8 : value;
        }
        accumulator += (accumulator >>> 16) & 0xFFFF;
        return (int) (accumulator & 0xFFFF);
    }
}
