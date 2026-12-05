package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.ayushman.dns.protocol.DnsFormatException;
import com.ayushman.dns.protocol.DnsNameCodec;
import com.ayushman.dns.protocol.DnsRecord;

class DnssecCanonicalRrsetTest {

    private static final int CLASS_IN = 1;

    @Test
    void canonicalizesIdentityTtlAndUnsignedRdataOrder() {
        DnsRecord second = new DnsRecord(
                "WWW.Example.",
                1,
                CLASS_IN,
                5,
                new byte[] {(byte) 192, 0, 2, 2}
        );
        DnsRecord first = new DnsRecord(
                "www.example",
                1,
                CLASS_IN,
                99,
                new byte[] {(byte) 192, 0, 2, 1}
        );

        DnssecCanonicalRrset rrset = DnssecCanonicalRrset.of(
                List.of(second, first),
                3_600
        );

        byte[] owner = name("www.example");
        byte[] expectedFirst = record(
                owner,
                1,
                CLASS_IN,
                3_600,
                first.rdata()
        );
        byte[] expectedSecond = record(
                owner,
                1,
                CLASS_IN,
                3_600,
                second.rdata()
        );

        assertEquals("www.example", rrset.owner().presentation());
        assertEquals(2, rrset.size());
        assertEquals(3_600, rrset.originalTtl());
        assertArrayEquals(
                concatenate(expectedFirst, expectedSecond),
                rrset.signedData()
        );
        assertArrayEquals(first.rdata(), rrset.canonicalRdata().get(0));
    }

    @Test
    void foldsKnownEmbeddedNamesButPreservesNsecNextNameCase() {
        DnssecCanonicalRrset cname = DnssecCanonicalRrset.of(
                List.of(new DnsRecord(
                        "alias.example",
                        5,
                        CLASS_IN,
                        300,
                        name("TaRGeT.ExAmPlE")
                )),
                300
        );
        RrsigRecordData signature = new RrsigRecordData(
                1,
                8,
                2,
                300,
                2_000,
                1_000,
                123,
                "SiGnEr.ExAmPlE",
                new byte[] {1}
        );
        DnssecCanonicalRrset rrsig = DnssecCanonicalRrset.of(
                List.of(new DnsRecord(
                        "www.example",
                        46,
                        CLASS_IN,
                        300,
                        DnssecRdataCodec.encode(signature)
                )),
                300
        );
        NsecRecordData nsecData = new NsecRecordData(
                "NeXt.ExAmPlE",
                DnssecTypeBitmap.of(1, 46, 47)
        );
        DnssecCanonicalRrset nsec = DnssecCanonicalRrset.of(
                List.of(new DnsRecord(
                        "owner.example",
                        47,
                        CLASS_IN,
                        300,
                        DnssecRdataCodec.encode(nsecData)
                )),
                300
        );

        assertArrayEquals(
                name("target.example"),
                cname.canonicalRdata().get(0)
        );
        RrsigRecordData canonicalSignature = (RrsigRecordData)
                DnssecRdataCodec.decode(46, rrsig.canonicalRdata().get(0));
        NsecRecordData canonicalNsec = (NsecRecordData)
                DnssecRdataCodec.decode(47, nsec.canonicalRdata().get(0));
        assertEquals("signer.example", canonicalSignature.signerName());
        assertEquals("NeXt.ExAmPlE", canonicalNsec.nextDomainName());
    }

    @Test
    void rejectsCanonicalDuplicatesAndMixedRrsetIdentity() {
        DnsRecord uppercase = new DnsRecord(
                "Alias.Example",
                5,
                CLASS_IN,
                300,
                name("TARGET.Example")
        );
        DnsRecord lowercase = new DnsRecord(
                "alias.example.",
                5,
                CLASS_IN,
                200,
                name("target.example")
        );

        assertThrows(
                DnsFormatException.class,
                () -> DnssecCanonicalRrset.of(
                        List.of(uppercase, lowercase),
                        300
                )
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> DnssecCanonicalRrset.of(
                        List.of(
                                uppercase,
                                new DnsRecord(
                                        "other.example",
                                        5,
                                        CLASS_IN,
                                        300,
                                        name("target.example")
                                )
                        ),
                        300
                )
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> DnssecCanonicalRrset.of(
                        List.of(
                                uppercase,
                                new DnsRecord(
                                        "alias.example",
                                        2,
                                        CLASS_IN,
                                        300,
                                        name("target.example")
                                )
                        ),
                        300
                )
        );
    }

    @Test
    void enforcesRecordAndKeyByteLimitsBeforeUse() {
        List<DnsRecord> tooMany = new ArrayList<>();
        for (int index = 0; index <= 64; index++) {
            tooMany.add(new DnsRecord(
                    "bulk.example",
                    1,
                    CLASS_IN,
                    300,
                    new byte[] {10, 0, 0, (byte) index}
            ));
        }
        DnsRecord oversizedKey = new DnsRecord(
                "example",
                48,
                CLASS_IN,
                300,
                DnssecRdataCodec.encode(
                        new DnskeyRecordData(257, 3, 8, new byte[1_025])
                )
        );
        DnsRecord oversizedRrset = new DnsRecord(
                "example",
                16,
                CLASS_IN,
                300,
                new byte[24]
        );

        assertThrows(
                DnssecWireLimitException.class,
                () -> DnssecCanonicalRrset.of(tooMany, 300)
        );
        assertThrows(
                DnssecWireLimitException.class,
                () -> DnssecCanonicalRrset.of(List.of(oversizedKey), 300)
        );
        assertThrows(
                DnssecWireLimitException.class,
                () -> DnssecCanonicalRrset.of(
                        List.of(oversizedRrset),
                        300,
                        limits(32, 32)
                )
        );
    }

    @Test
    void isDeterministicAndDefensivelyOwnsEveryExposedArray() {
        DnsRecord first = new DnsRecord(
                "example",
                1,
                CLASS_IN,
                1,
                new byte[] {1, 1, 1, 1}
        );
        DnsRecord second = new DnsRecord(
                "EXAMPLE.",
                1,
                CLASS_IN,
                2,
                new byte[] {2, 2, 2, 2}
        );
        DnssecCanonicalRrset left = DnssecCanonicalRrset.of(
                List.of(first, second),
                300
        );
        DnssecCanonicalRrset right = DnssecCanonicalRrset.of(
                List.of(second, first),
                300
        );

        byte[] signedData = left.signedData();
        signedData[0] ^= 1;
        List<byte[]> rdata = left.canonicalRdata();
        rdata.get(0)[0] ^= 1;

        assertEquals(left, right);
        assertEquals(left.hashCode(), right.hashCode());
        assertNotEquals(signedData[0], left.signedData()[0]);
        assertArrayEquals(first.rdata(), left.canonicalRdata().get(0));
    }

    @Test
    void rejectsInvalidOriginalTtlAndEmptyRrsets() {
        assertThrows(
                IllegalArgumentException.class,
                () -> DnssecCanonicalRrset.of(List.of(), 300)
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> DnssecCanonicalRrset.of(
                        List.of(new DnsRecord(
                                "example",
                                1,
                                CLASS_IN,
                                300,
                                new byte[] {1, 1, 1, 1}
                        )),
                        0x1_0000_0000L
                )
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> DnssecCanonicalRrset.of(
                        List.of(new DnsRecord(
                                "example",
                                41,
                                CLASS_IN,
                                0,
                                new byte[0]
                        )),
                        0
                )
        );
    }

    private static byte[] name(String value) {
        ByteBuffer result = ByteBuffer.allocate(255);
        DnsNameCodec.encode(value, result);
        byte[] wire = new byte[result.position()];
        result.flip();
        result.get(wire);
        return wire;
    }

    private static byte[] record(
            byte[] owner,
            int type,
            int recordClass,
            long ttl,
            byte[] rdata
    ) {
        return ByteBuffer.allocate(owner.length + 10 + rdata.length)
                .put(owner)
                .putShort((short) type)
                .putShort((short) recordClass)
                .putInt((int) ttl)
                .putShort((short) rdata.length)
                .put(rdata)
                .array();
    }

    private static byte[] concatenate(byte[]... values) {
        int length = 0;
        for (byte[] value : values) {
            length += value.length;
        }
        ByteBuffer result = ByteBuffer.allocate(length);
        for (byte[] value : values) {
            result.put(value);
        }
        return result.array();
    }

    private static DnssecValidationLimits limits(
            int maxDnssecBytes,
            int maxKeyBytes
    ) {
        DnssecValidationLimits defaults = DnssecValidationLimits.defaults();
        return new DnssecValidationLimits(
                defaults.maxValidationSubqueries(),
                defaults.maxRecordsPerRrset(),
                defaults.maxDnskeyRecordsPerRrset(),
                defaults.maxDsRecordsPerRrset(),
                defaults.maxRrsigRecordsPerRrset(),
                defaults.maxSignatureVerifications(),
                maxDnssecBytes,
                maxKeyBytes,
                defaults.maxCnameDepth(),
                defaults.maxDelegationDepth(),
                defaults.maxNsec3Hashes(),
                defaults.maxNsec3Iterations(),
                defaults.clockSkew()
        );
    }
}
