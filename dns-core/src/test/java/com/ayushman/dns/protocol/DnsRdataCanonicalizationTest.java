package com.ayushman.dns.protocol;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import com.ayushman.dns.dnssec.DnssecRdataCodec;
import com.ayushman.dns.dnssec.DnssecTypeBitmap;
import com.ayushman.dns.dnssec.NsecRecordData;
import com.ayushman.dns.dnssec.RrsigRecordData;

class DnsRdataCanonicalizationTest {

    private static final byte[] MIXED_NAME = name("TaRGeT", "ExAmPlE");
    private static final byte[] LOWER_NAME = name("target", "example");

    @ParameterizedTest(name = "type {0}")
    @MethodSource("canonicalCases")
    void foldsExactlyTheKnownEmbeddedDnsNames(
            int recordType,
            byte[] source,
            byte[] expected
    ) {
        assertArrayEquals(
                expected,
                DnsRdataCodec.canonicalize(recordType, source)
        );
    }

    private static Stream<Arguments> canonicalCases() {
        byte[] twoNames = concat(MIXED_NAME, MIXED_NAME);
        byte[] twoLowerNames = concat(LOWER_NAME, LOWER_NAME);
        byte[] soaIntegers = new byte[20];
        byte[] naptrPrefix = new byte[] {
                0, 1, 0, 2,
                1, 'S',
                2, 'S', '1',
                0
        };
        byte[] a6Prefix = concat(new byte[] {64}, new byte[8]);
        byte[] sigPrefix = new byte[18];
        byte[] signature = new byte[] {1, 2, 3};
        RrsigRecordData rrsig = new RrsigRecordData(
                1,
                8,
                2,
                300,
                2_000,
                1_000,
                123,
                "SiGnEr.ExAmPlE",
                signature
        );
        RrsigRecordData lowerRrsig = new RrsigRecordData(
                1,
                8,
                2,
                300,
                2_000,
                1_000,
                123,
                "signer.example",
                signature
        );
        NsecRecordData nsec = new NsecRecordData(
                "NeXt.ExAmPlE",
                DnssecTypeBitmap.of(1, 46, 47)
        );
        byte[] opaqueHinfo = new byte[] {3, 'A', 'B', 'C'};

        return Stream.of(
                Arguments.of(2, MIXED_NAME, LOWER_NAME),
                Arguments.of(14, twoNames, twoLowerNames),
                Arguments.of(
                        15,
                        concat(new byte[] {0, 10}, MIXED_NAME),
                        concat(new byte[] {0, 10}, LOWER_NAME)
                ),
                Arguments.of(
                        26,
                        concat(new byte[] {0, 10}, twoNames),
                        concat(new byte[] {0, 10}, twoLowerNames)
                ),
                Arguments.of(
                        6,
                        concat(twoNames, soaIntegers),
                        concat(twoLowerNames, soaIntegers)
                ),
                Arguments.of(
                        33,
                        concat(new byte[6], MIXED_NAME),
                        concat(new byte[6], LOWER_NAME)
                ),
                Arguments.of(
                        35,
                        concat(naptrPrefix, MIXED_NAME),
                        concat(naptrPrefix, LOWER_NAME)
                ),
                Arguments.of(
                        38,
                        concat(a6Prefix, MIXED_NAME),
                        concat(a6Prefix, LOWER_NAME)
                ),
                Arguments.of(
                        24,
                        concat(sigPrefix, MIXED_NAME, signature),
                        concat(sigPrefix, LOWER_NAME, signature)
                ),
                Arguments.of(
                        30,
                        concat(MIXED_NAME, new byte[] {1, 2, 3, 4}),
                        concat(LOWER_NAME, new byte[] {1, 2, 3, 4})
                ),
                Arguments.of(
                        46,
                        DnssecRdataCodec.encode(rrsig),
                        DnssecRdataCodec.encode(lowerRrsig)
                ),
                Arguments.of(
                        47,
                        DnssecRdataCodec.encode(nsec),
                        DnssecRdataCodec.encode(nsec)
                ),
                Arguments.of(13, opaqueHinfo, opaqueHinfo)
        );
    }

    private static byte[] name(String... labels) {
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        for (String label : labels) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            result.write(bytes.length);
            result.writeBytes(bytes);
        }
        result.write(0);
        return result.toByteArray();
    }

    private static byte[] concat(byte[]... values) {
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
}
