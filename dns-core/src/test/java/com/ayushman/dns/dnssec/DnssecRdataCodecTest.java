package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import com.ayushman.dns.protocol.DnsFormatException;
import com.ayushman.dns.protocol.DnsNameCodec;

class DnssecRdataCodecTest {

    private static final Duration DECODE_DEADLINE = Duration.ofSeconds(1);

    @ParameterizedTest
    @MethodSource("validRecordData")
    void roundTripsEverySupportedRecordType(DnssecRdata expected) {
        byte[] wireData = DnssecRdataCodec.encode(expected);

        DnssecRdata actual = DnssecRdataCodec.decode(
                expected.recordType(),
                wireData
        );

        assertEquals(expected, actual);
        assertArrayEquals(wireData, DnssecRdataCodec.encode(actual));
    }

    @Test
    void preservesUnknownIdentifiersProtocolValuesAndOpaqueLengths() {
        DsRecordData ds = new DsRecordData(65_535, 253, 255, new byte[0]);
        DnskeyRecordData key = new DnskeyRecordData(257, 3, 253, new byte[0]);
        DnskeyRecordData unsupportedProtocol = new DnskeyRecordData(
                257,
                2,
                8,
                new byte[] {1}
        );
        RrsigRecordData signature = new RrsigRecordData(
                65_000,
                253,
                0,
                0,
                0,
                0,
                65_535,
                ".",
                new byte[0]
        );
        Nsec3RecordData nsec3 = new Nsec3RecordData(
                255,
                0,
                65_535,
                new byte[0],
                new byte[] {1},
                DnssecTypeBitmap.of()
        );

        for (DnssecRdata value : List.of(
                ds,
                key,
                unsupportedProtocol,
                signature,
                nsec3
        )) {
            assertEquals(
                    value,
                    DnssecRdataCodec.decode(
                            value.recordType(),
                            DnssecRdataCodec.encode(value)
                    )
            );
        }
    }

    @Test
    void rejectsCompressionInRrsigAndNsecNames() {
        byte[] rrsig = ByteBuffer.allocate(20)
                .putShort((short) 1)
                .put((byte) 8)
                .put((byte) 2)
                .putInt(300)
                .putInt(2_000)
                .putInt(1_000)
                .putShort((short) 123)
                .put((byte) 0xC0)
                .put((byte) 0)
                .array();
        byte[] nsec = new byte[] {
                (byte) 0xC0, 0,
                0, 1, 0x40
        };

        assertBoundedFailure(RrsigRecordData.RECORD_TYPE, rrsig);
        assertBoundedFailure(NsecRecordData.RECORD_TYPE, nsec);
    }

    @ParameterizedTest
    @MethodSource("malformedRecordData")
    void rejectsMalformedRecordDataWithinABoundedDeadline(
            int recordType,
            byte[] wireData
    ) {
        assertBoundedFailure(recordType, wireData);
    }

    @Test
    void enforcesConfiguredDnskeyByteLimitSeparatelyFromFormatErrors() {
        byte[] key = DnssecRdataCodec.encode(
                new DnskeyRecordData(257, 3, 8, new byte[1_025])
        );

        assertThrows(
                DnssecWireLimitException.class,
                () -> DnssecRdataCodec.decode(
                        DnskeyRecordData.RECORD_TYPE,
                        key,
                        DnssecValidationLimits.defaults()
                )
        );
    }

    @Test
    void enforcesAggregateByteLimitBeforeDecodingRecordFields() {
        byte[] oversized = new byte[33];

        assertThrows(
                DnssecWireLimitException.class,
                () -> DnssecRdataCodec.decode(
                        DsRecordData.RECORD_TYPE,
                        oversized,
                        limits(32, 32)
                )
        );
    }

    @Test
    void strictlyValidatesBitmapWindowsAndAllowsEmptyNsec3Bitmap() {
        assertThrows(
                IllegalArgumentException.class,
                () -> DnssecTypeBitmap.decode(new byte[0], false)
        );
        assertTrue(DnssecTypeBitmap.decode(new byte[0], true).isEmpty());

        List<byte[]> malformed = List.of(
                new byte[] {0, 0},
                new byte[] {0, 33},
                new byte[] {0, 2, (byte) 0x80},
                new byte[] {0, 1, (byte) 0x80, 0, 1, 0x40},
                new byte[] {1, 1, (byte) 0x80, 0, 1, 0x40},
                new byte[] {0, 2, (byte) 0x80, 0}
        );
        for (byte[] wireData : malformed) {
            assertThrows(
                    IllegalArgumentException.class,
                    () -> DnssecTypeBitmap.decode(wireData, true)
            );
        }
    }

    @Test
    void ignoresPseudoTypesSemanticallyButPreservesTheirWireBits() {
        byte[] wireData = new byte[34];
        wireData[0] = 0;
        wireData[1] = 32;
        wireData[2] = (byte) 0x80;
        wireData[7] = 0x40;
        wireData[33] = 0x01;

        DnssecTypeBitmap bitmap = DnssecTypeBitmap.decode(wireData, false);
        NsecRecordData nsec = new NsecRecordData("next.example", bitmap);

        assertTrue(bitmap.isEmpty());
        assertFalse(bitmap.contains(0));
        assertFalse(bitmap.contains(41));
        assertFalse(bitmap.contains(255));
        assertArrayEquals(wireData, bitmap.wireData());
        assertEquals(
                nsec,
                DnssecRdataCodec.decode(
                        NsecRecordData.RECORD_TYPE,
                        DnssecRdataCodec.encode(nsec)
                )
        );
    }

    @Test
    void refusesToEmitPseudoTypesFromProgrammaticBitmaps() {
        for (int type : new int[] {0, 41, 249, 250, 251, 252, 253, 254, 255}) {
            assertThrows(
                    IllegalArgumentException.class,
                    () -> DnssecTypeBitmap.of(type)
            );
        }
    }

    @Test
    void ownsAllVariableLengthInputAndOutputArrays() {
        byte[] keyBytes = new byte[] {1, 2, 3};
        DnskeyRecordData key = new DnskeyRecordData(257, 3, 8, keyBytes);
        keyBytes[0] = 99;

        byte[] firstRead = key.publicKey();
        firstRead[1] = 99;

        assertArrayEquals(new byte[] {1, 2, 3}, key.publicKey());
    }

    private static Stream<Arguments> validRecordData() {
        return Stream.of(
                Arguments.of(new DsRecordData(
                        12_345,
                        253,
                        255,
                        new byte[] {1, 2, 3}
                )),
                Arguments.of(new DnskeyRecordData(
                        257,
                        3,
                        253,
                        new byte[] {4, 5, 6}
                )),
                Arguments.of(new RrsigRecordData(
                        1,
                        253,
                        3,
                        300,
                        2_000,
                        1_000,
                        12_345,
                        "SiGnEr.Example.",
                        new byte[] {7, 8, 9}
                )),
                Arguments.of(new NsecRecordData(
                        "NeXt.Example.",
                        DnssecTypeBitmap.of(1, 46, 47, 65_000)
                )),
                Arguments.of(new Nsec3RecordData(
                        255,
                        1,
                        65_535,
                        new byte[] {10, 11},
                        new byte[] {12, 13},
                        DnssecTypeBitmap.of()
                ))
        );
    }

    private static Stream<Arguments> malformedRecordData() {
        return Stream.of(
                Arguments.of(DsRecordData.RECORD_TYPE, new byte[3]),
                Arguments.of(DnskeyRecordData.RECORD_TYPE, new byte[3]),
                Arguments.of(RrsigRecordData.RECORD_TYPE, new byte[18]),
                Arguments.of(
                        NsecRecordData.RECORD_TYPE,
                        name("next.example")
                ),
                Arguments.of(
                        Nsec3RecordData.RECORD_TYPE,
                        new byte[] {1, 2, 0, 0, 0, 1, 1}
                ),
                Arguments.of(
                        Nsec3RecordData.RECORD_TYPE,
                        new byte[] {1, 0, 0, 0, 0, 0}
                ),
                Arguments.of(
                        Nsec3RecordData.RECORD_TYPE,
                        new byte[] {1, 0, 0, 0, 2, 1}
                )
        );
    }

    private static byte[] name(String name) {
        ByteBuffer result = ByteBuffer.allocate(255);
        DnsNameCodec.encode(name, result);
        byte[] wire = new byte[result.position()];
        result.flip();
        result.get(wire);
        return wire;
    }

    private static void assertBoundedFailure(int recordType, byte[] wireData) {
        assertTimeoutPreemptively(
                DECODE_DEADLINE,
                () -> assertThrows(
                        DnsFormatException.class,
                        () -> DnssecRdataCodec.decode(recordType, wireData)
                )
        );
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
