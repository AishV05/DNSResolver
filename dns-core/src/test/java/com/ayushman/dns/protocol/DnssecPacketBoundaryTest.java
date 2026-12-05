package com.ayushman.dns.protocol;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import com.ayushman.dns.dnssec.DnskeyRecordData;
import com.ayushman.dns.dnssec.DnssecRdata;
import com.ayushman.dns.dnssec.DnssecRdataCodec;
import com.ayushman.dns.dnssec.DnssecTypeBitmap;
import com.ayushman.dns.dnssec.DsRecordData;
import com.ayushman.dns.dnssec.Nsec3RecordData;
import com.ayushman.dns.dnssec.NsecRecordData;
import com.ayushman.dns.dnssec.RrsigRecordData;

class DnssecPacketBoundaryTest {

    private static final Duration PARSE_DEADLINE = Duration.ofSeconds(1);

    @ParameterizedTest
    @MethodSource("validDnssecRdata")
    void parserAndWriterRoundTripStrictDnssecRdata(DnssecRdata value) {
        byte[] expected = DnssecRdataCodec.encode(value);
        DnsMessage parsed = DnsPacketParser.parse(
                packetWithAnswer(value.recordType(), expected)
        );

        assertEquals(1, parsed.answers().size());
        assertArrayEquals(expected, parsed.answers().get(0).rdata());

        DnsMessage reparsed = DnsPacketParser.parse(
                DnsPacketWriter.buildResponse(parsed)
        );
        assertArrayEquals(expected, reparsed.answers().get(0).rdata());
    }

    @Test
    void parserRejectsForbiddenDnssecNameCompression() {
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

        assertBoundedFailure(packetWithAnswer(46, rrsig));
        assertBoundedFailure(packetWithAnswer(
                47,
                new byte[] {(byte) 0xC0, 0, 0, 1, 0x40}
        ));
    }

    @Test
    void parserAndWriterBothRejectMalformedKnownDnssecRdata() {
        byte[] packet = packetWithAnswer(43, new byte[3]);
        assertBoundedFailure(packet);

        DnsMessage message = new DnsMessage(
                new DnsHeader(1, 0x8000, 0, 1, 0, 0),
                List.of(),
                List.of(new DnsRecord("example", 43, 1, 300, new byte[3])),
                List.of(),
                List.of(),
                null
        );
        assertThrows(
                DnsFormatException.class,
                () -> DnsPacketWriter.buildResponse(message)
        );
    }

    private static Stream<Arguments> validDnssecRdata() {
        return Stream.of(
                Arguments.of(new DsRecordData(
                        123,
                        8,
                        2,
                        new byte[] {1, 2}
                )),
                Arguments.of(new DnskeyRecordData(
                        257,
                        3,
                        8,
                        new byte[] {3, 4}
                )),
                Arguments.of(new RrsigRecordData(
                        1,
                        8,
                        2,
                        300,
                        2_000,
                        1_000,
                        123,
                        "signer.example",
                        new byte[] {5, 6}
                )),
                Arguments.of(new NsecRecordData(
                        "next.example",
                        DnssecTypeBitmap.of(1, 46, 47)
                )),
                Arguments.of(new Nsec3RecordData(
                        1,
                        0,
                        0,
                        new byte[0],
                        new byte[] {7, 8},
                        DnssecTypeBitmap.of()
                ))
        );
    }

    private static byte[] packetWithAnswer(int recordType, byte[] rdata) {
        ByteBuffer result = ByteBuffer.allocate(23 + rdata.length);
        result.putShort((short) 1);
        result.putShort((short) 0x8000);
        result.putShort((short) 0);
        result.putShort((short) 1);
        result.putShort((short) 0);
        result.putShort((short) 0);
        result.put((byte) 0);
        result.putShort((short) recordType);
        result.putShort((short) 1);
        result.putInt(300);
        result.putShort((short) rdata.length);
        result.put(rdata);
        return result.array();
    }

    private static void assertBoundedFailure(byte[] packet) {
        assertTimeoutPreemptively(
                PARSE_DEADLINE,
                () -> assertThrows(
                        DnsFormatException.class,
                        () -> DnsPacketParser.parse(packet)
                )
        );
    }
}
