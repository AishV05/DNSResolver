package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.xbill.DNS.DClass;
import org.xbill.DNS.DNSKEYRecord;
import org.xbill.DNS.DNSSEC;
import org.xbill.DNS.DSRecord;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.NSEC3Record;
import org.xbill.DNS.NSECRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.RRSIGRecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

import com.ayushman.dns.protocol.DnsMessage;
import com.ayushman.dns.protocol.DnsPacketParser;
import com.ayushman.dns.protocol.DnsPacketWriter;
import com.ayushman.dns.protocol.DnsRecord;

class DnssecWireInteroperabilityTest {

    private static final long TTL = 300;

    @Test
    void dnsjavaAndProjectParserRoundTripAllFoundationRecordTypes()
            throws Exception {
        Name owner = Name.fromString("example.test.");
        List<org.xbill.DNS.Record> expected = List.of(
                new DSRecord(
                        owner,
                        DClass.IN,
                        TTL,
                        12_345,
                        253,
                        255,
                        new byte[] {1, 2, 3}
                ),
                new DNSKEYRecord(
                        owner,
                        DClass.IN,
                        TTL,
                        257,
                        3,
                        253,
                        new byte[] {4, 5, 6}
                ),
                new RRSIGRecord(
                        owner,
                        DClass.IN,
                        TTL,
                        Type.A,
                        253,
                        TTL,
                        Instant.ofEpochSecond(2_000),
                        Instant.ofEpochSecond(1_000),
                        12_345,
                        Name.fromString("signer.example.test."),
                        new byte[] {7, 8, 9}
                ),
                new NSECRecord(
                        owner,
                        DClass.IN,
                        TTL,
                        Name.fromString("next.example.test."),
                        new int[] {Type.A, Type.RRSIG, Type.NSEC}
                ),
                new NSEC3Record(
                        owner,
                        DClass.IN,
                        TTL,
                        NSEC3Record.SHA1_DIGEST_ID,
                        0,
                        0,
                        new byte[0],
                        new byte[] {10, 11, 12},
                        new int[0]
                )
        );
        Message source = new Message(0x21B0);
        source.getHeader().setFlag(Flags.QR);
        for (org.xbill.DNS.Record record : expected) {
            source.addRecord(record, Section.ANSWER);
        }

        DnsMessage parsed = DnsPacketParser.parse(source.toWire());
        Message reparsedByDnsjava = new Message(
                DnsPacketWriter.buildResponse(parsed)
        );
        List<org.xbill.DNS.Record> actual = reparsedByDnsjava.getSection(
                Section.ANSWER
        );

        assertEquals(expected.size(), parsed.answers().size());
        assertEquals(expected.size(), actual.size());
        for (int index = 0; index < expected.size(); index++) {
            org.xbill.DNS.Record expectedRecord = expected.get(index);
            org.xbill.DNS.Record actualRecord = actual.get(index);
            assertEquals(expectedRecord.getName(), actualRecord.getName());
            assertEquals(expectedRecord.getType(), actualRecord.getType());
            assertEquals(expectedRecord.getDClass(), actualRecord.getDClass());
            assertEquals(expectedRecord.getTTL(), actualRecord.getTTL());
            assertArrayEquals(
                    expectedRecord.rdataToWireCanonical(),
                    actualRecord.rdataToWireCanonical()
            );
        }
    }

    @Test
    void canonicalRrsetWireMatchesDnsjavaSignatureDigestInput() {
        SignedDnssecHierarchyFixture.FixtureCase fixture =
                SignedDnssecHierarchyFixture.cases().stream()
                        .filter(value -> value.id().equals("secure-positive"))
                        .findFirst()
                        .orElseThrow();

        for (SignedDnssecHierarchyFixture.SignedRrset evidence
                : fixture.evidence()) {
            RRSIGRecord signature = evidence.signature();
            if (signature == null) {
                continue;
            }

            List<DnsRecord> projectRecords = new ArrayList<>();
            for (org.xbill.DNS.Record record : evidence.records().rrs()) {
                projectRecords.add(new DnsRecord(
                        record.getName().toString(),
                        record.getType(),
                        record.getDClass(),
                        record.getTTL(),
                        record.rdataToWireCanonical()
                ));
            }
            DnssecCanonicalRrset canonical = DnssecCanonicalRrset.of(
                    projectRecords,
                    signature.getOrigTTL()
            );

            byte[] dnsjavaInput = DNSSEC.digestRRset(
                    signature,
                    evidence.records()
            );
            int rrsigPrefixLength = signature.rdataToWireCanonical().length
                    - signature.getSignature().length;
            byte[] expectedRrset = Arrays.copyOfRange(
                    dnsjavaInput,
                    rrsigPrefixLength,
                    dnsjavaInput.length
            );

            assertArrayEquals(
                    expectedRrset,
                    canonical.signedData(),
                    evidence.role()
            );
        }
    }
}
