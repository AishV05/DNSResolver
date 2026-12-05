package com.ayushman.dns.cache;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

import org.junit.jupiter.api.Test;

import com.ayushman.dns.dnssec.DnssecCanonicalName;
import com.ayushman.dns.dnssec.DnssecCheckResult;
import com.ayushman.dns.dnssec.DnssecRdataCodec;
import com.ayushman.dns.dnssec.DnssecRrsetValidation;
import com.ayushman.dns.dnssec.RrsigRecordData;
import com.ayushman.dns.protocol.DnsRecord;

class DnssecValidatedRrsetNormalizerTest {

    private static final int TYPE_A = 1;
    private static final int CLASS_IN = 1;
    private static final String OWNER = "www.example.net.";
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");

    @Test
    void appliesEachTtlAuthorityAndRetainsOnlyTheSelectedRrsig() {
        List<CapCase> cases = List.of(
                new CapCase(11, 100, 100, 100, 100, 11),
                new CapCase(100, 12, 100, 100, 100, 12),
                new CapCase(100, 100, 13, 100, 100, 13),
                new CapCase(100, 100, 100, 14, 100, 14),
                new CapCase(100, 100, 100, 100, 15, 15)
        );

        for (CapCase value : cases) {
            DnsRecord signature = signature(
                    value.signatureTtl(),
                    value.originalTtl(),
                    TYPE_A
            );
            DnssecRrsetValidation validation = validation(
                    signature,
                    value.originalTtl(),
                    value.cryptoLifetime()
            );

            DnssecValidatedRrsetNormalizer.NormalizedRrset normalized =
                    DnssecValidatedRrsetNormalizer.normalize(
                            List.of(
                                    address(value.dataTtl(), 1),
                                    address(100, 2)
                            ),
                            validation,
                            value.configuredCap(),
                            NOW
                    ).orElseThrow();

            assertEquals(value.expected(), normalized.ttl());
            assertTrue(normalized.records().stream().allMatch(
                    record -> record.ttl() == value.expected()
            ));
            assertEquals(
                    value.expected(),
                    normalized.validatingSignature().ttl()
            );
            assertEquals(
                    signature.rdataLength(),
                    normalized.validatingSignature().rdataLength()
            );
        }
    }

    @Test
    void rejectsExpiredAndMismatchedValidationEvidence() {
        DnsRecord signature = signature(100, 80, TYPE_A);
        DnssecRrsetValidation expired = new DnssecRrsetValidation(
                DnssecCheckResult.successUntil(NOW),
                Optional.of(DnssecCanonicalName.fromPresentation(OWNER)),
                false,
                Optional.of(signature),
                OptionalLong.of(80)
        );
        DnssecRrsetValidation wrongOriginalTtl = validation(
                signature,
                79,
                100
        );
        DnsRecord wrongType = signature(100, 80, 28);
        DnssecRrsetValidation wrongCoveredType = validation(
                wrongType,
                80,
                100
        );

        assertTrue(normalize(address(100, 1), expired).isEmpty());
        assertTrue(normalize(address(100, 1), wrongOriginalTtl).isEmpty());
        assertTrue(normalize(address(100, 1), wrongCoveredType).isEmpty());
    }

    private static Optional<DnssecValidatedRrsetNormalizer.NormalizedRrset>
            normalize(DnsRecord record, DnssecRrsetValidation validation) {
        return DnssecValidatedRrsetNormalizer.normalize(
                List.of(record),
                validation,
                100,
                NOW
        );
    }

    private static DnssecRrsetValidation validation(
            DnsRecord signature,
            long originalTtl,
            long cryptoLifetime
    ) {
        return new DnssecRrsetValidation(
                DnssecCheckResult.successUntil(
                        NOW.plusSeconds(cryptoLifetime)
                ),
                Optional.of(DnssecCanonicalName.fromPresentation(OWNER)),
                false,
                Optional.of(signature),
                OptionalLong.of(originalTtl)
        );
    }

    private static DnsRecord address(long ttl, int lastOctet) {
        return new DnsRecord(
                OWNER,
                TYPE_A,
                CLASS_IN,
                ttl,
                new byte[] {(byte) 192, 0, 2, (byte) lastOctet}
        );
    }

    private static DnsRecord signature(
            long ttl,
            long originalTtl,
            int typeCovered
    ) {
        RrsigRecordData data = new RrsigRecordData(
                typeCovered,
                8,
                3,
                originalTtl,
                2_000_000_000L,
                1_000_000_000L,
                12_345,
                "example.net.",
                new byte[] {1, 2, 3}
        );
        return new DnsRecord(
                OWNER,
                RrsigRecordData.RECORD_TYPE,
                CLASS_IN,
                ttl,
                DnssecRdataCodec.encode(data)
        );
    }

    private record CapCase(
            long dataTtl,
            long signatureTtl,
            long originalTtl,
            long configuredCap,
            long cryptoLifetime,
            long expected
    ) {
    }
}
