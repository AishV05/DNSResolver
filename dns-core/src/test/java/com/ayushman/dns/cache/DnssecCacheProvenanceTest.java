package com.ayushman.dns.cache;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

import com.ayushman.dns.dnssec.DnssecCacheProvenance;
import com.ayushman.dns.dnssec.DnssecFailureReason;
import com.ayushman.dns.dnssec.DnssecProofKind;
import com.ayushman.dns.dnssec.DnssecRdataCodec;
import com.ayushman.dns.dnssec.DnssecStatus;
import com.ayushman.dns.dnssec.DnssecTypeBitmap;
import com.ayushman.dns.dnssec.DnssecValidationResult;
import com.ayushman.dns.dnssec.NsecRecordData;
import com.ayushman.dns.dnssec.RrsigRecordData;
import com.ayushman.dns.protocol.DnsHeader;
import com.ayushman.dns.protocol.DnsMessage;
import com.ayushman.dns.protocol.DnsNameCodec;
import com.ayushman.dns.protocol.DnsQuestion;
import com.ayushman.dns.protocol.DnsRecord;

class DnssecCacheProvenanceTest {

    private static final Instant NOW = Instant.parse(
            "2026-12-01T00:00:00Z"
    );

    @Test
    void positiveCacheIsCappedByCryptographicExpiry() {
        MutableTicker ticker = new MutableTicker();
        DnsCache cache = new DnsCache(8, 300, ticker::read);
        DnsQuestion question = new DnsQuestion("secure.example", 1, 1);
        DnssecCacheProvenance provenance = secure(
                DnssecProofKind.POSITIVE_CHAIN,
                40
        );

        assertTrue(cache.putValidated(
                question,
                positive(question, 300),
                provenance,
                NOW
        ));
        ticker.advanceSeconds(39);
        DnssecCachedData hit = cache.getValidated(question);
        assertNotNull(hit);
        assertEquals(1, hit.data().answers().get(0).ttl());
        assertEquals(DnssecStatus.SECURE, hit.provenance().status());
        ticker.advanceSeconds(1);
        assertNull(cache.getValidated(question));
    }

    @Test
    void unvalidatedAndExpiredDataCannotEnterValidatedPath() {
        MutableTicker ticker = new MutableTicker();
        DnsCache cache = new DnsCache(8, 300, ticker::read);
        DnsQuestion legacy = new DnsQuestion("legacy.example", 1, 1);
        DnsQuestion expired = new DnsQuestion("expired.example", 1, 1);

        assertTrue(cache.put(legacy, positive(legacy, 60)));
        assertNull(cache.getValidated(legacy));
        assertFalse(cache.putValidated(
                expired,
                positive(expired, 60),
                secure(DnssecProofKind.POSITIVE_CHAIN, 0),
                NOW
        ));
        assertThrows(
                IllegalArgumentException.class,
                () -> DnssecCacheProvenance.from(
                        DnssecValidationResult.bogus(
                                DnssecFailureReason.SIGNATURE_INVALID
                        ),
                        DnssecProofKind.POSITIVE_CHAIN
                )
        );
    }

    @Test
    void negativeCacheRetainsAndAgesAuthenticatedProofRecords() {
        MutableTicker ticker = new MutableTicker();
        NegativeCache cache = new NegativeCache(8, 300, ticker::read);
        DnsQuestion question = new DnsQuestion("missing.example", 1, 1);
        DnssecCacheProvenance provenance = secure(
                DnssecProofKind.NSEC_DENIAL,
                50
        );

        assertTrue(cache.putValidated(
                question,
                NegativeCacheType.NXDOMAIN,
                negative(question),
                provenance,
                NOW
        ));
        ticker.advanceSeconds(30);
        DnssecCachedNegativeResponse hit = cache.getValidated(
                question,
                NegativeCacheType.NXDOMAIN
        );

        assertNotNull(hit);
        assertEquals(
                List.of(6, 47, 46, 46),
                hit.response().authorities().stream()
                .map(DnsRecord::type)
                .toList()
        );
        assertTrue(hit.response().authorities().stream()
                .allMatch(record -> record.ttl() == 20));
        assertEquals(
                DnssecProofKind.NSEC_DENIAL,
                hit.provenance().proofKind()
        );
        ticker.advanceSeconds(20);
        assertNull(cache.getValidated(
                question,
                NegativeCacheType.NXDOMAIN
        ));
    }

    @Test
    void negativeCacheDropsUnsignedExtraDenialRecords() {
        MutableTicker ticker = new MutableTicker();
        NegativeCache cache = new NegativeCache(8, 300, ticker::read);
        DnsQuestion question = new DnsQuestion("missing.example", 1, 1);
        DnsMessage source = negative(question);
        List<DnsRecord> authorities = new ArrayList<>(
                source.authorities()
        );
        authorities.add(new DnsRecord(
                "unsigned.example",
                47,
                1,
                80,
                nsecData()
        ));
        DnsMessage withUnsignedExtra = new DnsMessage(
                new DnsHeader(1, 0x8403, 1, 0, authorities.size(), 0),
                List.of(question),
                List.of(),
                authorities,
                List.of()
        );

        assertTrue(cache.putValidated(
                question,
                NegativeCacheType.NXDOMAIN,
                withUnsignedExtra,
                secure(DnssecProofKind.NSEC_DENIAL, 50),
                NOW
        ));
        DnssecCachedNegativeResponse hit = cache.getValidated(
                question,
                NegativeCacheType.NXDOMAIN
        );

        assertNotNull(hit);
        assertEquals(
                List.of("example", "example", "example", "example"),
                hit.response().authorities().stream()
                        .map(DnsRecord::name)
                        .toList()
        );
    }

    @Test
    void insecureProvenanceIsLimitedToDelegationProofKinds() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new DnssecCacheProvenance(
                        DnssecStatus.INSECURE,
                        DnssecProofKind.POSITIVE_CHAIN,
                        NOW.plusSeconds(60)
                )
        );
        DnssecCacheProvenance accepted = DnssecCacheProvenance.from(
                DnssecValidationResult.insecure(NOW.plusSeconds(60)),
                DnssecProofKind.NSEC3_INSECURE_DELEGATION
        );
        assertEquals(DnssecStatus.INSECURE, accepted.status());
    }

    @Test
    void negativeCacheRequiresTheDeclaredDenialRecordType() {
        MutableTicker ticker = new MutableTicker();
        NegativeCache cache = new NegativeCache(8, 300, ticker::read);
        DnsQuestion question = new DnsQuestion("missing.example", 1, 1);

        assertFalse(cache.putValidated(
                question,
                NegativeCacheType.NXDOMAIN,
                negative(question),
                secure(DnssecProofKind.NSEC3_DENIAL, 50),
                NOW
        ));
        assertEquals(0, cache.size());
    }

    @Test
    void positiveCacheRejectsNegativeOnlyProofKinds() {
        MutableTicker ticker = new MutableTicker();
        DnsCache cache = new DnsCache(8, 300, ticker::read);
        DnsQuestion question = new DnsQuestion("secure.example", 1, 1);

        assertFalse(cache.putValidated(
                question,
                positive(question, 60),
                secure(DnssecProofKind.NSEC_DENIAL, 50),
                NOW
        ));
        assertEquals(0, cache.size());
    }

    private static DnssecCacheProvenance secure(
            DnssecProofKind kind,
            long seconds
    ) {
        return DnssecCacheProvenance.from(
                DnssecValidationResult.secure(NOW.plusSeconds(seconds)),
                kind
        );
    }

    private static DnsMessage positive(DnsQuestion question, long ttl) {
        return new DnsMessage(
                new DnsHeader(1, 0x8400, 1, 1, 0, 0),
                List.of(question),
                List.of(new DnsRecord(
                        question.name(),
                        1,
                        1,
                        ttl,
                        new byte[] {(byte) 192, 0, 2, 1}
                )),
                List.of(),
                List.of()
        );
    }

    private static DnsMessage negative(DnsQuestion question) {
        List<DnsRecord> authorities = List.of(
                new DnsRecord("example", 6, 1, 120, soaData(90)),
                new DnsRecord("example", 47, 1, 80, nsecData()),
                new DnsRecord("example", 46, 1, 70, rrsigData(6)),
                new DnsRecord("example", 46, 1, 60, rrsigData(47))
        );
        return new DnsMessage(
                new DnsHeader(1, 0x8403, 1, 0, 4, 0),
                List.of(question),
                List.of(),
                authorities,
                List.of()
        );
    }

    private static byte[] nsecData() {
        return DnssecRdataCodec.encode(new NsecRecordData(
                "z.example.",
                DnssecTypeBitmap.of(6, 46, 47)
        ));
    }

    private static byte[] rrsigData(int typeCovered) {
        return DnssecRdataCodec.encode(new RrsigRecordData(
                typeCovered,
                8,
                1,
                60,
                1,
                0,
                1,
                "example.",
                new byte[] {1}
        ));
    }

    private static byte[] soaData(long minimum) {
        ByteBuffer buffer = ByteBuffer.allocate(512);
        DnsNameCodec.encode("ns.example", buffer);
        DnsNameCodec.encode("hostmaster.example", buffer);
        buffer.putInt(1);
        buffer.putInt(2);
        buffer.putInt(3);
        buffer.putInt(4);
        buffer.putInt((int) minimum);
        byte[] result = new byte[buffer.position()];
        buffer.flip();
        buffer.get(result);
        return result;
    }

    private static final class MutableTicker {
        private final AtomicLong nanos = new AtomicLong();

        private long read() {
            return nanos.get();
        }

        private void advanceSeconds(long seconds) {
            nanos.addAndGet(seconds * 1_000_000_000L);
        }
    }
}
