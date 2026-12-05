package com.ayushman.dns.resolver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.ayushman.dns.dnssec.DnssecFailureReason;
import com.ayushman.dns.dnssec.DnssecMode;
import com.ayushman.dns.dnssec.DnssecValidationResult;
import com.ayushman.dns.protocol.DnsHeader;
import com.ayushman.dns.protocol.DnsMessage;
import com.ayushman.dns.protocol.DnsQuestion;
import com.ayushman.dns.protocol.DnsRecord;
import com.ayushman.dns.protocol.EdnsInfo;

class DnssecResponseProjectorTest {

    private static final int AD = 0x0020;
    private static final int CD = 0x0010;
    private static final Instant EXPIRY = Instant.parse(
            "2026-12-02T00:00:00Z"
    );

    @Test
    void secureDnssecAwareClientReceivesLocalAdAndProofRecords() {
        DnsMessage result = DnssecResponseProjector.project(
                DnssecMode.REQUIRED,
                query(0x0100, true, 1),
                response(),
                DnssecValidationResult.secure(EXPIRY)
        );

        assertTrue((result.header().flags() & AD) != 0);
        assertEquals(List.of(1, 46), result.answers().stream()
                .map(DnsRecord::type)
                .toList());
        assertEquals(List.of(47), result.authorities().stream()
                .map(DnsRecord::type)
                .toList());
        assertEquals(List.of(48), result.additionals().stream()
                .map(DnsRecord::type)
                .toList());
    }

    @Test
    void doZeroStripsAuthenticationRecordsButAdAwarenessStillWorks() {
        DnsMessage plain = DnssecResponseProjector.project(
                DnssecMode.REQUIRED,
                query(0x0100, false, 1),
                response(),
                DnssecValidationResult.secure(EXPIRY)
        );
        DnsMessage adAware = DnssecResponseProjector.project(
                DnssecMode.REQUIRED,
                query(0x0100 | AD, false, 1),
                response(),
                DnssecValidationResult.secure(EXPIRY)
        );

        assertEquals(List.of(1), plain.answers().stream()
                .map(DnsRecord::type)
                .toList());
        assertTrue(plain.authorities().isEmpty());
        assertTrue(plain.additionals().isEmpty());
        assertFalse((plain.header().flags() & AD) != 0);
        assertTrue((adAware.header().flags() & AD) != 0);
    }

    @Test
    void explicitlyRequestedDnssecTypeSurvivesDoZeroFiltering() {
        DnsMessage result = DnssecResponseProjector.project(
                DnssecMode.REQUIRED,
                query(0x0100, false, 46),
                response(),
                DnssecValidationResult.secure(EXPIRY)
        );

        assertEquals(List.of(1, 46), result.answers().stream()
                .map(DnsRecord::type)
                .toList());
        assertTrue(result.authorities().isEmpty());
        assertTrue(result.additionals().isEmpty());
    }

    @Test
    void insecureAndCheckingDisabledResponsesNeverAssertAd() {
        DnsMessage insecure = DnssecResponseProjector.project(
                DnssecMode.REQUIRED,
                query(0x0100, true, 1),
                response(),
                DnssecValidationResult.insecure(EXPIRY)
        );
        DnsMessage checkingDisabled = DnssecResponseProjector.project(
                DnssecMode.REQUIRED,
                query(0x0100 | CD, true, 1),
                response(),
                DnssecValidationResult.secure(EXPIRY)
        );

        assertFalse((insecure.header().flags() & AD) != 0);
        assertFalse((checkingDisabled.header().flags() & AD) != 0);
        assertTrue((checkingDisabled.header().flags() & CD) != 0);
    }

    @Test
    void failedValidationIsServfailUnlessClientSetCheckingDisabled() {
        DnssecValidationResult bogus = DnssecValidationResult.bogus(
                DnssecFailureReason.SIGNATURE_INVALID
        );
        DnsMessage protectedClient = DnssecResponseProjector.project(
                DnssecMode.REQUIRED,
                query(0x0100, true, 1),
                response(),
                bogus
        );
        DnsMessage validatingClient = DnssecResponseProjector.project(
                DnssecMode.REQUIRED,
                query(0x0100 | CD, true, 1),
                response(),
                bogus
        );

        assertEquals(2, protectedClient.header().flags() & 0x000F);
        assertTrue(protectedClient.answers().isEmpty());
        assertTrue(protectedClient.authorities().isEmpty());
        assertEquals(0, validatingClient.header().flags() & 0x000F);
        assertFalse(validatingClient.answers().isEmpty());
        assertFalse((validatingClient.header().flags() & AD) != 0);
    }

    @Test
    void disabledModePreservesCompatibilityAndClearsAd() {
        DnsMessage result = DnssecResponseProjector.project(
                DnssecMode.DISABLED,
                query(0x0100 | AD, true, 1),
                response(),
                null
        );

        assertFalse((result.header().flags() & AD) != 0);
        assertEquals(0, result.header().flags() & 0x000F);
    }

    private static DnsMessage query(int flags, boolean dnssecOk, int type) {
        DnsQuestion question = new DnsQuestion("host.example", type, 1);
        return new DnsMessage(
                new DnsHeader(0x1234, flags, 1, 0, 0, 0),
                List.of(question),
                List.of(),
                List.of(),
                List.of(),
                new EdnsInfo(
                        1232,
                        0,
                        0,
                        dnssecOk ? EdnsInfo.DNSSEC_OK_FLAG : 0,
                        new byte[0]
                )
        );
    }

    private static DnsMessage response() {
        DnsQuestion question = new DnsQuestion("host.example", 1, 1);
        return new DnsMessage(
                new DnsHeader(9, 0x8000 | AD, 1, 2, 1, 1),
                List.of(question),
                List.of(record(1), record(46)),
                List.of(record(47)),
                List.of(record(48))
        );
    }

    private static DnsRecord record(int type) {
        byte[] rdata = type == 1
                ? new byte[] {(byte) 192, 0, 2, 1}
                : new byte[] {1, 2, 3};
        return new DnsRecord("host.example", type, 1, 60, rdata);
    }
}
