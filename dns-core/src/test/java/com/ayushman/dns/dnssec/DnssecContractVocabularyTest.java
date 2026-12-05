package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

class DnssecContractVocabularyTest {

    @Test
    void keepsModeVocabularyExplicit() {
        assertEquals(
                List.of("DISABLED", "REQUIRED"),
                names(DnssecMode.values())
        );
    }

    @Test
    void keepsStatusVocabularyExplicit() {
        assertEquals(
                List.of("SECURE", "INSECURE", "BOGUS", "INDETERMINATE"),
                names(DnssecStatus.values())
        );
    }

    @Test
    void keepsFailureReasonVocabularyExplicit() {
        assertEquals(
                List.of(
                        "NONE",
                        "DNSKEY_MISSING",
                        "RRSIG_MISSING",
                        "DS_MISMATCH",
                        "SIGNATURE_INVALID",
                        "SIGNATURE_EXPIRED",
                        "SIGNATURE_NOT_YET_VALID",
                        "DENIAL_PROOF_INVALID",
                        "DNSSEC_DATA_MALFORMED",
                        "TRUST_ANCHOR_UNAVAILABLE",
                        "ALGORITHM_UNSUPPORTED",
                        "DIGEST_UNSUPPORTED",
                        "NSEC3_PARAMETERS_UNSUPPORTED",
                        "VALIDATION_LIMIT_EXCEEDED",
                        "VALIDATION_DATA_UNAVAILABLE"
                ),
                names(DnssecFailureReason.values())
        );
    }

    private static List<String> names(Enum<?>[] values) {
        return Arrays.stream(values).map(Enum::name).toList();
    }
}
