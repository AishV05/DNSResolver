package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;

import org.junit.jupiter.api.Test;

class DnssecRuntimeConfigTest {

    @Test
    void disabledIsTheCompatibilityDefault() {
        DnssecRuntimeConfig config = DnssecRuntimeConfig.disabled();
        assertEquals(DnssecMode.DISABLED, config.mode());
        assertEquals(List.of(), config.trustAnchors());
    }

    @Test
    void requiredRejectsAnEmptyAnchorSet() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new DnssecRuntimeConfig(
                        DnssecMode.REQUIRED,
                        DnssecAlgorithmProfile.current(),
                        DnssecValidationLimits.defaults(),
                        java.time.Clock.systemUTC(),
                        List.of()
                )
        );
    }
}
