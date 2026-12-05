package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;

import org.junit.jupiter.api.Test;

class DnssecValidationBudgetTest {

    @Test
    void chargesEveryNsec3HashBeforeWorkAndNeverRefundsIt() {
        DnssecValidationBudget budget = new DnssecValidationBudget(
                withNsec3Hashes(2)
        );

        assertTrue(budget.tryChargeNsec3Hash());
        assertTrue(budget.tryChargeNsec3Hash());
        assertFalse(budget.tryChargeNsec3Hash());
        assertEquals(2, budget.nsec3Hashes());
        assertEquals(2, budget.maximumNsec3Hashes());
    }

    private static DnssecValidationLimits withNsec3Hashes(int hashes) {
        DnssecValidationLimits defaults = DnssecValidationLimits.defaults();
        return new DnssecValidationLimits(
                defaults.maxValidationSubqueries(),
                defaults.maxRecordsPerRrset(),
                defaults.maxDnskeyRecordsPerRrset(),
                defaults.maxDsRecordsPerRrset(),
                defaults.maxRrsigRecordsPerRrset(),
                defaults.maxSignatureVerifications(),
                defaults.maxDnssecBytes(),
                defaults.maxKeyBytes(),
                defaults.maxCnameDepth(),
                defaults.maxDelegationDepth(),
                hashes,
                defaults.maxNsec3Iterations(),
                Duration.ofSeconds(defaults.clockSkew().toSeconds())
        );
    }
}
