package com.ayushman.dns.resolver;

import java.util.Objects;

import com.ayushman.dns.dnssec.DnssecResolutionEvidence;
import com.ayushman.dns.dnssec.DnssecValidationDataSource;

/** Internal handoff from evidence-preserving iteration to local validation. */
record DnssecIterativeResolution(
        DnssecResolutionEvidence evidence,
        DnssecValidationDataSource dataSource
) {
    DnssecIterativeResolution {
        evidence = Objects.requireNonNull(evidence, "evidence");
        dataSource = Objects.requireNonNull(dataSource, "dataSource");
    }
}
