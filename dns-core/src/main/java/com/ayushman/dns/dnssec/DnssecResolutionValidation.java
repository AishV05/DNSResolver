package com.ayushman.dns.dnssec;

import java.util.Objects;
import java.util.Optional;

/** Result of one atomic evidence-to-response validation transaction. */
public record DnssecResolutionValidation(
        DnssecValidationResult result,
        Optional<DnssecValidatedResolution> validated
) {

    public DnssecResolutionValidation {
        result = Objects.requireNonNull(result, "result");
        validated = Objects.requireNonNull(validated, "validated");
        if (validated.isPresent()
                && validated.orElseThrow().validation() != result) {
            throw new IllegalArgumentException(
                    "validated resolution must carry the same result"
            );
        }
        if (result.cacheable() != validated.isPresent()) {
            throw new IllegalArgumentException(
                    "only cacheable results may carry validated data"
            );
        }
    }

    public static DnssecResolutionValidation failed(
            DnssecValidationResult result
    ) {
        return new DnssecResolutionValidation(result, Optional.empty());
    }

    public static DnssecResolutionValidation accepted(
            DnssecValidatedResolution resolution
    ) {
        Objects.requireNonNull(resolution, "resolution");
        return new DnssecResolutionValidation(
                resolution.validation(),
                Optional.of(resolution)
        );
    }
}
