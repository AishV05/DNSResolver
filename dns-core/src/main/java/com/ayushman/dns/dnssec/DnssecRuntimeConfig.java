package com.ayushman.dns.dnssec;

import java.time.Clock;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/** Immutable runtime DNSSEC settings captured once at resolver construction. */
public record DnssecRuntimeConfig(
        DnssecMode mode,
        DnssecAlgorithmProfile profile,
        DnssecValidationLimits limits,
        Clock clock,
        List<DnssecTrustAnchor> trustAnchors
) {

    public DnssecRuntimeConfig {
        mode = Objects.requireNonNull(mode, "mode");
        profile = Objects.requireNonNull(profile, "profile");
        limits = Objects.requireNonNull(limits, "limits");
        clock = Objects.requireNonNull(clock, "clock");
        trustAnchors = immutable(trustAnchors);
        if (mode == DnssecMode.REQUIRED && trustAnchors.isEmpty()) {
            throw new IllegalArgumentException(
                    "REQUIRED DNSSEC mode needs at least one trust anchor"
            );
        }
    }

    public static DnssecRuntimeConfig disabled() {
        return new DnssecRuntimeConfig(
                DnssecMode.DISABLED,
                DnssecAlgorithmProfile.current(),
                DnssecValidationLimits.defaults(),
                Clock.systemUTC(),
                List.of()
        );
    }

    public static DnssecRuntimeConfig required(
            DnssecAlgorithmProfile profile,
            DnssecValidationLimits limits,
            Clock clock,
            List<DnssecTrustAnchor> trustAnchors
    ) {
        return new DnssecRuntimeConfig(
                DnssecMode.REQUIRED,
                profile,
                limits,
                clock,
                trustAnchors
        );
    }

    /** Reads the single reviewed mode switch; all other limits stay pinned. */
    public static DnssecRuntimeConfig fromSystem() {
        String value = System.getProperty(
                "dns.dnssec.mode",
                System.getenv().getOrDefault("DNS_DNSSEC_MODE", "DISABLED")
        );
        DnssecMode selected;
        try {
            selected = DnssecMode.valueOf(
                    value.trim().toUpperCase(Locale.ROOT)
            );
        } catch (RuntimeException invalid) {
            throw new IllegalArgumentException(
                    "dns.dnssec.mode must be DISABLED or REQUIRED",
                    invalid
            );
        }
        if (selected == DnssecMode.DISABLED) {
            return disabled();
        }
        Clock clock = Clock.systemUTC();
        DnssecTrustAnchorSet anchors;
        try {
            anchors = IanaRootTrustAnchorLoader.load(clock);
        } catch (RuntimeException unavailable) {
            throw new IllegalStateException(
                    "REQUIRED DNSSEC mode could not load pinned trust anchors",
                    unavailable
            );
        }
        return required(
                DnssecAlgorithmProfile.current(),
                DnssecValidationLimits.defaults(),
                clock,
                anchors.anchors()
        );
    }

    private static List<DnssecTrustAnchor> immutable(
            List<DnssecTrustAnchor> source
    ) {
        Objects.requireNonNull(source, "trustAnchors");
        for (DnssecTrustAnchor anchor : source) {
            Objects.requireNonNull(anchor, "trustAnchors must not contain null");
        }
        return List.copyOf(source);
    }
}
