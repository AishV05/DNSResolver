package com.ayushman.dns.dnssec;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/** Immutable configured DS trust anchor and its validity interval. */
public final class DnssecTrustAnchor {

    private static final int MAX_ID_LENGTH = 128;

    private final String id;
    private final DnssecCanonicalName zone;
    private final int dnsClass;
    private final DsRecordData ds;
    private final Instant validFrom;
    private final Optional<Instant> validUntil;
    private final Optional<DnskeyRecordData> dnskey;

    public DnssecTrustAnchor(
            String id,
            DnssecCanonicalName zone,
            int dnsClass,
            DsRecordData ds,
            Instant validFrom,
            Optional<Instant> validUntil,
            Optional<DnskeyRecordData> dnskey
    ) {
        this.id = requireId(id);
        this.zone = Objects.requireNonNull(zone, "zone");
        if (dnsClass < 0 || dnsClass > 0xFFFF) {
            throw new IllegalArgumentException(
                    "dnsClass must be an unsigned 16-bit value"
            );
        }
        this.dnsClass = dnsClass;
        this.ds = Objects.requireNonNull(ds, "ds");
        this.validFrom = Objects.requireNonNull(validFrom, "validFrom");
        this.validUntil = Objects.requireNonNull(
                validUntil,
                "validUntil"
        );
        this.dnskey = Objects.requireNonNull(dnskey, "dnskey");

        this.validUntil.ifPresent(until -> {
            if (!until.isAfter(this.validFrom)) {
                throw new IllegalArgumentException(
                        "validUntil must be later than validFrom"
                );
            }
        });
        this.dnskey.ifPresent(key -> {
            if (key.algorithm() != this.ds.algorithm()) {
                throw new IllegalArgumentException(
                        "DNSKEY algorithm does not match the trust-anchor DS"
                );
            }
            if (DnssecKeyTag.calculate(key) != this.ds.keyTag()) {
                throw new IllegalArgumentException(
                        "DNSKEY key tag does not match the trust-anchor DS"
                );
            }
            DnssecCheckResult comparison = DnssecDsDigest.check(
                    this.zone.presentation(),
                    this.ds,
                    key,
                    DnssecAlgorithmProfile.current(),
                    new DnssecCryptoBudget(DnssecValidationLimits.defaults())
            );
            if (!comparison.valid()) {
                throw new IllegalArgumentException(
                        "DNSKEY does not match the trust-anchor DS digest"
                );
            }
        });
    }

    public String id() {
        return id;
    }

    public DnssecCanonicalName zone() {
        return zone;
    }

    public int dnsClass() {
        return dnsClass;
    }

    public DsRecordData ds() {
        return ds;
    }

    public int keyTag() {
        return ds.keyTag();
    }

    public int algorithm() {
        return ds.algorithm();
    }

    public int digestType() {
        return ds.digestType();
    }

    public byte[] digest() {
        return ds.digest();
    }

    public Instant validFrom() {
        return validFrom;
    }

    public Optional<Instant> validUntil() {
        return validUntil;
    }

    public Optional<DnskeyRecordData> dnskey() {
        return dnskey;
    }

    /** The start is inclusive and the optional end is exclusive. */
    public boolean isActiveAt(Instant instant) {
        Objects.requireNonNull(instant, "instant");
        return !instant.isBefore(validFrom)
                && validUntil.map(instant::isBefore).orElse(true);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof DnssecTrustAnchor value
                && id.equals(value.id)
                && zone.equals(value.zone)
                && dnsClass == value.dnsClass
                && ds.equals(value.ds)
                && validFrom.equals(value.validFrom)
                && validUntil.equals(value.validUntil)
                && dnskey.equals(value.dnskey);
    }

    @Override
    public int hashCode() {
        return Objects.hash(
                id,
                zone,
                dnsClass,
                ds,
                validFrom,
                validUntil,
                dnskey
        );
    }

    @Override
    public String toString() {
        return "DnssecTrustAnchor[id=" + id
                + ", zone=" + zone
                + ", dnsClass=" + dnsClass
                + ", keyTag=" + keyTag()
                + ", algorithm=" + algorithm()
                + ", digestType=" + digestType()
                + ", validFrom=" + validFrom
                + ", validUntil=" + validUntil.orElse(null)
                + "]";
    }

    private static String requireId(String value) {
        Objects.requireNonNull(value, "id");
        if (value.isEmpty() || value.length() > MAX_ID_LENGTH) {
            throw new IllegalArgumentException(
                    "id must contain between 1 and " + MAX_ID_LENGTH
                            + " characters"
            );
        }
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (character < 0x21 || character > 0x7E) {
                throw new IllegalArgumentException(
                        "id must contain visible ASCII characters only"
                );
            }
        }
        return value;
    }
}
