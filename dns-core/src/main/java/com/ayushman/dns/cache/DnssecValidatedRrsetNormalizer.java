package com.ayushman.dns.cache;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.ayushman.dns.dnssec.DnssecCanonicalName;
import com.ayushman.dns.dnssec.DnssecRdataCodec;
import com.ayushman.dns.dnssec.DnssecRrsetValidation;
import com.ayushman.dns.dnssec.RrsigRecordData;
import com.ayushman.dns.protocol.DnsRecord;

/** Applies every TTL authority to one exactly validated positive RRset. */
public final class DnssecValidatedRrsetNormalizer {

    private DnssecValidatedRrsetNormalizer() {
    }

    /**
     * Normalizes the records supplied to the same validation transaction.
     *
     * <p>The result retains only the selected RRSIG. Its TTL and every data
     * record TTL are set to the minimum of the received data TTLs, received
     * selected-RRSIG TTL, RRSIG Original TTL, configured cap, and remaining
     * cryptographic lifetime. Invalid, expired, or mismatched inputs produce
     * an empty result.</p>
     *
     * @param receivedRrset the exact data records passed to RRset validation
     * @param validation the successful result for {@code receivedRrset}
     * @param configuredMaximumTtlSeconds the local positive-cache TTL cap
     * @param now the wall-clock instant at cache commit
     */
    public static Optional<NormalizedRrset> normalize(
            List<DnsRecord> receivedRrset,
            DnssecRrsetValidation validation,
            long configuredMaximumTtlSeconds,
            Instant now
    ) {
        Objects.requireNonNull(receivedRrset, "receivedRrset");
        Objects.requireNonNull(validation, "validation");
        Objects.requireNonNull(now, "now");
        if (receivedRrset.isEmpty()
                || configuredMaximumTtlSeconds <= 0
                || !validation.valid()
                || validation.validatingSignature().isEmpty()
                || validation.originalTtl().isEmpty()
                || validation.check().cryptographicExpiry().isEmpty()) {
            return Optional.empty();
        }

        DnsRecord signatureRecord = validation.validatingSignature()
                .orElseThrow();
        RrsigRecordData signature;
        try {
            signature = (RrsigRecordData) DnssecRdataCodec.decode(
                    RrsigRecordData.RECORD_TYPE,
                    signatureRecord.rdata()
            );
        } catch (RuntimeException malformedSignature) {
            return Optional.empty();
        }
        long originalTtl = validation.originalTtl().orElseThrow();
        if (signatureRecord.type() != RrsigRecordData.RECORD_TYPE
                || signature.originalTtl() != originalTtl) {
            return Optional.empty();
        }

        long ttl = CacheRecordSupport.effectiveTtl(
                signatureRecord.ttl(),
                configuredMaximumTtlSeconds
        );
        ttl = Math.min(
                ttl,
                CacheRecordSupport.effectiveTtl(
                        originalTtl,
                        configuredMaximumTtlSeconds
                )
        );
        long cryptoSeconds = remainingSeconds(
                now,
                validation.check().cryptographicExpiry().orElseThrow()
        );
        ttl = Math.min(ttl, cryptoSeconds);
        if (ttl <= 0) {
            return Optional.empty();
        }

        DnsRecord first = receivedRrset.get(0);
        DnssecCanonicalName owner;
        DnssecCanonicalName signatureOwner;
        try {
            owner = DnssecCanonicalName.fromPresentation(first.name());
            signatureOwner = DnssecCanonicalName.fromPresentation(
                    signatureRecord.name()
            );
        } catch (RuntimeException malformedName) {
            return Optional.empty();
        }
        if (!owner.equals(signatureOwner)
                || first.type() == RrsigRecordData.RECORD_TYPE
                || first.type() != signature.typeCovered()
                || first.qclass() != signatureRecord.qclass()) {
            return Optional.empty();
        }

        for (DnsRecord record : receivedRrset) {
            if (record == null || !sameRrset(record, first, owner)) {
                return Optional.empty();
            }
            ttl = Math.min(
                    ttl,
                    CacheRecordSupport.effectiveTtl(
                            record.ttl(),
                            configuredMaximumTtlSeconds
                    )
            );
            if (ttl <= 0) {
                return Optional.empty();
            }
        }

        List<DnsRecord> normalizedRecords = new ArrayList<>(
                receivedRrset.size()
        );
        for (DnsRecord record : receivedRrset) {
            normalizedRecords.add(CacheRecordSupport.copyWithTtl(record, ttl));
        }
        return Optional.of(new NormalizedRrset(
                normalizedRecords,
                CacheRecordSupport.copyWithTtl(signatureRecord, ttl),
                ttl
        ));
    }

    private static boolean sameRrset(
            DnsRecord record,
            DnsRecord first,
            DnssecCanonicalName owner
    ) {
        try {
            return record.type() == first.type()
                    && record.qclass() == first.qclass()
                    && owner.equals(DnssecCanonicalName.fromPresentation(
                            record.name()
                    ));
        } catch (RuntimeException malformedName) {
            return false;
        }
    }

    private static long remainingSeconds(Instant now, Instant expiry) {
        if (!expiry.isAfter(now)) {
            return 0;
        }
        try {
            return Duration.between(now, expiry).getSeconds();
        } catch (ArithmeticException overflow) {
            return Long.MAX_VALUE;
        }
    }

    /** One normalized data RRset plus the exact RRSIG that validated it. */
    public record NormalizedRrset(
            List<DnsRecord> records,
            DnsRecord validatingSignature,
            long ttl
    ) {

        public NormalizedRrset {
            records = List.copyOf(Objects.requireNonNull(records, "records"));
            validatingSignature = Objects.requireNonNull(
                    validatingSignature,
                    "validatingSignature"
            );
            if (records.isEmpty() || ttl <= 0) {
                throw new IllegalArgumentException(
                        "a normalized RRset must contain live records"
                );
            }
        }
    }
}
