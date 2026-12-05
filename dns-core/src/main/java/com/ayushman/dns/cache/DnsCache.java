package com.ayushman.dns.cache;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.LongSupplier;

import com.ayushman.dns.dnssec.DnssecCacheProvenance;
import com.ayushman.dns.dnssec.DnssecProofKind;
import com.ayushman.dns.protocol.DnsMessage;
import com.ayushman.dns.protocol.DnsQuestion;
import com.ayushman.dns.resolver.ResolverObserver;

/** Thread-safe, bounded LRU cache for complete positive DNS outcomes. */
public final class DnsCache {

    private final int maximumEntries;
    private final long maximumTtlSeconds;
    private final LongSupplier ticker;
    private final ResolverObserver observer;
    private final LinkedHashMap<CacheKey, PositiveCacheEntry> entries =
            new LinkedHashMap<>(16, 0.75f, true);

    public DnsCache() {
        this(
                ResolverCacheConfig.DEFAULT_POSITIVE_MAX_ENTRIES,
                ResolverCacheConfig.DEFAULT_POSITIVE_MAX_TTL_SECONDS,
                System::nanoTime,
                ResolverObserver.NOOP
        );
    }

    public DnsCache(
            int maximumEntries,
            long maximumTtlSeconds,
            LongSupplier ticker
    ) {
        this(
                maximumEntries,
                maximumTtlSeconds,
                ticker,
                ResolverObserver.NOOP
        );
    }

    public DnsCache(
            int maximumEntries,
            long maximumTtlSeconds,
            LongSupplier ticker,
            ResolverObserver observer
    ) {
        if (maximumEntries <= 0 || maximumTtlSeconds <= 0
                || ticker == null || observer == null) {
            throw new IllegalArgumentException(
                    "positive cache bounds and ticker must be valid"
            );
        }
        this.maximumEntries = maximumEntries;
        this.maximumTtlSeconds = maximumTtlSeconds;
        this.ticker = ticker;
        this.observer = observer;
    }

    public synchronized CachedDnsData get(DnsQuestion question) {
        CacheKey key = CacheKey.from(question);
        PositiveCacheEntry entry = entries.get(key);
        if (entry == null) {
            observer.cacheLookup(ResolverObserver.CacheKind.POSITIVE, false);
            return null;
        }

        long now = ticker.getAsLong();
        if (entry.expired(now)) {
            entries.remove(key);
            observer.cacheLookup(ResolverObserver.CacheKind.POSITIVE, false);
            return null;
        }
        observer.cacheLookup(ResolverObserver.CacheKind.POSITIVE, true);
        return CacheRecordSupport.age(entry.data(), entry.elapsedSeconds(now));
    }

    /** Returns only data inserted with successful DNSSEC provenance. */
    public synchronized DnssecCachedData getValidated(DnsQuestion question) {
        CacheKey key = CacheKey.from(question);
        PositiveCacheEntry entry = entries.get(key);
        if (entry == null || entry.provenance() == null) {
            observer.cacheLookup(ResolverObserver.CacheKind.POSITIVE, false);
            return null;
        }
        long now = ticker.getAsLong();
        if (entry.expired(now)) {
            entries.remove(key);
            observer.cacheLookup(ResolverObserver.CacheKind.POSITIVE, false);
            return null;
        }
        observer.cacheLookup(ResolverObserver.CacheKind.POSITIVE, true);
        return new DnssecCachedData(
                CacheRecordSupport.age(
                        entry.data(),
                        entry.elapsedSeconds(now)
                ),
                entry.provenance()
        );
    }

    public boolean put(DnsQuestion question, DnsMessage response) {
        return putWithMaximumTtl(
                question,
                response,
                maximumTtlSeconds,
                null
        );
    }

    /**
     * Inserts only authenticated data and caps its lifetime at proof expiry.
     */
    public boolean putValidated(
            DnsQuestion question,
            DnsMessage response,
            DnssecCacheProvenance provenance,
            Instant now
    ) {
        if (provenance == null || now == null) {
            return false;
        }
        DnssecProofKind kind = provenance.proofKind();
        if (kind != DnssecProofKind.POSITIVE_CHAIN
                && kind != DnssecProofKind.NSEC_INSECURE_DELEGATION
                && kind != DnssecProofKind.NSEC3_INSECURE_DELEGATION) {
            return false;
        }
        long proofSeconds = proofLifetimeSeconds(
                now,
                provenance.cryptographicExpiry()
        );
        if (proofSeconds <= 0) {
            return false;
        }
        return putWithMaximumTtl(
                question,
                response,
                Math.min(maximumTtlSeconds, proofSeconds),
                provenance
        );
    }

    /** Compatibility overload; the supplied TTL acts as an additional cap. */
    public boolean put(
            DnsQuestion question,
            DnsMessage response,
            long ttlSeconds
    ) {
        return putWithMaximumTtl(
                question,
                response,
                Math.min(maximumTtlSeconds, Math.max(ttlSeconds, 0)),
                null
        );
    }

    private synchronized boolean putWithMaximumTtl(
            DnsQuestion question,
            DnsMessage response,
            long ttlCap,
            DnssecCacheProvenance provenance
    ) {
        if (question == null || response == null || ttlCap <= 0) {
            return false;
        }

        CachedDnsData data = CacheRecordSupport.normalizedPositive(
                response,
                ttlCap
        );
        if (data == null) {
            return false;
        }
        long minimumTtl = CacheRecordSupport.minimumTtl(data);
        if (minimumTtl <= 0) {
            return false;
        }

        CacheKey key = CacheKey.from(question);
        long now = ticker.getAsLong();
        if (!entries.containsKey(key) && entries.size() >= maximumEntries) {
            Map.Entry<CacheKey, PositiveCacheEntry> eldest =
                    entries.entrySet().iterator().next();
            entries.remove(eldest.getKey());
            observer.cacheEviction(ResolverObserver.CacheKind.POSITIVE);
        }
        entries.put(
                key,
                new PositiveCacheEntry(
                        data,
                        now,
                        CacheRecordSupport.durationNanos(minimumTtl),
                        minimumTtl,
                        provenance
                )
        );
        return true;
    }

    public synchronized int size() {
        return entries.size();
    }

    public synchronized void clear() {
        entries.clear();
    }

    public synchronized void invalidate(DnsQuestion question) {
        entries.remove(CacheKey.from(question));
    }

    public synchronized void invalidateName(DnsQuestion question) {
        CanonicalDnsName name = CanonicalDnsName.from(question.name());
        int qclass = question.qclass();
        entries.keySet().removeIf(key -> key.qclass() == qclass
                && key.name().equals(name));
    }

    public synchronized long remainingTtl(DnsQuestion question) {
        CacheKey key = CacheKey.from(question);
        PositiveCacheEntry entry = entries.get(key);
        if (entry == null) {
            return 0;
        }
        long now = ticker.getAsLong();
        if (entry.expired(now)) {
            entries.remove(key);
            return 0;
        }
        return entry.remainingTtl(now);
    }

    private long proofLifetimeSeconds(Instant now, Instant expiry) {
        if (!expiry.isAfter(now)) {
            return 0;
        }
        try {
            return Duration.between(now, expiry).getSeconds();
        } catch (ArithmeticException overflow) {
            return Long.MAX_VALUE;
        }
    }
}
