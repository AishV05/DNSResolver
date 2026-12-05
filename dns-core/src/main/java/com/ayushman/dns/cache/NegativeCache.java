package com.ayushman.dns.cache;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;

import com.ayushman.dns.dnssec.DnssecCacheProvenance;
import com.ayushman.dns.dnssec.DnssecProofKind;
import com.ayushman.dns.dnssec.DnssecRdataCodec;
import com.ayushman.dns.dnssec.DnssecStatus;
import com.ayushman.dns.dnssec.RrsigRecordData;
import com.ayushman.dns.protocol.DnsHeader;
import com.ayushman.dns.protocol.DnsMessage;
import com.ayushman.dns.protocol.DnsQuestion;
import com.ayushman.dns.protocol.DnsRecord;
import com.ayushman.dns.resolver.ResolverObserver;

/** Thread-safe, bounded RFC 2308 negative cache. */
public final class NegativeCache {

    private static final int TYPE_SOA = 6;
    private static final int TYPE_RRSIG = 46;
    private static final int TYPE_NSEC = 47;
    private static final int TYPE_NSEC3 = 50;
    private static final int RCODE_MASK = 0x000F;
    private static final int AUTHORITATIVE_ANSWER_FLAG = 0x0400;

    private final int maximumEntries;
    private final long maximumTtlSeconds;
    private final LongSupplier ticker;
    private final ResolverObserver observer;
    private final LinkedHashMap<NegativeCacheKey, StoredEntry> entries =
            new LinkedHashMap<>(16, 0.75f, true);

    public NegativeCache() {
        this(
                ResolverCacheConfig.DEFAULT_NEGATIVE_MAX_ENTRIES,
                ResolverCacheConfig.DEFAULT_NEGATIVE_MAX_TTL_SECONDS,
                System::nanoTime,
                ResolverObserver.NOOP
        );
    }

    public NegativeCache(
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

    public NegativeCache(
            int maximumEntries,
            long maximumTtlSeconds,
            LongSupplier ticker,
            ResolverObserver observer
    ) {
        if (maximumEntries <= 0 || maximumTtlSeconds <= 0
                || ticker == null || observer == null) {
            throw new IllegalArgumentException(
                    "negative cache bounds and ticker must be valid"
            );
        }
        this.maximumEntries = maximumEntries;
        this.maximumTtlSeconds = maximumTtlSeconds;
        this.ticker = ticker;
        this.observer = observer;
    }

    public synchronized NegativeCacheEntry get(
            DnsQuestion question,
            NegativeCacheType type
    ) {
        NegativeCacheKey key = key(question, type);
        StoredEntry stored = entries.get(key);
        if (stored == null) {
            observer.cacheLookup(ResolverObserver.CacheKind.NEGATIVE, false);
            return null;
        }

        long now = ticker.getAsLong();
        if (now - stored.cachedAtNanos() >= stored.lifetimeNanos()) {
            entries.remove(key);
            observer.cacheLookup(ResolverObserver.CacheKind.NEGATIVE, false);
            return null;
        }

        long elapsedNanos = now - stored.cachedAtNanos();
        long elapsed = elapsedNanos <= 0
                ? 0
                : elapsedNanos / 1_000_000_000L;
        long remaining = Math.max(stored.ttlSeconds() - elapsed, 0);
        DnsMessage aged = ageNegativeResponse(stored.response(), remaining);

        observer.cacheLookup(ResolverObserver.CacheKind.NEGATIVE, true);
        return new NegativeCacheEntry(aged, remaining);
    }

    /** Returns only a negative response inserted with authenticated denial. */
    public synchronized DnssecCachedNegativeResponse getValidated(
            DnsQuestion question,
            NegativeCacheType type
    ) {
        NegativeCacheKey key = key(question, type);
        StoredEntry stored = entries.get(key);
        if (stored == null || stored.provenance() == null) {
            observer.cacheLookup(ResolverObserver.CacheKind.NEGATIVE, false);
            return null;
        }
        long now = ticker.getAsLong();
        if (now - stored.cachedAtNanos() >= stored.lifetimeNanos()) {
            entries.remove(key);
            observer.cacheLookup(ResolverObserver.CacheKind.NEGATIVE, false);
            return null;
        }
        long elapsedNanos = now - stored.cachedAtNanos();
        long elapsed = elapsedNanos <= 0
                ? 0
                : elapsedNanos / 1_000_000_000L;
        long remaining = Math.max(stored.ttlSeconds() - elapsed, 0);
        observer.cacheLookup(ResolverObserver.CacheKind.NEGATIVE, true);
        return new DnssecCachedNegativeResponse(
                ageNegativeResponse(stored.response(), remaining),
                stored.provenance()
        );
    }

    /** Stores only a validated SOA-backed NXDOMAIN or NODATA outcome. */
    public synchronized boolean put(
            DnsQuestion question,
            NegativeCacheType type,
            DnsMessage response
    ) {
        if (question == null || type == null || response == null
                || !response.answers().isEmpty()
                || (response.header().flags()
                        & AUTHORITATIVE_ANSWER_FLAG) == 0) {
            return false;
        }

        int rcode = response.header().flags() & RCODE_MASK;
        if ((type == NegativeCacheType.NXDOMAIN && rcode != 3)
                || (type == NegativeCacheType.NODATA && rcode != 0)) {
            return false;
        }

        DnsRecord soa = findSoa(response, question);
        if (soa == null) {
            return false;
        }
        long ttl = Math.min(
                SoaRecordUtil.negativeTtl(soa),
                maximumTtlSeconds
        );
        if (ttl <= 0) {
            return false;
        }

        DnsMessage normalized = negativeResponse(response, soa, ttl);
        store(key(question, type), normalized, ttl, null);
        return true;
    }

    /**
     * Stores one authenticated NSEC/NSEC3 negative outcome. Its lifetime is
     * bounded by the SOA negative TTL, proof RR TTLs, and proof expiration.
     */
    public synchronized boolean putValidated(
            DnsQuestion question,
            NegativeCacheType type,
            DnsMessage response,
            DnssecCacheProvenance provenance,
            Instant now
    ) {
        if (question == null || type == null || response == null
                || provenance == null || now == null
                || provenance.status() != DnssecStatus.SECURE
                || (provenance.proofKind() != DnssecProofKind.NSEC_DENIAL
                        && provenance.proofKind()
                                != DnssecProofKind.NSEC3_DENIAL)
                || !response.answers().isEmpty()
                || (response.header().flags()
                        & AUTHORITATIVE_ANSWER_FLAG) == 0) {
            return false;
        }
        int rcode = response.header().flags() & RCODE_MASK;
        if ((type == NegativeCacheType.NXDOMAIN && rcode != 3)
                || (type == NegativeCacheType.NODATA && rcode != 0)) {
            return false;
        }
        DnsRecord soa = findSoa(response, question);
        if (soa == null) {
            return false;
        }

        long proofSeconds = proofLifetimeSeconds(
                now,
                provenance.cryptographicExpiry()
        );
        if (proofSeconds <= 0) {
            return false;
        }
        long ttl = Math.min(
                Math.min(SoaRecordUtil.negativeTtl(soa), maximumTtlSeconds),
                proofSeconds
        );
        List<DnsRecord> authorities = validatedAuthorities(
                response,
                ttl,
                provenance.proofKind(),
                soa
        );
        if (authorities == null) {
            return false;
        }
        for (DnsRecord authority : authorities) {
            ttl = Math.min(ttl, authority.ttl());
        }
        if (ttl <= 0) {
            return false;
        }
        long finalTtl = ttl;
        List<DnsRecord> normalized = authorities.stream()
                .map(record -> CacheRecordSupport.copyWithTtl(
                        record,
                        finalTtl
                ))
                .toList();
        DnsMessage stored = negativeResponse(response, normalized);
        store(key(question, type), stored, finalTtl, provenance);
        return true;
    }

    /**
     * Legacy insertion shape retained for source compatibility. The entry is
     * still revalidated and its remaining wall-clock lifetime caps the SOA
     * TTL before it reaches the bounded cache.
     */
    @Deprecated(forRemoval = false)
    public synchronized void put(
            DnsQuestion question,
            NegativeCacheType type,
            NegativeCacheEntry entry
    ) {
        if (entry == null || entry.expired()) {
            return;
        }
        long remaining = entry.remainingTtl();
        if (remaining <= 0) {
            return;
        }
        DnsMessage source = entry.response();
        List<DnsRecord> boundedAuthorities = source.authorities().stream()
                .map(record -> CacheRecordSupport.copyWithTtl(
                        record,
                        Math.min(record.ttl(), remaining)
                ))
                .toList();
        put(
                question,
                type,
                new DnsMessage(
                        source.header(),
                        source.questions(),
                        source.answers(),
                        boundedAuthorities,
                        source.additionals(),
                        source.edns().orElse(null)
                )
        );
    }

    public synchronized int size() {
        return entries.size();
    }

    public synchronized void clear() {
        entries.clear();
    }

    public synchronized void invalidate(
            DnsQuestion question,
            NegativeCacheType type
    ) {
        entries.remove(key(question, type));
    }

    public synchronized void invalidateName(DnsQuestion question) {
        CanonicalDnsName name = CanonicalDnsName.from(question.name());
        int qclass = question.qclass();
        entries.keySet().removeIf(key -> key.qclass() == qclass
                && key.name().equals(name));
    }

    private void store(
            NegativeCacheKey key,
            DnsMessage response,
            long ttl,
            DnssecCacheProvenance provenance
    ) {
        if (!entries.containsKey(key) && entries.size() >= maximumEntries) {
            Map.Entry<NegativeCacheKey, StoredEntry> eldest =
                    entries.entrySet().iterator().next();
            entries.remove(eldest.getKey());
            observer.cacheEviction(ResolverObserver.CacheKind.NEGATIVE);
        }
        long now = ticker.getAsLong();
        entries.put(
                key,
                new StoredEntry(
                        response,
                        now,
                        CacheRecordSupport.durationNanos(ttl),
                        ttl,
                        provenance
                )
        );
    }

    private NegativeCacheKey key(
            DnsQuestion question,
            NegativeCacheType type
    ) {
        if (question == null || type == null) {
            throw new IllegalArgumentException(
                    "negative cache question and type must not be null"
            );
        }
        return new NegativeCacheKey(
                CanonicalDnsName.from(question.name()),
                type == NegativeCacheType.NXDOMAIN ? 0 : question.type(),
                question.qclass(),
                type
        );
    }

    private DnsRecord findSoa(
            DnsMessage response,
            DnsQuestion question
    ) {
        CanonicalDnsName questionName;
        try {
            questionName = CanonicalDnsName.from(question.name());
        } catch (IllegalArgumentException malformedQuestion) {
            return null;
        }
        DnsRecord selected = null;
        CanonicalDnsName selectedOwner = null;
        for (DnsRecord authority : response.authorities()) {
            if (authority.type() != TYPE_SOA
                    || authority.qclass() != question.qclass()) {
                continue;
            }
            try {
                CanonicalDnsName owner = CanonicalDnsName.from(
                        authority.name()
                );
                if (questionName.isAtOrBelow(owner)
                        && (selectedOwner == null
                                || owner.isAtOrBelow(selectedOwner))) {
                    selected = authority;
                    selectedOwner = owner;
                }
            } catch (IllegalArgumentException malformedOwner) {
                return null;
            }
        }
        return selected;
    }

    private DnsMessage negativeResponse(
            DnsMessage source,
            DnsRecord soa,
            long ttl
    ) {
        DnsRecord normalizedSoa = CacheRecordSupport.copyWithTtl(soa, ttl);
        DnsHeader header = new DnsHeader(
                source.header().id(),
                source.header().flags(),
                source.questions().size(),
                0,
                1,
                0
        );
        return new DnsMessage(
                header,
                source.questions(),
                List.of(),
                List.of(normalizedSoa),
                List.of()
        );
    }

    private DnsMessage negativeResponse(
            DnsMessage source,
            List<DnsRecord> authorities
    ) {
        DnsHeader header = new DnsHeader(
                source.header().id(),
                source.header().flags(),
                source.questions().size(),
                0,
                authorities.size(),
                0
        );
        return new DnsMessage(
                header,
                source.questions(),
                List.of(),
                authorities,
                List.of()
        );
    }

    private List<DnsRecord> validatedAuthorities(
            DnsMessage response,
            long ttlCap,
            DnssecProofKind proofKind,
            DnsRecord soa
    ) {
        int requiredDenialType = proofKind == DnssecProofKind.NSEC_DENIAL
                ? TYPE_NSEC
                : TYPE_NSEC3;
        CanonicalDnsName soaOwner;
        try {
            soaOwner = CanonicalDnsName.from(soa.name());
        } catch (IllegalArgumentException malformed) {
            return null;
        }

        List<DnsRecord> denials = new ArrayList<>();
        for (DnsRecord authority : response.authorities()) {
            if (authority.type() != requiredDenialType) {
                continue;
            }
            if (authority.qclass() != soa.qclass()) {
                return null;
            }
            try {
                CanonicalDnsName owner = CanonicalDnsName.from(
                        authority.name()
                );
                if (!owner.isAtOrBelow(soaOwner)) {
                    return null;
                }
                DnssecRdataCodec.decode(
                        requiredDenialType,
                        authority.rdata()
                );
            } catch (RuntimeException malformed) {
                return null;
            }
            denials.add(authority);
        }
        if (denials.isEmpty()) {
            return null;
        }

        List<ParsedSignature> parsedSignatures = new ArrayList<>();
        boolean soaSignature = false;
        for (DnsRecord authority : response.authorities()) {
            if (authority.type() != TYPE_RRSIG) {
                continue;
            }
            if (authority.qclass() != soa.qclass()) {
                return null;
            }
            RrsigRecordData signature;
            CanonicalDnsName owner;
            try {
                signature = (RrsigRecordData) DnssecRdataCodec.decode(
                        TYPE_RRSIG,
                        authority.rdata()
                );
                owner = CanonicalDnsName.from(authority.name());
            } catch (RuntimeException malformed) {
                return null;
            }
            boolean coversSoa = signature.typeCovered() == TYPE_SOA
                    && owner.equals(soaOwner);
            boolean potentiallyCoversDenial = signature.typeCovered()
                    == requiredDenialType;
            if (!coversSoa && !potentiallyCoversDenial) {
                continue;
            }
            soaSignature |= coversSoa;
            parsedSignatures.add(new ParsedSignature(
                    authority,
                    signature.typeCovered(),
                    owner
            ));
        }
        if (!soaSignature) {
            return null;
        }

        List<DnsRecord> coveredDenials = denials.stream()
                .filter(record -> parsedSignatures.stream().anyMatch(
                        signature -> signature.typeCovered()
                                == requiredDenialType
                                && signature.owner().equals(
                                        CanonicalDnsName.from(record.name())
                                )
                ))
                .toList();
        if (coveredDenials.isEmpty()) {
            return null;
        }
        List<DnsRecord> signatures = parsedSignatures.stream()
                .filter(signature -> (signature.typeCovered() == TYPE_SOA
                        && signature.owner().equals(soaOwner))
                        || (signature.typeCovered() == requiredDenialType
                        && coveredDenials.stream().anyMatch(
                                record -> signature.owner().equals(
                                        CanonicalDnsName.from(record.name())
                                )
                        )))
                .map(ParsedSignature::record)
                .toList();

        List<DnsRecord> selected = new ArrayList<>();
        selected.add(soa);
        selected.addAll(coveredDenials);
        selected.addAll(signatures);
        List<DnsRecord> bounded = new ArrayList<>(selected.size());
        for (DnsRecord authority : selected) {
            long ttl = CacheRecordSupport.effectiveTtl(
                    authority.ttl(),
                    ttlCap
            );
            if (ttl <= 0) {
                return null;
            }
            bounded.add(CacheRecordSupport.copyWithTtl(authority, ttl));
        }
        return List.copyOf(bounded);
    }

    private DnsMessage ageNegativeResponse(
            DnsMessage source,
            long remainingTtl
    ) {
        List<DnsRecord> authorities = source.authorities().stream()
                .map(record -> CacheRecordSupport.copyWithTtl(
                        record,
                        remainingTtl
                ))
                .toList();
        return new DnsMessage(
                source.header(),
                source.questions(),
                List.of(),
                authorities,
                List.of()
        );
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

    private record StoredEntry(
            DnsMessage response,
            long cachedAtNanos,
            long lifetimeNanos,
            long ttlSeconds,
            DnssecCacheProvenance provenance
    ) {
    }

    private record ParsedSignature(
            DnsRecord record,
            int typeCovered,
            CanonicalDnsName owner
    ) {
    }
}
