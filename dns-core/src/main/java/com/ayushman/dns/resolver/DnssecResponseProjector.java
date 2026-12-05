package com.ayushman.dns.resolver;

import java.util.List;
import java.util.Objects;

import com.ayushman.dns.dnssec.DnssecMode;
import com.ayushman.dns.dnssec.DnssecStatus;
import com.ayushman.dns.dnssec.DnssecValidationResult;
import com.ayushman.dns.protocol.DnsHeader;
import com.ayushman.dns.protocol.DnsMessage;
import com.ayushman.dns.protocol.DnsRecord;

/** Applies the local DNSSEC result to one client-facing DNS response. */
public final class DnssecResponseProjector {

    private static final int AUTHENTICATED_DATA = 0x0020;
    private static final int CHECKING_DISABLED = 0x0010;
    private static final int RCODE_MASK = 0x000F;
    private static final int SERVFAIL = 2;

    private DnssecResponseProjector() {
    }

    public static DnsMessage project(
            DnssecMode mode,
            DnsMessage clientQuery,
            DnsMessage resolvedResponse,
            DnssecValidationResult validation
    ) {
        Objects.requireNonNull(mode, "mode");
        Objects.requireNonNull(clientQuery, "clientQuery");
        Objects.requireNonNull(resolvedResponse, "resolvedResponse");
        if (clientQuery.questions().size() != 1) {
            throw new IllegalArgumentException(
                    "DNSSEC response projection requires one question"
            );
        }

        boolean clientCd = (clientQuery.header().flags()
                & CHECKING_DISABLED) != 0;
        if (mode == DnssecMode.REQUIRED && validation == null) {
            throw new IllegalArgumentException(
                    "required DNSSEC mode needs an explicit result"
            );
        }
        if (mode == DnssecMode.REQUIRED
                && !clientCd
                && validation.status() != DnssecStatus.SECURE
                && validation.status() != DnssecStatus.INSECURE) {
            return serverFailure(clientQuery);
        }

        DnsMessage sanitized = ResolverResponseFactory.fromUpstream(
                clientQuery,
                resolvedResponse
        );
        DnsMessage presented = presentDnssecRecords(sanitized, clientQuery);
        boolean dnssecAware = clientQuery.edns()
                .map(edns -> edns.dnssecOk())
                .orElse(false)
                || (clientQuery.header().flags() & AUTHENTICATED_DATA) != 0;
        boolean authenticated = mode == DnssecMode.REQUIRED
                && !clientCd
                && validation.status() == DnssecStatus.SECURE
                && dnssecAware;
        return withAuthenticatedData(presented, authenticated);
    }

    private static DnsMessage presentDnssecRecords(
            DnsMessage response,
            DnsMessage query
    ) {
        boolean dnssecOk = query.edns()
                .map(edns -> edns.dnssecOk())
                .orElse(false);
        if (dnssecOk) {
            return response;
        }
        int requestedType = query.questions().get(0).type();
        List<DnsRecord> answers = filter(
                response.answers(),
                requestedType
        );
        List<DnsRecord> authorities = filter(
                response.authorities(),
                requestedType
        );
        List<DnsRecord> additionals = filter(
                response.additionals(),
                requestedType
        );
        return new DnsMessage(
                new DnsHeader(
                        response.header().id(),
                        response.header().flags(),
                        response.questions().size(),
                        answers.size(),
                        authorities.size(),
                        additionals.size()
                ),
                response.questions(),
                answers,
                authorities,
                additionals
        );
    }

    private static List<DnsRecord> filter(
            List<DnsRecord> records,
            int requestedType
    ) {
        return records.stream()
                .filter(record -> !isDnssecType(record.type())
                        || record.type() == requestedType)
                .toList();
    }

    private static boolean isDnssecType(int type) {
        return type == 43
                || type == 46
                || type == 47
                || type == 48
                || type == 50
                || type == 51
                || type == 59
                || type == 60;
    }

    private static DnsMessage withAuthenticatedData(
            DnsMessage response,
            boolean authenticated
    ) {
        int flags = response.header().flags() & ~AUTHENTICATED_DATA;
        if (authenticated) {
            flags |= AUTHENTICATED_DATA;
        }
        return new DnsMessage(
                new DnsHeader(
                        response.header().id(),
                        flags,
                        response.questions().size(),
                        response.answers().size(),
                        response.authorities().size(),
                        response.additionals().size()
                ),
                response.questions(),
                response.answers(),
                response.authorities(),
                response.additionals()
        );
    }

    private static DnsMessage serverFailure(DnsMessage query) {
        DnsMessage base = ResolverResponseFactory.fromUpstream(
                query,
                new DnsMessage(
                        new DnsHeader(
                                0,
                                SERVFAIL & RCODE_MASK,
                                query.questions().size(),
                                0,
                                0,
                                0
                        ),
                        query.questions(),
                        List.of(),
                        List.of(),
                        List.of()
                )
        );
        return withAuthenticatedData(base, false);
    }
}
