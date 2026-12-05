package com.ayushman.dns.dnssec;

import java.net.URI;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/** Immutable active trust anchors plus their pinned publication provenance. */
public final class DnssecTrustAnchorSet {

    private final String manifestId;
    private final Instant retrievedAt;
    private final Instant xmlLastModified;
    private final Instant evaluatedAt;
    private final URI specification;
    private final URI xmlSource;
    private final String xmlSha256;
    private final URI cmsSignatureSource;
    private final String cmsSignatureSha256;
    private final URI caBundleSource;
    private final String caBundleSha256;
    private final String cmsVerificationCommand;
    private final String ianaContainerId;
    private final URI ianaContainerSource;
    private final List<DnssecTrustAnchor> anchors;

    DnssecTrustAnchorSet(
            String manifestId,
            Instant retrievedAt,
            Instant xmlLastModified,
            Instant evaluatedAt,
            URI specification,
            URI xmlSource,
            String xmlSha256,
            URI cmsSignatureSource,
            String cmsSignatureSha256,
            URI caBundleSource,
            String caBundleSha256,
            String cmsVerificationCommand,
            String ianaContainerId,
            URI ianaContainerSource,
            List<DnssecTrustAnchor> anchors
    ) {
        this.manifestId = requireText(manifestId, "manifestId");
        this.retrievedAt = Objects.requireNonNull(
                retrievedAt,
                "retrievedAt"
        );
        this.xmlLastModified = Objects.requireNonNull(
                xmlLastModified,
                "xmlLastModified"
        );
        this.evaluatedAt = Objects.requireNonNull(
                evaluatedAt,
                "evaluatedAt"
        );
        this.specification = Objects.requireNonNull(
                specification,
                "specification"
        );
        this.xmlSource = Objects.requireNonNull(xmlSource, "xmlSource");
        this.xmlSha256 = requireText(xmlSha256, "xmlSha256");
        this.cmsSignatureSource = Objects.requireNonNull(
                cmsSignatureSource,
                "cmsSignatureSource"
        );
        this.cmsSignatureSha256 = requireText(
                cmsSignatureSha256,
                "cmsSignatureSha256"
        );
        this.caBundleSource = Objects.requireNonNull(
                caBundleSource,
                "caBundleSource"
        );
        this.caBundleSha256 = requireText(
                caBundleSha256,
                "caBundleSha256"
        );
        this.cmsVerificationCommand = requireText(
                cmsVerificationCommand,
                "cmsVerificationCommand"
        );
        this.ianaContainerId = requireText(
                ianaContainerId,
                "ianaContainerId"
        );
        this.ianaContainerSource = Objects.requireNonNull(
                ianaContainerSource,
                "ianaContainerSource"
        );
        this.anchors = List.copyOf(
                Objects.requireNonNull(anchors, "anchors")
        );

        if (this.anchors.isEmpty()) {
            throw new IllegalArgumentException(
                    "An active trust-anchor set must not be empty"
            );
        }
        Set<String> ids = new HashSet<>();
        for (DnssecTrustAnchor anchor : this.anchors) {
            if (!anchor.isActiveAt(this.evaluatedAt)) {
                throw new IllegalArgumentException(
                        "Trust anchor is inactive at evaluation time: "
                                + anchor.id()
                );
            }
            if (!ids.add(anchor.id())) {
                throw new IllegalArgumentException(
                        "Duplicate trust-anchor id: " + anchor.id()
                );
            }
        }
    }

    public String manifestId() {
        return manifestId;
    }

    public Instant retrievedAt() {
        return retrievedAt;
    }

    public Instant xmlLastModified() {
        return xmlLastModified;
    }

    public Instant evaluatedAt() {
        return evaluatedAt;
    }

    public URI specification() {
        return specification;
    }

    public URI xmlSource() {
        return xmlSource;
    }

    public String xmlSha256() {
        return xmlSha256;
    }

    public URI cmsSignatureSource() {
        return cmsSignatureSource;
    }

    public String cmsSignatureSha256() {
        return cmsSignatureSha256;
    }

    public URI caBundleSource() {
        return caBundleSource;
    }

    public String caBundleSha256() {
        return caBundleSha256;
    }

    public String cmsVerificationCommand() {
        return cmsVerificationCommand;
    }

    public boolean cmsSignatureVerified() {
        return true;
    }

    public String ianaContainerId() {
        return ianaContainerId;
    }

    public URI ianaContainerSource() {
        return ianaContainerSource;
    }

    /** Automatic RFC 5011 mutation is deliberately outside this pinned set. */
    public boolean automaticUpdatesEnabled() {
        return false;
    }

    public List<DnssecTrustAnchor> anchors() {
        return anchors;
    }

    private static String requireText(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value;
    }
}
