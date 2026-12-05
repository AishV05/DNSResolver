package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

class IanaRootTrustAnchorLoaderTest {

    private static final Instant CURRENT_TIME =
            Instant.parse("2026-11-30T17:08:11Z");

    @Test
    void loadsTheTwoCurrentIanaAnchorsWithPinnedProvenance() {
        DnssecTrustAnchorSet set = IanaRootTrustAnchorLoader.load(
                Clock.fixed(CURRENT_TIME, ZoneOffset.UTC)
        );

        assertEquals("iana-root-trust-anchors-2026-11-30", set.manifestId());
        assertEquals(CURRENT_TIME, set.retrievedAt());
        assertEquals(CURRENT_TIME, set.evaluatedAt());
        assertEquals(
                Instant.parse("2024-11-05T19:23:41Z"),
                set.xmlLastModified()
        );
        assertEquals(
                "https://www.rfc-editor.org/rfc/rfc9718.html",
                set.specification().toString()
        );
        assertEquals(
                "https://data.iana.org/root-anchors/root-anchors.xml",
                set.xmlSource().toString()
        );
        assertEquals(
                "3ccaab38830025ee0a0f6c1f25769427544f81ea2865aa860468f3ef5278b908",
                set.xmlSha256()
        );
        assertEquals(
                "644e0e22842c6b7a57fda13d286941fd7449a179f0a3763578fa9a251d307dd1",
                set.cmsSignatureSha256()
        );
        assertEquals(
                "18ce7215812d1a2cad8d9d4d3d7c26f7235a9b5ec6f0c1e214e15230fd4f9e24",
                set.caBundleSha256()
        );
        assertEquals(
                "0C05FDD6-422C-4910-8ED6-430ED15E11C2",
                set.ianaContainerId()
        );
        assertTrue(set.cmsSignatureVerified());
        assertFalse(set.automaticUpdatesEnabled());
        assertTrue(set.cmsVerificationCommand().contains("-purpose any"));

        assertEquals(
                Set.of("Klajeyz", "Kmyv6jo"),
                set.anchors().stream()
                        .map(DnssecTrustAnchor::id)
                        .collect(java.util.stream.Collectors.toUnmodifiableSet())
        );
        assertEquals(
                Set.of(20326, 38696),
                set.anchors().stream()
                        .map(DnssecTrustAnchor::keyTag)
                        .collect(java.util.stream.Collectors.toUnmodifiableSet())
        );
        for (DnssecTrustAnchor anchor : set.anchors()) {
            assertEquals(".", anchor.zone().toString());
            assertEquals(1, anchor.dnsClass());
            assertEquals(8, anchor.algorithm());
            assertEquals(2, anchor.digestType());
            assertTrue(anchor.dnskey().isPresent());
            assertTrue(anchor.isActiveAt(CURRENT_TIME));
        }
    }

    @Test
    void validityBoundsAreInclusiveAtStartAndExclusiveAtEnd() {
        assertEquals(
                Set.of(19036),
                keyTagsAt(Instant.parse("2016-01-01T00:00:00Z"))
        );
        assertEquals(
                Set.of(19036, 20326),
                keyTagsAt(Instant.parse("2019-01-10T23:59:59Z"))
        );
        assertEquals(
                Set.of(20326),
                keyTagsAt(Instant.parse("2019-01-11T00:00:00Z"))
        );
        assertEquals(
                Set.of(20326),
                keyTagsAt(Instant.parse("2024-07-17T23:59:59Z"))
        );
        assertEquals(
                Set.of(20326, 38696),
                keyTagsAt(Instant.parse("2024-07-18T00:00:00Z"))
        );
    }

    @Test
    void failsClosedWhenNoPinnedAnchorIsActive() {
        assertThrows(
                DnssecTrustAnchorLoadException.class,
                () -> IanaRootTrustAnchorLoader.load(
                        Instant.parse("2010-07-14T23:59:59Z")
                )
        );
    }

    @Test
    void activeSetAndAnchorBytesAreImmutable() {
        DnssecTrustAnchorSet set = IanaRootTrustAnchorLoader.load(CURRENT_TIME);
        assertThrows(
                UnsupportedOperationException.class,
                () -> set.anchors().clear()
        );

        DnssecTrustAnchor anchor = set.anchors().get(0);
        byte[] original = anchor.digest();
        byte[] changed = anchor.digest();
        changed[0] ^= 0x7F;
        assertArrayEquals(original, anchor.digest());
    }

    @Test
    void rejectsAnyChangeToThePinnedResource() throws Exception {
        byte[] manifest = resourceBytes();
        assertEquals(
                IanaRootTrustAnchorLoader.PINNED_MANIFEST_SHA256,
                sha256(manifest)
        );
        manifest[manifest.length - 2] ^= 1;

        assertThrows(
                DnssecTrustAnchorLoadException.class,
                () -> IanaRootTrustAnchorLoader.parseAndVerify(
                        manifest,
                        IanaRootTrustAnchorLoader.PINNED_MANIFEST_SHA256,
                        CURRENT_TIME
                )
        );
    }

    @Test
    void rejectsDigestPublicKeyDisagreementAfterIntegrityCheck() throws Exception {
        String original = new String(resourceBytes(), StandardCharsets.UTF_8);
        String changed = original.replace(
                "e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d",
                "f06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d"
        );
        byte[] changedBytes = changed.getBytes(StandardCharsets.UTF_8);

        assertThrows(
                DnssecTrustAnchorLoadException.class,
                () -> IanaRootTrustAnchorLoader.parseAndVerify(
                        changedBytes,
                        sha256(changedBytes),
                        CURRENT_TIME
                )
        );
    }

    @Test
    void rejectsUnknownFieldsEvenWithARecomputedResourceHash()
            throws Exception {
        String original = new String(resourceBytes(), StandardCharsets.UTF_8);
        String changed = original.replace(
                "format=dnssec-root-trust-anchor-manifest-v1\n",
                "format=dnssec-root-trust-anchor-manifest-v1\nunknown=value\n"
        );
        byte[] changedBytes = changed.getBytes(StandardCharsets.UTF_8);

        assertThrows(
                DnssecTrustAnchorLoadException.class,
                () -> IanaRootTrustAnchorLoader.parseAndVerify(
                        changedBytes,
                        sha256(changedBytes),
                        CURRENT_TIME
                )
        );
    }

    @Test
    void modelRejectsDigestPublicKeyDisagreement() {
        DnssecTrustAnchor original = IanaRootTrustAnchorLoader
                .load(CURRENT_TIME)
                .anchors()
                .get(0);
        byte[] digest = original.digest();
        digest[0] ^= 1;
        DsRecordData mismatchedDs = new DsRecordData(
                original.keyTag(),
                original.algorithm(),
                original.digestType(),
                digest
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> new DnssecTrustAnchor(
                        original.id(),
                        original.zone(),
                        original.dnsClass(),
                        mismatchedDs,
                        original.validFrom(),
                        original.validUntil(),
                        original.dnskey()
                )
        );
    }

    @Test
    void modelRejectsMalformedValidityIntervals() {
        DnssecTrustAnchor original = IanaRootTrustAnchorLoader
                .load(CURRENT_TIME)
                .anchors()
                .get(0);

        assertThrows(
                IllegalArgumentException.class,
                () -> new DnssecTrustAnchor(
                        original.id(),
                        original.zone(),
                        original.dnsClass(),
                        original.ds(),
                        original.validFrom(),
                        Optional.of(original.validFrom()),
                        original.dnskey()
                )
        );
    }

    private static Set<Integer> keyTagsAt(Instant instant) {
        return IanaRootTrustAnchorLoader.load(instant)
                .anchors()
                .stream()
                .map(DnssecTrustAnchor::keyTag)
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    private static byte[] resourceBytes() throws IOException {
        try (InputStream stream = IanaRootTrustAnchorLoaderTest.class
                .getResourceAsStream(IanaRootTrustAnchorLoader.RESOURCE_PATH)) {
            if (stream == null) {
                throw new IOException("Pinned trust-anchor resource is missing");
            }
            return stream.readAllBytes();
        }
    }

    private static String sha256(byte[] value)
            throws NoSuchAlgorithmException {
        return HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(value)
        );
    }
}
