package com.ayushman.dns.dnssec;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/** Loads the reviewed, classpath-pinned IANA root trust-anchor manifest. */
public final class IanaRootTrustAnchorLoader {

    static final String RESOURCE_PATH =
            "/com/ayushman/dns/dnssec/iana-root-trust-anchors-v1.manifest";
    static final String PINNED_MANIFEST_SHA256 =
            "c85b83ba382de7723e402b211d8e813e753edf40303f2f6fb4d722d7e295b5d2";

    private static final String FORMAT =
            "dnssec-root-trust-anchor-manifest-v1";
    private static final String RFC_URL =
            "https://www.rfc-editor.org/rfc/rfc9718.html";
    private static final String XML_URL =
            "https://data.iana.org/root-anchors/root-anchors.xml";
    private static final String CMS_URL =
            "https://data.iana.org/root-anchors/root-anchors.p7s";
    private static final String CA_BUNDLE_URL =
            "https://data.iana.org/root-anchors/icannbundle.pem";
    private static final String IANA_CONTAINER_SOURCE =
            "http://data.iana.org/root-anchors/root-anchors.xml";
    private static final int INTERNET_CLASS = 1;
    private static final int MAX_MANIFEST_BYTES = 16 * 1024;
    private static final int MAX_ANCHORS = 16;
    private static final Pattern KEY = Pattern.compile("[a-z0-9.-]+");
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern MANIFEST_ID = Pattern.compile(
            "iana-root-trust-anchors-[0-9]{4}-[0-9]{2}-[0-9]{2}"
    );
    private static final List<String> HEADER_KEYS = List.of(
            "format",
            "manifest-id",
            "retrieved-at",
            "xml-last-modified",
            "zone",
            "dns-class",
            "automatic-rfc5011-updates",
            "rfc",
            "xml-url",
            "xml-sha256",
            "cms-url",
            "cms-sha256",
            "ca-bundle-url",
            "ca-bundle-sha256",
            "cms-verification-command",
            "cms-verification-result",
            "iana-container-id",
            "iana-container-source",
            "anchor-count"
    );
    private static final List<String> ANCHOR_FIELDS = List.of(
            "id",
            "valid-from",
            "valid-until",
            "key-tag",
            "algorithm",
            "digest-type",
            "digest",
            "flags",
            "public-key"
    );

    private IanaRootTrustAnchorLoader() {
    }

    /**
     * Loads anchors active at the instant supplied by the caller's clock.
     * This method never performs network I/O or mutates RFC 5011 state.
     */
    public static DnssecTrustAnchorSet load(Clock clock) {
        Objects.requireNonNull(clock, "clock");
        return load(clock.instant());
    }

    /**
     * Loads anchors active at {@code evaluationTime} from the pinned resource.
     * This method never performs network I/O or reads an external file path.
     */
    public static DnssecTrustAnchorSet load(Instant evaluationTime) {
        Objects.requireNonNull(evaluationTime, "evaluationTime");
        byte[] manifest = readPinnedResource();
        return parseAndVerify(
                manifest,
                PINNED_MANIFEST_SHA256,
                evaluationTime
        );
    }

    static DnssecTrustAnchorSet parseAndVerify(
            byte[] manifest,
            String expectedSha256,
            Instant evaluationTime
    ) {
        Objects.requireNonNull(manifest, "manifest");
        Objects.requireNonNull(expectedSha256, "expectedSha256");
        Objects.requireNonNull(evaluationTime, "evaluationTime");

        if (manifest.length == 0 || manifest.length > MAX_MANIFEST_BYTES) {
            throw failed("Pinned manifest has an invalid byte length");
        }
        requireSha256(expectedSha256, "expected manifest SHA-256");
        byte[] expected = HexFormat.of().parseHex(expectedSha256);
        byte[] actual = sha256(manifest);
        if (!MessageDigest.isEqual(expected, actual)) {
            throw failed("Pinned manifest SHA-256 does not match");
        }

        Map<String, String> fields = parseStrictFields(manifest);
        requireValue(fields, "format", FORMAT);
        String manifestId = require(fields, "manifest-id");
        if (!MANIFEST_ID.matcher(manifestId).matches()) {
            throw failed("manifest-id is not canonical");
        }

        Instant retrievedAt = parseInstant(
                require(fields, "retrieved-at"),
                "retrieved-at"
        );
        Instant xmlLastModified = parseInstant(
                require(fields, "xml-last-modified"),
                "xml-last-modified"
        );
        if (xmlLastModified.isAfter(retrievedAt)) {
            throw failed("XML last-modified time follows retrieval time");
        }

        requireValue(fields, "zone", ".");
        int dnsClass = parseUnsigned(
                require(fields, "dns-class"),
                0xFFFF,
                "dns-class"
        );
        if (dnsClass != INTERNET_CLASS) {
            throw failed("IANA root anchors must use DNS class IN");
        }
        requireValue(fields, "automatic-rfc5011-updates", "false");
        URI specification = requireExactUri(fields, "rfc", RFC_URL);
        URI xmlSource = requireExactUri(fields, "xml-url", XML_URL);
        String xmlSha256 = requireSha256(
                require(fields, "xml-sha256"),
                "xml-sha256"
        );
        URI cmsSource = requireExactUri(fields, "cms-url", CMS_URL);
        String cmsSha256 = requireSha256(
                require(fields, "cms-sha256"),
                "cms-sha256"
        );
        URI caBundleSource = requireExactUri(
                fields,
                "ca-bundle-url",
                CA_BUNDLE_URL
        );
        String caBundleSha256 = requireSha256(
                require(fields, "ca-bundle-sha256"),
                "ca-bundle-sha256"
        );
        String cmsVerificationCommand = require(
                fields,
                "cms-verification-command"
        );
        requireValue(fields, "cms-verification-result", "successful");
        String containerId = require(fields, "iana-container-id");
        URI containerSource = requireExactUri(
                fields,
                "iana-container-source",
                IANA_CONTAINER_SOURCE
        );

        int anchorCount = parseUnsigned(
                require(fields, "anchor-count"),
                MAX_ANCHORS,
                "anchor-count"
        );
        if (anchorCount == 0) {
            throw failed("anchor-count must be positive");
        }
        requireExactKeyOrder(fields, anchorCount);

        DnssecCanonicalName zone;
        try {
            zone = DnssecCanonicalName.fromPresentation(
                    require(fields, "zone")
            );
        } catch (RuntimeException exception) {
            throw failed("zone is not a canonical DNS name", exception);
        }

        List<DnssecTrustAnchor> allAnchors = new ArrayList<>(anchorCount);
        Set<String> ids = new HashSet<>();
        Set<String> dsIdentities = new HashSet<>();
        for (int index = 0; index < anchorCount; index++) {
            DnssecTrustAnchor anchor = parseAnchor(
                    fields,
                    index,
                    zone,
                    dnsClass
            );
            if (!ids.add(anchor.id())) {
                throw failed("Duplicate trust-anchor id: " + anchor.id());
            }
            String identity = anchor.keyTag() + ":" + anchor.algorithm()
                    + ":" + anchor.digestType() + ":"
                    + HexFormat.of().formatHex(anchor.digest());
            if (!dsIdentities.add(identity)) {
                throw failed("Duplicate trust-anchor DS: " + anchor.id());
            }
            allAnchors.add(anchor);
        }

        List<DnssecTrustAnchor> activeAnchors = allAnchors.stream()
                .filter(anchor -> anchor.isActiveAt(evaluationTime))
                .toList();
        if (activeAnchors.isEmpty()) {
            throw failed(
                    "Pinned manifest has no anchor active at "
                            + evaluationTime
            );
        }

        return new DnssecTrustAnchorSet(
                manifestId,
                retrievedAt,
                xmlLastModified,
                evaluationTime,
                specification,
                xmlSource,
                xmlSha256,
                cmsSource,
                cmsSha256,
                caBundleSource,
                caBundleSha256,
                cmsVerificationCommand,
                containerId,
                containerSource,
                activeAnchors
        );
    }

    private static DnssecTrustAnchor parseAnchor(
            Map<String, String> fields,
            int index,
            DnssecCanonicalName zone,
            int dnsClass
    ) {
        String prefix = "anchor." + index + ".";
        String id = require(fields, prefix + "id");
        Instant validFrom = parseInstant(
                require(fields, prefix + "valid-from"),
                prefix + "valid-from"
        );
        String validUntilText = require(fields, prefix + "valid-until");
        Instant validUntil = "-".equals(validUntilText)
                ? null
                : parseInstant(validUntilText, prefix + "valid-until");
        int keyTag = parseUnsigned(
                require(fields, prefix + "key-tag"),
                0xFFFF,
                prefix + "key-tag"
        );
        int algorithm = parseUnsigned(
                require(fields, prefix + "algorithm"),
                0xFF,
                prefix + "algorithm"
        );
        int digestType = parseUnsigned(
                require(fields, prefix + "digest-type"),
                0xFF,
                prefix + "digest-type"
        );

        DnssecAlgorithmProfile profile = DnssecAlgorithmProfile.current();
        if (!profile.supportsSignatureAlgorithm(algorithm)
                || !profile.supportsDsDigestType(digestType)) {
            throw failed(
                    "Trust anchor is unsupported by the pinned algorithm"
                            + " profile: " + id
            );
        }

        byte[] digest = parseLowerHex(
                require(fields, prefix + "digest"),
                prefix + "digest"
        );
        int expectedDigestLength = switch (digestType) {
            case DnssecAlgorithmProfile.DS_SHA256 -> 32;
            case DnssecAlgorithmProfile.DS_SHA384 -> 48;
            default -> throw failed(
                    "Trust-anchor digest length is unknown: " + id
            );
        };
        if (digest.length != expectedDigestLength) {
            throw failed("Trust-anchor digest length is invalid: " + id);
        }
        DsRecordData ds = new DsRecordData(
                keyTag,
                algorithm,
                digestType,
                digest
        );

        String flagsText = require(fields, prefix + "flags");
        String publicKeyText = require(fields, prefix + "public-key");
        DnskeyRecordData dnskey = null;
        if ("-".equals(flagsText) != "-".equals(publicKeyText)) {
            throw failed(
                    "Trust-anchor flags and public key must appear together: "
                            + id
            );
        }
        if (!"-".equals(publicKeyText)) {
            int flags = parseUnsigned(
                    flagsText,
                    0xFFFF,
                    prefix + "flags"
            );
            byte[] publicKey = parseBase64(
                    publicKeyText,
                    prefix + "public-key"
            );
            if (publicKey.length == 0
                    || publicKey.length
                            > DnssecValidationLimits.DEFAULT_MAX_KEY_BYTES) {
                throw failed("Trust-anchor public key length is invalid: " + id);
            }
            dnskey = new DnskeyRecordData(
                    flags,
                    DnskeyRecordData.DNSSEC_PROTOCOL,
                    algorithm,
                    publicKey
            );
            DnssecCheckResult comparison = DnssecDsDigest.check(
                    zone.presentation(),
                    ds,
                    dnskey,
                    profile,
                    new DnssecCryptoBudget(DnssecValidationLimits.defaults())
            );
            if (!comparison.valid()) {
                throw failed(
                        "Trust-anchor public key does not match its DS: " + id
                );
            }
        }

        try {
            return new DnssecTrustAnchor(
                    id,
                    zone,
                    dnsClass,
                    ds,
                    validFrom,
                    java.util.Optional.ofNullable(validUntil),
                    java.util.Optional.ofNullable(dnskey)
            );
        } catch (RuntimeException exception) {
            throw failed("Trust-anchor entry is invalid: " + id, exception);
        }
    }

    private static byte[] readPinnedResource() {
        try (InputStream stream = IanaRootTrustAnchorLoader.class
                .getResourceAsStream(RESOURCE_PATH)) {
            if (stream == null) {
                throw failed("Pinned trust-anchor resource is missing");
            }
            byte[] bytes = stream.readNBytes(MAX_MANIFEST_BYTES + 1);
            if (bytes.length > MAX_MANIFEST_BYTES) {
                throw failed("Pinned trust-anchor resource is too large");
            }
            return bytes;
        } catch (IOException exception) {
            throw failed(
                    "Pinned trust-anchor resource could not be read",
                    exception
            );
        }
    }

    private static Map<String, String> parseStrictFields(byte[] manifest) {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(manifest))
                    .toString();
        } catch (CharacterCodingException exception) {
            throw failed("Pinned manifest is not valid UTF-8", exception);
        }
        if (!text.endsWith("\n") || text.indexOf('\r') >= 0) {
            throw failed("Pinned manifest must use LF-terminated lines");
        }
        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);
            if (character != '\n'
                    && (character < 0x20 || character > 0x7E)) {
                throw failed("Pinned manifest must contain ASCII text only");
            }
        }

        Map<String, String> fields = new LinkedHashMap<>();
        String[] lines = text.substring(0, text.length() - 1)
                .split("\n", -1);
        for (String line : lines) {
            int separator = line.indexOf('=');
            if (separator <= 0 || separator == line.length() - 1) {
                throw failed("Pinned manifest contains a malformed line");
            }
            String key = line.substring(0, separator);
            String value = line.substring(separator + 1);
            if (!KEY.matcher(key).matches()
                    || !key.equals(key.strip())
                    || !value.equals(value.strip())) {
                throw failed("Pinned manifest field is not canonical: " + key);
            }
            if (fields.putIfAbsent(key, value) != null) {
                throw failed("Pinned manifest contains duplicate field: " + key);
            }
        }
        return fields;
    }

    private static void requireExactKeyOrder(
            Map<String, String> fields,
            int anchorCount
    ) {
        List<String> expected = new ArrayList<>(
                HEADER_KEYS.size() + anchorCount * ANCHOR_FIELDS.size()
        );
        expected.addAll(HEADER_KEYS);
        for (int index = 0; index < anchorCount; index++) {
            for (String field : ANCHOR_FIELDS) {
                expected.add("anchor." + index + "." + field);
            }
        }
        if (!expected.equals(List.copyOf(fields.keySet()))) {
            throw failed(
                    "Pinned manifest fields are missing, unknown, or out of order"
            );
        }
    }

    private static String require(Map<String, String> fields, String key) {
        String value = fields.get(key);
        if (value == null) {
            throw failed("Pinned manifest field is missing: " + key);
        }
        return value;
    }

    private static void requireValue(
            Map<String, String> fields,
            String key,
            String expected
    ) {
        if (!expected.equals(require(fields, key))) {
            throw failed("Pinned manifest field is invalid: " + key);
        }
    }

    private static String requireSha256(String value, String name) {
        if (!SHA256.matcher(value).matches()) {
            throw failed(name + " must be lowercase SHA-256 hex");
        }
        return value;
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException exception) {
            throw failed("JCA does not provide SHA-256", exception);
        }
    }

    private static Instant parseInstant(String value, String name) {
        try {
            Instant parsed = Instant.parse(value);
            if (!parsed.toString().equals(value)) {
                throw failed(name + " must use canonical UTC form");
            }
            return parsed;
        } catch (DateTimeParseException exception) {
            throw failed(name + " is not an RFC 3339 instant", exception);
        }
    }

    private static int parseUnsigned(
            String value,
            int maximum,
            String name
    ) {
        if (value.isEmpty()
                || (value.length() > 1 && value.charAt(0) == '0')) {
            throw failed(name + " is not a canonical unsigned integer");
        }
        for (int index = 0; index < value.length(); index++) {
            if (!Character.isDigit(value.charAt(index))) {
                throw failed(name + " is not a canonical unsigned integer");
            }
        }
        try {
            int parsed = Integer.parseInt(value);
            if (parsed < 0 || parsed > maximum) {
                throw failed(name + " is outside its permitted range");
            }
            return parsed;
        } catch (NumberFormatException exception) {
            throw failed(name + " is outside its permitted range", exception);
        }
    }

    private static byte[] parseLowerHex(String value, String name) {
        if (value.isEmpty()
                || (value.length() & 1) != 0
                || !value.matches("[0-9a-f]+")) {
            throw failed(name + " is not canonical lowercase hex");
        }
        try {
            return HexFormat.of().parseHex(value);
        } catch (IllegalArgumentException exception) {
            throw failed(name + " is not valid hex", exception);
        }
    }

    private static byte[] parseBase64(String value, String name) {
        try {
            byte[] decoded = Base64.getDecoder().decode(value);
            if (!Base64.getEncoder().encodeToString(decoded).equals(value)) {
                throw failed(name + " is not canonical Base64");
            }
            return decoded;
        } catch (IllegalArgumentException exception) {
            throw failed(name + " is not valid Base64", exception);
        }
    }

    private static URI requireExactUri(
            Map<String, String> fields,
            String key,
            String expected
    ) {
        requireValue(fields, key, expected);
        try {
            return URI.create(expected);
        } catch (IllegalArgumentException exception) {
            throw failed("Pinned URI is invalid: " + key, exception);
        }
    }

    private static DnssecTrustAnchorLoadException failed(String message) {
        return new DnssecTrustAnchorLoadException(message);
    }

    private static DnssecTrustAnchorLoadException failed(
            String message,
            Throwable cause
    ) {
        return new DnssecTrustAnchorLoadException(message, cause);
    }
}
