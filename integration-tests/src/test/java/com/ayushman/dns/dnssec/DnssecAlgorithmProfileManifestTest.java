package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

class DnssecAlgorithmProfileManifestTest {

    private static final String MANIFEST_PATH =
            "docs/security/dnssec-algorithm-profile-v1.md";

    private static final String ALGORITHM_REGISTRY_DIGEST =
            "5809e908acadd1113f2a877d14c83ecddd9621baa6d55dcecf7203e8d972aa15";

    private static final String DS_REGISTRY_DIGEST =
            "87e51021198e634d4d960d339fbd307be71014616ef2f5a0273096a5cea260e8";

    @Test
    void checkedInManifestAndProductionAllowListStayInSync()
            throws Exception {
        String manifest = Files.readString(
                repositoryRoot().resolve(MANIFEST_PATH)
        );
        DnssecAlgorithmProfile profile = DnssecAlgorithmProfile.current();

        assertEquals(
                manifestProfileId(manifest),
                profile.profileId()
        );
        assertEquals(
                manifestIds(
                        manifest,
                        "## Enabled signature algorithms",
                        "## Enabled DS digest algorithms"
                ),
                profile.supportedSignatureAlgorithms()
        );
        assertEquals(
                manifestIds(
                        manifest,
                        "## Enabled DS digest algorithms",
                        "## Deliberately unsupported registry requirements"
                ),
                profile.supportedDsDigestTypes()
        );

        assertEquals(
                Set.of(8, 13, 15),
                profile.supportedSignatureAlgorithms()
        );
        assertEquals(
                Set.of(2, 4),
                profile.supportedDsDigestTypes()
        );
        assertFalse(profile.ianaValidationRequirementsComplete());
        assertEquals(
                manifestRequirementIds(
                        manifest,
                        "Signature validation `MUST`"
                ),
                profile.unsupportedRequiredSignatureAlgorithms()
        );
        assertEquals(
                manifestRequirementIds(manifest, "DS validation `MUST`"),
                profile.unsupportedRequiredDsDigestTypes()
        );
        assertEquals(
                Set.of(5, 7, 10),
                profile.unsupportedRequiredSignatureAlgorithms()
        );
        assertEquals(
                Set.of(1),
                profile.unsupportedRequiredDsDigestTypes()
        );
        assertTrue(manifest.contains(
                "https://www.iana.org/assignments/dns-sec-alg-numbers/"
                        + "dns-sec-alg-numbers.xml"
        ));
        assertTrue(manifest.contains(
                "https://www.iana.org/assignments/ds-rr-types/"
                        + "ds-rr-types.xml"
        ));
        assertTrue(manifest.contains(ALGORITHM_REGISTRY_DIGEST));
        assertTrue(manifest.contains(DS_REGISTRY_DIGEST));
        assertTrue(manifest.contains(
                "Curated subset; not IANA implementation-requirement complete"
        ));
        assertTrue(manifest.contains("SHA256withECDSAinP1363Format"));
        assertTrue(manifest.contains(
                "https://www.rfc-editor.org/rfc/inline-errata/rfc8080.html"
        ));
    }

    private static String manifestProfileId(String manifest) {
        Matcher matcher = Pattern.compile(
                "(?m)^\\| Profile ID \\| `([^`]+)` \\|$"
        ).matcher(manifest);
        if (!matcher.find()) {
            throw new AssertionError("manifest has no profile ID");
        }
        return matcher.group(1);
    }

    private static Set<Integer> manifestIds(
            String manifest,
            String startHeading,
            String endHeading
    ) {
        int start = manifest.indexOf(startHeading);
        int end = manifest.indexOf(endHeading, start + startHeading.length());
        if (start < 0 || end < 0) {
            throw new AssertionError(
                    "manifest section is missing: " + startHeading
            );
        }

        Set<Integer> ids = new LinkedHashSet<>();
        Matcher matcher = Pattern.compile(
                "(?m)^\\| (\\d+) \\|"
        ).matcher(manifest.substring(start, end));
        while (matcher.find()) {
            ids.add(Integer.parseInt(matcher.group(1)));
        }
        return Set.copyOf(ids);
    }

    private static Set<Integer> manifestRequirementIds(
            String manifest,
            String classification
    ) {
        Matcher row = Pattern.compile(
                "(?m)^\\| " + Pattern.quote(classification)
                        + " \\| ([^|]+) \\|$"
        ).matcher(manifest);
        if (!row.find()) {
            throw new AssertionError(
                    "manifest requirement row is missing: " + classification
            );
        }

        Set<Integer> ids = new LinkedHashSet<>();
        Matcher id = Pattern.compile("(?:^|, )(\\d+) \\(")
                .matcher(row.group(1));
        while (id.find()) {
            ids.add(Integer.parseInt(id.group(1)));
        }
        return Set.copyOf(ids);
    }

    private static Path repositoryRoot() throws IOException {
        Path current = Path.of("").toAbsolutePath().normalize();
        while (current != null) {
            if (Files.isRegularFile(current.resolve("pom.xml"))
                    && Files.isRegularFile(
                            current.resolve("dns-core/pom.xml")
                    )
                    && Files.isRegularFile(
                            current.resolve("integration-tests/pom.xml")
                    )) {
                return current;
            }
            current = current.getParent();
        }
        throw new IOException("could not locate repository root");
    }
}
