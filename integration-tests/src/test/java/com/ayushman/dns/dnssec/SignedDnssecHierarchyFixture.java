package com.ayushman.dns.dnssec;

import java.net.InetAddress;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import org.xbill.DNS.ARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.DNSKEYRecord;
import org.xbill.DNS.DNSSEC;
import org.xbill.DNS.DSRecord;
import org.xbill.DNS.NSEC3Record;
import org.xbill.DNS.NSECRecord;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.RRSIGRecord;
import org.xbill.DNS.RRset;
import org.xbill.DNS.Type;
import org.xbill.DNS.utils.base32;

/**
 * Offline DNSSEC material for contract tests only.
 *
 * <p>The embedded private keys are deliberately small, test-only RSA keys.
 * They must never be copied into production resources or release artifacts.
 * The fixture signs records with RSA/SHA-256 because its PKCS#1 v1.5
 * signatures are reproducible for fixed input, unlike randomized ECDSA
 * signatures.</p>
 */
final class SignedDnssecHierarchyFixture {

    static final Instant VALIDATION_INSTANT =
            Instant.parse("2026-11-25T00:00:00Z");

    static final Clock VALIDATION_CLOCK =
            Clock.fixed(VALIDATION_INSTANT, ZoneOffset.UTC);

    static final Name ROOT = absolute(".");

    static final Name TEST = absolute("test.");

    static final Name EXAMPLE = absolute("example.test.");

    static final Name WWW = absolute("www.example.test.");

    static final Name ALIAS = absolute("alias.example.test.");

    static final Name OTHER = absolute("other.test.");

    static final Name OTHER_WWW = absolute("www.other.test.");

    static final Name ABSENT = absolute("absent.example.test.");

    static final Name UNSIGNED = absolute("unsigned.test.");

    static final Name WILDCARD = absolute("*.example.test.");

    static final Name WILDCARD_QUERY =
            absolute("host.example.test.");

    static final Name DISTINCT_NSEC3_QUERY =
            absolute("q0.example.test.");

    static final Name PRIVATE_ALGORITHM_NAME =
            absolute("fixture.invalid.");

    private static final long TTL = 300;

    private static final Instant VALID_FROM =
            VALIDATION_INSTANT.minusSeconds(3_600);

    private static final Instant VALID_UNTIL =
            VALIDATION_INSTANT.plusSeconds(86_400);

    private static final byte[] NSEC3_SALT =
            new byte[] {0x12, 0x34};

    private static final String BASE32HEX_ALPHABET =
            "0123456789ABCDEFGHIJKLMNOPQRSTUV";

    private static final String ROOT_CURRENT_PRIVATE_KEY =
            "MIICdwIBADANBgkqhkiG9w0BAQEFAASCAmEwggJdAgEAAoGBAOkLEGu/hy4F2Y1pqrEpUPMcF2Aa8vSOLMCuCPNedP0c34FuSiBANVhO1e86C6pc2K/tdcs87PyXcR/hsKB8UywPG3bwgor99rQafPbbZhUsI7ZESZuBegF2nZRXlYCX3BGWgRtooj8igdDujt4peLs/Pk/3AZXCeOWwTgLYnSJ7AgMBAAECgYBVqzeSJIpxJL1g+uNA1Uto037UWZPOyyUwf8nSjXq8QYz4a67cRD5YBEMo+lGngxI1Ojn/SJpmENYJPlJL7Og1qo3MFd2fl5uWM6KnZW7exLgCsMuUZuKWVR4riXtTorqwaKgRHg4FOl/eWkU+INfR2DbpYrvgMRLZjv+XGzO4YQJBAPgLfbSl1aKcvQ+x34OzA9ONT+ldqUdmA0/fie5D8jM2isOEt9BiIgPKhQNoEwBTUaIic43Fn/k8+M1SOUfJQBcCQQDwhGff6I0tf6WHPDQzodoCs08DFbbzUfNGBQ61Pgj+nOhVrgkqr1qIn6ghAhDuALQJkgEd53leF6RFSFBxYys9AkAh37/dCcCxImKXYB08KRhera+6GPZjL8VIBSkbBuBuqgYtSVSo+p3WkrOzkWT26Gn/kGDjfZepO/BmadI0wYElAkEAzKh+EyM47lxNp7Ns3/p7Hg0h0IgrswQqs4weJc7xrGYrtKxwlGe967+fOucdLMhgajxYwu9ycMRBPcr42GMAKQJBAJ8Z9lhSHRqG9J1P0blgaUbKvL/1lQ6w+s0pGcAQ3fn+p6jX5muWCE7pVWV9qeA2Qt6bYUr8tyQom5cKHiBU3xU=";

    private static final String ROOT_NEXT_PRIVATE_KEY =
            "MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAMPnTlJ26FbIDpVTH1CKKn3OzcxjDq3qwnHk9D+fRxDibEL/1HOO7ncoHNrjzRSJJwVRoYCGa+gP4whgh/+0hPwfjKT76Elw75gN+aE2YIsufBZPJc/WZ0kNA3YiSZ9DyCt3gtLWqwKTjFoSwX8M87/FTAQByuErYfigus9jqudJAgMBAAECgYAWK8JgcNago6mK2spregePD22ZGQjbQ/tXmnrODH+leIqaFov7vAxe7eo+F5PpJBCHeJKXkh76N3oRQ6OAm/SExWFF5azRpa+PnhupQKHJFdepSJ/sMbwu0IiFlqu5Tvhyz69sWE+ZSFaniQwrA4FynDwUL25zSEfIxJmX8vAWkQJBAO3TLsSMYjyBz+Xk2jPShtf/M6rEzDpDEuGaVCEl06U6dPrfSicOhK39OqLTMmETsbC4P7o94VDyiTUWoitjhH0CQQDS3/imv+rYk5DOMZXQyEndUDfZu4T8LzzOajLXXZMg23LmuxKDx1+yr4l6gLYXpoxq13iji/B3/s9k7tB1eSO9AkBaEYTAwznhGHiX5FgPEEgpPWlf3zBJUGWyMzRxaVYCWWU8LZxztjfhfOncCIgn48GD4AOikRToBzKXfH7mV8YxAkAVwfo76k1m70Lfo4obsq68YQyCMLD1/EG/4oFAa21E1J+0YtT0N9wN6cK7mxAuvIZ8d6MA7O1w1B++AE4N8OPZAkEAqjnF4lMWwHO1dOvtbD5A+J/bf1tXyQbIW6FKvHCNoA7FllrR+GoB91hfqnU5LoN1swOmMpgE5pawTNQlgkhGrw==";

    private static final String TEST_PRIVATE_KEY =
            "MIICdwIBADANBgkqhkiG9w0BAQEFAASCAmEwggJdAgEAAoGBAMPzv8YOIWvidNHIwu1utfSiJQ9mc8HXfgl3qtqpCofR65lVcboR71O+eMGB4p+AFnuLv5RlGplIOryKdPS5uZMNbDGVdTHN948+snISmpYsaa9St8m0+LyUllr/f9kKzkv6PFy4xM0WXY8DSK/PwhnU+Q+AW3Il6JYSnBzSbMQlAgMBAAECgYEAuo0/oVXomaZR4ztH4PXKwujvcXbvc7ctpePIxD206dN/gk5nZGcYu1iV7Fw0nfc68En+jU+oABBU4xTJ/gcnVNz8sF+XIMwxNHfI42eUs0tb7N0Pz+obI8c26nxwXK+zUDXTUP6ZsaNKAuCiSbsFSpAV+mRTQmoEn/y838zfHcECQQD4EXmdlCP5XnPRnGtZoreMlgTqp9nVMG0OlYGIKv5a3D7kF7o3LXU+xtQRrPs1d2B8WEHCfO0BVyZlJqDoWY+1AkEAyjevfpAcsLeU6aC2OS7nbNEusj3+WZa2uKTjviVsOsFDLiGeq5QmZpjXtieb4XZ+IC48sLhv18ixD9eAyi/IsQJAfuqh6Cc0yI60fteibLe9ZOYUGeJKprIh+cYwAXTNsbrhSl2BXl2ZkMa1FV4FIHO1H6kf69tyfq8R68p5pKa9yQJBALjWLZOCJrdhFrx2KhoaxW6xxf0mrVc2a85a6dDkZAlQnheMo3wx7ufYzVOy4Mk1hhPkL5VZAOI8j5vrX81v4AECQFuufLnPHxcMMkQJ1T28pxmqLIK8INmi0WEMezaUn7U/FzQHmXK7QyJUEHPDOdtQ+cPThV4WD4YdV9DU5v73BUU=";

    private static final String EXAMPLE_PRIVATE_KEY =
            "MIICeQIBADANBgkqhkiG9w0BAQEFAASCAmMwggJfAgEAAoGBAKmF1+cNRS/HZnfn2TbOobdWnWZGNdfUYMRObxtQydYh6RvK/8FC7IwAqks/pUrGkQjJLwXGMnEHrolrDZtzTafBJVBDD5ZdvoKOO8Z77ShQN6IvflarC6TPlDLe/utFyYTSut6Am8SobXqD58vsDwN4RMrKePa9RZ9GHNSRo47nAgMBAAECgYEAmB1QsbRXq9raWKfDYomh1Pi0vkwsDmI0/pF+41zn7+x31wed3RYnWi1SobkXofRxuheEyUKiioghFo/oIuAhAfvGYZnGaIvd8J031QtPFZ3PXK4+cHlUhi+rPXhtGmJN9x3mtMGRg68oXkPSP8XyutbA9/ngPoPpXhP6iqqnC9ECQQDTpbSmtrd9WSPHbyh4dj/9+L8k64Iv9BjS6LkLIe/aFBy2kRroB/iShZhk0vj/2Nc9rqovrVYsV63mku8FaU7pAkEAzQxGuf810WNnonp4hMNrinsOFDhDLhDpBxA/gA1uEd6gIdlmkzwYmEsWSQbaEeC7pMi+U7TRqCDYW6p7alNtTwJBAIFrY6NKObvJpWpPm7TFwm3ADMo7xPkjz4Ywzu5yyyNUhxZQdt6J+UNHtB97Ls3sP/o081aCLR6iYvGKyeRKN/kCQQCjyHaGAvB9/CS/h4vUoDO6PWiVhgtDNIat+bB/HDsbUvQdlYV1fb83hmKamjp9pUC88wvz2K7O2M15CsfhuhnJAkEAqFAMBVBc7VygD0fsYV8xq3y+2xaepwqjYU9XM62EDjgsKT1hEgMkS5gPPqkME1BVW8OwnkIIXrKLNz8C9VH2Pw==";

    private SignedDnssecHierarchyFixture() {
    }

    static List<FixtureCase> cases() {
        return buildCases();
    }

    static List<byte[]> privateKeyEncodings() {
        return List.of(
                decode(ROOT_CURRENT_PRIVATE_KEY),
                decode(ROOT_NEXT_PRIVATE_KEY),
                decode(TEST_PRIVATE_KEY),
                decode(EXAMPLE_PRIVATE_KEY)
        );
    }

    static byte[] privateAlgorithmIdentifierWire() {
        return PRIVATE_ALGORITHM_NAME.toWireCanonical();
    }

    static List<SignedRrset> mixedDirectAndWildcardCandidates() {
        try {
            SigningKey example = signingKey(
                    EXAMPLE,
                    EXAMPLE_PRIVATE_KEY
            );
            RRset received = addressRrset(WILDCARD_QUERY, 81);
            SignedRrset direct = signed(
                    "direct-owner-candidate",
                    received,
                    example,
                    VALID_FROM,
                    VALID_UNTIL,
                    SignatureExpectation.VALID_AT_CLOCK
            );

            RRset wildcardSource = addressRrset(WILDCARD, 81);
            RRSIGRecord wildcardSignature = DNSSEC.sign(
                    wildcardSource,
                    example.dnskey(),
                    example.privateKey(),
                    VALID_FROM,
                    VALID_UNTIL
            );
            SignedRrset wildcard = new SignedRrset(
                    "wildcard-candidate",
                    received,
                    example.dnskey(),
                    withOwner(wildcardSignature, WILDCARD_QUERY),
                    SignatureExpectation.VALID_AT_CLOCK
            );
            return List.of(wildcard, direct);
        } catch (Exception exception) {
            throw new IllegalStateException(
                    "Could not construct mixed DNSSEC candidates",
                    exception
            );
        }
    }

    static SignedRrset rootSignedLeafAnswer() {
        try {
            SigningKey root = signingKey(
                    ROOT,
                    ROOT_CURRENT_PRIVATE_KEY
            );
            return signed(
                    "root-signed-leaf-answer",
                    addressRrset(WWW, 80),
                    root,
                    VALID_FROM,
                    VALID_UNTIL,
                    SignatureExpectation.VALID_AT_CLOCK
            );
        } catch (Exception exception) {
            throw new IllegalStateException(
                    "Could not construct root-signed leaf answer",
                    exception
            );
        }
    }

    private static List<FixtureCase> buildCases() {
        try {
            SigningKey rootCurrent = signingKey(
                    ROOT,
                    ROOT_CURRENT_PRIVATE_KEY
            );
            SigningKey rootNext = signingKey(
                    ROOT,
                    ROOT_NEXT_PRIVATE_KEY
            );
            SigningKey testKey = signingKey(TEST, TEST_PRIVATE_KEY);
            SigningKey exampleKey = signingKey(
                    EXAMPLE,
                    EXAMPLE_PRIVATE_KEY
            );
            SigningKey otherKey = signingKey(
                    OTHER,
                    EXAMPLE_PRIVATE_KEY
            );

            BaseChain base = baseChain(
                    rootCurrent,
                    testKey,
                    exampleKey,
                    null
            );

            List<FixtureCase> cases = new ArrayList<>();
            cases.add(securePositive(base, rootCurrent, exampleKey));
            cases.add(secureCnameChain(
                    base,
                    rootCurrent,
                    testKey,
                    exampleKey,
                    otherKey
            ));
            cases.add(authenticatedInsecureDelegation(
                    rootCurrent,
                    testKey
            ));
            cases.add(tamperedSignature(base, rootCurrent, exampleKey));
            cases.add(dsMismatch(
                    rootCurrent,
                    rootNext,
                    testKey,
                    exampleKey
            ));
            cases.add(missingSignature(base, rootCurrent, exampleKey));
            cases.add(expiredSignature(base, rootCurrent, exampleKey));
            cases.add(futureSignature(base, rootCurrent, exampleKey));
            cases.add(secureWildcard(base, rootCurrent, exampleKey));
            cases.add(secureNsecDenial(base, rootCurrent, exampleKey));
            cases.add(secureNsec3Denial(base, rootCurrent, exampleKey));
            cases.add(twoAnchorRollover(
                    rootCurrent,
                    rootNext,
                    testKey,
                    exampleKey
            ));
            cases.add(unsupportedAlgorithm(
                    rootCurrent,
                    testKey
            ));
            return List.copyOf(cases);
        } catch (Exception exception) {
            throw new IllegalStateException(
                    "Could not construct deterministic DNSSEC fixtures",
                    exception
            );
        }
    }

    private static FixtureCase securePositive(
            BaseChain base,
            SigningKey root,
            SigningKey example
    ) throws Exception {
        RRset answer = addressRrset(WWW, 80);
        SignedRrset terminal = signed(
                "positive-answer",
                answer,
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        return fixture(
                "secure-positive",
                ExpectedStatus.SECURE,
                ExpectedReason.NONE,
                WWW,
                List.of(root.dnskey()),
                append(base.evidence(), terminal),
                base.bindings(),
                DenialKind.NONE,
                false
        );
    }

    private static FixtureCase authenticatedInsecureDelegation(
            SigningKey root,
            SigningKey test
    ) throws Exception {
        DSRecord testDs = dsFor(TEST, test.dnskey());
        List<SignedRrset> evidence = new ArrayList<>();
        evidence.add(signed(
                "root-dnskey",
                new RRset(root.dnskey()),
                root,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "root-to-test-ds",
                new RRset(testDs),
                root,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "test-dnskey",
                new RRset(test.dnskey()),
                test,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));

        RRset delegation = new RRset(new NSRecord(
                UNSIGNED,
                DClass.IN,
                TTL,
                absolute("ns1.unsigned.test.")
        ));
        evidence.add(signed(
                "unsigned-delegation-ns",
                delegation,
                test,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));

        RRset noDsProof = new RRset(new NSECRecord(
                UNSIGNED,
                DClass.IN,
                TTL,
                absolute("zzz.test."),
                new int[] {Type.NS, Type.RRSIG, Type.NSEC}
        ));
        evidence.add(signed(
                "authenticated-no-ds-proof",
                noDsProof,
                test,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(new SignedRrset(
                "unsigned-child-answer",
                addressRrset(absolute("www.unsigned.test."), 82),
                null,
                null,
                SignatureExpectation.UNSIGNED_BY_CONTRACT
        ));

        return fixture(
                "authenticated-insecure-delegation",
                ExpectedStatus.INSECURE,
                ExpectedReason.AUTHENTICATED_UNSIGNED_DELEGATION,
                absolute("www.unsigned.test."),
                List.of(root.dnskey()),
                evidence,
                List.of(new DsBinding(
                        "root-to-test",
                        testDs,
                        test.dnskey(),
                        true
                )),
                DenialKind.NSEC,
                false
        );
    }

    private static FixtureCase secureCnameChain(
            BaseChain base,
            SigningKey root,
            SigningKey test,
            SigningKey example,
            SigningKey other
    ) throws Exception {
        DSRecord otherDs = dsFor(OTHER, other.dnskey());
        List<SignedRrset> evidence = new ArrayList<>(base.evidence());
        evidence.add(signed(
                "test-to-other-ds",
                new RRset(otherDs),
                test,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "other-dnskey",
                new RRset(other.dnskey()),
                other,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "cross-zone-cname",
                new RRset(new CNAMERecord(
                        ALIAS,
                        DClass.IN,
                        TTL,
                        OTHER_WWW
                )),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "cross-zone-terminal",
                addressRrset(OTHER_WWW, 83),
                other,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));

        List<DsBinding> bindings = new ArrayList<>(base.bindings());
        bindings.add(new DsBinding(
                "test-to-other",
                otherDs,
                other.dnskey(),
                true
        ));
        return fixture(
                "secure-cross-zone-cname",
                ExpectedStatus.SECURE,
                ExpectedReason.NONE,
                ALIAS,
                List.of(root.dnskey()),
                evidence,
                bindings,
                DenialKind.NONE,
                false
        );
    }

    private static FixtureCase tamperedSignature(
            BaseChain base,
            SigningKey root,
            SigningKey example
    ) throws Exception {
        RRset answer = addressRrset(WWW, 80);
        SignedRrset valid = signed(
                "tampered-answer",
                answer,
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        SignedRrset tampered = new SignedRrset(
                valid.role(),
                valid.records(),
                valid.signingKey(),
                tamper(valid.signature()),
                SignatureExpectation.INVALID_SIGNATURE
        );
        return fixture(
                "tampered-signature",
                ExpectedStatus.BOGUS,
                ExpectedReason.SIGNATURE_VERIFICATION_FAILED,
                WWW,
                List.of(root.dnskey()),
                append(base.evidence(), tampered),
                base.bindings(),
                DenialKind.NONE,
                false
        );
    }

    private static FixtureCase dsMismatch(
            SigningKey root,
            SigningKey rootNext,
            SigningKey test,
            SigningKey example
    ) throws Exception {
        DNSKEYRecord wrongExampleKey = dnskey(
                EXAMPLE,
                rootNext.privateKey()
        );
        DSRecord wrongDs = dsFor(EXAMPLE, wrongExampleKey);
        BaseChain mismatch = baseChain(root, test, example, wrongDs);
        SignedRrset answer = signed(
                "positive-answer-behind-ds-mismatch",
                addressRrset(WWW, 80),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        return fixture(
                "ds-mismatch",
                ExpectedStatus.BOGUS,
                ExpectedReason.DS_DIGEST_MISMATCH,
                WWW,
                List.of(root.dnskey()),
                append(mismatch.evidence(), answer),
                mismatch.bindings(),
                DenialKind.NONE,
                false
        );
    }

    private static FixtureCase missingSignature(
            BaseChain base,
            SigningKey root,
            SigningKey example
    ) throws Exception {
        SignedRrset answer = new SignedRrset(
                "missing-answer-rrsig",
                addressRrset(WWW, 80),
                example.dnskey(),
                null,
                SignatureExpectation.MISSING
        );
        return fixture(
                "missing-rrsig",
                ExpectedStatus.BOGUS,
                ExpectedReason.MISSING_SIGNATURE,
                WWW,
                List.of(root.dnskey()),
                append(base.evidence(), answer),
                base.bindings(),
                DenialKind.NONE,
                false
        );
    }

    private static FixtureCase expiredSignature(
            BaseChain base,
            SigningKey root,
            SigningKey example
    ) throws Exception {
        SignedRrset answer = signed(
                "expired-answer-rrsig",
                addressRrset(WWW, 80),
                example,
                VALIDATION_INSTANT.minusSeconds(7_200),
                VALIDATION_INSTANT.minusSeconds(3_600),
                SignatureExpectation.EXPIRED
        );
        return fixture(
                "expired-rrsig",
                ExpectedStatus.BOGUS,
                ExpectedReason.SIGNATURE_EXPIRED,
                WWW,
                List.of(root.dnskey()),
                append(base.evidence(), answer),
                base.bindings(),
                DenialKind.NONE,
                false
        );
    }

    private static FixtureCase futureSignature(
            BaseChain base,
            SigningKey root,
            SigningKey example
    ) throws Exception {
        SignedRrset answer = signed(
                "future-answer-rrsig",
                addressRrset(WWW, 80),
                example,
                VALIDATION_INSTANT.plusSeconds(3_600),
                VALIDATION_INSTANT.plusSeconds(7_200),
                SignatureExpectation.NOT_YET_VALID
        );
        return fixture(
                "not-yet-valid-rrsig",
                ExpectedStatus.BOGUS,
                ExpectedReason.SIGNATURE_NOT_YET_VALID,
                WWW,
                List.of(root.dnskey()),
                append(base.evidence(), answer),
                base.bindings(),
                DenialKind.NONE,
                false
        );
    }

    private static FixtureCase secureWildcard(
            BaseChain base,
            SigningKey root,
            SigningKey example
    ) throws Exception {
        RRset wildcardSource = addressRrset(WILDCARD, 81);
        RRSIGRecord wildcardSignature = DNSSEC.sign(
                wildcardSource,
                example.dnskey(),
                example.privateKey(),
                VALID_FROM,
                VALID_UNTIL
        );
        SignedRrset answer = new SignedRrset(
                "wildcard-answer",
                addressRrset(WILDCARD_QUERY, 81),
                example.dnskey(),
                withOwner(wildcardSignature, WILDCARD_QUERY),
                SignatureExpectation.VALID_AT_CLOCK
        );
        SignedRrset nextCloserProof = signed(
                "wildcard-next-closer-proof",
                new RRset(new NSECRecord(
                        WILDCARD,
                        DClass.IN,
                        TTL,
                        WWW,
                        new int[] {
                                Type.A,
                                Type.RRSIG,
                                Type.NSEC
                        }
                )),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        SignedRrset dnameNoDataProof = signed(
                "wildcard-dname-nodata-proof",
                new RRset(new NSECRecord(
                        WILDCARD,
                        DClass.IN,
                        TTL,
                        WWW,
                        new int[] {
                                Type.DNAME,
                                Type.RRSIG,
                                Type.NSEC
                        }
                )),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        List<SignedRrset> evidence = new ArrayList<>(base.evidence());
        evidence.add(answer);
        evidence.add(nextCloserProof);
        evidence.add(dnameNoDataProof);
        return fixture(
                "secure-wildcard",
                ExpectedStatus.SECURE,
                ExpectedReason.NONE,
                WILDCARD_QUERY,
                List.of(root.dnskey()),
                evidence,
                base.bindings(),
                DenialKind.NSEC,
                true
        );
    }

    private static FixtureCase secureNsecDenial(
            BaseChain base,
            SigningKey root,
            SigningKey example
    ) throws Exception {
        RRset denial = new RRset(new NSECRecord(
                EXAMPLE,
                DClass.IN,
                TTL,
                WWW,
                new int[] {
                        Type.NS,
                        Type.SOA,
                        Type.RRSIG,
                        Type.NSEC,
                        Type.DNSKEY
                }
        ));
        SignedRrset proof = signed(
                "nsec-nxdomain-proof",
                denial,
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        return fixture(
                "secure-nsec-nxdomain",
                ExpectedStatus.SECURE,
                ExpectedReason.NONE,
                ABSENT,
                List.of(root.dnskey()),
                append(base.evidence(), proof),
                base.bindings(),
                DenialKind.NSEC,
                false
        );
    }

    private static FixtureCase secureNsec3Denial(
            BaseChain base,
            SigningKey root,
            SigningKey example
    ) throws Exception {
        SignedRrset closestEncloser = signed(
                "nsec3-closest-encloser-proof",
                new RRset(exactNsec3Record(EXAMPLE)),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        SignedRrset nextCloser = signed(
                "nsec3-next-closer-proof",
                new RRset(coveringNsec3Record(ABSENT)),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        SignedRrset wildcard = signed(
                "nsec3-wildcard-proof",
                new RRset(coveringNsec3Record(WILDCARD)),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        SignedRrset optOutWildcard = signed(
                "nsec3-optout-wildcard-proof",
                new RRset(coveringNsec3Record(
                        WILDCARD,
                        Nsec3RecordData.OPT_OUT_FLAG
                )),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        SignedRrset distinctNextCloser = signed(
                "nsec3-distinct-next-closer-proof",
                new RRset(coveringNsec3Record(DISTINCT_NSEC3_QUERY)),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        SignedRrset wildcardDname = signed(
                "nsec3-wildcard-dname-nodata-proof",
                new RRset(exactWildcardDnameNsec3Record()),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        SignedRrset wildcardDnameNextCloser = signed(
                "nsec3-wildcard-dname-next-closer-proof",
                new RRset(coveringWildcardDnameNsec3Record(WILDCARD_QUERY)),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        );
        List<SignedRrset> evidence = new ArrayList<>(base.evidence());
        evidence.add(closestEncloser);
        evidence.add(nextCloser);
        evidence.add(wildcard);
        evidence.add(optOutWildcard);
        evidence.add(distinctNextCloser);
        evidence.add(wildcardDname);
        evidence.add(wildcardDnameNextCloser);
        return fixture(
                "secure-nsec3-nxdomain",
                ExpectedStatus.SECURE,
                ExpectedReason.NONE,
                ABSENT,
                List.of(root.dnskey()),
                evidence,
                base.bindings(),
                DenialKind.NSEC3,
                false
        );
    }

    private static FixtureCase twoAnchorRollover(
            SigningKey rootCurrent,
            SigningKey rootNext,
            SigningKey test,
            SigningKey example
    ) throws Exception {
        RRset rootKeys = new RRset(
                rootCurrent.dnskey(),
                rootNext.dnskey()
        );
        DSRecord testDs = dsFor(TEST, test.dnskey());
        RRset testDelegation = new RRset(testDs);
        List<SignedRrset> evidence = new ArrayList<>();
        evidence.add(signed(
                "rollover-root-dnskey-current",
                rootKeys,
                rootCurrent,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "rollover-root-dnskey-next",
                rootKeys,
                rootNext,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "rollover-test-ds-current",
                testDelegation,
                rootCurrent,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "rollover-test-ds-next",
                testDelegation,
                rootNext,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));

        DSRecord exampleDs = dsFor(EXAMPLE, example.dnskey());
        evidence.add(signed(
                "test-dnskey",
                new RRset(test.dnskey()),
                test,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "test-to-example-ds",
                new RRset(exampleDs),
                test,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "example-dnskey",
                new RRset(example.dnskey()),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "positive-answer",
                addressRrset(WWW, 80),
                example,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));

        return fixture(
                "two-anchor-rollover",
                ExpectedStatus.SECURE,
                ExpectedReason.NONE,
                WWW,
                List.of(rootCurrent.dnskey(), rootNext.dnskey()),
                evidence,
                List.of(
                        new DsBinding(
                                "root-to-test",
                                testDs,
                                test.dnskey(),
                                true
                        ),
                        new DsBinding(
                                "test-to-example",
                                exampleDs,
                                example.dnskey(),
                                true
                        )
                ),
                DenialKind.NONE,
                false
        );
    }

    private static FixtureCase unsupportedAlgorithm(
            SigningKey root,
            SigningKey test
    ) throws Exception {
        DNSKEYRecord unsupported = new DNSKEYRecord(
                EXAMPLE,
                DClass.IN,
                TTL,
                DNSKEYRecord.Flags.ZONE_KEY,
                DNSKEYRecord.Protocol.DNSSEC,
                DNSSEC.Algorithm.PRIVATEDNS,
                privateAlgorithmPayload(new byte[] {
                        0x01,
                        0x02,
                        0x03,
                        0x04
                })
        );
        DSRecord testDs = dsFor(TEST, test.dnskey());
        DSRecord unsupportedDs = dsFor(EXAMPLE, unsupported);

        List<SignedRrset> evidence = new ArrayList<>();
        evidence.add(signed(
                "root-dnskey",
                new RRset(root.dnskey()),
                root,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "root-to-test-ds",
                new RRset(testDs),
                root,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "test-dnskey",
                new RRset(test.dnskey()),
                test,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        evidence.add(signed(
                "test-to-unsupported-example-ds",
                new RRset(unsupportedDs),
                test,
                VALID_FROM,
                VALID_UNTIL,
                SignatureExpectation.VALID_AT_CLOCK
        ));
        RRset unsupportedDnskey = new RRset(unsupported);
        evidence.add(new SignedRrset(
                "unsupported-example-dnskey",
                unsupportedDnskey,
                unsupported,
                unsupportedSignature(unsupportedDnskey, unsupported),
                SignatureExpectation.UNSUPPORTED_ALGORITHM
        ));
        RRset answerRecords = addressRrset(WWW, 80);
        SignedRrset answer = new SignedRrset(
                "unsupported-algorithm-answer",
                answerRecords,
                unsupported,
                unsupportedSignature(answerRecords, unsupported),
                SignatureExpectation.UNSUPPORTED_ALGORITHM
        );
        evidence.add(answer);
        return fixture(
                "unsupported-algorithm",
                ExpectedStatus.INDETERMINATE,
                ExpectedReason.UNSUPPORTED_ALGORITHM,
                WWW,
                List.of(root.dnskey()),
                evidence,
                List.of(
                        new DsBinding(
                                "root-to-test",
                                testDs,
                                test.dnskey(),
                                true
                        ),
                        new DsBinding(
                                "test-to-unsupported-example",
                                unsupportedDs,
                                unsupported,
                                true
                        )
                ),
                DenialKind.NONE,
                false
        );
    }

    private static BaseChain baseChain(
            SigningKey root,
            SigningKey test,
            SigningKey example,
            DSRecord exampleDsOverride
    ) throws Exception {
        DSRecord testDs = dsFor(TEST, test.dnskey());
        DSRecord exampleDs = exampleDsOverride == null
                ? dsFor(EXAMPLE, example.dnskey())
                : exampleDsOverride;

        List<SignedRrset> evidence = List.of(
                signed(
                        "root-dnskey",
                        new RRset(root.dnskey()),
                        root,
                        VALID_FROM,
                        VALID_UNTIL,
                        SignatureExpectation.VALID_AT_CLOCK
                ),
                signed(
                        "root-to-test-ds",
                        new RRset(testDs),
                        root,
                        VALID_FROM,
                        VALID_UNTIL,
                        SignatureExpectation.VALID_AT_CLOCK
                ),
                signed(
                        "test-dnskey",
                        new RRset(test.dnskey()),
                        test,
                        VALID_FROM,
                        VALID_UNTIL,
                        SignatureExpectation.VALID_AT_CLOCK
                ),
                signed(
                        "test-to-example-ds",
                        new RRset(exampleDs),
                        test,
                        VALID_FROM,
                        VALID_UNTIL,
                        SignatureExpectation.VALID_AT_CLOCK
                ),
                signed(
                        "example-dnskey",
                        new RRset(example.dnskey()),
                        example,
                        VALID_FROM,
                        VALID_UNTIL,
                        SignatureExpectation.VALID_AT_CLOCK
                )
        );
        return new BaseChain(
                evidence,
                List.of(
                        new DsBinding(
                                "root-to-test",
                                testDs,
                                test.dnskey(),
                                true
                        ),
                        new DsBinding(
                                "test-to-example",
                                exampleDs,
                                example.dnskey(),
                                exampleDsOverride == null
                        )
                )
        );
    }

    private static FixtureCase fixture(
            String id,
            ExpectedStatus status,
            ExpectedReason reason,
            Name questionName,
            List<DNSKEYRecord> trustAnchors,
            List<SignedRrset> evidence,
            List<DsBinding> bindings,
            DenialKind denialKind,
            boolean wildcard
    ) {
        return new FixtureCase(
                id,
                status,
                reason,
                VALIDATION_CLOCK,
                questionName,
                List.copyOf(trustAnchors),
                List.copyOf(evidence),
                List.copyOf(bindings),
                denialKind,
                wildcard
        );
    }

    private static SignedRrset signed(
            String role,
            RRset rrset,
            SigningKey signingKey,
            Instant inception,
            Instant expiration,
            SignatureExpectation expectation
    ) throws DNSSEC.DNSSECException {
        RRSIGRecord signature = DNSSEC.sign(
                rrset,
                signingKey.dnskey(),
                signingKey.privateKey(),
                inception,
                expiration
        );
        return new SignedRrset(
                role,
                rrset,
                signingKey.dnskey(),
                signature,
                expectation
        );
    }

    private static RRSIGRecord unsupportedSignature(
            RRset rrset,
            DNSKEYRecord signingKey
    ) {
        return new RRSIGRecord(
                rrset.getName(),
                rrset.getDClass(),
                rrset.getTTL(),
                rrset.getType(),
                signingKey.getAlgorithm(),
                rrset.getTTL(),
                VALID_UNTIL,
                VALID_FROM,
                signingKey.getFootprint(),
                signingKey.getName(),
                privateAlgorithmPayload(new byte[] {
                        0x55,
                        0x21,
                        0x0A,
                        0x08,
                        0x13,
                        0x34,
                        0x02,
                        0x01
                })
        );
    }

    private static byte[] privateAlgorithmPayload(byte[] opaque) {
        byte[] identifier = privateAlgorithmIdentifierWire();
        byte[] payload = java.util.Arrays.copyOf(
                identifier,
                identifier.length + opaque.length
        );
        System.arraycopy(
                opaque,
                0,
                payload,
                identifier.length,
                opaque.length
        );
        return payload;
    }

    private static RRSIGRecord tamper(RRSIGRecord original) {
        byte[] signature = original.getSignature();
        signature[signature.length - 1] ^= 0x01;
        return copySignature(
                original,
                original.getName(),
                signature
        );
    }

    private static RRSIGRecord withOwner(
            RRSIGRecord original,
            Name owner
    ) {
        return (RRSIGRecord) original.withName(owner);
    }

    private static RRSIGRecord copySignature(
            RRSIGRecord original,
            Name owner,
            byte[] signature
    ) {
        return new RRSIGRecord(
                owner,
                original.getDClass(),
                original.getTTL(),
                original.getTypeCovered(),
                original.getAlgorithm(),
                original.getOrigTTL(),
                original.getExpire(),
                original.getTimeSigned(),
                original.getFootprint(),
                original.getSigner(),
                signature
        );
    }

    private static DSRecord dsFor(Name owner, DNSKEYRecord key) {
        return new DSRecord(
                owner,
                DClass.IN,
                TTL,
                DSRecord.Digest.SHA256,
                key
        );
    }

    static byte[] nsec3Hash(Name name) throws Exception {
        NSEC3Record hasher = new NSEC3Record(
                hashedOwner(new byte[20]),
                DClass.IN,
                TTL,
                NSEC3Record.SHA1_DIGEST_ID,
                0,
                0,
                NSEC3_SALT,
                new byte[20],
                new int[] {Type.RRSIG, Type.NSEC3}
        );
        return hasher.hashName(name);
    }

    static byte[] nsec3OwnerHash(NSEC3Record record) {
        return new base32(
                BASE32HEX_ALPHABET,
                false,
                false
        ).fromString(record.getName().getLabelString(0));
    }

    static boolean nsec3Covers(NSEC3Record record, byte[] hash) {
        byte[] owner = nsec3OwnerHash(record);
        byte[] next = record.getNext();
        int ownerToNext = java.util.Arrays.compareUnsigned(owner, next);
        int ownerToHash = java.util.Arrays.compareUnsigned(owner, hash);
        int hashToNext = java.util.Arrays.compareUnsigned(hash, next);

        if (ownerToNext < 0) {
            return ownerToHash < 0 && hashToNext < 0;
        }
        if (ownerToNext > 0) {
            return ownerToHash < 0 || hashToNext < 0;
        }
        return ownerToHash != 0;
    }

    static boolean nsecCovers(NSECRecord record, Name name) {
        int ownerToNext = record.getName().compareTo(record.getNext());
        int ownerToName = record.getName().compareTo(name);
        int nameToNext = name.compareTo(record.getNext());

        if (ownerToNext < 0) {
            return ownerToName < 0 && nameToNext < 0;
        }
        if (ownerToNext > 0) {
            return ownerToName < 0 || nameToNext < 0;
        }
        return ownerToName != 0;
    }

    private static NSEC3Record exactNsec3Record(Name existingName)
            throws Exception {
        List<HashedOwner> ring = nsec3Ring(false);
        for (int index = 0; index < ring.size(); index++) {
            HashedOwner current = ring.get(index);
            if (!current.name().equals(existingName)) {
                continue;
            }
            HashedOwner next = ring.get((index + 1) % ring.size());
            return nsec3Record(
                    current.hash(),
                    next.hash(),
                    nsec3Types(current.name())
            );
        }
        throw new IllegalArgumentException(
                "Name is not part of the fixture NSEC3 ring: "
                        + existingName
        );
    }

    private static NSEC3Record coveringNsec3Record(Name missingName)
            throws Exception {
        return coveringNsec3Record(missingName, 0);
    }

    private static NSEC3Record coveringNsec3Record(
            Name missingName,
            int flags
    ) throws Exception {
        byte[] missingHash = nsec3Hash(missingName);
        List<HashedOwner> ring = nsec3Ring(false);
        for (int index = 0; index < ring.size(); index++) {
            HashedOwner current = ring.get(index);
            HashedOwner next = ring.get((index + 1) % ring.size());
            NSEC3Record candidate = nsec3Record(
                    current.hash(),
                    next.hash(),
                    flags,
                    nsec3Types(current.name())
            );
            if (nsec3Covers(candidate, missingHash)) {
                return candidate;
            }
        }
        throw new IllegalStateException(
                "Fixture NSEC3 ring does not cover " + missingName
        );
    }

    private static NSEC3Record exactWildcardDnameNsec3Record()
            throws Exception {
        List<HashedOwner> ring = nsec3Ring(true);
        for (int index = 0; index < ring.size(); index++) {
            HashedOwner current = ring.get(index);
            if (!current.name().equals(WILDCARD)) {
                continue;
            }
            HashedOwner next = ring.get((index + 1) % ring.size());
            return nsec3Record(
                    current.hash(),
                    next.hash(),
                    0,
                    wildcardDnameNsec3Types(current.name())
            );
        }
        throw new IllegalStateException("Wildcard is absent from NSEC3 ring");
    }

    private static NSEC3Record coveringWildcardDnameNsec3Record(
            Name missingName
    ) throws Exception {
        byte[] missingHash = nsec3Hash(missingName);
        List<HashedOwner> ring = nsec3Ring(true);
        for (int index = 0; index < ring.size(); index++) {
            HashedOwner current = ring.get(index);
            HashedOwner next = ring.get((index + 1) % ring.size());
            NSEC3Record candidate = nsec3Record(
                    current.hash(),
                    next.hash(),
                    0,
                    wildcardDnameNsec3Types(current.name())
            );
            if (nsec3Covers(candidate, missingHash)) {
                return candidate;
            }
        }
        throw new IllegalStateException(
                "Wildcard DNAME NSEC3 ring does not cover " + missingName
        );
    }

    private static List<HashedOwner> nsec3Ring(boolean wildcardDname)
            throws Exception {
        List<HashedOwner> owners = new ArrayList<>();
        List<Name> names = new ArrayList<>(List.of(
                EXAMPLE, WWW, absolute("ns1.example.test.")
        ));
        if (wildcardDname) {
            names.add(WILDCARD);
        }
        for (Name name : names) {
            owners.add(new HashedOwner(name, nsec3Hash(name)));
        }
        owners.sort((left, right) -> java.util.Arrays.compareUnsigned(
                left.hash(),
                right.hash()
        ));
        return List.copyOf(owners);
    }

    private static NSEC3Record nsec3Record(
            byte[] ownerHash,
            byte[] nextHash,
            int[] types
    ) {
        return nsec3Record(ownerHash, nextHash, 0, types);
    }

    private static NSEC3Record nsec3Record(
            byte[] ownerHash,
            byte[] nextHash,
            int flags,
            int[] types
    ) {
        return new NSEC3Record(
                hashedOwner(ownerHash),
                DClass.IN,
                TTL,
                NSEC3Record.SHA1_DIGEST_ID,
                flags,
                0,
                NSEC3_SALT,
                nextHash,
                types
        );
    }

    private static Name hashedOwner(byte[] hash) {
        String label = new base32(
                BASE32HEX_ALPHABET,
                false,
                false
        ).toString(hash);
        return absolute(label + ".example.test.");
    }

    private static int[] nsec3Types(Name owner) {
        if (owner.equals(EXAMPLE)) {
            return new int[] {
                    Type.NS,
                    Type.SOA,
                    Type.RRSIG,
                    Type.DNSKEY,
                    Type.NSEC3PARAM
            };
        }
        return new int[] {Type.A, Type.RRSIG};
    }

    private static int[] wildcardDnameNsec3Types(Name owner) {
        return owner.equals(WILDCARD)
                ? new int[] {Type.DNAME, Type.RRSIG}
                : nsec3Types(owner);
    }

    private static RRset addressRrset(Name owner, int finalOctet)
            throws Exception {
        return new RRset(new ARecord(
                owner,
                DClass.IN,
                TTL,
                InetAddress.getByAddress(new byte[] {
                        (byte) 192,
                        0,
                        2,
                        (byte) finalOctet
                })
        ));
    }

    private static SigningKey signingKey(
            Name owner,
            String encodedPrivateKey
    ) throws Exception {
        PrivateKey privateKey = privateKey(encodedPrivateKey);
        return new SigningKey(
                dnskey(owner, privateKey),
                privateKey
        );
    }

    private static PrivateKey privateKey(String encoded) throws Exception {
        return KeyFactory.getInstance("RSA").generatePrivate(
                new PKCS8EncodedKeySpec(decode(encoded))
        );
    }

    private static DNSKEYRecord dnskey(
            Name owner,
            PrivateKey privateKey
    ) throws Exception {
        RSAPrivateCrtKey rsaPrivate = (RSAPrivateCrtKey) privateKey;
        PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(
                new RSAPublicKeySpec(
                        rsaPrivate.getModulus(),
                        rsaPrivate.getPublicExponent()
                )
        );
        return new DNSKEYRecord(
                owner,
                DClass.IN,
                TTL,
                DNSKEYRecord.Flags.ZONE_KEY
                        | DNSKEYRecord.Flags.SEP_KEY,
                DNSKEYRecord.Protocol.DNSSEC,
                DNSSEC.Algorithm.RSASHA256,
                publicKey
        );
    }

    private static List<SignedRrset> append(
            List<SignedRrset> prefix,
            SignedRrset finalItem
    ) {
        List<SignedRrset> result = new ArrayList<>(prefix);
        result.add(finalItem);
        return List.copyOf(result);
    }

    private static byte[] decode(String encoded) {
        return Base64.getDecoder().decode(encoded);
    }

    private static Name absolute(String value) {
        try {
            return Name.fromString(value);
        } catch (Exception exception) {
            throw new IllegalArgumentException(
                    "Invalid fixture name: " + value,
                    exception
            );
        }
    }

    enum ExpectedStatus {
        SECURE,
        INSECURE,
        BOGUS,
        INDETERMINATE
    }

    enum ExpectedReason {
        NONE,
        AUTHENTICATED_UNSIGNED_DELEGATION,
        SIGNATURE_VERIFICATION_FAILED,
        DS_DIGEST_MISMATCH,
        MISSING_SIGNATURE,
        SIGNATURE_EXPIRED,
        SIGNATURE_NOT_YET_VALID,
        UNSUPPORTED_ALGORITHM
    }

    enum SignatureExpectation {
        VALID_AT_CLOCK,
        INVALID_SIGNATURE,
        EXPIRED,
        NOT_YET_VALID,
        MISSING,
        UNSIGNED_BY_CONTRACT,
        UNSUPPORTED_ALGORITHM
    }

    enum DenialKind {
        NONE,
        NSEC,
        NSEC3
    }

    record FixtureCase(
            String id,
            ExpectedStatus expectedStatus,
            ExpectedReason expectedReason,
            Clock validationClock,
            Name questionName,
            List<DNSKEYRecord> trustAnchors,
            List<SignedRrset> evidence,
            List<DsBinding> dsBindings,
            DenialKind denialKind,
            boolean wildcard
    ) {
    }

    record SignedRrset(
            String role,
            RRset records,
            DNSKEYRecord signingKey,
            RRSIGRecord signature,
            SignatureExpectation expectation
    ) {
    }

    record DsBinding(
            String role,
            DSRecord ds,
            DNSKEYRecord childKey,
            boolean expectedToMatch
    ) {
    }

    private record SigningKey(
            DNSKEYRecord dnskey,
            PrivateKey privateKey
    ) {
    }

    private record BaseChain(
            List<SignedRrset> evidence,
            List<DsBinding> bindings
    ) {
    }

    private record HashedOwner(Name name, byte[] hash) {
    }
}
