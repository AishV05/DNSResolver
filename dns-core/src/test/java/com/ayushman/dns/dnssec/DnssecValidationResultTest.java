package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Optional;

import org.junit.jupiter.api.Test;

class DnssecValidationResultTest {

    private static final Instant EXPIRY =
            Instant.parse("2030-01-02T03:04:05Z");

    @Test
    void acceptsOnlyTheCompleteStatusReasonExpiryMatrix() {
        for (DnssecStatus status : DnssecStatus.values()) {
            for (DnssecFailureReason reason : DnssecFailureReason.values()) {
                for (boolean hasExpiry : new boolean[]{false, true}) {
                    Optional<Instant> expiry = hasExpiry
                            ? Optional.of(EXPIRY)
                            : Optional.empty();
                    boolean valid = validCombination(status, reason, hasExpiry);

                    if (valid) {
                        assertDoesNotThrow(
                                () -> new DnssecValidationResult(
                                        status,
                                        reason,
                                        expiry
                                ),
                                () -> combination(status, reason, hasExpiry)
                        );
                    } else {
                        assertThrows(
                                IllegalArgumentException.class,
                                () -> new DnssecValidationResult(
                                        status,
                                        reason,
                                        expiry
                                ),
                                () -> combination(status, reason, hasExpiry)
                        );
                    }
                }
            }
        }
    }

    @Test
    void secureFactoryCarriesTrustedExpiryAndDerivedSemantics() {
        DnssecValidationResult result =
                DnssecValidationResult.secure(EXPIRY);

        assertEquals(DnssecStatus.SECURE, result.status());
        assertEquals(DnssecFailureReason.NONE, result.failureReason());
        assertEquals(Optional.of(EXPIRY), result.cryptographicExpiry());
        assertTrue(result.authenticated());
        assertTrue(result.cacheable());
    }

    @Test
    void insecureFactoryRequiresAuthenticatedProofExpiry() {
        DnssecValidationResult result =
                DnssecValidationResult.insecure(EXPIRY);

        assertEquals(DnssecStatus.INSECURE, result.status());
        assertEquals(DnssecFailureReason.NONE, result.failureReason());
        assertEquals(Optional.of(EXPIRY), result.cryptographicExpiry());
        assertFalse(result.authenticated());
        assertTrue(result.cacheable());
    }

    @Test
    void bogusFactoryCarriesOnlyBogusReason() {
        DnssecValidationResult result = DnssecValidationResult.bogus(
                DnssecFailureReason.SIGNATURE_INVALID
        );

        assertEquals(DnssecStatus.BOGUS, result.status());
        assertEquals(
                DnssecFailureReason.SIGNATURE_INVALID,
                result.failureReason()
        );
        assertEquals(Optional.empty(), result.cryptographicExpiry());
        assertFalse(result.authenticated());
        assertFalse(result.cacheable());
    }

    @Test
    void indeterminateFactoryCarriesOnlyIndeterminateReason() {
        DnssecValidationResult result = DnssecValidationResult.indeterminate(
                DnssecFailureReason.ALGORITHM_UNSUPPORTED
        );

        assertEquals(DnssecStatus.INDETERMINATE, result.status());
        assertEquals(
                DnssecFailureReason.ALGORITHM_UNSUPPORTED,
                result.failureReason()
        );
        assertEquals(Optional.empty(), result.cryptographicExpiry());
        assertFalse(result.authenticated());
        assertFalse(result.cacheable());
    }

    @Test
    void rejectsNullComponentsAndFactoryArguments() {
        assertThrows(
                NullPointerException.class,
                () -> new DnssecValidationResult(
                        null,
                        DnssecFailureReason.NONE,
                        Optional.of(EXPIRY)
                )
        );
        assertThrows(
                NullPointerException.class,
                () -> new DnssecValidationResult(
                        DnssecStatus.SECURE,
                        null,
                        Optional.of(EXPIRY)
                )
        );
        assertThrows(
                NullPointerException.class,
                () -> new DnssecValidationResult(
                        DnssecStatus.SECURE,
                        DnssecFailureReason.NONE,
                        null
                )
        );
        assertThrows(
                NullPointerException.class,
                () -> DnssecValidationResult.secure(null)
        );
        assertThrows(
                NullPointerException.class,
                () -> DnssecValidationResult.insecure(null)
        );
        assertThrows(
                NullPointerException.class,
                () -> DnssecValidationResult.bogus(null)
        );
        assertThrows(
                NullPointerException.class,
                () -> DnssecValidationResult.indeterminate(null)
        );
    }

    @Test
    void factoriesRejectReasonsBelongingToAnotherStatus() {
        assertThrows(
                IllegalArgumentException.class,
                () -> DnssecValidationResult.bogus(
                        DnssecFailureReason.VALIDATION_LIMIT_EXCEEDED
                )
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> DnssecValidationResult.indeterminate(
                        DnssecFailureReason.SIGNATURE_INVALID
                )
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> DnssecValidationResult.bogus(
                        DnssecFailureReason.NONE
                )
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> DnssecValidationResult.indeterminate(
                        DnssecFailureReason.NONE
                )
        );
    }

    private static boolean validCombination(
            DnssecStatus status,
            DnssecFailureReason reason,
            boolean hasExpiry
    ) {
        return switch (status) {
            case SECURE, INSECURE -> reason == DnssecFailureReason.NONE
                    && hasExpiry;
            case BOGUS, INDETERMINATE -> reason.appliesTo(status)
                    && !hasExpiry;
        };
    }

    private static String combination(
            DnssecStatus status,
            DnssecFailureReason reason,
            boolean hasExpiry
    ) {
        return status + "/" + reason + "/expiry=" + hasExpiry;
    }
}
