package com.ayushman.dns.dnssec;

import java.util.Objects;

/** Request-scoped accounting for DNSSEC cryptographic work. */
public final class DnssecCryptoBudget {

    private final int maximumSignatureVerifications;
    private final int maximumBytes;
    private final int maximumKeyBytes;
    private int signatureVerifications;
    private int chargedBytes;

    public DnssecCryptoBudget(DnssecValidationLimits limits) {
        Objects.requireNonNull(limits, "limits");
        maximumSignatureVerifications = limits.maxSignatureVerifications();
        maximumBytes = limits.maxDnssecBytes();
        maximumKeyBytes = limits.maxKeyBytes();
    }

    /** Charges a digest input before initializing its message digest. */
    public synchronized boolean tryChargeBytes(int bytes) {
        requireNonNegative(bytes);
        if (bytes > maximumBytes - chargedBytes) {
            return false;
        }
        chargedBytes += bytes;
        return true;
    }

    /** Charges one signature attempt and all of its cryptographic input. */
    public synchronized boolean tryChargeSignatureVerification(int bytes) {
        requireNonNegative(bytes);
        if (signatureVerifications >= maximumSignatureVerifications
                || bytes > maximumBytes - chargedBytes) {
            return false;
        }
        signatureVerifications++;
        chargedBytes += bytes;
        return true;
    }

    public synchronized int signatureVerifications() {
        return signatureVerifications;
    }

    public synchronized int chargedBytes() {
        return chargedBytes;
    }

    public int maximumSignatureVerifications() {
        return maximumSignatureVerifications;
    }

    public int maximumBytes() {
        return maximumBytes;
    }

    public int maximumKeyBytes() {
        return maximumKeyBytes;
    }

    private static void requireNonNegative(int bytes) {
        if (bytes < 0) {
            throw new IllegalArgumentException("bytes must not be negative");
        }
    }
}
