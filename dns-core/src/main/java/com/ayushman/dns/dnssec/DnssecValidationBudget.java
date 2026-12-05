package com.ayushman.dns.dnssec;

import java.util.Objects;

/** One request's shared validation-subquery and cryptographic work budget. */
public final class DnssecValidationBudget {

    private final int maximumSubqueries;
    private final int maximumCnameDepth;
    private final int maximumDelegationDepth;
    private final int maximumNsec3Hashes;
    private final DnssecCryptoBudget cryptoBudget;
    private int subqueries;
    private int cnameHops;
    private int observedDelegationDepth;
    private int nsec3Hashes;

    public DnssecValidationBudget(DnssecValidationLimits limits) {
        Objects.requireNonNull(limits, "limits");
        maximumSubqueries = limits.maxValidationSubqueries();
        maximumCnameDepth = limits.maxCnameDepth();
        maximumDelegationDepth = limits.maxDelegationDepth();
        maximumNsec3Hashes = limits.maxNsec3Hashes();
        cryptoBudget = new DnssecCryptoBudget(limits);
    }

    /** Charges one DS or DNSKEY lookup before dispatching it. */
    public synchronized boolean tryChargeSubquery() {
        if (subqueries >= maximumSubqueries) {
            return false;
        }
        subqueries++;
        return true;
    }

    /** Charges one client-visible alias hop before accepting its target. */
    public synchronized boolean tryChargeCnameHop() {
        if (cnameHops >= maximumCnameDepth) {
            return false;
        }
        cnameHops++;
        return true;
    }

    /** Records one path depth without charging sibling branches as depth. */
    public synchronized boolean tryObserveDelegationDepth(int depth) {
        if (depth < 0) {
            throw new IllegalArgumentException("depth must not be negative");
        }
        if (depth > maximumDelegationDepth) {
            return false;
        }
        observedDelegationDepth = Math.max(observedDelegationDepth, depth);
        return true;
    }

    /** Charges one SHA-1 invocation before an NSEC3 digest is computed. */
    public synchronized boolean tryChargeNsec3Hash() {
        if (nsec3Hashes >= maximumNsec3Hashes) {
            return false;
        }
        nsec3Hashes++;
        return true;
    }

    public synchronized int subqueries() {
        return subqueries;
    }

    public synchronized int cnameHops() {
        return cnameHops;
    }

    public synchronized int observedDelegationDepth() {
        return observedDelegationDepth;
    }

    public synchronized int nsec3Hashes() {
        return nsec3Hashes;
    }

    public int maximumSubqueries() {
        return maximumSubqueries;
    }

    public int maximumCnameDepth() {
        return maximumCnameDepth;
    }

    public int maximumDelegationDepth() {
        return maximumDelegationDepth;
    }

    public int maximumNsec3Hashes() {
        return maximumNsec3Hashes;
    }

    public DnssecCryptoBudget cryptoBudget() {
        return cryptoBudget;
    }
}
