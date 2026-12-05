package com.ayushman.dns.dnssec;

/**
 * Immutable, structurally validated RDATA for one DNSSEC resource record.
 */
public sealed interface DnssecRdata permits
        DsRecordData,
        DnskeyRecordData,
        RrsigRecordData,
        NsecRecordData,
        Nsec3RecordData {

    int recordType();
}
