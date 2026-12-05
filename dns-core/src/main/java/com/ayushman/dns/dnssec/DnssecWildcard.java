package com.ayushman.dns.dnssec;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import com.ayushman.dns.protocol.DnsFormatException;

/** RRSIG Labels-field owner reconstruction. */
public final class DnssecWildcard {

    private DnssecWildcard() {
    }

    public static DnssecCanonicalName reconstruct(String owner, int labels) {
        return reconstruct(
                DnssecCanonicalName.fromPresentation(
                        Objects.requireNonNull(owner, "owner")
                ),
                labels
        );
    }

    public static DnssecCanonicalName reconstruct(
            DnssecCanonicalName owner,
            int labels
    ) {
        Objects.requireNonNull(owner, "owner");
        if (labels < 0 || labels > owner.labelCount()) {
            throw new DnsFormatException(
                    "RRSIG Labels value " + labels
                            + " exceeds owner label count "
                            + owner.labelCount()
            );
        }
        if (labels == owner.labelCount()) {
            return owner;
        }

        byte[] ownerWire = owner.wireData();
        List<Integer> labelOffsets = new ArrayList<>(owner.labelCount());
        int offset = 0;
        while ((ownerWire[offset] & 0xFF) != 0) {
            labelOffsets.add(offset);
            offset += 1 + (ownerWire[offset] & 0xFF);
        }
        int suffixOffset = labels == 0
                ? offset
                : labelOffsets.get(labelOffsets.size() - labels);
        int resultLength = 2 + ownerWire.length - suffixOffset;
        ByteBuffer result = ByteBuffer.allocate(resultLength);
        result.put((byte) 1);
        result.put((byte) '*');
        result.put(ownerWire, suffixOffset, ownerWire.length - suffixOffset);
        return DnssecCanonicalName.fromUncompressedWire(result.array());
    }
}
