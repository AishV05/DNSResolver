package com.ayushman.dns.dnssec;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/** Label-preserving hierarchy operations used by denial validation. */
final class DnssecNameHierarchy {

    private static final byte[] WILDCARD = {'*'};

    private DnssecNameHierarchy() {
    }

    static DnssecCanonicalName parent(DnssecCanonicalName name) {
        List<byte[]> labels = labels(name);
        if (labels.isEmpty()) {
            return name;
        }
        return fromLabels(labels.subList(1, labels.size()));
    }

    static DnssecCanonicalName prependWildcard(DnssecCanonicalName name) {
        List<byte[]> labels = new ArrayList<>();
        labels.add(WILDCARD);
        labels.addAll(labels(name));
        return fromLabels(labels);
    }

    static DnssecCanonicalName wildcardClosestEncloser(
            DnssecCanonicalName wildcard
    ) {
        List<byte[]> labels = labels(wildcard);
        if (labels.isEmpty() || !Arrays.equals(labels.get(0), WILDCARD)) {
            throw new IllegalArgumentException(
                    "wildcard source must begin with the '*' label"
            );
        }
        return fromLabels(labels.subList(1, labels.size()));
    }

    static DnssecCanonicalName nextCloser(
            DnssecCanonicalName question,
            DnssecCanonicalName closestEncloser
    ) {
        List<byte[]> questionLabels = labels(question);
        List<byte[]> closestLabels = labels(closestEncloser);
        if (!question.isAtOrBelow(closestEncloser)
                || questionLabels.size() <= closestLabels.size()) {
            throw new IllegalArgumentException(
                    "closest encloser must be a strict ancestor of question"
            );
        }
        int start = questionLabels.size() - closestLabels.size() - 1;
        return fromLabels(questionLabels.subList(start, questionLabels.size()));
    }

    static List<DnssecCanonicalName> ancestorsThroughZone(
            DnssecCanonicalName name,
            DnssecCanonicalName zone
    ) {
        if (!name.isAtOrBelow(zone)) {
            throw new IllegalArgumentException("name must be inside zone");
        }
        List<DnssecCanonicalName> ancestors = new ArrayList<>();
        DnssecCanonicalName current = name;
        while (true) {
            ancestors.add(current);
            if (current.equals(zone)) {
                return List.copyOf(ancestors);
            }
            current = parent(current);
        }
    }

    static byte[] firstLabel(DnssecCanonicalName name) {
        List<byte[]> labels = labels(name);
        if (labels.isEmpty()) {
            throw new IllegalArgumentException("root name has no first label");
        }
        return labels.get(0).clone();
    }

    static boolean hasSingleLabelBeforeZone(
            DnssecCanonicalName name,
            DnssecCanonicalName zone
    ) {
        return name.isAtOrBelow(zone)
                && name.labelCount() == zone.labelCount() + 1;
    }

    static String asciiLabel(byte[] label) {
        for (byte value : label) {
            int octet = value & 0xFF;
            if (octet < 0x21 || octet > 0x7E) {
                throw new IllegalArgumentException(
                        "label is not printable ASCII"
                );
            }
        }
        return new String(label, StandardCharsets.US_ASCII);
    }

    private static List<byte[]> labels(DnssecCanonicalName name) {
        Objects.requireNonNull(name, "name");
        byte[] wire = name.wireData();
        List<byte[]> labels = new ArrayList<>();
        int offset = 0;
        while ((wire[offset] & 0xFF) != 0) {
            int length = wire[offset++] & 0xFF;
            labels.add(Arrays.copyOfRange(wire, offset, offset + length));
            offset += length;
        }
        return labels;
    }

    private static DnssecCanonicalName fromLabels(List<byte[]> labels) {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        for (byte[] label : labels) {
            if (label.length < 1 || label.length > 63) {
                throw new IllegalArgumentException(
                        "DNS label must contain between 1 and 63 octets"
                );
            }
            wire.write(label.length);
            wire.writeBytes(label);
        }
        wire.write(0);
        return DnssecCanonicalName.fromUncompressedWire(wire.toByteArray());
    }
}
