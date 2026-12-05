package com.ayushman.dns.dnssec;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

import com.ayushman.dns.protocol.ByteReader;
import com.ayushman.dns.protocol.DnsFormatException;
import com.ayushman.dns.protocol.DnsNameCodec;

/**
 * Immutable, fully expanded DNS name in DNSSEC canonical form.
 *
 * <p>Only ASCII {@code A} through {@code Z} are folded. Comparison follows
 * RFC 4034 canonical DNS name order, from the root toward the owner.</p>
 */
public final class DnssecCanonicalName
        implements Comparable<DnssecCanonicalName> {

    private static final int MAX_NAME_WIRE_BYTES = 255;

    private final byte[] wireData;
    private final List<byte[]> labels;
    private final String presentation;

    private DnssecCanonicalName(byte[] wireData, List<byte[]> labels) {
        this.wireData = wireData.clone();
        this.labels = copyLabels(labels);
        this.presentation = decodePresentation(this.wireData);
    }

    public static DnssecCanonicalName fromPresentation(String name) {
        Objects.requireNonNull(name, "name");
        ByteBuffer wire = ByteBuffer.allocate(MAX_NAME_WIRE_BYTES);
        DnsNameCodec.encode(name, wire);
        return fromUncompressedWire(Arrays.copyOf(wire.array(), wire.position()));
    }

    public static DnssecCanonicalName fromUncompressedWire(byte[] wireData) {
        Objects.requireNonNull(wireData, "wireData");
        if (wireData.length < 1 || wireData.length > MAX_NAME_WIRE_BYTES) {
            throw new DnsFormatException(
                    "Canonical DNS name must contain between 1 and 255 wire bytes"
            );
        }

        byte[] canonical = wireData.clone();
        List<byte[]> labels = new ArrayList<>();
        int position = 0;
        int expandedLength = 1;

        while (true) {
            if (position >= canonical.length) {
                throw new DnsFormatException(
                        "Canonical DNS name is missing its root label"
                );
            }
            int lengthOffset = position;
            int length = canonical[position++] & 0xFF;
            if ((length & 0xC0) != 0) {
                throw new DnsFormatException(
                        "Canonical DNS name contains compression or a reserved"
                                + " label form at offset " + lengthOffset
                );
            }
            if (length == 0) {
                if (position != canonical.length) {
                    throw new DnsFormatException(
                            "Canonical DNS name has trailing wire data"
                    );
                }
                break;
            }
            if (length > canonical.length - position) {
                throw new DnsFormatException(
                        "Canonical DNS name label is truncated"
                );
            }

            expandedLength += length + 1;
            if (expandedLength > MAX_NAME_WIRE_BYTES) {
                throw new DnsFormatException(
                        "Canonical DNS name exceeds 255 wire bytes"
                );
            }

            byte[] label = new byte[length];
            for (int index = 0; index < length; index++) {
                byte value = canonical[position + index];
                byte folded = foldAscii(value);
                canonical[position + index] = folded;
                label[index] = folded;
            }
            labels.add(label);
            position += length;
        }

        return new DnssecCanonicalName(canonical, labels);
    }

    public byte[] wireData() {
        return wireData.clone();
    }

    public String presentation() {
        return presentation;
    }

    public int labelCount() {
        return labels.size();
    }

    /**
     * Returns whether this name is the supplied zone name or is below it.
     * The comparison is label-aware, so {@code badexample.test} is not below
     * {@code example.test}.
     */
    public boolean isAtOrBelow(DnssecCanonicalName zone) {
        Objects.requireNonNull(zone, "zone");
        if (labels.size() < zone.labels.size()) {
            return false;
        }
        int offset = labels.size() - zone.labels.size();
        for (int index = 0; index < zone.labels.size(); index++) {
            if (!Arrays.equals(
                    labels.get(offset + index),
                    zone.labels.get(index)
            )) {
                return false;
            }
        }
        return true;
    }

    @Override
    public int compareTo(DnssecCanonicalName other) {
        Objects.requireNonNull(other, "other");
        int left = labels.size() - 1;
        int right = other.labels.size() - 1;

        while (left >= 0 && right >= 0) {
            int comparison = compareUnsigned(labels.get(left), other.labels.get(right));
            if (comparison != 0) {
                return comparison;
            }
            left--;
            right--;
        }
        return Integer.compare(labels.size(), other.labels.size());
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof DnssecCanonicalName value
                && Arrays.equals(wireData, value.wireData);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(wireData);
    }

    @Override
    public String toString() {
        return presentation.isEmpty() ? "." : presentation;
    }

    static int compareUnsigned(byte[] left, byte[] right) {
        int sharedLength = Math.min(left.length, right.length);
        for (int index = 0; index < sharedLength; index++) {
            int comparison = Integer.compare(
                    left[index] & 0xFF,
                    right[index] & 0xFF
            );
            if (comparison != 0) {
                return comparison;
            }
        }
        return Integer.compare(left.length, right.length);
    }

    private static byte foldAscii(byte value) {
        int unsigned = value & 0xFF;
        if (unsigned >= 'A' && unsigned <= 'Z') {
            return (byte) (unsigned + ('a' - 'A'));
        }
        return value;
    }

    private static String decodePresentation(byte[] wireData) {
        ByteReader reader = new ByteReader(wireData);
        String decoded = DnsNameCodec.decode(reader, wireData);
        if (reader.remaining() != 0) {
            throw new DnsFormatException(
                    "Canonical DNS name has trailing wire data"
            );
        }
        return decoded;
    }

    private static List<byte[]> copyLabels(List<byte[]> source) {
        List<byte[]> copy = new ArrayList<>(source.size());
        for (byte[] label : source) {
            copy.add(label.clone());
        }
        return List.copyOf(copy);
    }
}
