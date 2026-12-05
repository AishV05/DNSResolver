package com.ayushman.dns.dnssec;

import java.io.ByteArrayOutputStream;
import java.util.Collection;
import java.util.Collections;
import java.util.NavigableSet;
import java.util.Objects;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Canonical DNSSEC type bitmap using strictly increasing RFC 4034 windows.
 */
public final class DnssecTypeBitmap {

    private static final int MAX_TYPE = 0xFFFF;
    private static final int MAX_WINDOW_BYTES = 32;

    private final NavigableSet<Integer> wireTypes;
    private final NavigableSet<Integer> types;
    private final byte[] wireData;

    private DnssecTypeBitmap(NavigableSet<Integer> wireTypes) {
        this.wireTypes = Collections.unmodifiableNavigableSet(
                new TreeSet<>(wireTypes)
        );
        TreeSet<Integer> semanticTypes = new TreeSet<>(wireTypes);
        semanticTypes.removeIf(DnssecTypeBitmap::isIgnoredType);
        this.types = Collections.unmodifiableNavigableSet(
                semanticTypes
        );
        this.wireData = encode(wireTypes);
    }

    public static DnssecTypeBitmap fromTypes(Collection<Integer> types) {
        Objects.requireNonNull(types, "types");
        TreeSet<Integer> validated = new TreeSet<>();
        for (Integer type : types) {
            if (type == null || type < 0 || type > MAX_TYPE) {
                throw new IllegalArgumentException(
                        "DNS record type must be an unsigned 16-bit value"
                );
            }
            if (isIgnoredType(type)) {
                throw new IllegalArgumentException(
                        "DNS pseudo-type " + type
                                + " cannot be emitted in a type bitmap"
                );
            }
            validated.add(type);
        }
        return new DnssecTypeBitmap(validated);
    }

    public static DnssecTypeBitmap of(int... types) {
        Objects.requireNonNull(types, "types");
        TreeSet<Integer> values = new TreeSet<>();
        for (int type : types) {
            if (type < 0 || type > MAX_TYPE) {
                throw new IllegalArgumentException(
                        "DNS record type must be an unsigned 16-bit value"
                );
            }
            if (isIgnoredType(type)) {
                throw new IllegalArgumentException(
                        "DNS pseudo-type " + type
                                + " cannot be emitted in a type bitmap"
                );
            }
            values.add(type);
        }
        return new DnssecTypeBitmap(values);
    }

    static DnssecTypeBitmap decode(byte[] wireData, boolean allowEmpty) {
        Objects.requireNonNull(wireData, "wireData");
        if (wireData.length == 0) {
            if (allowEmpty) {
                return new DnssecTypeBitmap(new TreeSet<>());
            }
            throw new IllegalArgumentException(
                    "type bitmap must contain at least one window"
            );
        }

        TreeSet<Integer> types = new TreeSet<>();
        int position = 0;
        int previousWindow = -1;

        while (position < wireData.length) {
            if (wireData.length - position < 2) {
                throw new IllegalArgumentException(
                        "type bitmap window header is truncated"
                );
            }
            int window = wireData[position++] & 0xFF;
            int length = wireData[position++] & 0xFF;

            if (window <= previousWindow) {
                throw new IllegalArgumentException(
                        "type bitmap windows must be strictly increasing"
                );
            }
            if (length < 1 || length > MAX_WINDOW_BYTES) {
                throw new IllegalArgumentException(
                        "type bitmap window length must be between 1 and 32"
                );
            }
            if (length > wireData.length - position) {
                throw new IllegalArgumentException(
                        "type bitmap window is truncated"
                );
            }
            if (wireData[position + length - 1] == 0) {
                throw new IllegalArgumentException(
                        "type bitmap window has a non-minimal trailing zero"
                );
            }

            for (int octetIndex = 0; octetIndex < length; octetIndex++) {
                int bitmapOctet = wireData[position + octetIndex] & 0xFF;
                for (int bit = 0; bit < 8; bit++) {
                    if ((bitmapOctet & (0x80 >>> bit)) != 0) {
                        int type = (window << 8)
                                + (octetIndex << 3) + bit;
                        types.add(type);
                    }
                }
            }

            position += length;
            previousWindow = window;
        }

        return new DnssecTypeBitmap(types);
    }

    public boolean contains(int recordType) {
        if (recordType < 0 || recordType > MAX_TYPE) {
            return false;
        }
        return types.contains(recordType);
    }

    public boolean isEmpty() {
        return types.isEmpty();
    }

    boolean hasWireTypes() {
        return !wireTypes.isEmpty();
    }

    public NavigableSet<Integer> types() {
        return types;
    }

    public byte[] wireData() {
        return wireData.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof DnssecTypeBitmap value
                && wireTypes.equals(value.wireTypes);
    }

    @Override
    public int hashCode() {
        return wireTypes.hashCode();
    }

    @Override
    public String toString() {
        return types.toString();
    }

    private static byte[] encode(NavigableSet<Integer> types) {
        TreeMap<Integer, byte[]> windows = new TreeMap<>();

        for (int type : types) {
            int window = type >>> 8;
            int low = type & 0xFF;
            int octetIndex = low >>> 3;
            byte[] bitmap = windows.computeIfAbsent(
                    window,
                    ignored -> new byte[MAX_WINDOW_BYTES]
            );
            bitmap[octetIndex] |= (byte) (0x80 >>> (low & 7));
        }

        ByteArrayOutputStream result = new ByteArrayOutputStream();
        for (var entry : windows.entrySet()) {
            byte[] bitmap = entry.getValue();
            int length = bitmap.length;
            while (length > 0 && bitmap[length - 1] == 0) {
                length--;
            }
            result.write(entry.getKey());
            result.write(length);
            result.write(bitmap, 0, length);
        }
        return result.toByteArray();
    }

    private static boolean isIgnoredType(int type) {
        return type == 0
                || type == 41
                || (type >= 249 && type <= 255);
    }
}
