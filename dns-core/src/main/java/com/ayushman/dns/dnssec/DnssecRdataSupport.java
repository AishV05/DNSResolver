package com.ayushman.dns.dnssec;

import java.nio.ByteBuffer;
import java.util.Objects;

import com.ayushman.dns.protocol.ByteReader;
import com.ayushman.dns.protocol.DnsNameCodec;

final class DnssecRdataSupport {

    private static final int MAX_NAME_WIRE_BYTES = 255;

    private DnssecRdataSupport() {
    }

    static int requireUnsigned8(int value, String field) {
        if (value < 0 || value > 0xFF) {
            throw new IllegalArgumentException(
                    field + " must be an unsigned 8-bit value"
            );
        }
        return value;
    }

    static int requireUnsigned16(int value, String field) {
        if (value < 0 || value > 0xFFFF) {
            throw new IllegalArgumentException(
                    field + " must be an unsigned 16-bit value"
            );
        }
        return value;
    }

    static long requireUnsigned32(long value, String field) {
        if (value < 0 || value > 0xFFFF_FFFFL) {
            throw new IllegalArgumentException(
                    field + " must be an unsigned 32-bit value"
            );
        }
        return value;
    }

    static byte[] requireBytes(
            byte[] value,
            int minimumLength,
            int maximumLength,
            String field
    ) {
        Objects.requireNonNull(value, field);
        if (value.length < minimumLength || value.length > maximumLength) {
            throw new IllegalArgumentException(
                    field + " length must be between " + minimumLength
                            + " and " + maximumLength + " bytes"
            );
        }
        return value.clone();
    }

    static String requireName(String value, String field) {
        Objects.requireNonNull(value, field);
        try {
            byte[] wire = encodeName(value);
            return DnsNameCodec.decode(new ByteReader(wire), wire);
        } catch (RuntimeException exception) {
            throw new IllegalArgumentException(
                    field + " must be a valid DNS name",
                    exception
            );
        }
    }

    static byte[] encodeName(String value) {
        ByteBuffer wire = ByteBuffer.allocate(MAX_NAME_WIRE_BYTES);
        DnsNameCodec.encode(value, wire);
        byte[] result = new byte[wire.position()];
        wire.flip();
        wire.get(result);
        return result;
    }
}
