package com.ayushman.dns.dnssec;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.ayushman.dns.protocol.DnsFormatException;

class DnssecCanonicalNameTest {

    @Test
    void foldsOnlyAsciiLettersAndOwnsItsWireBytes() {
        DnssecCanonicalName name = DnssecCanonicalName.fromPresentation(
                "A\\.B.\\200.ExAmPlE."
        );

        byte[] firstRead = name.wireData();
        firstRead[1] = 99;

        assertEquals("a\\.b.\\200.example", name.presentation());
        assertEquals(3, name.labelCount());
        assertEquals(
                name,
                DnssecCanonicalName.fromPresentation(
                        "a\\.b.\\200.example"
                )
        );
        assertTrue(name.wireData()[1] != 99);
    }

    @Test
    void implementsThePublishedCanonicalDnsNameOrder() {
        List<DnssecCanonicalName> names = new ArrayList<>(List.of(
                canonical("\\200.z.example"),
                canonical("z.example"),
                canonical("zABC.a.EXAMPLE"),
                canonical("example"),
                canonical("*.z.example"),
                canonical("Z.a.example"),
                canonical("a.example"),
                canonical("\\001.z.example"),
                canonical("yljkjljk.a.example")
        ));

        names.sort(null);

        assertEquals(
                List.of(
                        "example",
                        "a.example",
                        "yljkjljk.a.example",
                        "z.a.example",
                        "zabc.a.example",
                        "z.example",
                        "\\001.z.example",
                        "*.z.example",
                        "\\200.z.example"
                ),
                names.stream().map(DnssecCanonicalName::presentation).toList()
        );
    }

    @Test
    void sortsAnAbsentOctetBeforeAZeroOctet() {
        DnssecCanonicalName shorter = canonical("a.example");
        DnssecCanonicalName withZero = canonical("a\\000.example");

        assertTrue(shorter.compareTo(withZero) < 0);
    }

    @Test
    void acceptsOnlyExactUncompressedRootTerminatedWireNames() {
        assertThrows(
                DnsFormatException.class,
                () -> DnssecCanonicalName.fromUncompressedWire(
                        new byte[] {(byte) 0xC0, 0}
                )
        );
        assertThrows(
                DnsFormatException.class,
                () -> DnssecCanonicalName.fromUncompressedWire(
                        new byte[] {1, 'a'}
                )
        );
        assertThrows(
                DnsFormatException.class,
                () -> DnssecCanonicalName.fromUncompressedWire(
                        new byte[] {0, 1}
                )
        );

        assertArrayEquals(
                new byte[] {0},
                DnssecCanonicalName.fromPresentation(".").wireData()
        );
    }

    private static DnssecCanonicalName canonical(String name) {
        return DnssecCanonicalName.fromPresentation(name);
    }
}
