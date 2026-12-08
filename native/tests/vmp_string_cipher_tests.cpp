#include "vmp_string_cipher.h"

#include <cstdio>
#include <cstring>

static int failed = 0;
static int total = 0;

/* Goldens come from an independent implementation of the documented rule, not
 * from either side's code, so a divergence in Kotlin or C++ shows up here. */
static void expectDecode(const char *what, const uint8_t *in, size_t len,
                         uint32_t offset, const char *want) {
    total++;
    char out[256];
    const size_t n = vmpStringDecode(in, len, offset, out);
    if (n == std::strlen(want) && std::memcmp(out, want, n) == 0) return;
    failed++;
    std::fprintf(stderr, "FAIL %s: want \"%s\", got \"%s\"\n", what, want, out);
}

int main() {
    {
        static const uint8_t in[] = {0xe6, 0xdf, 0xdf, 0x8f, 0xd8};
        expectDecode("probe at 0", in, sizeof in, 0, "probe");
    }
    {
        static const uint8_t in[] = {
            0x79, 0xc4, 0x9c, 0xe3, 0x9c, 0xe6, 0x9a, 0xe3, 0xa3, 0xe2, 0xdb,
            0xdd, 0xc9, 0xd8, 0x5c, 0xc8, 0xab, 0xa6, 0x63, 0x67, 0xb2,
        };
        expectDecode("descriptor at 12", in, sizeof in, 12, "Lcom/vmp/probe/Probe;");
    }
    {
        static const uint8_t in[] = {0xde, 0xd2, 0xdc, 0x99, 0xe2};
        expectDecode("hello at 0", in, sizeof in, 0, "hello");
    }
    {
        static const uint8_t in[] = {0xde, 0xd6, 0x00, 0xff};
        expectDecode("stops at the terminator", in, sizeof in, 0, "hi");
    }
    {
        static const uint8_t in[] = {0x01, 0x01};
        total++;
        char out[8];
        const size_t n = vmpStringDecode(in, sizeof in, 0, out);
        bool nonzero = true;
        for (size_t i = 0; i < n; i++) if (out[i] == 0) nonzero = false;
        if (!nonzero || n != sizeof in) {
            failed++;
            std::fprintf(stderr, "FAIL encoded bytes decoded to a NUL\n");
        }
    }
    {
        total++;
        char out[3];
        const size_t n = vmpStringDecode(nullptr, 0, 0, out);
        if (n != 0) {
            failed++;
            std::fprintf(stderr, "FAIL empty input produced %zu bytes\n", n);
        }
    }

    std::printf("\nPassed:  %d\nFailed:  %d\nTotal:   %d\n", total - failed, failed, total);
    return failed == 0 ? 0 : 1;
}
