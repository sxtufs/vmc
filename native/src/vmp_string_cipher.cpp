#include "vmp_string_cipher.h"

namespace {

const uint8_t kKey[32] = {
    0x76, 0x6d, 0x70, 0x2d, 0x73, 0x74, 0x72, 0x2d,
    0x32, 0x30, 0x32, 0x36, 0x2d, 0x61, 0x2d, 0x76,
    0x6d, 0x70, 0x2d, 0x73, 0x74, 0x72, 0x69, 0x6e,
    0x67, 0x73, 0x2d, 0x78, 0x39, 0x37, 0x01, 0x02,
};

const int kAlphabet = 255;

}  // namespace

int vmpStringShift(uint32_t index) {
    return ((int)kKey[index & 31u] + (int)(index >> 5)) % kAlphabet;
}

size_t vmpStringDecode(const uint8_t *in, size_t maxLen, uint32_t offset, char *out) {
    size_t n = 0;
    while (n < maxLen) {
        const uint8_t b = in[n];
        if (b == 0) break;
        int v = ((int)b - 1) - vmpStringShift(offset + (uint32_t)n);
        v %= kAlphabet;
        if (v < 0) v += kAlphabet;
        out[n] = (char)(v + 1);
        n++;
    }
    out[n] = '\0';
    return n;
}
