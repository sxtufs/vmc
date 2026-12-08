#pragma once

#include <stddef.h>
#include <stdint.h>

/**
 * Decodes the container's string section, which the packer enciphers within the
 * 255 non-zero byte values so NUL termination and lengths stay unchanged. Mirrors
 * app/src/main/java/com/vmp/packer/StringCipher.kt byte for byte; the host tests
 * pin both to the same vectors.
 */
size_t vmpStringDecode(const uint8_t *in, size_t maxLen, uint32_t offset, char *out);

/** Keystream shift for one absolute byte index in the string section. */
int vmpStringShift(uint32_t index);
