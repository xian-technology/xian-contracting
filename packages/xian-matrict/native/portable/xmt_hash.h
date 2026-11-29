#ifndef XMT_HASH_H
#define XMT_HASH_H
#include <stddef.h>
#include <stdint.h>
void SHAKE256(uint8_t *out, size_t n, const uint8_t *input, size_t len);
#endif
