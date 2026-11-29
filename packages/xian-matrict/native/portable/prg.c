#include "fastrandombytes.h"
#include "xmt_internal.h"
#include <stdint.h>
#include <string.h>
void xmt_aes_schedule(uint64_t out[120], const uint8_t key[32]);
void xmt_aes_blocks(uint8_t *out, const uint8_t *in, size_t n,
                    const uint64_t sk[120]);
typedef struct {
  uint64_t key[120];
  uint32_t counter;
  uint32_t domain;
} stream;
static stream pub, prv, tmp, ch;

static void seed(stream *s, const uint8_t *key, uint32_t domain) {
  xmt_aes_schedule(s->key, key);
  s->counter = 0;
  s->domain = domain;
}
static void fill(stream *s, uint8_t *out, size_t n) {
  uint8_t input[64], encrypted[64];
  while (n) {
    size_t bytes = n < 64 ? n : 64, blocks = (bytes + 15) / 16;
    memset(input, 0, sizeof(input));
    for (size_t i = 0; i < blocks; i++) {
      uint32_t c = s->counter++;
      for (unsigned k = 0; k < 4; k++) {
        input[16 * i + k] = (uint8_t)(c >> (8 * k));
        input[16 * i + 8 + k] = (uint8_t)(s->domain >> (8 * k));
      }
    }
    xmt_aes_blocks(encrypted, input, blocks, s->key);
    memcpy(out, encrypted, bytes);
    out += bytes;
    n -= bytes;
  }
  xmt_wipe(encrypted, sizeof(encrypted));
}
void fastrandombytes_setseed_pub(const unsigned char *k) { seed(&pub, k, 0); }
void fastrandombytes_setseed_prv(const unsigned char *k) { seed(&prv, k, 0); }
void fastrandombytes_setseed_tmp(const unsigned char *k) { seed(&tmp, k, 0); }
void fastrandombytes_setseed_ch(const unsigned char *k) {
  seed(&ch, k, 0x4368);
}
void fastrandombytes_pub(unsigned char *out, unsigned long long n) {
  fill(&pub, out, n);
}
void fastrandombytes_prv(unsigned char *out, unsigned long long n) {
  fill(&prv, out, n);
}
void fastrandombytes_tmp(unsigned char *out, unsigned long long n) {
  fill(&tmp, out, n);
}
void fastrandombytes_ch(unsigned char *out, unsigned long long n) {
  fill(&ch, out, n);
}
void fastrandombytes_setiv_mat1(void) {
  pub.counter = 0;
  pub.domain = 0x4D617431;
}
void fastrandombytes_setiv_mat2(void) {
  pub.counter = 0;
  pub.domain = 0x4D617432;
}
void fastrandombytes_setiv_mat3(void) {
  pub.counter = 0;
  pub.domain = 0x4D617433;
}
void xmt_clear_private_rng(void) {
  xmt_wipe(&prv, sizeof(prv));
  xmt_wipe(&tmp, sizeof(tmp));
}
