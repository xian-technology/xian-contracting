#include "codec.h"
#include "xian_matrict.h"
#include <string.h>

typedef struct {
  uint8_t *out;
  const uint8_t *in;
} codec;
/* Each polynomial occupies exactly 256*bits/8 bytes. No padding bits cross
 * fields. Unsigned offsets map bounded signed responses to the on-wire digit.
 */
static int polynomial(codec *c, POLY_Q *p, unsigned count, unsigned bits,
                      uint64_t offset, uint64_t max) {
  uint64_t buffer = 0, mask = (UINT64_C(1) << bits) - 1;
  unsigned available = 0;
  for (unsigned i = 0; i < count; i++) {
    for (unsigned j = 0; j < D; j++) {
      if (c->in) {
        while (available < bits) {
          buffer |= (uint64_t)*c->in++ << available;
          available += 8;
        }
        uint64_t digit = buffer & mask;
        if (digit > max)
          return 0;
        p[i].poly[j] = digit - offset;
        buffer >>= bits;
        available -= bits;
      } else {
        uint64_t digit = p[i].poly[j] + offset;
        if (digit > max)
          return 0;
        buffer |= digit << available;
        available += bits;
        while (available >= 8) {
          *c->out++ = (uint8_t)buffer;
          buffer >>= 8;
          available -= 8;
        }
      }
    }
  }
  return 1;
}
int xmt_decode_pk(POLY_Q *v, const uint8_t *p) {
  codec c = {.in = p};
  return polynomial(&c, v, N_BAR, 28, 0, Q - 1);
}
int xmt_decode_coin(POLY_Q *v, const uint8_t *p) {
  codec c = {.in = p};
  return polynomial(&c, v, N + 1, 28, 0, Q - 1);
}
int xmt_encode_pk(uint8_t *p, const POLY_Q *v) {
  codec c = {.out = p};
  return polynomial(&c, (POLY_Q *)v, N_BAR, 28, 0, Q - 1);
}
int xmt_encode_coin(uint8_t *p, const POLY_Q *v) {
  codec c = {.out = p};
  return polynomial(&c, (POLY_Q *)v, N + 1, 28, 0, Q - 1);
}

static int opening(codec *c, POLY_R *v) {
  unsigned i = 0;
  while (i < (N + K + 1) * D) {
    unsigned word = c->in ? *c->in++ : 0, scale = 1;
    for (unsigned j = 0; j < 5 && i < (N + K + 1) * D; j++, i++) {
      uint64_t *coefficient = &v[i / D].poly[i % D];
      if (c->out) {
        unsigned digit = (unsigned)(*coefficient + 1);
        if (digit > 2)
          return 0;
        word += digit * scale;
        scale *= 3;
      } else {
        *coefficient = (uint64_t)(word % 3) - 1;
        word /= 3;
      }
    }
    if (c->out)
      *c->out++ = (uint8_t)word;
    else if (word)
      return 0;
  }
  return 1;
}
int xmt_decode_opening(POLY_R *v, const uint8_t *p) {
  codec c = {.in = p};
  return opening(&c, v);
}
int xmt_encode_opening(uint8_t *p, const POLY_R *v) {
  codec c = {.out = p};
  return opening(&c, (POLY_R *)v);
}

/* Sixteen base-76693 digits per big-endian 33-byte group. Reverse division
 * validates canonical high bits without platform-sized bigint assumptions. */
static int responses(codec *c, POLY_R *v, unsigned count) {
  const unsigned base = 2 * B_6 + 1;
  for (unsigned p = 0; p < count; p++)
    for (unsigned start = 0; start < D; start += 16) {
      uint8_t word[33] = {0};
      if (c->in) {
        memcpy(word, c->in, 33);
        c->in += 33;
        for (int j = 15; j >= 0; j--) {
          unsigned remainder = 0;
          for (unsigned k = 0; k < 33; k++) {
            unsigned both = remainder * 256 + word[k];
            word[k] = (uint8_t)(both / base);
            remainder = both % base;
          }
          v[p].poly[start + j] = (uint64_t)remainder - B_6;
        }
        for (unsigned k = 0; k < 33; k++)
          if (word[k])
            return 0;
      } else {
        for (unsigned j = 0; j < 16; j++) {
          uint64_t digit = v[p].poly[start + j] + B_6;
          if (digit >= base)
            return 0;
          unsigned carry = (unsigned)digit;
          for (int k = 32; k >= 0; k--) {
            unsigned both = word[k] * base + carry;
            word[k] = (uint8_t)both;
            carry = both >> 8;
          }
          if (carry)
            return 0;
        }
        memcpy(c->out, word, 33);
        c->out += 33;
      }
    }
  return 1;
}
static int proof_codec(codec *c, SPEND_OUT *p) {
  if (!polynomial(c, &p->c, 1, 28, 0, Q - 1) ||
      !polynomial(c, p->v, N, 28, 0, Q - 1) ||
      !polynomial(c, &p->v1, 1, 32, UINT64_C(1) << 31, UINT32_MAX) ||
      !polynomial(c, &p->v2, 1, 28, 0, Q - 1) ||
      !polynomial(c, p->b, N_HAT, 32, 0, QHAT - 1))
    return 0;
  for (unsigned i = 0; i < D; i++)
    if (p->v1.poly[i] >= Q)
      return 0;
  if (c->in) {
    memcpy(p->alpha, c->in, 32);
    c->in += 32;
  } else {
    memcpy(c->out, p->alpha, 32);
    c->out += 32;
  }
  if (!polynomial(c, &p->x, 1, 2, 1, 2))
    return 0;
  for (unsigned i = 0; i < S; i++)
    if (!responses(c, p->z_out[i], N + K + 1))
      return 0;
  return responses(c, p->z0, N + K + 1) && responses(c, p->z1, N + K + 3) &&
         responses(c, p->z2, N + K + 3) &&
         polynomial(c, p->f1, N_SPENT + 1, 11, BA_10_6, 2 * BA_10_6) &&
         responses(c, p->zb, N_HAT + K_HAT) &&
         polynomial(c, p->z, N_BAR + K, 24, BRS_13_6, 2 * BRS_13_6);
}
int xmt_decode_proof(SPEND_OUT *v, const uint8_t *p) {
  codec c = {.in = p};
  return proof_codec(&c, v) && c.in == p + XMT_PROOF;
}
int xmt_encode_proof(uint8_t *p, const SPEND_OUT *v) {
  codec c = {.out = p};
  return proof_codec(&c, (SPEND_OUT *)v) && c.out == p + XMT_PROOF;
}
