#include "codec.h"
#include "fastrandombytes.h"
#include "keygen.h"
#include "mint.h"
#include "sammat.h"
#include "setup.h"
#include "verify.h"
#include "xian_matrict.h"
#include "xmt_hash.h"
#include "xmt_internal.h"
#include <stdatomic.h>
#include <string.h>

static atomic_flag lock = ATOMIC_FLAG_INIT;
int xmt_sample_failed;
static int initialized;
static uint8_t parameters[32];
static POLY_Q mat1[K + 3][N], mat2[K][3];
static POLY_QHAT mat3[K_HAT + 2 * N_SPENT + 4][N_HAT];
static ACT ledger[N_SPENT][M];
static PK_OUT pk[S];
static CN_OUT cn[S];
static SN_OUT sn[M];
static SPEND_OUT proof;
static struct {
  ASK ask[M];
  CK_OUT ck[S];
  uint64_t amount[S], bits[R];
} private;
#ifdef XMT_WALLET_WASM
static uint8_t input[XMT_VERIFY_IN + 8], output[XMT_SPEND_OUT];
uint8_t *xmt_input(void) { return input; }
uint8_t *xmt_output(void) { return output; }
void xmt_clear(void) {
  xmt_wipe(input, sizeof(input));
  xmt_wipe(output, sizeof(output));
}
#endif
void xmt_wipe(void *p, size_t n) {
  volatile uint8_t *v = p;
  while (n--)
    *v++ = 0;
}
static uint64_t le64(const uint8_t *p) {
  uint64_t n = 0;
  for (unsigned i = 0; i < 8; i++)
    n |= (uint64_t)p[i] << (i * 8);
  return n;
}
static uint32_t le32(const uint8_t *p) {
  uint32_t n = 0;
  for (unsigned i = 0; i < 4; i++)
    n |= (uint32_t)p[i] << (i * 8);
  return n;
}
static int setup_once(void) {
  if (initialized)
    return 1;
  static const uint8_t suite[] = "XIAN_MATRICTPLUS_N50_NATIVE_V1";
  uint8_t seed[32];
  SHAKE256(seed, 32, suite,
           sizeof(suite)); /* terminating NUL is in the suite domain */
  fastrandombytes_setseed_pub(seed);
  setup(parameters, seed);
  sample_mat1(mat1);
  if (xmt_sample_failed)
    return 0;
  sample_mat2(mat2);
  if (xmt_sample_failed)
    return 0;
  sample_mat3(mat3);
  initialized = !xmt_sample_failed;
  return initialized;
}
static int read_ledger(const uint8_t *p) {
  for (unsigned i = 0; i < N_SPENT; i++)
    for (unsigned j = 0; j < M; j++) {
      ACT *a = &ledger[i][j];
      if (!xmt_decode_pk(a->pk, p) || !xmt_decode_coin(a->cn, p + XMT_KEY))
        return 0;
      p += XMT_KEY + XMT_COIN;
    }
  return 1;
}
static int descriptor(const uint8_t *p, uint8_t *out) {
  memcpy(private.ask[0].sn, p + 32, 32);
  fastrandombytes_setseed_prv(p);
  keygen(pk[0].pk, private.ask[0].sk, private.ask[0].sn, mat1);
  if (xmt_sample_failed)
    return XMT_INVALID;
  return xmt_encode_pk(out, pk[0].pk) ? XMT_OK : XMT_INVALID;
}
static int make_coin(const uint8_t *p, uint8_t *out, int create) {
  if (create) {
    fastrandombytes_setseed_prv(p + 8);
    mint(cn[0].cn, private.ck[0].ck, private.bits, le64(p), mat1, mat2);
    if (!xmt_encode_opening(out + XMT_COIN, private.ck[0].ck))
      return XMT_INVALID;
  } else {
    if (!xmt_decode_opening(private.ck[0].ck, p + 8))
      return XMT_INVALID;
    open_coin(cn[0].cn, private.ck[0].ck, private.bits, le64(p), mat1, mat2);
  }
  return xmt_encode_coin(out, cn[0].cn) ? XMT_OK : XMT_INVALID;
}
static int read_owned(const uint8_t *p, ASK *w, const ACT *a) {
  PK_OUT recovered;
  CN_OUT commitment;
  memcpy(w->sn, p + 32, 32);
  fastrandombytes_setseed_prv(p);
  keygen(recovered.pk, w->sk, w->sn, mat1);
  if (xmt_sample_failed || memcmp(recovered.pk, a->pk, sizeof(recovered)) != 0)
    return 0;
  if (!xmt_decode_opening(w->ck, p + 64))
    return 0;
  w->amt_in = le64(p + 64 + XMT_OPENING);
  open_coin(commitment.cn, w->ck, private.bits, w->amt_in, mat1, mat2);
  return memcmp(commitment.cn, a->cn, sizeof(commitment)) == 0;
}
static int equal_sums(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
  return (a + b == c + d) && ((a + b < a) == (c + d < c));
}
// Domain-separate the Fiat-Shamir input while retaining the pool's public
// matrices. Only the two fee operations may supply a nonzero public term.
static void transcript(uint8_t pp[32], uint64_t fee) {
  if (!fee) {
    memcpy(pp, parameters, 32);
    return;
  }
  static const uint8_t domain[] = "XIAN-MATRICT-N50-XPF2";
  uint8_t input[sizeof(domain) + 32 + 8];
  memcpy(input, domain, sizeof(domain));
  memcpy(input + sizeof(domain), parameters, 32);
  for (unsigned i = 0; i < 8; i++)
    input[sizeof(domain) + 32 + i] = fee >> (8 * i);
  SHAKE256(pp, 32, input, sizeof(input));
}

static int prove_payment(const uint8_t *p, uint8_t *out, uint64_t fee) {
  if (!read_ledger(p))
    return XMT_INVALID;
  p += XMT_LEDGER;
  uint32_t row = le32(p);
  p += 4;
  if (row >= N_SPENT)
    return XMT_INVALID;
  for (unsigned i = 0; i < M; i++) {
    if (!read_owned(p, &private.ask[i], &ledger[row][i]))
      return XMT_INVALID;
    p += 64 + XMT_OPENING + 8;
  }
  if (!memcmp(private.ask[0].sn, private.ask[1].sn, 32))
    return XMT_INVALID;
  for (unsigned i = 0; i < S; i++) {
    if (!xmt_decode_pk(pk[i].pk, p))
      return XMT_INVALID;
    p += XMT_KEY;
  }
  for (unsigned i = 0; i < S; i++) {
    private.amount[i] = le64(p);
    p += 8;
  }
  if (fee && (private.ask[0].amt_in > INT64_MAX ||
              private.ask[1].amt_in > INT64_MAX - private.ask[0].amt_in ||
              private.amount[0] > INT64_MAX - fee))
    return XMT_INVALID;
  if (!equal_sums(private.ask[0].amt_in, private.ask[1].amt_in,
                  private.amount[0] + fee, private.amount[1]))
    return XMT_INVALID;
  fastrandombytes_setseed_prv(p);
  uint8_t pp[32];
  transcript(pp, fee);
  spend(&proof, cn, private.ck, sn, ledger, row, private.ask, pk,
        private.amount, mat1, mat2, mat3, pp, fee);
  if (xmt_sample_failed)
    return XMT_RETRY;
  for (unsigned i = 0; i < S; i++) {
    if (!xmt_encode_coin(out, cn[i].cn))
      return XMT_RETRY;
    out += XMT_COIN;
  }
  for (unsigned i = 0; i < S; i++) {
    if (!xmt_encode_opening(out, private.ck[i].ck))
      return XMT_RETRY;
    out += XMT_OPENING;
  }
  memcpy(out, sn, sizeof(sn));
  out += sizeof(sn);
  return xmt_encode_proof(out, &proof) ? XMT_OK : XMT_RETRY;
}
static int check_payment(const uint8_t *p, uint64_t fee) {
  if (!read_ledger(p))
    return XMT_INVALID;
  p += XMT_LEDGER;
  for (unsigned i = 0; i < S; i++) {
    if (!xmt_decode_pk(pk[i].pk, p))
      return XMT_INVALID;
    p += XMT_KEY;
  }
  for (unsigned i = 0; i < S; i++) {
    if (!xmt_decode_coin(cn[i].cn, p))
      return XMT_INVALID;
    p += XMT_COIN;
  }
  memcpy(sn, p, sizeof(sn));
  p += sizeof(sn);
  if (!memcmp(sn[0].sn, sn[1].sn, 32) || !xmt_decode_proof(&proof, p))
    return XMT_INVALID;
  uint8_t pp[32];
  transcript(pp, fee);
  int valid = verify(ledger, pk, cn, sn, &proof, mat1, mat2, mat3, pp, fee);
  return valid && !xmt_sample_failed ? XMT_OK : XMT_INVALID;
}
int xmt_call(uint32_t op, const uint8_t *in, uint32_t ilen, uint8_t *out,
             uint32_t olen) {
  static const uint32_t sizes[][2] = {{0, 0},
                                      {64, XMT_KEY},
                                      {40, XMT_COIN + XMT_OPENING},
                                      {8 + XMT_OPENING, XMT_COIN},
                                      {XMT_SPEND_IN, XMT_SPEND_OUT},
                                      {XMT_VERIFY_IN, 0},
                                      {XMT_KEY, 0},
                                      {8 + XMT_SPEND_IN, XMT_SPEND_OUT},
                                      {8 + XMT_VERIFY_IN, 0}};
  if (op < 1 || op > XMT_VERIFY_FEE || ilen != sizes[op][0] ||
      olen != sizes[op][1] || !in || (olen && !out))
    return XMT_LENGTH;
#ifdef XMT_WALLET_WASM
  /* JavaScript passes integer offsets. Restrict this memory-mounted ABI to the
   * exported buffers before any dereference. Rust/WASM uses trusted slices. */
  if (in != input || (olen && out != output))
    return XMT_LENGTH;
#endif
  uint64_t fee = 0;
  if (op == XMT_SPEND_FEE || op == XMT_VERIFY_FEE) {
    fee = le64(in);
    if (!fee || fee > INT64_MAX)
      return XMT_INVALID;
  }
  uintptr_t a = (uintptr_t)in, b = (uintptr_t)out;
  if (olen && ((a <= b && b - a < ilen) || (a > b && a - b < olen)))
    return XMT_LENGTH;
  if (atomic_flag_test_and_set_explicit(&lock, memory_order_acquire))
    return XMT_BUSY;
  int status = XMT_INVALID;
  xmt_sample_failed = 0;
  if (setup_once()) {
    switch (op) {
    case XMT_DESCRIPTOR:
      status = descriptor(in, out);
      break;
    case XMT_MINT:
    case XMT_OPEN:
      status = make_coin(in, out, op == XMT_MINT);
      break;
    case XMT_SPEND:
    case XMT_SPEND_FEE:
      status = prove_payment(in + (fee ? 8 : 0), out, fee);
      break;
    case XMT_VERIFY:
    case XMT_VERIFY_FEE:
      status = check_payment(in + (fee ? 8 : 0), fee);
      break;
    case XMT_VALIDATE_PK:
      status = xmt_decode_pk(pk[0].pk, in) ? XMT_OK : XMT_INVALID;
      break;
    }
  }
  if (op == XMT_SPEND || op == XMT_SPEND_FEE)
    xmt_clear_spend();
  if (op <= XMT_SPEND || op == XMT_SPEND_FEE) {
    xmt_wipe(&private, sizeof(private));
    xmt_clear_private_rng();
  }
  if (status && olen)
    xmt_wipe(out, olen);
  atomic_flag_clear_explicit(&lock, memory_order_release);
  return status;
}
