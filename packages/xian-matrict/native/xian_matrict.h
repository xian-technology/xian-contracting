#ifndef XIAN_MATRICT_H
#define XIAN_MATRICT_H
#include <stdint.h>
/* Fixed version-1 C ABI. Every input/output must be a separate, valid
 * contiguous buffer. Nested calls and overlapping buffers are rejected. Callers
 * serialize use of a loaded library instance. A busy status is a local
 * scheduling error, never an invalid proof. All multi-byte integer amounts and
 * the private selected row use little endian. */
enum xmt_operation {
  XMT_DESCRIPTOR = 1,
  XMT_MINT,
  XMT_OPEN,
  XMT_SPEND,
  XMT_VERIFY,
  XMT_VALIDATE_PK,
  XMT_SPEND_FEE,  /* u64le fee followed by the ordinary spend input */
  XMT_VERIFY_FEE  /* u64le fee followed by the ordinary verifier input */
};
enum xmt_status {
  XMT_OK = 0,
  XMT_INVALID = 1,
  XMT_LENGTH = 2,
  XMT_RETRY = 3,
  XMT_BUSY = 4
};
enum {
  XMT_KEY = 3584,
  XMT_COIN = 4480,
  XMT_OPENING = 461,
  XMT_PROOF = 66864,
  XMT_LEDGER = 806400,
  XMT_SPEND_IN = 814686,
  XMT_SPEND_OUT = 76810,
  XMT_VERIFY_IN = 889456
};
int xmt_call(uint32_t op, const uint8_t *in, uint32_t ilen, uint8_t *out,
             uint32_t olen);
#ifdef XMT_WALLET_WASM
uint8_t *xmt_input(void);
uint8_t *xmt_output(void);
void xmt_clear(void);
#endif
#endif
