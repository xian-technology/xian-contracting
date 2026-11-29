/* Link this test executable and the instrumented C engine to the same
 * ASan/UBSan runtime. It consumes only the public, deterministic conformance
 * fixture. */
#include "xian_matrict.h"
#include <stdio.h>
#include <string.h>

static unsigned char wire[XMT_VERIFY_IN], input[XMT_SPEND_IN],
    result[XMT_SPEND_OUT];
static int read_fixture(const char *path, unsigned char *buf, size_t size) {
  FILE *f = fopen(path, "rb");
  if (!f)
    return 0;
  int ok = fread(buf, 1, size, f) == size && fgetc(f) == EOF;
  fclose(f);
  return ok;
}
int main(int argc, char **argv) {
  if (argc != 3 || !read_fixture(argv[1], wire, sizeof(wire)) ||
      !read_fixture(argv[2], input, sizeof(input)))
    return 2;
  if (xmt_call(XMT_VERIFY, wire, sizeof(wire), NULL, 0) != XMT_OK ||
      xmt_call(XMT_SPEND, input, sizeof(input), result, sizeof(result)) !=
          XMT_OK)
    return 3;
  if (memcmp(result, wire + XMT_LEDGER + 2 * XMT_KEY, 2 * XMT_COIN) != 0 ||
      memcmp(result + 2 * (XMT_COIN + XMT_OPENING),
             wire + XMT_LEDGER + 2 * (XMT_KEY + XMT_COIN), 64 + XMT_PROOF) != 0)
    return 4;
  wire[sizeof(wire) - 1] ^= 1;
  if (xmt_call(XMT_VERIFY, wire, sizeof(wire), NULL, 0) != XMT_INVALID)
    return 5;
  puts("sanitized native funding/ownership, spend, proof, altered-proof "
       "controls passed");
  return 0;
}
