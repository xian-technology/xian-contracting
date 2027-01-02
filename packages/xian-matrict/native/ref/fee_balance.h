#ifndef XMT_FEE_BALANCE_H
#define XMT_FEE_BALANCE_H

#include "poly_mult.h"
#include "poly_red.h"
#include "spend.h"
#include <string.h>

/* XPF2. The public fee is a third summand, never a third note. Ordinary
 * binary addition now has carries in {-1,0,1,2}. Encode each as 2H-L,
 * using two binary constraints instead of the ternary cubic. C and V2
 * commit H and L before alpha is drawn. V1 masks the linear coefficient.
 * No changes to the dimension, openings, challenge or response bounds.
 * See SINGLE_PROOF.md for the experimental statement and review limits. */
static inline void project_halves(POLY_Q *p) {
  memset(p->poly, 0, SUBRING_SIZE * sizeof(p->poly[0]));
  memset(p->poly + D / 2, 0, SUBRING_SIZE * sizeof(p->poly[0]));
}

/* Both carry rows must have zero slots 0 and 32. The second row needs
 * explicit projection after multiplication (only row 3 is pre-projected). */
static inline void carry_row(POLY_Q *p, const POLY_Q *z,
                             const POLY_Q mat[][3], unsigned row) {
  *p = z[N + row];
  for (unsigned i = 0; i < K; ++i)
    mult_plus_rq(p, &mat[i][row], &z[N + 3 + i]);
  project_halves(p);
}

static inline uint64_t twice_minus(uint64_t high, uint64_t low) {
  return con_add(con_sub(2 * high, Q) - low, Q);
}

static inline void combine_carries(POLY_Q *high, const POLY_Q *low) {
  for (unsigned i = 0; i < D; ++i)
    high->poly[i] = twice_minus(high->poly[i], low->poly[i]);
}

static inline void balance_mask(POLY_Q *p, const POLY_Q *z,
                                const POLY_Q mat[][3], uint64_t fee) {
  carry_row(p, z, mat, 2);
  if (fee) {
    POLY_Q low;
    carry_row(&low, z, mat, 1);
    combine_carries(p, &low);
    xmt_wipe(&low, sizeof(low));
  }
}

/* Patch the carry between the two 32-bit halves with committed bits.
 * The legacy coefficient is b0-b1, the new one is 2*b0-b1. */
static inline void patch_midpoint(POLY_Q *w, const POLY_Q *f, uint64_t fee) {
  for (unsigned i = 31 * SUBRING_SIZE; i < 33 * SUBRING_SIZE; ++i) {
    uint64_t high = f[N_SPENT].poly[i], low = f[N_SPENT + 1].poly[i];
    uint64_t d = fee ? twice_minus(high, low) : con_add(high - low, Q);
    if (i < 32 * SUBRING_SIZE)
      w->poly[i] = con_sub(w->poly[i] + con_sub(2 * d, Q), Q);
    else
      w->poly[i] = con_add(w->poly[i] - d, Q);
  }
}
#endif
