#include "xmt_internal.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "comp.h"
#include "fastrandombytes.h"
#include "gaussian_avx.h"
#include "hash.h"
#include "mint.h"
#include "param.h"
#include "poly_mult.h"
#include "poly_q.h"
#include "poly_red.h"
#include "sampleb.h"
#include "spend.h"
#include "fee_balance.h"

/* for M = 2, S = 2 */
static struct {
  uint64_t a_hat[S][R];
  POLY_R y_out[S][N + K + 1];
  POLY_Q y_out_ntt[S][N + K + 1];
  POLY_Q w_out[S][N];
  uint64_t c[R];
  POLY_R y0[N + K + 1];
  POLY_Q y0_ntt[N + K + 1];
  POLY_Q w0[N];
  POLY_R a[N_SPENT + 2];
  POLY_Q a_ntt[N_SPENT + 2];
  POLY_QHAT a_ntt_qhat[N_SPENT + 2];
  POLY_R tmp_r;
  POLY_Q t_in_sum[N_SPENT][N + 1];
  POLY_R rho[N + K + 3];
  POLY_Q rho_ntt[N + K + 3];
  POLY_R y1[N + K + 3], y2[N + K + 3];
  POLY_Q y1_ntt[N + K + 3], y2_ntt[N + K + 3];
  POLY_Q w1[N], w2[N];
  POLY_Q w;
  POLY_Q tmp_q;
  POLY_Q a3y1, a3y1_2;
  POLY_Q carry_alpha[2], carry_mask, weighted;
  uint64_t carry_bit[2][R];
  POLY_Q b1yout[S];
  POLY_Q alpha[S];
  POLY_R alpha_prime_0;
  POLY_Q v0;
  POLY_Q alpha_b1yout[S];
  POLY_Q pk_hat[N_SPENT][M][N_BAR];
  POLY_Q g_gamma[N_BAR];
  POLY_Q p[N_SPENT][N_BAR];
  POLY_Q alpha_prime_0_ntt;
  POLY_R s[N_BAR + K];
  POLY_QHAT a2_ntt[N_SPENT + 2];
  uint64_t delta[N_SPENT + 2];
  POLY_R rb[N_HAT + K_HAT], ra[N_HAT + K_HAT];
  POLY_QHAT rb_ntt[N_HAT + K_HAT], ra_ntt[N_HAT + K_HAT];
  POLY_QHAT a_rs[N_HAT];
  POLY_R y[N_BAR + K];
  POLY_Q y_ntt[N_BAR + K];
  POLY_Q e[N_BAR];
  POLY_R g[N_SPENT + 2];
  POLY_R f0;
  POLY_Q tmp_aut;
  POLY_R tmp_aut_r;
  POLY_R x_delta[N_SPENT + 1];
  POLY_R x_s[N_BAR + K];
  POLY_R x_rb[N_HAT + K_HAT];
  POLY_R x_rout[S][N + K + 1];
  POLY_R x_ri[N + K + 1];
  POLY_R x_rho[N + K + 3];
  POLY_R x_aut_rho[N + K + 3];
} scratch;

void xmt_clear_spend(void) { xmt_wipe(&scratch, sizeof(scratch)); }

static void add_linear(POLY_Q *v, const POLY_Q *weighted, const uint64_t *bits) {
  for (unsigned j = 0; j < D; ++j) {
    uint64_t signed_term = (1 - 2 * bits[j / SUBRING_SIZE]) * weighted->poly[j];
    v->poly[j] = con_sub(con_add(v->poly[j] + signed_term, Q), Q);
  }
}

void spend(SPEND_OUT *out, CN_OUT *cn_out, CK_OUT *ck_out, SN_OUT *sn_out,
           const ACT a_in[][M], const uint64_t l, const ASK *ask,
           const PK_OUT *pk_out, const uint64_t *amt_out,
           const POLY_Q mat1[][N], const POLY_Q mat2[][3],
           const POLY_QHAT mat3[][N_HAT], unsigned char *pp, uint64_t fee) {
  uint64_t i, j, k, rej, rej1;



  /* SN = (sn_0,...,sn_{M - 1}) */
  memcpy(sn_out->sn, ask->sn, CRYPTO_BYTES);
  memcpy((sn_out + 1)->sn, (ask + 1)->sn, CRYPTO_BYTES);

  /* (cn_{out, i}, ck_{out, i}, \hat{scratch.a}_i) <-- Mint(amt_{out, i}) */
  mint(cn_out->cn, ck_out->ck, scratch.a_hat[0], amt_out[0], mat1, mat2);
  mint((cn_out + 1)->cn, (ck_out + 1)->ck, scratch.a_hat[1], amt_out[1], mat1, mat2);

  /* c_{i + 1} = (c_i + \sum_{j = 0}^{S - 1} amt_{out, j}[i] - \sum_{j = 0}^{M -
   * 1} amt_{in, j}[i]) / 2 */
  scratch.c[0] = 0;
  for (i = 0; i < R - 1; i++) {
    scratch.c[i + 1] =
        ((int64_t)(scratch.c[i] + ((amt_out[0] >> i) & 0x1) +
                   ((amt_out[1] >> i) & 0x1) + ((fee >> i) & 1) - ((ask[0].amt_in >> i) & 0x1) -
                   ((ask[1].amt_in >> i) & 0x1))) >>
        1;
  }

  /* \sum_{i = 0}^{M - 1} t_{in, j}^(i) */
  for (i = 0; i < N_SPENT; i++) {
    for (j = 0; j < N + 1; j++) {
      for (k = 0; k < D; k++) {
        scratch.t_in_sum[i][j].poly[k] =
            con_sub(a_in[i][0].cn[j].poly[k] + a_in[i][1].cn[j].poly[k], Q);
      }
    }
  }

  /* \hat{pk}_{i, j} = pk_{i, j} - G(sn_i) */
  sample_g(scratch.g_gamma, ask[0].sn);
  if (xmt_sample_failed) return;
  for (i = 0; i < N_SPENT; i++) {
    for (j = 0; j < N_BAR; j++) {
      for (k = 0; k < D; k++) {
        scratch.pk_hat[i][0][j].poly[k] =
            con_add(a_in[i][0].pk[j].poly[k] - scratch.g_gamma[j].poly[k], Q);
      }
    }
  }
  sample_g(scratch.g_gamma, ask[1].sn);
  if (xmt_sample_failed) return;
  for (i = 0; i < N_SPENT; i++) {
    for (j = 0; j < N_BAR; j++) {
      for (k = 0; k < D; k++) {
        scratch.pk_hat[i][1][j].poly[k] =
            con_add(a_in[i][1].pk[j].poly[k] - scratch.g_gamma[j].poly[k], Q);
      }
    }
  }

  /* b = (\delta_{l, 0},...,\delta_{l, N_SPENT - 1}, b_0, b_1) scratch.s.t. b_0 - b_1 =
   * c_32 */
  for (i = 0; i < N_SPENT; i++) {
    scratch.delta[i] = ct_eq(i, l);
  }
  scratch.delta[N_SPENT] = (-scratch.c[32]) >> 63;
  scratch.delta[N_SPENT + 1] = scratch.c[32] >> 63;

  /* scratch.c = [c_0,...,c_{r' - 1}, 0, c_{r' + 1},...,c_{R - 1}] */
  if (fee) {
    scratch.delta[N_SPENT] = (scratch.c[32] + 1) >> 1;
    scratch.delta[N_SPENT + 1] = scratch.c[32] & 1;
  }
  scratch.c[32] = 0;
  if (fee) {
    for (i = 0; i < R; ++i) {
      scratch.carry_bit[0][i] = (scratch.c[i] + 1) >> 1;
      scratch.carry_bit[1][i] = scratch.c[i] & 1;
    }
  }

  uint32_t attempts = 0;
  do {
    if (xmt_sample_failed || ++attempts > 512) { xmt_sample_failed = 1; return; }
    rej = 0;

    /* a_1,...,a_{N_SPENT + 1} <-- D_{10 * B_a} */
    sample_ba_n1(scratch.a + 1);
    if (xmt_sample_failed) return;
    for (i = 1; i < N_SPENT + 2; i++) {
      for (j = 0; j < D; j++) {
        scratch.a_ntt[i].poly[j] = con_add(scratch.a[i].poly[j], Q);
        scratch.a_ntt_qhat[i].poly[j] = con_add(scratch.a[i].poly[j], QHAT);
      }

      ntt_q(scratch.a_ntt + i);
      ntt_qhat(scratch.a_ntt_qhat + i);
    }

    /* a_0 = -\sum_{j = 1}^{N_SPENT - 1} a_j */
    memset(scratch.a, 0, sizeof(POLY_R));
    for (i = 1; i < N_SPENT; i++) {
      for (j = 0; j < D; j++) {
        scratch.a[0].poly[j] -= scratch.a[i].poly[j];
      }
    }
    for (j = 0; j < D; j++) {
      scratch.a_ntt[0].poly[j] = con_add(scratch.a[0].poly[j], Q);
      scratch.a_ntt_qhat[0].poly[j] = con_add(scratch.a[0].poly[j], QHAT);
    }
    ntt_q(scratch.a_ntt);
    ntt_qhat(scratch.a_ntt_qhat);

    /* y_{out, i} <-- D_{B}^{N + K + 1} */
    /* y_0 <-- D_B^{N + K + 1} */
    sample_b_nk1(scratch.y_out[0]);
    if (xmt_sample_failed) return;
    sample_b_nk1(scratch.y_out[1]);
    if (xmt_sample_failed) return;
    sample_b_nk1(scratch.y0);
    if (xmt_sample_failed) return;
    for (i = 0; i < N + K + 1; i++) {
      for (j = 0; j < D; j++) {
        scratch.y_out_ntt[0][i].poly[j] = con_add(scratch.y_out[0][i].poly[j], Q);
        scratch.y_out_ntt[1][i].poly[j] = con_add(scratch.y_out[1][i].poly[j], Q);
        scratch.y0_ntt[i].poly[j] = con_add(scratch.y0[i].poly[j], Q);
      }

      ntt_q(scratch.y_out_ntt[0] + i);
      ntt_q(scratch.y_out_ntt[1] + i);
      ntt_q(scratch.y0_ntt + i);
    }

    /* w_{out, i} <-- B * y_{out, i} */
    /* B * y_0 */
    for (i = 0; i < N; i++) {
      memcpy(scratch.w_out[0] + i, scratch.y_out_ntt[0] + i, sizeof(POLY_Q));
      memcpy(scratch.w_out[1] + i, scratch.y_out_ntt[1] + i, sizeof(POLY_Q));
      memcpy(scratch.w0 + i, scratch.y0_ntt + i, sizeof(POLY_Q));
    }
    for (i = 0; i < K + 1; i++) {
      for (j = 0; j < N; j++) {
        mult_plus_rq(scratch.w_out[0] + j, mat1[i] + j, scratch.y_out_ntt[0] + N + i);
        mult_plus_rq(scratch.w_out[1] + j, mat1[i] + j, scratch.y_out_ntt[1] + N + i);
        mult_plus_rq(scratch.w0 + j, mat1[i] + j, scratch.y0_ntt + N + i);
      }
    }

    /* w_0 = B * y_0 - \sum_{j = 0}^{N_SPENT - 1} a_j * \sum_{i = 0}^{M - 1}
     * t_{in, j}^(i) */
    for (i = 0; i < N_SPENT; i++) {
      for (j = 0; j < N; j++) {
        mult_minus_rq(scratch.w0 + j, scratch.a_ntt + i, scratch.t_in_sum[i] + j);
      }
    }

    /* scratch.rho <-- S_1^{N + K + 3} */
    /* y_1, y_2 <-- D_{B}^{N + K + 3} */
    sample_1(scratch.rho, N + K + 3);
    sample_b_nk3(scratch.y1);
    if (xmt_sample_failed) return;
    sample_b_nk3(scratch.y2);
    if (xmt_sample_failed) return;
    for (i = 0; i < N + K + 3; i++) {
      for (j = 0; j < D; j++) {
        scratch.rho_ntt[i].poly[j] = con_add(scratch.rho[i].poly[j], Q);
        scratch.y1_ntt[i].poly[j] = con_add(scratch.y1[i].poly[j], Q);
        scratch.y2_ntt[i].poly[j] = con_add(scratch.y2[i].poly[j], Q);
      }

      ntt_q(scratch.rho_ntt + i);
      ntt_q(scratch.y1_ntt + i);
      ntt_q(scratch.y2_ntt + i);
    }

    /* v = A * \scratch.rho */
    /* w_i = A * y_i */
    for (i = 0; i < N; i++) {
      memcpy((out->v) + i, scratch.rho_ntt + i, sizeof(POLY_Q));
      memcpy(scratch.w1 + i, scratch.y1_ntt + i, sizeof(POLY_Q));
      memcpy(scratch.w2 + i, scratch.y2_ntt + i, sizeof(POLY_Q));
    }
    for (i = 0; i < K + 3; i++) {
      for (j = 0; j < N; j++) {
        mult_plus_rq((out->v) + j, mat1[i] + j, scratch.rho_ntt + N + i);
        mult_plus_rq(scratch.w1 + j, mat1[i] + j, scratch.y1_ntt + N + i);
        mult_plus_rq(scratch.w2 + j, mat1[i] + j, scratch.y2_ntt + N + i);
      }
    }

    carry_row(&out->c, scratch.rho_ntt, mat2, 2);
    if (fee)
      carry_row(&out->v2, scratch.rho_ntt, mat2, 1);
    for (i = 0; i < R; i++) {
      j = i * SUBRING_SIZE;
      uint64_t v = fee ? scratch.carry_bit[0][i] : scratch.c[i];
      out->c.poly[j] = red_short_q(out->c.poly[j] + v * MONTGOMERY_32_Q + Q);
      if (fee)
        out->v2.poly[j] = con_sub(out->v2.poly[j] + scratch.carry_bit[1][i] * MONTGOMERY_32_Q, Q);
    }

    /* scratch.w = <a_3', y_1> - 2\sigma(<a_3', y_2>) + <b_1, \sum_{i = 0}^{S - 1}
     * y_{out_i} - y_0> + \sum_{j = 0}^{N_SPENT - 1} (a_j * \sum_{i = 0}^{M - 1}
     * v_{in, j}^(i) - (a_{N_SPENT} - a_{N_SPENT + 1}) * [0^{r' - 1}, -2, 1,
     * 0^{r' - 1}] */
    balance_mask(&scratch.a3y1, scratch.y1_ntt, mat2, fee);

    /* <b_1, y_{out, i}> */
    memcpy(scratch.b1yout, scratch.y_out_ntt[0] + N, sizeof(POLY_Q));
    memcpy(scratch.b1yout + 1, scratch.y_out_ntt[1] + N, sizeof(POLY_Q));
    for (i = 0; i < K - 2; i++) {
      mult_plus_rq(scratch.b1yout, mat2[i], scratch.y_out_ntt[0] + N + 3 + i);
      mult_plus_rq(scratch.b1yout + 1, mat2[i], scratch.y_out_ntt[1] + N + 3 + i);
    }

    balance_mask(&scratch.tmp_q, scratch.y2_ntt, mat2, fee);

    /* \sigma(<a_3', y_2>) */
    aut(&scratch.tmp_aut, &scratch.tmp_q);

    /* <a_3', y_1> - 2\sigma(<a_3', y_2>) + <b_1, \sum_{i = 0}^{S - 1} y_{out_i}
     * - y_0> */
    for (i = 0; i < D; i++) {
      scratch.w.poly[i] = red_short_q(con_add(scratch.a3y1.poly[i] - 2 * scratch.tmp_aut.poly[i] +
                                          scratch.b1yout[0].poly[i] +
                                          scratch.b1yout[1].poly[i] - scratch.y0_ntt[N].poly[i],
                                      Q * 3));
    }
    for (i = 0; i < K - 2; i++) {
      mult_minus_rq(&scratch.w, mat2[i], scratch.y0_ntt + N + 3 + i);
    }

    /* <a_3', y_1> - 2\sigma(<a_3', y_2>) + <b_1, \sum_{i = 0}^{S - 1} y_{out_i}
     * - y_0> + \sum_{j = 0}^{N_SPENT - 1} (a_j * \sum_{i = 0}^{M - 1} v_{in,
     * j}^(i) */
    for (i = 0; i < N_SPENT; i++) {
      mult_plus_rq(&scratch.w, scratch.a_ntt + i, scratch.t_in_sum[i] + N);
    }

    /* <a_3', y_1> - 2\sigma(<a_3', y_2>) + <b_1, \sum_{i = 0}^{S - 1} y_{out_i}
     * - y_0> + \sum_{j = 0}^{N_SPENT - 1} (a_j * \sum_{i = 0}^{M - 1} v_{in,
     * j}^(i) - (a_{N_SPENT} - a_{N_SPENT + 1}) * [0^{r' - 1}, -2, 1, 0^{r' -
     * 1}] */
    patch_midpoint(&scratch.w, scratch.a_ntt, fee);

    if (!fee) {
      /* v_2 = <a_2, \scratch.rho> + g_2,
       * g_2 = (3c^2 - 1) * <a_3', y_1> */
      /* <a_2, \scratch.rho> */
      memcpy(&(out->v2), scratch.rho_ntt + N + 1, sizeof(POLY_Q));
      for (i = 0; i < K; i++) {
        mult_plus_rq(&(out->v2), mat2[i] + 1, scratch.rho_ntt + N + 3 + i);
      }

      /* <a_2, \scratch.rho> + (3c^2 - 1) * <a_3', y_1> */
      for (i = 0; i < R; i++) {
        for (j = 0; j < SUBRING_SIZE; j++) {
          (out->v2).poly[i * SUBRING_SIZE + j] = red_short_q(
              (out->v2).poly[i * SUBRING_SIZE + j] + Q +
              (3 * scratch.c[i] * scratch.c[i] - 1) * scratch.a3y1.poly[i * SUBRING_SIZE + j]);
        }
      }
    }

    /* \scratch.alpha <-- H'(IN, COM) */
    hash_alpha(out->alpha, pp, a_in, sn_out, pk_out, cn_out, scratch.w_out, scratch.w0, out->v,
               &(out->v2), &(out->c), &scratch.w, scratch.w1, scratch.w2);

    /* \alpha_0,...,\alpha_{S - 1}, \alpha_0',...,\alpha_{M - 2}' <--
     * Expand(\scratch.alpha, "Ch") */
    fastrandombytes_setseed_ch(out->alpha);
    sample_alpha(scratch.alpha);
    if (xmt_sample_failed) return;
    if (fee) {
      sample_alpha(scratch.carry_alpha);
      if (xmt_sample_failed) return;
    }
    sample_alpha_prime(&scratch.alpha_prime_0);
    if (xmt_sample_failed) return;
    for (i = 0; i < D; i++) {
      scratch.alpha_prime_0_ntt.poly[i] = con_add(scratch.alpha_prime_0.poly[i], Q);
    }
    ntt_q(&scratch.alpha_prime_0_ntt);

    /* check invertibility of \alpha_0' */
    for (i = 0; i < R; i++) {
      rej1 = 1;
      for (j = 0; j < SUBRING_SIZE; j++) {
        rej1 &= ct_eq(scratch.alpha_prime_0_ntt.poly[i * SUBRING_SIZE + j], 0);
      }
      rej |= rej1;
    }
    if (__builtin_expect((rej), 0)) {
      continue;
    }

    /* v_0 = <a_1, y_1> + \hat{scratch.g}_0,
     * \hat{scratch.g}_0 = \sum_{i = 0}^{S - 1} (\alpha_i * g_0^(i)) + g_0^(S)
     * g_0^(i) = <b_1, y_{out, i}>^2
     * g_0^(S) = <a_3', y_1>^3 */
    /* \alpha_i * <b_1, y_{out, i}> */
    mult_rq(scratch.alpha_b1yout, scratch.alpha, scratch.b1yout);
    mult_rq(scratch.alpha_b1yout + 1, scratch.alpha + 1, scratch.b1yout + 1);

    /* <a_1, y_1> */
    memcpy(&scratch.v0, scratch.y1_ntt + N, sizeof(POLY_Q));
    for (i = 0; i < K; i++) {
      mult_plus_rq(&scratch.v0, mat2[i], scratch.y1_ntt + N + 3 + i);
    }

    /* <a_1, y_1> + <a_3', y_1>^3 */
    if (!fee) {
      mult_rq(&scratch.a3y1_2, &scratch.a3y1, &scratch.a3y1);
      mult_plus_rq(&scratch.v0, &scratch.a3y1_2, &scratch.a3y1);
    }

    /* <a_1, y_1> + \sum_{i = 0}^{S - 1} (\alpha_i * <b_1, y_{out, i}>^2) +
     * <a_3', y_1>^3 */
    mult_plus_rq(&scratch.v0, scratch.alpha_b1yout, scratch.b1yout);
    mult_plus_rq(&scratch.v0, scratch.alpha_b1yout + 1, scratch.b1yout + 1);

    /* v_1 = <a_1, \scratch.rho> + <a_2, y_1> + \hat{scratch.g}_1,
     * \hat{scratch.g}_1 = \sum_{i = 0}^{S - 1} (\alpha_i * g_1^(i)) + g_1^(S)
     * g_1^(i) = (-2 \hat{scratch.a}_i + 1) * <b_1, y_{out, i}>
     * g_1^(S) = (-3c) * <a_3', y_1>^2 */
    /* <a_1, \scratch.rho> + <a_2, y_1> */
    if (fee) {
      // For each binary digit d with mask y, the coefficients of
      // (y-x*d)(y-x*d+x) are y*y and (1-2*d)*y.
      out->v1 = scratch.rho_ntt[N];
      for (i = 0; i < K; ++i)
        mult_plus_rq(&out->v1, mat2[i], scratch.rho_ntt + N + 3 + i);
      for (i = 0; i < 2; ++i) {
        carry_row(&scratch.carry_mask, scratch.y1_ntt, mat2, 2 - i);
        mult_rq(&scratch.weighted, &scratch.carry_alpha[i], &scratch.carry_mask);
        mult_plus_rq(&scratch.v0, &scratch.weighted, &scratch.carry_mask);
        add_linear(&out->v1, &scratch.weighted, scratch.carry_bit[i]);
        add_linear(&out->v1, &scratch.alpha_b1yout[i], scratch.a_hat[i]);
      }
    } else {
      for (i = 0; i < D; i++) {
        (out->v1).poly[i] =
            con_sub(scratch.rho_ntt[N].poly[i] + scratch.y1_ntt[N + 1].poly[i], Q);
      }
      for (i = 0; i < K; i++) {
        mult_plus_rq(&(out->v1), mat2[i], scratch.rho_ntt + N + 3 + i);
        mult_plus_rq(&(out->v1), mat2[i] + 1, scratch.y1_ntt + N + 3 + i);
      }

      /* <a_1, \scratch.rho> + <a_2, y_1> + \sum_{i = 0}^{S - 1} (\alpha_i * (-2 \hat{scratch.a}_i
       * + 1) * <b_1, y_{out, i}>) + (-3c) * <a_3', y_1>^2 */
      for (i = 0; i < R; i++) {
        for (j = 0; j < SUBRING_SIZE; j++) {
          (out->v1).poly[i * SUBRING_SIZE + j] =
              red_short_q(red_short_q(con_add(
                              (out->v1).poly[i * SUBRING_SIZE + j] +
                                  (1 - 2 * scratch.a_hat[0][i]) *
                                      scratch.alpha_b1yout[0].poly[i * SUBRING_SIZE + j] +
                                  (1 - 2 * scratch.a_hat[1][i]) *
                                      scratch.alpha_b1yout[1].poly[i * SUBRING_SIZE + j],
                              Q << 1)) +
                          3 * (Q - scratch.c[i] * scratch.a3y1_2.poly[i * SUBRING_SIZE + j]));
        }
      }
    }

    /* P_j = \sum_{i = 0}^{M - 2} (a_i' * \hat{pk}_{i, j}) + \hat{pk}_{M - 1, j}
     */
    for (i = 0; i < N_SPENT; i++) {
      for (j = 0; j < N_BAR; j++) {
        mult_rq(scratch.p[i] + j, &scratch.alpha_prime_0_ntt, scratch.pk_hat[i][0] + j);

        for (k = 0; k < D; k++) {
          scratch.p[i][j].poly[k] =
              con_sub(scratch.p[i][j].poly[k] + scratch.pk_hat[i][1][j].poly[k], Q);
        }
      }
    }

    /* scratch.s = \sum_{i = 0}^{M - 2} (a_i' * sk_i) + sk_{M - 1} */
    for (i = 0; i < N_BAR + K; i++) {
      mult_r(scratch.s + i, &scratch.alpha_prime_0, (ask[0].sk) + i);

      for (j = 0; j < D; j++) {
        scratch.s[i].poly[j] += ask[1].sk[i].poly[j];
      }
    }

    /* (a_0^2,...,a_{N_SPENT + 1}^2) */
    for (i = 0; i < N_SPENT + 2; i++) {
      mult_rqhat(scratch.a2_ntt + i, scratch.a_ntt_qhat + i, scratch.a_ntt_qhat + i);
    }

    /* scratch.rb <-- S_1^{\hat{n} + \hat{k}} */
    /* scratch.ra <-- D_B^{\hat{n} + \hat{k}} */
    sample_1(scratch.rb, N_HAT + K_HAT);
    sample_b_nhatkhat(scratch.ra);
    if (xmt_sample_failed) return;
    for (i = 0; i < N_HAT + K_HAT; i++) {
      for (j = 0; j < D; j++) {
        scratch.rb_ntt[i].poly[j] = con_add(scratch.rb[i].poly[j], QHAT);
        scratch.ra_ntt[i].poly[j] = con_add(scratch.ra[i].poly[j], QHAT);
      }

      ntt_qhat(scratch.rb_ntt + i);
      ntt_qhat(scratch.ra_ntt + i);
    }

    /* B = G' * (r_b, b, scratch.c) */
    /* A = G' * (r_a, scratch.a, d) */
    for (i = 0; i < N_HAT; i++) {
      memcpy((out->b) + i, scratch.rb_ntt + i, sizeof(POLY_QHAT));
      memcpy(scratch.a_rs + i, scratch.ra_ntt + i, sizeof(POLY_QHAT));
    }
    for (i = 0; i < K_HAT; i++) {
      for (j = 0; j < N_HAT; j++) {
        mult_plus_rqhat((out->b) + j, mat3[i] + j, scratch.rb_ntt + N_HAT + i);
        mult_plus_rqhat(scratch.a_rs + j, mat3[i] + j, scratch.ra_ntt + N_HAT + i);
      }
    }
    for (i = 0; i < N_SPENT + 2; i++) {
      for (j = 0; j < N_HAT; j++) {
        for (k = 0; k < D; k++) {
          (out->b)[j].poly[k] += (-scratch.delta[i]) & mat3[K + i][j].poly[k];
        }

        mult_plus_rqhat(scratch.a_rs + j, mat3[K + i] + j, scratch.a_ntt_qhat + i);
      }
    }
    for (i = 0; i < N_SPENT + 2; i++) {
      for (j = 0; j < N_HAT; j++) {
        mult_plus_rqhat_pm((out->b) + j, mat3[K + N_SPENT + 2 + i] + j,
                           scratch.a_ntt_qhat + i, scratch.delta[i]);
        mult_minus_rqhat(scratch.a_rs + j, mat3[K + N_SPENT + 2 + i] + j, scratch.a2_ntt + i);
      }
    }

    /* scratch.y <-- D_{13 * B_{rs}}^{\bar{n} + k} */
    sample_brs_13_nbark(scratch.y);
    if (xmt_sample_failed) return;
    for (i = 0; i < N_BAR + K; i++) {
      for (j = 0; j < D; j++) {
        scratch.y_ntt[i].poly[j] = con_add(scratch.y[i].poly[j], Q);
      }

      ntt_q(scratch.y_ntt + i);
    }

    /* E = G * scratch.y - \sum_{j = 0}^{N_SPENT - 1} a_j * P_j */
    for (i = 0; i < N_BAR; i++) {
      memcpy(scratch.e + i, scratch.y_ntt + i, sizeof(POLY_Q));
    }
    for (i = 0; i < K; i++) {
      for (j = 0; j < N_BAR; j++) {
        mult_plus_rq(scratch.e + j, mat1[i] + j + (N - N_BAR), scratch.y_ntt + N_BAR + i);
      }
    }
    for (i = 0; i < N_SPENT; i++) {
      for (j = 0; j < N_BAR; j++) {
        mult_minus_rq(scratch.e + j, scratch.a_ntt + i, scratch.p[i] + j);
      }
    }

    /* v1 denotes a residue mod Q. The reference intermediate reduction may
     * leave another signed representative. Fix the public encoding before H. */
    for (i = 0; i < D; i++) {
      int64_t v = (int64_t)out->v1.poly[i] % Q;
      out->v1.poly[i] = (uint64_t)(v < 0 ? v + Q : v);
    }
    /* x <-- H(\scratch.alpha, v_0, v_1, A, B, E) */
    hash_x(&(out->x), out->alpha, &scratch.v0, &(out->v1), scratch.a_rs, out->b, scratch.e);
    if (xmt_sample_failed) return;

    /* f_j = x * b_j + a_j */
    for (i = 1; i < N_SPENT + 2; i++) {
      for (j = 0; j < D; j++) {
        scratch.x_delta[i - 1].poly[j] = (-scratch.delta[i]) & (out->x).poly[j];
        (out->f1)[i - 1].poly[j] = scratch.x_delta[i - 1].poly[j] + scratch.a[i].poly[j];
      }
    }
    /* Rej(f_1, x * scratch.delta, \phi_a, B_a) */
    rej = rej_f(out->f1, scratch.x_delta, fee);
    if (rej) {
      continue;
    }

    /* f_0 */
    for (i = 0; i < D; i++) {
      scratch.f0.poly[i] = ((-scratch.delta[0]) & (out->x).poly[i]) + scratch.a[0].poly[i];
    }

    /* g_0 = f_0(x - f_0) */
    mult_fxf(scratch.g, &scratch.f0, &(out->x));

    /* check g_0 norm here */
    for (j = 0; j < D; j++) {
      rej |= ct_lt(BG_0, scratch.g[0].poly[j]) | ct_lt(scratch.g[0].poly[j], -BG_0);
    }
    if (rej) {
      continue;
    }

    /* g_1 = (f_1(x - f_1),...,f_{N_SPENT + 1}(X - f_{N_SPENT + 1})) */
    for (i = 1; i < N_SPENT + 2; i++) {
      mult_fxf(scratch.g + i, (out->f1) + i - 1, &(out->x));
    }

    /* check g_1 norm here */
    for (i = 1; i < N_SPENT + 2; i++) {
      for (j = 0; j < D; j++) {
        rej |= ct_lt(BG_1, scratch.g[i].poly[j]) | ct_lt(scratch.g[i].poly[j], -BG_1);
      }
    }
    if (rej) {
      continue;
    }

    /* z = scratch.y + x * scratch.s */
    for (i = 0; i < N_BAR + K; i++) {
      mult_r(scratch.x_s + i, &(out->x), scratch.s + i);

      for (j = 0; j < D; j++) {
        (out->z)[i].poly[j] = scratch.x_s[i].poly[j] + scratch.y[i].poly[j];
      }
    }
    /* Rej(z, x * scratch.s, \phi_rs, B_rs) */
    rej = rej_z(out->z, scratch.x_s);
    if (rej) {
      continue;
    }

    /* z_b = r_a + x * r_b */
    for (i = 0; i < N_HAT + K_HAT; i++) {
      mult_r(scratch.x_rb + i, &(out->x), scratch.rb + i);

      for (j = 0; j < D; j++) {
        (out->zb)[i].poly[j] = scratch.x_rb[i].poly[j] + scratch.ra[i].poly[j];
      }
    }

    /* z_{out, i} = y_{out, i} + x * ck_{out, i} */
    for (i = 0; i < N + K + 1; i++) {
      mult_r(scratch.x_rout[0] + i, &(out->x), (ck_out->ck) + i);

      for (j = 0; j < D; j++) {
        (out->z_out)[0][i].poly[j] = scratch.x_rout[0][i].poly[j] + scratch.y_out[0][i].poly[j];
      }
    }
    for (i = 0; i < N + K + 1; i++) {
      mult_r(scratch.x_rout[1] + i, &(out->x), ((ck_out + 1)->ck) + i);

      for (j = 0; j < D; j++) {
        (out->z_out)[1][i].poly[j] = scratch.x_rout[1][i].poly[j] + scratch.y_out[1][i].poly[j];
      }
    }

    /* z_0 = y_0 + x * \sum_{i = 0}^{M - 1} ck_i */
    for (i = 0; i < N + K + 1; i++) {
      mult_r(scratch.x_ri + i, &(out->x), (ask->ck) + i);
      mult_r(&scratch.tmp_r, &(out->x), ((ask + 1)->ck) + i);

      for (j = 0; j < D; j++) {
        scratch.x_ri[i].poly[j] += scratch.tmp_r.poly[j];

        (out->z0)[i].poly[j] = scratch.x_ri[i].poly[j] + scratch.y0[i].poly[j];
      }
    }

    /* z_1 = y_1 + x * \scratch.rho */
    for (i = 0; i < N + K + 3; i++) {
      mult_r(scratch.x_rho + i, &(out->x), scratch.rho + i);

      for (j = 0; j < D; j++) {
        (out->z1)[i].poly[j] = scratch.x_rho[i].poly[j] + scratch.y1[i].poly[j];
      }
    }

    /* sigma^{-1}(x) */
    iaut_r(&scratch.tmp_aut_r, &(out->x));

    /* z_2 = y_2 + \sigma^{-1}(x) * \scratch.rho */
    for (i = 0; i < N + K + 3; i++) {
      mult_r(scratch.x_aut_rho + i, &scratch.tmp_aut_r, scratch.rho + i);

      for (j = 0; j < D; j++) {
        (out->z2)[i].poly[j] = scratch.x_aut_rho[i].poly[j] + scratch.y2[i].poly[j];
      }
    }

    /* RejOp((z_{out, i}, z_1, z_2, z_0, z_b), (x * ck_{out, i}, x * \scratch.rho,
     * \sigma^{-1}(x) * \scratch.rho, x * \sum_{i = 0}^{M - 1} ck_i, x * r_b), 1, B) */
    rej = rej_op(out->z_out, out->z1, out->z2, out->z0, out->zb, scratch.x_rout, scratch.x_rho,
                 scratch.x_aut_rho, scratch.x_ri, scratch.x_rb);
  } while (rej);
}
