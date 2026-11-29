/* Integer and IEEE binary64 lane operations used by the upstream prover.
 * Unsigned arithmetic gives modulo-2^64 semantics. In particular a variable
 * left shift by >=64 is zero, as on the reference AVX2 instruction. */
#ifndef XMT_GAUSSIAN_LANES_H
#define XMT_GAUSSIAN_LANES_H
#include <math.h>
#include <stdint.h>
#include <string.h>
typedef uint64_t __m256i __attribute__((vector_size(32)));
typedef double __m256d __attribute__((vector_size(32)));
typedef uint64_t __m128i __attribute__((vector_size(16)));
typedef double __m128d __attribute__((vector_size(16)));
#define _mm256_add_epi64(a, b) ((a) + (b))
#define _mm256_sub_epi64(a, b) ((a) - (b))
#define _mm256_add_pd(a, b) ((a) + (b))
#define _mm256_sub_pd(a, b) ((a) - (b))
#define _mm256_mul_pd(a, b) ((a) * (b))
#define _mm256_and_si256(a, b) ((a) & (b))
#define _mm256_or_si256(a, b) ((a) | (b))
#define _mm256_srli_epi64(a, b) ((a) >> (b))
#define _mm256_slli_epi64(a, b) ((a) << (b))
#define _mm256_cmpeq_epi64(a, b) ((__m256i)((a) == (b)))
#define _mm256_castpd_si256(a) ((__m256i)(a))
#define _mm256_castsi256_pd(a) ((__m256d)(a))
#define _mm256_setzero_si256() ((__m256i){0, 0, 0, 0})
#define _mm256_set_epi64x(d, c, b, a) ((__m256i){a, b, c, d})
#define _mm256_load_si256(a) _mm256_loadu_si256(a)
static inline __m256i _mm256_loadu_si256(const void *p) {
  __m256i a;
  memcpy(&a, p, 32);
  return a;
}
static inline void _mm256_store_si256(void *p, __m256i a) { memcpy(p, &a, 32); }
static inline __m256i _mm256_mul_epu32(__m256i a, __m256i b) {
  return (a & 0xffffffffu) * (b & 0xffffffffu);
}
static inline __m256d _mm256_floor_pd(__m256d a) {
  for (int i = 0; i < 4; i++)
    a[i] = floor(a[i]);
  return a;
}
static inline __m256d _mm256_fmadd_pd(__m256d a, __m256d b, __m256d c) {
  for (int i = 0; i < 4; i++)
    c[i] = fma(a[i], b[i], c[i]);
  return c;
}
static inline uint64_t xmt_shift_one(uint64_t n) {
  return n < 64 ? UINT64_C(1) << n : 0;
}
static inline __m256i _mm256_sllv_epi64(__m256i a, __m256i b) {
  for (int i = 0; i < 4; i++)
    a[i] = b[i] < 64 ? a[i] << b[i] : 0;
  return a;
}
#define _mm_setzero_pd() ((__m128d){0, 0})
#define _mm_castpd_si128(a) ((__m128i)(a))
#define _mm_castsi128_pd(a) ((__m128d)(a))
#define _mm_cvtsi64x_si128(a) ((__m128i){(uint64_t)(a), 0})
#define _mm_cvtsi64_sd(a, b) ((__m128d){(double)(int64_t)(b), (a)[1]})
#define _mm_add_epi64(a, b) ((a) + (b))
#define _mm_slli_epi64(a, b) ((a) << (b))
#define _mm_add_sd(a, b) ((__m128d){(a)[0] + (b)[0], (a)[1]})
#define _mm_sub_sd(a, b) ((__m128d){(a)[0] - (b)[0], (a)[1]})
#define _mm_mul_sd(a, b) ((__m128d){(a)[0] * (b)[0], (a)[1]})
static inline __m128d _mm_floor_pd(__m128d a) {
  return (__m128d){floor(a[0]), floor(a[1])};
}
/* This conversion is used only on the already-floored power-of-two exponent.
 * Only its low int32 lane is read by the reference code. */
static inline __m128i _mm_cvtpd_epi32(__m128d a) {
  uint32_t lo = (uint32_t)(int32_t)a[0], hi = (uint32_t)(int32_t)a[1];
  return (__m128i){lo | ((uint64_t)hi << 32), 0};
}
static inline void _mm_storel_epi64(void *p, __m128i a) {
  uint64_t x = a[0];
  memcpy(p, &x, 8);
}
#endif
