#ifndef XMT_CODEC_H
#define XMT_CODEC_H
#include "spend.h"
int xmt_decode_pk(POLY_Q pk[N_BAR], const uint8_t *src);
int xmt_encode_pk(uint8_t *dst, const POLY_Q pk[N_BAR]);
int xmt_decode_coin(POLY_Q cn[N + 1], const uint8_t *src);
int xmt_encode_coin(uint8_t *dst, const POLY_Q cn[N + 1]);
int xmt_decode_opening(POLY_R opening[N + K + 1], const uint8_t *src);
int xmt_encode_opening(uint8_t *dst, const POLY_R opening[N + K + 1]);
int xmt_decode_proof(SPEND_OUT *p, const uint8_t *src);
int xmt_encode_proof(uint8_t *dst, const SPEND_OUT *p);
#endif
