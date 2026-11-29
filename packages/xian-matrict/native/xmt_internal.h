#ifndef XMT_INTERNAL_H
#define XMT_INTERNAL_H
#include <stddef.h>
#include <stdint.h>
extern int xmt_sample_failed;
void xmt_wipe(void *p, size_t n);
void xmt_clear_spend(void);
void xmt_clear_private_rng(void);
#endif
