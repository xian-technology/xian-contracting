#ifndef XMT_FREESTANDING_MATH
#define XMT_FREESTANDING_MATH
double xmt_wasm_fma(double, double, double);
#define fma xmt_wasm_fma
#define floor __builtin_floor
#endif
