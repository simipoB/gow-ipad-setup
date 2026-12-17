/* See stdint.h: the libm functions rt.h uses, as declared by the iOS SDK, with the float overloads
   libc++'s <math.h> adds in C++ (sqrt(float) is sqrtf), so overloads resolve as with the SDK. */
#pragma once
#ifdef __cplusplus
extern "C" {
#endif
double sqrt(double);      float sqrtf(float);
double floor(double);     float floorf(float);
double ceil(double);      float ceilf(float);
double trunc(double);     float truncf(float);
double round(double);     float roundf(float);
double nearbyint(double); float nearbyintf(float);
double rint(double);      float rintf(float);
double fabs(double);      float fabsf(float);
double fmin(double, double); float fminf(float, float);
double fmax(double, double); float fmaxf(float, float);
double copysign(double, double); float copysignf(float, float);
double fma(double, double, double); float fmaf(float, float, float);
double fmod(double, double); float fmodf(float, float);
#ifdef __cplusplus
}
inline float sqrt(float x)      { return __builtin_sqrtf(x); }
inline float floor(float x)     { return __builtin_floorf(x); }
inline float ceil(float x)      { return __builtin_ceilf(x); }
inline float trunc(float x)     { return __builtin_truncf(x); }
inline float round(float x)     { return __builtin_roundf(x); }
inline float nearbyint(float x) { return __builtin_nearbyintf(x); }
inline float rint(float x)      { return __builtin_rintf(x); }
inline float fabs(float x)      { return __builtin_fabsf(x); }
inline float fmin(float a, float b) { return __builtin_fminf(a, b); }
inline float fmax(float a, float b) { return __builtin_fmaxf(a, b); }
inline float copysign(float a, float b) { return __builtin_copysignf(a, b); }
inline float fma(float a, float b, float c) { return __builtin_fmaf(a, b, c); }
inline float fmod(float a, float b) { return __builtin_fmodf(a, b); }
#endif
