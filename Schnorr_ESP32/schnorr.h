// Protokół grupowej autoryzacji Schnorra: obliczenia na krzywej Ed25519 dla układów 32-bitowych (ESP32).
// Te same wzory i ta sama kolejność działań co w programie schnorr_symulator na PC. Bez zewnętrznych bibliotek.
// Do pomiarów i nauki, nie do ochrony prawdziwych danych.
#pragma once
#ifdef __GNUC__
#pragma GCC optimize("O2")
#endif
#include <stdint.h>
#include <string.h>
#include <array>
typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64; typedef int32_t i32; typedef int64_t i64;
typedef std::array<u8, 32> Enc;            // 32 bajty przesyłane przez sieć

// Te dwie funkcje dostarcza program główny
void randomBytes(void* p, size_t n);       // liczby losowe
double nowMs();                            // zegar w milisekundach

struct Sha256 {
    u32 h[8]; u8 b[64]; size_t n; u64 len;
    Sha256() : n(0), len(0) { static const u32 i[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 }; memcpy(h, i, 32); }
    static u32 rr(u32 x, int k) { return x >> k | x << (32 - k); }
    void block(const u8* p) {
        static const u32 K[64] = { 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
        u32 w[64], v[8]; for (int i = 0; i < 16; i++) w[i] = (u32)p[4*i] << 24 | (u32)p[4*i+1] << 16 | (u32)p[4*i+2] << 8 | p[4*i+3];
        for (int i = 16; i < 64; i++) w[i] = w[i-16] + w[i-7] + (rr(w[i-15],7) ^ rr(w[i-15],18) ^ w[i-15] >> 3) + (rr(w[i-2],17) ^ rr(w[i-2],19) ^ w[i-2] >> 10);
        memcpy(v, h, 32);
        for (int i = 0; i < 64; i++) {
            u32 t1 = v[7] + (rr(v[4],6) ^ rr(v[4],11) ^ rr(v[4],25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[i] + w[i];
            u32 t2 = (rr(v[0],2) ^ rr(v[0],13) ^ rr(v[0],22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            for (int j = 7; j; j--) v[j] = v[j-1]; v[4] += t1; v[0] = t1 + t2;
        }
        for (int i = 0; i < 8; i++) h[i] += v[i];
    }
    Sha256& add(const void* d, size_t l) { const u8* p = (const u8*)d; len += l; while (l--) { b[n++] = *p++; if (n == 64) { block(b); n = 0; } } return *this; }
    Sha256& add(const Enc& e) { return add(e.data(), 32); }
    Sha256& add64(u64 v) { u8 t[8]; for (int i = 0; i < 8; i++) t[i] = (u8)(v >> (8 * i)); return add(t, 8); }
    Enc end() { u64 l = len * 8; u8 c = 0x80; add(&c, 1); c = 0; while (n != 56) add(&c, 1); u8 t[8]; for (int i = 0; i < 8; i++) t[i] = (u8)(l >> (56 - 8 * i)); add(t, 8); Enc o; for (int i = 0; i < 32; i++) o[i] = (u8)(h[i / 4] >> (24 - 8 * (i % 4))); return o; }
};


static u32 load32(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }
static void store32(u8* p, u32 v) { for (int i = 0; i < 4; i++) p[i] = (u8)(v >> (8 * i)); }

// Liczba modulo 2^255 - 19: dziesięć części na przemian po 26 i 25 bitów
struct Fe { i32 v[10]; };
static Fe feU(i32 x) { Fe r = {}; r.v[0] = x; return r; }
static Fe operator+(const Fe& a, const Fe& b) { Fe r; for (int i = 0; i < 10; i++) r.v[i] = a.v[i] + b.v[i]; return r; }
static Fe operator-(const Fe& a, const Fe& b) { Fe r; for (int i = 0; i < 10; i++) r.v[i] = a.v[i] - b.v[i]; return r; }
static Fe carry(i64* h) {
    static const u8 order[12] = { 0, 4, 1, 5, 2, 6, 3, 7, 4, 8, 9, 0 };
    for (int n = 0; n < 12; n++) { int i = order[n], b = i & 1 ? 25 : 26; i64 c = (h[i] + ((i64)1 << (b - 1))) >> b; h[i] -= c * ((i64)1 << b); if (i == 9) h[0] += c * 19; else h[i + 1] += c; }
    Fe r; for (int i = 0; i < 10; i++) r.v[i] = (i32)h[i]; return r;
}
static Fe operator*(const Fe& a, const Fe& b) {
    const i32 *f = a.v, *g = b.v; i64 h[10];
    const i32 g1 = 19 * g[1], g2 = 19 * g[2], g3 = 19 * g[3], g4 = 19 * g[4], g5 = 19 * g[5], g6 = 19 * g[6], g7 = 19 * g[7], g8 = 19 * g[8], g9 = 19 * g[9];
    const i32 f1 = 2 * f[1], f3 = 2 * f[3], f5 = 2 * f[5], f7 = 2 * f[7], f9 = 2 * f[9];
    h[0] = (i64)f[0] * g[0] + (i64)f1 * g9 + (i64)f[2] * g8 + (i64)f3 * g7 + (i64)f[4] * g6 + (i64)f5 * g5 + (i64)f[6] * g4 + (i64)f7 * g3 + (i64)f[8] * g2 + (i64)f9 * g1;
    h[1] = (i64)f[0] * g[1] + (i64)f[1] * g[0] + (i64)f[2] * g9 + (i64)f[3] * g8 + (i64)f[4] * g7 + (i64)f[5] * g6 + (i64)f[6] * g5 + (i64)f[7] * g4 + (i64)f[8] * g3 + (i64)f[9] * g2;
    h[2] = (i64)f[0] * g[2] + (i64)f1 * g[1] + (i64)f[2] * g[0] + (i64)f3 * g9 + (i64)f[4] * g8 + (i64)f5 * g7 + (i64)f[6] * g6 + (i64)f7 * g5 + (i64)f[8] * g4 + (i64)f9 * g3;
    h[3] = (i64)f[0] * g[3] + (i64)f[1] * g[2] + (i64)f[2] * g[1] + (i64)f[3] * g[0] + (i64)f[4] * g9 + (i64)f[5] * g8 + (i64)f[6] * g7 + (i64)f[7] * g6 + (i64)f[8] * g5 + (i64)f[9] * g4;
    h[4] = (i64)f[0] * g[4] + (i64)f1 * g[3] + (i64)f[2] * g[2] + (i64)f3 * g[1] + (i64)f[4] * g[0] + (i64)f5 * g9 + (i64)f[6] * g8 + (i64)f7 * g7 + (i64)f[8] * g6 + (i64)f9 * g5;
    h[5] = (i64)f[0] * g[5] + (i64)f[1] * g[4] + (i64)f[2] * g[3] + (i64)f[3] * g[2] + (i64)f[4] * g[1] + (i64)f[5] * g[0] + (i64)f[6] * g9 + (i64)f[7] * g8 + (i64)f[8] * g7 + (i64)f[9] * g6;
    h[6] = (i64)f[0] * g[6] + (i64)f1 * g[5] + (i64)f[2] * g[4] + (i64)f3 * g[3] + (i64)f[4] * g[2] + (i64)f5 * g[1] + (i64)f[6] * g[0] + (i64)f7 * g9 + (i64)f[8] * g8 + (i64)f9 * g7;
    h[7] = (i64)f[0] * g[7] + (i64)f[1] * g[6] + (i64)f[2] * g[5] + (i64)f[3] * g[4] + (i64)f[4] * g[3] + (i64)f[5] * g[2] + (i64)f[6] * g[1] + (i64)f[7] * g[0] + (i64)f[8] * g9 + (i64)f[9] * g8;
    h[8] = (i64)f[0] * g[8] + (i64)f1 * g[7] + (i64)f[2] * g[6] + (i64)f3 * g[5] + (i64)f[4] * g[4] + (i64)f5 * g[3] + (i64)f[6] * g[2] + (i64)f7 * g[1] + (i64)f[8] * g[0] + (i64)f9 * g9;
    h[9] = (i64)f[0] * g[9] + (i64)f[1] * g[8] + (i64)f[2] * g[7] + (i64)f[3] * g[6] + (i64)f[4] * g[5] + (i64)f[5] * g[4] + (i64)f[6] * g[3] + (i64)f[7] * g[2] + (i64)f[8] * g[1] + (i64)f[9] * g[0];
    return carry(h);
}
static Fe feSq(const Fe& a) {                       // kwadrat: 55 mnożeń zamiast 100
    const i32* f = a.v; i64 h[10]; i32 d[10], n[10]; for (int i = 0; i < 10; i++) { d[i] = 2 * f[i]; n[i] = 19 * f[i]; }
    h[0] = (i64)f[0] * f[0] + (i64)(2 * d[1]) * n[9] + (i64)d[2] * n[8] + (i64)(2 * d[3]) * n[7] + (i64)d[4] * n[6] + (i64)d[5] * n[5];
    h[1] = (i64)d[0] * f[1] + (i64)d[2] * n[9] + (i64)d[3] * n[8] + (i64)d[4] * n[7] + (i64)d[5] * n[6];
    h[2] = (i64)d[0] * f[2] + (i64)d[1] * f[1] + (i64)(2 * d[3]) * n[9] + (i64)d[4] * n[8] + (i64)(2 * d[5]) * n[7] + (i64)f[6] * n[6];
    h[3] = (i64)d[0] * f[3] + (i64)d[1] * f[2] + (i64)d[4] * n[9] + (i64)d[5] * n[8] + (i64)d[6] * n[7];
    h[4] = (i64)d[0] * f[4] + (i64)(2 * d[1]) * f[3] + (i64)f[2] * f[2] + (i64)(2 * d[5]) * n[9] + (i64)d[6] * n[8] + (i64)d[7] * n[7];
    h[5] = (i64)d[0] * f[5] + (i64)d[1] * f[4] + (i64)d[2] * f[3] + (i64)d[6] * n[9] + (i64)d[7] * n[8];
    h[6] = (i64)d[0] * f[6] + (i64)(2 * d[1]) * f[5] + (i64)d[2] * f[4] + (i64)d[3] * f[3] + (i64)(2 * d[7]) * n[9] + (i64)f[8] * n[8];
    h[7] = (i64)d[0] * f[7] + (i64)d[1] * f[6] + (i64)d[2] * f[5] + (i64)d[3] * f[4] + (i64)d[8] * n[9];
    h[8] = (i64)d[0] * f[8] + (i64)(2 * d[1]) * f[7] + (i64)d[2] * f[6] + (i64)(2 * d[3]) * f[5] + (i64)f[4] * f[4] + (i64)d[9] * n[9];
    h[9] = (i64)d[0] * f[9] + (i64)d[1] * f[8] + (i64)d[2] * f[7] + (i64)d[3] * f[6] + (i64)d[4] * f[5];
    return carry(h);
}
static Fe red(const Fe& a) { i64 h[10]; for (int i = 0; i < 10; i++) h[i] = a.v[i]; return carry(h); }        // skrócenie przed dalszym dodawaniem
static Fe sqn(Fe a, int n) { while (n--) a = feSq(a); return a; }
static Enc feBytes(const Fe& a) {                 // postać jednoznaczna, od 0 do p-1
    i64 h[10]; for (int i = 0; i < 10; i++) h[i] = a.v[i]; Fe f = carry(h); i32* v = f.v;
    i32 q = (19 * v[9] + ((i32)1 << 24)) >> 25; for (int i = 0; i < 10; i++) q = (v[i] + q) >> (i & 1 ? 25 : 26);
    v[0] += 19 * q; for (int i = 0; i < 10; i++) { int b = i & 1 ? 25 : 26; i32 c = v[i] >> b; v[i] -= c * ((i32)1 << b); if (i < 9) v[i + 1] += c; }
    Enc o; u64 acc = 0; int bits = 0, n = 0; for (int i = 0; i < 10; i++) { acc |= (u64)(u32)v[i] << bits; bits += i & 1 ? 25 : 26; while (bits >= 8 && n < 32) { o[n++] = (u8)acc; acc >>= 8; bits -= 8; } }
    if (n < 32) o[n] = (u8)acc; return o;
}
static Fe feFrom(const Enc& e) {
    i64 h[10]; u64 acc = 0; int bits = 0, n = 0; for (int i = 0; i < 10; i++) { int b = i & 1 ? 25 : 26; while (bits < b && n < 32) { acc |= (u64)(n == 31 ? e[n] & 127 : e[n]) << bits; n++; bits += 8; } h[i] = (i64)(acc & (((u64)1 << b) - 1)); acc >>= b; bits -= b; }
    return carry(h);
}
static bool feEq(const Fe& a, const Fe& b) { return feBytes(a) == feBytes(b); }
static Fe pow250(const Fe& z, Fe& z11) {          // z^(2^250 - 1)
    Fe t0 = feSq(z), t1 = z * sqn(t0, 2); z11 = t0 * t1; Fe a = t1 * feSq(z11);
    Fe b = sqn(a, 5) * a, c = sqn(b, 10) * b, d = sqn(c, 20) * c, e = sqn(d, 10) * b, f = sqn(e, 50) * e, h = sqn(f, 100) * f; return sqn(h, 50) * e;
}
static Fe inv(const Fe& z) { Fe z11, t = pow250(z, z11); return sqn(t, 5) * z11; }
static Fe pow2523(const Fe& z) { Fe z11, t = pow250(z, z11); return sqn(t, 2) * z; }

struct Pt { Fe X, Y, Z, T; };
struct Cached { Fe yp, ym, z2, t2; };
// Liczba modulo q = 2^252 + ... (rząd generatora), osiem słów po 32 bity
struct Sc { u32 v[8]; };
static const Sc QL = { { 0x5cf5d3ed, 0x5812631a, 0xa2f79cd6, 0x14def9de, 0, 0, 0, 0x10000000 } };

struct EdGroup {
    typedef Sc S; typedef Pt P; static const bool demo = false;
    u64 pows; Fe d, d2, sqrtm1; Pt G; Sc R2; u32 n0; Cached tab[128];
    void begin() {
        pows = 0;
        d = (feU(0) - feU(121665)) * inv(feU(121666)); d2 = d + d; d2 = d2 * feU(1);
        { Fe z11, two = feU(2), t = pow250(two, z11); sqrtm1 = sqn(t, 3) * (two * feSq(two)); sqrtm1 = sqrtm1; }   // 2^((p-1)/4) = 2^(2^253-5)
        n0 = 1; for (int i = 0; i < 5; i++) n0 *= 2 - QL.v[0] * n0; n0 = 0 - n0;
        Sc r = fromU64(1); for (int i = 0; i < 512; i++) r = add(r, r); R2 = r;
        Enc e = feBytes(feU(4) * inv(feU(5))); dec(e, G);
        // tablica do szybkiego przygotowania danych innych urządzeń: osiem bloków po 16 wielokrotności
        Pt b = G; for (int i = 0; i < 8; i++) { Cached c = cache(b); Pt t = one(); for (int j = 0; j < 16; j++) { tab[16 * i + j] = cache(t); t = addC(t, c); } for (int j = 0; j < 32; j++) b = dbl(b); }
    }
    P gen() const { return G; }
    P one() const { Pt r = { feU(0), feU(1), feU(1), feU(0) }; return r; }
    Cached cache(const Pt& a) const { Cached c = { a.Y + a.X, a.Y - a.X, a.Z + a.Z, a.T * d2 }; return c; }
    static Pt addC(const Pt& a, const Cached& b) {
        Fe A = (a.Y - a.X) * b.ym, B = (a.Y + a.X) * b.yp, C = a.T * b.t2, D = a.Z * b.z2, E = B - A, F = D - C, H = D + C, I = B + A;
        Pt r = { E * F, H * I, F * H, E * I }; return r;
    }
    static Pt dbl(const Pt& a, bool needT = true) {
        Fe A = feSq(a.X), B = feSq(a.Y), Z = feSq(a.Z), C = red(Z + Z), H = A + B, E = H - feSq(a.X + a.Y), g = A - B, F = C + g;
        Pt r; r.X = E * F; r.Y = g * H; r.Z = F * g; if (needT) r.T = E * H; return r;
    }
    P mul(const P& a, const P& b) const { return addC(a, cache(b)); }
    // Potęgowanie a^e (na krzywej: mnożenie punktu przez liczbę). Zawsze ta sama liczba działań.
    P pow(const P& a, const S& e) {
        pows++; Cached t[16]; Pt x = one(); t[0] = cache(x); t[1] = cache(a); x = a; for (int i = 2; i < 16; i++) { x = addC(x, t[1]); t[i] = cache(x); }
        x = one(); for (int i = 63; i >= 0; i--) { if (i != 63) { x = dbl(x, false); x = dbl(x, false); x = dbl(x, false); x = dbl(x); } x = addC(x, t[e.v[i / 8] >> (4 * (i % 8)) & 15]); }
        return x;
    }
    // Szybkie g^e z gotowej tablicy. Tylko do przygotowania danych innych urządzeń, poza pomiarem czasu.
    P powGen(const S& e) const {
        Pt x = one(); for (int j = 7; j >= 0; j--) { if (j != 7) for (int z = 0; z < 4; z++) x = dbl(x); for (int b = 0; b < 8; b++) x = addC(x, tab[16 * b + (e.v[b] >> (4 * j) & 15)]); }
        return x;
    }
    bool eq(const P& a, const P& b) const { return feEq(a.X * b.Z, b.X * a.Z) && feEq(a.Y * b.Z, b.Y * a.Z); }
    Enc enc(const P& a) const { Fe z = inv(a.Z); Enc x = feBytes(a.X * z), y = feBytes(a.Y * z); y[31] |= (x[0] & 1) << 7; return y; }
    bool dec(const Enc& e, P& o) const {          // odtworzenie punktu i sprawdzenie, czy leży na krzywej
        Fe y = feFrom(e), y2 = feSq(y), u = y2 - feU(1), v = d * y2 + feU(1); u = u * feU(1);
        Fe v3 = feSq(v) * v, x = u * v3 * pow2523(u * feSq(v3) * v), c = v * feSq(x);
        if (!feEq(c, u)) { x = x * sqrtm1; if (!feEq(v * feSq(x), u)) return false; }
        if ((feBytes(x)[0] & 1) != e[31] >> 7) x = (feU(0) - x) * feU(1);
        o.X = x; o.Y = y; o.Z = feU(1); o.T = x * y; return true;
    }
    static bool ge(const Sc& a, const Sc& b) { for (int i = 7; i >= 0; i--) if (a.v[i] != b.v[i]) return a.v[i] > b.v[i]; return true; }
    static void subIn(Sc& a, const Sc& b) { u32 br = 0; for (int i = 0; i < 8; i++) { u64 t = (u64)a.v[i] - b.v[i] - br; a.v[i] = (u32)t; br = (u32)(t >> 32) & 1; } }
    S add(const S& a, const S& b) const { Sc r; u64 c = 0; for (int i = 0; i < 8; i++) { c += (u64)a.v[i] + b.v[i]; r.v[i] = (u32)c; c >>= 32; } if (ge(r, QL)) subIn(r, QL); return r; }
    Sc mont(const Sc& a, const Sc& b) const {     // mnożenie Montgomery'ego: a * b / 2^256 mod q
        u32 t[10] = {};
        for (int i = 0; i < 8; i++) {
            u64 c = 0; for (int j = 0; j < 8; j++) { c += (u64)a.v[i] * b.v[j] + t[j]; t[j] = (u32)c; c >>= 32; }
            c += t[8]; t[8] = (u32)c; t[9] = (u32)(c >> 32); u32 m = t[0] * n0;
            c = ((u64)m * QL.v[0] + t[0]) >> 32; for (int j = 1; j < 8; j++) { c += (u64)m * QL.v[j] + t[j]; t[j - 1] = (u32)c; c >>= 32; }
            c += t[8]; t[7] = (u32)c; t[8] = t[9] + (u32)(c >> 32); t[9] = 0;
        }
        Sc r; memcpy(r.v, t, 32); if (ge(r, QL)) subIn(r, QL); return r;
    }
    S mulS(const S& a, const S& b) const { return mont(mont(a, b), R2); }
    S fromU64(u64 v) const { Sc r = {}; r.v[0] = (u32)v; r.v[1] = (u32)(v >> 32); return r; }
    S fromBytes(const u8* b) const {              // 512 losowych bitów modulo q
        Sc lo, hi; for (int i = 0; i < 8; i++) { lo.v[i] = load32(b + 4 * i); hi.v[i] = load32(b + 32 + 4 * i); }
        return add(mont(mont(lo, R2), fromU64(1)), mont(hi, R2));
    }
    Enc encS(const S& a) const { Enc e; for (int i = 0; i < 8; i++) store32(&e[4 * i], a.v[i]); return e; }
};

// ------------------------------------------------------------------ Etapy, tak jak w programie na PC
enum { E_POW, I_RAND, I_COMMIT, I_SHARES, I_CHECK, I_SUM, I_KEYS, A_ROUND1, A_LOCAL, A_ROUND2, A_VERIFY, V_PROOF, B_SIGN, B_VERIFY, B_EXT, STAGES };
struct Clock { double t; Clock() : t(nowMs()) {} double lap() { double n = nowMs(), r = n - t; t = nowMs(); return r; } };

// ------------------------------------------------------------------ Protokół. Mierzona jest praca urządzenia U1,
// dane pozostałych urządzeń powstają w tej samej płytce poza pomiarem.
template <int MAXN> struct Protocol {
    typedef Sc S; typedef Pt P;
    EdGroup g; int n, k; u64 id[MAXN]; int cheat;  // cheat: urządzenie, które nie zna swojego udziału (-1 = brak)
    const u64 (*fixed)[6];                         // dane z artykułu (N, k, l, a0, a1, a2) albo nullptr = losowe
    S a[MAXN], poly[MAXN], x[MAXN], ids[MAXN], w[MAXN], kk[MAXN], ll[MAXN], rho[MAXN], s[MAXN], ss[MAXN]; P Ag[MAXN], C[MAXN], D[MAXN], E[MAXN], Rj[MAXN], Ai[MAXN]; Enc Ae[MAXN], De[MAXN], Ee[MAXN], N[MAXN], Ce[MAXN], Se[MAXN];
    P R, CS; S e, sum; Enc m, gid; bool ok[MAXN], sepOk[MAXN], installOk, proofOk, sepExt; u32 pInstall, pSession, pProof, pSep, pSepExt; double t[STAGES]; volatile bool sink;
    void (*seen)(int from, const S* poly, const Enc* A);      // podgląd danych do testów na PC
    void begin() { g.begin(); cheat = -1; fixed = nullptr; seen = nullptr; sink = false; }
    S rnd() { u8 b[64]; randomBytes(b, 64); return g.fromBytes(b); }
    S hash(const char* tag, const Enc& p1, const Enc& p2, const Enc& p3) {
        u8 b[64]; for (u8 i = 0; i < 2; i++) { Enc h = Sha256().add(&i, 1).add(tag, strlen(tag)).add(p1).add(p2).add(p3).end(); memcpy(b + 32 * i, h.data(), 32); } return g.fromBytes(b);
    }
    void setup(int members) {                      // instalacja; w pamięci są naraz dane tylko jednego nadawcy
        n = members; for (int i = 0; i < n; i++) { ids[i] = g.fromU64(id[i]); x[i] = g.fromU64(0); } installOk = true;
        P base = g.powGen(rnd()); S ex = rnd(); { Clock c; base = g.pow(base, ex); t[E_POW] = c.lap(); sink = g.eq(base, g.one()); }
        u64 p0 = g.pows; S y0; Clock c;
        for (int j = 0; j < n; j++) a[j] = fixed ? g.fromU64(fixed[0][3 + j]) : rnd();
        t[I_RAND] = c.lap();
        for (int j = 0; j < n; j++) { Ag[j] = g.pow(g.gen(), a[j]); Ae[j] = g.enc(Ag[j]); }
        t[I_COMMIT] = c.lap(); if (seen) seen(0, a, Ae); c.lap();
        for (int r = 0; r < n; r++) s[r] = eval(a, ids[r]);
        t[I_SHARES] = c.lap(); for (int r = 0; r < n; r++) x[r] = s[r]; c.lap();
        w[0] = g.fromU64(1); for (int j = 1; j < n; j++) w[j] = g.mulS(w[j - 1], ids[0]);
        t[I_CHECK] = c.lap(); t[I_SUM] = 0;
        for (int i = 1; i < n; i++) {
            for (int j = 0; j < n; j++) { poly[j] = fixed ? g.fromU64(fixed[i][3 + j]) : rnd(); Ae[j] = g.enc(g.powGen(poly[j])); }          // nadawca i (poza pomiarem)
            y0 = eval(poly, ids[0]); for (int r = 1; r < n; r++) x[r] = g.add(x[r], eval(poly, ids[r])); if (seen) seen(i, poly, Ae); c.lap();
            for (int j = 0; j < n; j++) if (!g.dec(Ae[j], Ai[j])) installOk = false;
            P right = Ai[0]; for (int j = 1; j < n; j++) right = g.mul(right, g.pow(Ai[j], w[j]));
            if (!g.eq(g.pow(g.gen(), y0), right)) installOk = false;
            t[I_CHECK] += c.lap();
            x[0] = g.add(x[0], y0); for (int j = 0; j < n; j++) Ag[j] = g.mul(Ag[j], Ai[j]);
            t[I_SUM] += c.lap();
        }
        c.lap();
        for (int r = 0; r < n; r++) { S v = ids[r]; C[r] = Ag[0]; for (int j = 1; j < n; j++) { C[r] = g.mul(C[r], g.pow(Ag[j], v)); v = g.mulS(v, ids[r]); } }
        t[I_KEYS] = c.lap(); pInstall = (u32)(g.pows - p0);
        Sha256 gh; for (int j = 0; j < n; j++) gh.add(g.enc(Ag[j])); gid = gh.end(); for (int i = 0; i < n; i++) Ce[i] = g.enc(C[i]);
    }
    void auth(int members) {                       // jedna sesja z udziałem pierwszych k urządzeń
        k = members;
        for (int i = 1; i < k; i++) { nonce(i); De[i] = g.enc(g.powGen(kk[i])); Ee[i] = g.enc(g.powGen(ll[i])); }
        u64 p0; Clock c; S* used = w; for (int i = 0; i < k; i++) used[i] = i == cheat ? g.fromU64(0) : x[i];
        // --- autoryzacja
        p0 = g.pows; c.lap();
        nonce(0); D[0] = g.pow(g.gen(), kk[0]); E[0] = g.pow(g.gen(), ll[0]); De[0] = g.enc(D[0]); Ee[0] = g.enc(E[0]);
        t[A_ROUND1] = c.lap(); bool points = true;
        for (int i = 1; i < k; i++) if (!g.dec(De[i], D[i]) || !g.dec(Ee[i], E[i])) points = false;
        { Sha256 h, z; h.add(gid); for (int i = 0; i < k; i++) { h.add64(id[i]).add(N[i]); z.add(De[i]).add(Ee[i]); } h.add("otwarcie zamka", 14); m = h.end(); Enc B = z.end();
          for (int i = 0; i < k; i++) { Enc ie; ie.fill(0); store32(ie.data(), (u32)id[i]); store32(ie.data() + 4, (u32)(id[i] >> 32)); rho[i] = hash("rho", ie, m, B); Rj[i] = g.mul(D[i], g.pow(E[i], rho[i])); R = i ? g.mul(R, Rj[i]) : Rj[i]; CS = i ? g.mul(CS, C[i]) : C[i]; }
          e = challenge(g.enc(R), g.enc(CS)); }
        t[A_LOCAL] = c.lap();
        s[0] = answer(0, used[0]);
        t[A_ROUND2] = c.lap();
        for (int i = 1; i < k; i++) s[i] = answer(i, used[i]);          // odpowiedzi innych (poza pomiarem)
        c.lap();
        for (int i = 0; i < k; i++) ok[i] = points && g.eq(g.pow(g.gen(), s[i]), g.mul(Rj[i], g.pow(C[i], e)));
        t[A_VERIFY] = c.lap(); pSession = (u32)(g.pows - p0);
        sum = s[0]; for (int i = 1; i < k; i++) sum = g.add(sum, s[i]);
        // --- weryfikator zewnętrzny: dostaje dowód (R, s), opis sesji i zna klucze C członków
        Enc Rb = g.enc(R); p0 = g.pows; c.lap();
        { P r, cs = C[0]; bool good = g.dec(Rb, r); for (int i = 1; i < k; i++) cs = g.mul(cs, C[i]); S ch = challenge(Rb, g.enc(cs)); proofOk = good && g.eq(g.pow(g.gen(), sum), g.mul(r, g.pow(cs, ch))); }
        t[V_PROOF] = c.lap(); pProof = (u32)(g.pows - p0);
        // --- porównanie: zamiast wspólnego dowodu każdy uczestnik podpisuje opis sesji zwykłym podpisem Schnorra
        for (int i = 1; i < k; i++) { S w = rnd(); Se[i] = g.enc(g.powGen(w)); ss[i] = g.add(w, g.mulS(hash("podpis", Se[i], Ce[i], m), used[i])); }
        p0 = g.pows; c.lap();
        { S w = rnd(); Se[0] = g.enc(g.pow(g.gen(), w)); ss[0] = g.add(w, g.mulS(hash("podpis", Se[0], Ce[0], m), used[0])); }
        t[B_SIGN] = c.lap();
        for (int i = 0; i < k; i++) sepOk[i] = checkSignature(i);
        t[B_VERIFY] = c.lap(); pSep = (u32)(g.pows - p0);
        p0 = g.pows; c.lap(); sepExt = true; for (int i = 0; i < k; i++) if (!checkSignature(i)) sepExt = false;
        t[B_EXT] = c.lap(); pSepExt = (u32)(g.pows - p0);
    }
    bool accepted() const { for (int i = 0; i < k; i++) if (!ok[i]) return false; return true; }
    bool sessionGood() const { for (int i = 0; i < k; i++) if (!sepOk[i]) return false; return accepted() && proofOk && sepExt && pSession == (u32)(3 * k + 2) && pProof == 2 && pSep == (u32)(2 * k + 1) && pSepExt == (u32)(2 * k); }
    bool installGood() const { return installOk && pInstall == (u32)(2 * n * n - n); }
    double install() const { double z = 0; for (int i = I_RAND; i <= I_KEYS; i++) z += t[i]; return z; }
    double session() const { double z = 0; for (int i = A_ROUND1; i <= A_VERIFY; i++) z += t[i]; return z; }
    double separate() const { return t[B_SIGN] + t[B_VERIFY]; }
private:
    S challenge(const Enc& r, const Enc& cs) { return hash("e", r, cs, m); }
    bool checkSignature(int i) { P r; if (!g.dec(Se[i], r)) return false; S h = hash("podpis", Se[i], Ce[i], m); return g.eq(g.pow(g.gen(), ss[i]), g.mul(r, g.pow(C[i], h))); }
    S eval(const S* c, const S& at) { S r = c[n - 1]; for (int j = n - 2; j >= 0; j--) r = g.add(g.mulS(r, at), c[j]); return r; }
    void nonce(int i) { N[i].fill(0); if (fixed) { N[i][0] = (u8)fixed[i][0]; kk[i] = g.fromU64(fixed[i][1]); ll[i] = g.fromU64(fixed[i][2]); } else { randomBytes(N[i].data(), 16); kk[i] = rnd(); ll[i] = rnd(); } }
    S answer(int i, const S& xi) { return g.add(kk[i], g.add(g.mulS(rho[i], ll[i]), g.mulS(e, xi))); }
};
