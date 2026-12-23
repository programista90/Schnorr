// Symulator grupowej autoryzacji węzłów IoT algorytmem Schnorra.
// Jeden plik, bez zewnętrznych bibliotek. Kompilacja: zbuduj.bat (Visual Studio) albo g++ -O2 -std=c++14.
//
// Program do pomiarów i nauki. Nie używać do ochrony prawdziwych danych:
// obliczenia nie są zabezpieczone przed atakami bocznym kanałem i nie przeszły audytu.
#define _CRT_SECURE_NO_WARNINGS
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <sstream>
#include <string>
#include <vector>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>
#include <bcrypt.h>
#include <direct.h>
#include <intrin.h>
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "shell32.lib")
#else
#include <sys/stat.h>
#endif
typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64;
using std::string; using std::vector;
typedef std::array<u8, 32> Enc;            // 32 bajty przesyłane przez sieć

// ------------------------------------------------------------------ 128 bitów
struct U128 { u64 lo, hi; };
static inline void mulAdd(U128& r, u64 a, u64 b) {
#ifdef _MSC_VER
    u64 h, l = _umul128(a, b, &h); unsigned char c = _addcarry_u64(0, r.lo, l, &r.lo); _addcarry_u64(c, r.hi, h, &r.hi);
#else
    unsigned __int128 t = (((unsigned __int128)r.hi << 64) | r.lo) + (unsigned __int128)a * b; r.lo = (u64)t; r.hi = (u64)(t >> 64);
#endif
}
static inline void add64(U128& r, u64 a) { r.lo += a; r.hi += r.lo < a; }

// ------------------------------------------------------------------ SHA-256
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

static void randomBytes(void* p, size_t n) {     // generator kryptograficzny systemu
#ifdef _WIN32
    if (BCryptGenRandom(nullptr, (PUCHAR)p, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) { puts("Błąd generatora losowego"); exit(1); }
#else
    static std::ifstream f("/dev/urandom", std::ios::binary); if (!f.read((char*)p, n)) { puts("Błąd generatora losowego"); exit(1); }
#endif
}
static u64 load64(const u8* p) { u64 r = 0; for (int i = 7; i >= 0; i--) r = r << 8 | p[i]; return r; }
static void store64(u8* p, u64 v) { for (int i = 0; i < 8; i++) p[i] = (u8)(v >> (8 * i)); }

// ------------------------------------------------------------------ Grupa 1: małe liczby p, q, g (p < 2^32)
struct SmallGroup {
    typedef u64 S; typedef u64 P;
    u64 p, q, g; u64 pows;
    SmallGroup(u64 p_, u64 q_, u64 g_) : p(p_), q(q_), g(g_), pows(0) {}
    static const bool demo = true;
    u64 maxDevices() const { return q - 1; }
    P gen() const { return g; } P one() const { return 1; }
    P mul(P a, P b) const { return a * b % p; }
    static u64 powmod(u64 a, u64 e, u64 m) { u64 r = 1 % m; a %= m; for (; e; e >>= 1, a = a * a % m) if (e & 1) r = r * a % m; return r; }
    P pow(P a, S e) { pows++; return powmod(a, e, p); }
    P powGen(S e) const { return powmod(g, e, p); }
    bool eq(P a, P b) const { return a == b; }
    Enc enc(P a) const { Enc e; e.fill(0); store64(e.data(), a); return e; }
    bool dec(const Enc& e, P& a) const { a = load64(e.data()); return a > 0 && a < p; }
    S add(S a, S b) const { return (a + b) % q; } S mulS(S a, S b) const { return a * b % q; }
    S fromU64(u64 v) const { return v % q; }
    S fromBytes(const u8* b) const { return 1 + load64(b) % (q - 1); }        // od 1 do q-1
    Enc encS(S a) const { return enc(a); }
    string str(P a) const { return std::to_string(a); } string strS(S a) const { return std::to_string(a); }
};

// ------------------------------------------------------------------ Grupa 2: krzywa Ed25519 (klucze 256-bitowe)
struct Fe { u64 v[5]; };                         // liczba modulo 2^255 - 19, pięć części po 51 bitów
static const u64 M51 = (1ULL << 51) - 1;
static inline Fe feU(u64 x) { Fe r = { { x, 0, 0, 0, 0 } }; return r; }
static inline Fe operator+(const Fe& a, const Fe& b) { Fe r; for (int i = 0; i < 5; i++) r.v[i] = a.v[i] + b.v[i]; return r; }
static inline Fe operator-(const Fe& a, const Fe& b) {
    Fe r; r.v[0] = a.v[0] + 0x1fffffffffffb4ULL - b.v[0]; for (int i = 1; i < 5; i++) r.v[i] = a.v[i] + 0x1ffffffffffffcULL - b.v[i]; return r;
}
static inline Fe carry(U128* r) {
    Fe o; u64 c = 0;
    for (int i = 0; i < 5; i++) { add64(r[i], c); o.v[i] = r[i].lo & M51; c = r[i].lo >> 51 | r[i].hi << 13; }
    // c * 19 może przekroczyć 64 bity tylko dla argumentów większych niż dopuszczane niżej
    o.v[0] += c * 19; c = o.v[0] >> 51; o.v[0] &= M51; o.v[1] += c; return o;
}
static inline Fe operator*(const Fe& a, const Fe& b) {
    const u64 *x = a.v, *y = b.v; u64 y1 = 19 * y[1], y2 = 19 * y[2], y3 = 19 * y[3], y4 = 19 * y[4]; U128 r[5] = {};
    mulAdd(r[0], x[0], y[0]); mulAdd(r[0], x[1], y4); mulAdd(r[0], x[2], y3); mulAdd(r[0], x[3], y2); mulAdd(r[0], x[4], y1);
    mulAdd(r[1], x[0], y[1]); mulAdd(r[1], x[1], y[0]); mulAdd(r[1], x[2], y4); mulAdd(r[1], x[3], y3); mulAdd(r[1], x[4], y2);
    mulAdd(r[2], x[0], y[2]); mulAdd(r[2], x[1], y[1]); mulAdd(r[2], x[2], y[0]); mulAdd(r[2], x[3], y4); mulAdd(r[2], x[4], y3);
    mulAdd(r[3], x[0], y[3]); mulAdd(r[3], x[1], y[2]); mulAdd(r[3], x[2], y[1]); mulAdd(r[3], x[3], y[0]); mulAdd(r[3], x[4], y4);
    mulAdd(r[4], x[0], y[4]); mulAdd(r[4], x[1], y[3]); mulAdd(r[4], x[2], y[2]); mulAdd(r[4], x[3], y[1]); mulAdd(r[4], x[4], y[0]);
    return carry(r);
}
static inline Fe sq(const Fe& a) {
    const u64* x = a.v; u64 d0 = 2 * x[0], d1 = 2 * x[1], d2 = 2 * x[2], x3 = 19 * x[3], x4 = 19 * x[4]; U128 r[5] = {};
    mulAdd(r[0], x[0], x[0]); mulAdd(r[0], d1, x4); mulAdd(r[0], d2, x3);
    mulAdd(r[1], d0, x[1]); mulAdd(r[1], d2, x4); mulAdd(r[1], x[3], x3);
    mulAdd(r[2], d0, x[2]); mulAdd(r[2], x[1], x[1]); mulAdd(r[2], 2 * x[3], x4);
    mulAdd(r[3], d0, x[3]); mulAdd(r[3], d1, x[2]); mulAdd(r[3], x[4], x4);
    mulAdd(r[4], d0, x[4]); mulAdd(r[4], d1, x[3]); mulAdd(r[4], x[2], x[2]);
    return carry(r);
}
static Fe sqn(Fe a, int n) { while (n--) a = sq(a); return a; }
static Enc feBytes(Fe a) {
    for (int k = 0; k < 2; k++) { u64 c = 0; for (int i = 0; i < 5; i++) { a.v[i] += c; c = a.v[i] >> 51; a.v[i] &= M51; } a.v[0] += 19 * c; }
    u64 c = (a.v[0] + 19) >> 51; for (int i = 1; i < 5; i++) c = (a.v[i] + c) >> 51;         // c = 1, gdy a >= p
    a.v[0] += 19 * c; for (int i = 0; i < 4; i++) { a.v[i + 1] += a.v[i] >> 51; a.v[i] &= M51; } a.v[4] &= M51;
    Enc o; store64(&o[0], a.v[0] | a.v[1] << 51); store64(&o[8], a.v[1] >> 13 | a.v[2] << 38); store64(&o[16], a.v[2] >> 26 | a.v[3] << 25); store64(&o[24], a.v[3] >> 39 | a.v[4] << 12); return o;
}
static Fe feFrom(const Enc& e) {
    u64 a = load64(&e[0]), b = load64(&e[8]), c = load64(&e[16]), d = load64(&e[24]);
    Fe r = { { a & M51, (a >> 51 | b << 13) & M51, (b >> 38 | c << 26) & M51, (c >> 25 | d << 39) & M51, (d >> 12) & M51 } }; return r;
}
static bool feEq(const Fe& a, const Fe& b) { return feBytes(a) == feBytes(b); }
static Fe pow250(const Fe& z, Fe& z11) {          // z^(2^250 - 1)
    Fe t0 = sq(z), t1 = z * sqn(t0, 2); z11 = t0 * t1; Fe a = t1 * sq(z11);
    Fe b = sqn(a, 5) * a, c = sqn(b, 10) * b, d = sqn(c, 20) * c, e = sqn(d, 10) * b, f = sqn(e, 50) * e, h = sqn(f, 100) * f; return sqn(h, 50) * e;
}
static Fe inv(const Fe& z) { Fe z11, t = pow250(z, z11); return sqn(t, 5) * z11; }
static Fe pow2523(const Fe& z) { Fe z11, t = pow250(z, z11); return sqn(t, 2) * z; }

struct Pt { Fe X, Y, Z, T; };
struct Cached { Fe yp, ym, z2, t2; };
struct Sc { u64 v[4]; };                          // liczba modulo q (rząd generatora)
static const Sc QL = { { 0x5812631a5cf5d3edULL, 0x14def9dea2f79cd6ULL, 0, 0x1000000000000000ULL } };

struct EdGroup {
    typedef Sc S; typedef Pt P; static const bool demo = false;
    u64 pows; Fe d, d2, sqrtm1; Pt G; Sc R2; u64 n0; vector<Cached> tab;
    u64 maxDevices() const { return 50; }
    EdGroup() : pows(0) {
        d = (feU(0) - feU(121665)) * inv(feU(121666)); d2 = d + d; d2 = d2 * feU(1);
        { Fe z11, two = feU(2), t = pow250(two, z11); sqrtm1 = sqn(t, 3) * (two * sq(two)); sqrtm1 = sqrtm1; }   // 2^((p-1)/4) = 2^(2^253-5)
        n0 = 1; for (int i = 0; i < 6; i++) n0 *= 2 - QL.v[0] * n0; n0 = 0 - n0;
        Sc r = { { 1, 0, 0, 0 } }; for (int i = 0; i < 512; i++) r = add(r, r); R2 = r;
        Enc e = feBytes(feU(4) * inv(feU(5))); if (!dec(e, G)) { puts("Błąd stałych krzywej"); exit(1); }
        Pt b = G; for (int i = 0; i < 64; i++) { Pt t = one(); for (int j = 0; j < 16; j++) { tab.push_back(cache(t)); t = addC(t, cache(b)); } for (int j = 0; j < 4; j++) b = dbl(b); }
    }
    P gen() const { return G; }
    P one() const { Pt r = { feU(0), feU(1), feU(1), feU(0) }; return r; }
    Cached cache(const Pt& a) const { Cached c = { a.Y + a.X, a.Y - a.X, a.Z + a.Z, a.T * d2 }; return c; }
    static Pt addC(const Pt& a, const Cached& b) {
        Fe A = (a.Y - a.X) * b.ym, B = (a.Y + a.X) * b.yp, C = a.T * b.t2, D = a.Z * b.z2, E = B - A, F = D - C, H = D + C, I = B + A;
        Pt r = { E * F, H * I, F * H, E * I }; return r;
    }
    static Pt dbl(const Pt& a, bool needT = true) {
        Fe A = sq(a.X), B = sq(a.Y), Z = sq(a.Z), C = Z + Z, H = A + B, E = H - sq(a.X + a.Y), g = A - B, F = C + g;
        Pt r; r.X = E * F; r.Y = g * H; r.Z = F * g; if (needT) r.T = E * H; return r;
    }
    P mul(const P& a, const P& b) const { return addC(a, cache(b)); }
    // Potęgowanie a^e (na krzywej: mnożenie punktu przez liczbę). Zawsze ta sama liczba działań.
    P pow(const P& a, const S& e) {
        pows++; Cached t[16]; Pt x = one(); t[0] = cache(x); t[1] = cache(a); x = a; for (int i = 2; i < 16; i++) { x = addC(x, t[1]); t[i] = cache(x); }
        x = one(); for (int i = 63; i >= 0; i--) { if (i != 63) { x = dbl(x, false); x = dbl(x, false); x = dbl(x, false); x = dbl(x); } x = addC(x, t[e.v[i / 16] >> (4 * (i % 16)) & 15]); }
        return x;
    }
    // Szybkie g^e z gotowej tablicy. Tylko do przygotowania danych innych urządzeń, poza pomiarem czasu.
    P powGen(const S& e) const { Pt x = one(); for (int i = 0; i < 64; i++) x = addC(x, tab[16 * i + (e.v[i / 16] >> (4 * (i % 16)) & 15)]); return x; }
    bool eq(const P& a, const P& b) const { return feEq(a.X * b.Z, b.X * a.Z) && feEq(a.Y * b.Z, b.Y * a.Z); }
    Enc enc(const P& a) const { Fe z = inv(a.Z); Enc x = feBytes(a.X * z), y = feBytes(a.Y * z); y[31] |= (x[0] & 1) << 7; return y; }
    bool dec(const Enc& e, P& o) const {          // odtworzenie punktu i sprawdzenie, czy leży na krzywej
        Fe y = feFrom(e), y2 = sq(y), u = y2 - feU(1), v = d * y2 + feU(1); u = u * feU(1);
        Fe v3 = sq(v) * v, x = u * v3 * pow2523(u * sq(v3) * v), c = v * sq(x);
        if (!feEq(c, u)) { x = x * sqrtm1; if (!feEq(v * sq(x), u)) return false; }
        if ((feBytes(x)[0] & 1) != e[31] >> 7) x = (feU(0) - x) * feU(1);
        o.X = x; o.Y = y; o.Z = feU(1); o.T = x * y; return true;
    }
    static bool ge(const Sc& a, const Sc& b) { for (int i = 3; i >= 0; i--) if (a.v[i] != b.v[i]) return a.v[i] > b.v[i]; return true; }
    static void subIn(Sc& a, const Sc& b) { u64 br = 0; for (int i = 0; i < 4; i++) { u64 t = a.v[i] - b.v[i], n = a.v[i] < b.v[i]; u64 r = t - br; n += t < br; a.v[i] = r; br = n; } }
    S add(const S& a, const S& b) const { Sc r; u64 c = 0; for (int i = 0; i < 4; i++) { u64 t = a.v[i] + c; c = t < c; r.v[i] = t + b.v[i]; c += r.v[i] < t; } if (ge(r, QL)) subIn(r, QL); return r; }
    Sc mont(const Sc& a, const Sc& b) const {
        u64 t[6] = {};
        for (int i = 0; i < 4; i++) {
            U128 c = { 0, 0 }; u64 k = 0;
            for (int j = 0; j < 4; j++) { c.lo = t[j]; c.hi = 0; add64(c, k); mulAdd(c, a.v[i], b.v[j]); t[j] = c.lo; k = c.hi; }
            t[4] += k; t[5] = t[4] < k; u64 m = t[0] * n0; k = 0;
            for (int j = 0; j < 4; j++) { c.lo = t[j]; c.hi = 0; add64(c, k); mulAdd(c, m, QL.v[j]); if (j) t[j - 1] = c.lo; k = c.hi; }
            t[3] = t[4] + k; t[4] = t[5] + (t[3] < k); t[5] = 0;
        }
        Sc r = { { t[0], t[1], t[2], t[3] } }; if (ge(r, QL)) subIn(r, QL); return r;
    }
    S mulS(const S& a, const S& b) const { return mont(mont(a, b), R2); }
    S fromU64(u64 v) const { Sc r = { { v, 0, 0, 0 } }; return r; }
    S fromBytes(const u8* b) const {              // 512 losowych bitów modulo q
        Sc lo, hi; for (int i = 0; i < 4; i++) { lo.v[i] = load64(b + 8 * i); hi.v[i] = load64(b + 32 + 8 * i); }
        Sc u = { { 1, 0, 0, 0 } }; return add(mont(mont(lo, R2), u), mont(hi, R2));
    }
    Enc encS(const S& a) const { Enc e; for (int i = 0; i < 4; i++) store64(&e[8 * i], a.v[i]); return e; }
    static string hex(const Enc& e, int n) { string s; char t[4]; for (int i = 0; i < n; i++) { snprintf(t, 4, "%02x", e[i]); s += t; } return s; }
    string str(const P& a) const { return hex(enc(a), 6) + "…"; } string strS(const S& a) const { return a.v[1] | a.v[2] | a.v[3] ? hex(encS(a), 6) + "…" : std::to_string(a.v[0]); }
};

// ------------------------------------------------------------------ Etapy
enum { E_POW, I_RAND, I_COMMIT, I_SHARES, I_CHECK, I_SUM, I_KEYS, A_ROUND1, A_LOCAL, A_ROUND2, A_VERIFY, V_PROOF, B_SIGN, B_VERIFY, B_EXT, STAGES };
static const char* STAGE[STAGES] = { "Jedno potęgowanie (E)", "Losowanie wielomianu", "Odciski współczynników (2)", "Wartości dla odbiorców", "Sprawdzenie wartości (3)", "Udział x i odciski grupy (4)", "Klucze publiczne członków (5)",
    "Runda 1: N, k, l, D, E", "Obliczenia lokalne: ρ, R, C_S, e (6)", "Runda 2: odpowiedź s (7)", "Sprawdzenie odpowiedzi (8)", "Weryfikator zewnętrzny (9)",
    "Osobne podpisy: podpisanie", "Osobne podpisy: sprawdzenie k podpisów", "Osobne podpisy: weryfikator zewnętrzny" };
typedef std::array<double, STAGES> Times;          // milisekundy
static double install(const Times& t) { double s = 0; for (int i = I_RAND; i <= I_KEYS; i++) s += t[i]; return s; }
static double separate(const Times& t) { return t[B_SIGN] + t[B_VERIFY]; }   // porównanie: każdy uczestnik składa własny podpis Schnorra
static double session(const Times& t) { double s = 0; for (int i = A_ROUND1; i <= A_VERIFY; i++) s += t[i]; return s; }
// Czas z licznika taktów procesora (krok poniżej 1 ns); gdy niedostępny, z zegara systemowego
struct Tick {
    double ms; bool tsc;
    Tick() : ms(0), tsc(false) {
#ifdef _MSC_VER
        int c[4]; __cpuid(c, 0x80000000); if ((unsigned)c[0] >= 0x80000007) { __cpuid(c, 0x80000007); tsc = (c[3] >> 8 & 1) != 0; }
        if (tsc) { auto a = std::chrono::steady_clock::now(); u64 x = __rdtsc(); double d; do d = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - a).count(); while (d < 300); ms = d / (double)(__rdtsc() - x); }
#endif
    }
};
static Tick TICK;
struct Clock {
    std::chrono::steady_clock::time_point t; u64 c;
    Clock() { start(); }
    void start() {
#ifdef _MSC_VER
        if (TICK.tsc) { unsigned a; _mm_lfence(); c = __rdtscp(&a); return; }
#endif
        t = std::chrono::steady_clock::now();
    }
    double lap() {                                // milisekundy od poprzedniego odczytu
        double r;
#ifdef _MSC_VER
        if (TICK.tsc) { unsigned a; u64 n = __rdtscp(&a); _mm_lfence(); r = (double)(n - c) * TICK.ms; start(); return r; }
#endif
        r = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t).count(); start(); return r;
    }
};

// ------------------------------------------------------------------ Protokół. Czas mierzony jest dla urządzenia U1.
template <class G> struct Protocol {
    typedef typename G::S S; typedef typename G::P P;
    G& g; int n, k; vector<u64> id; int cheat;     // cheat: numer urządzenia, które nie zna swojego udziału (-1 = brak)
    // przykład z artykułu: ustalone liczby zamiast losowych
    bool fixed; int hashMode; vector<vector<u64>> fa; vector<u64> fN, fk, fl, frho; u64 fe;   // hashMode: 0 = SHA-256, 1 = prosty wzór z arkusza XLSX, 2 = wartości z artykułu
    vector<vector<S>> a, y; vector<vector<P>> A; vector<vector<Enc>> Ae; vector<S> x, kk, ll, rho, s; vector<P> Ag, C, D, E, Rj; vector<Enc> De, Ee; vector<Enc> N; P R, CS; S e, sum; Enc m;
    vector<int> no; vector<long long> sub;         // numery urządzeń; podstawiony udział (-1 = prawdziwy)
    vector<bool> ok, sepOk; vector<Enc> Ce, Se; vector<S> ss; Enc gid; bool installOk, proofOk, sepExt; u64 pInstall, pSession, pProof, pSep, pSepExt; Times t;
    Protocol(G& g_, int n_, int k_) : g(g_), n(n_), k(k_), cheat(-1), fixed(false), hashMode(0), fe(0) {
        a.assign(n, vector<S>(n)); y = a; A.assign(n, vector<P>(n)); Ae.assign(n, vector<Enc>(n)); x.resize(n); kk = ll = rho = s = x; Ag.resize(n); C = D = E = Rj = Ag; De.resize(n); Ee = N = De; ok.resize(n); sepOk.resize(n); Ce = Se = De; ss = x; sub.assign(n, -1); for (int i = 0; i < n; i++) no.push_back(i + 1);
    }
    S rnd() { u8 b[64]; randomBytes(b, 64); return g.fromBytes(b); }
    S hash(const char* tag, const Enc& p1, const Enc& p2, const Enc& p3) {
        u8 b[64]; for (u8 i = 0; i < 2; i++) { Enc h = Sha256().add(&i, 1).add(tag, strlen(tag)).add(p1).add(p2).add(p3).end(); memcpy(b + 32 * i, h.data(), 32); } return g.fromBytes(b);
    }
    void run() { setup(); auth(); }
    void setup() {                                // wielkości mierzone: potęgowanie i instalacja
        // --- przygotowanie danych pozostałych urządzeń (poza pomiarem)
        vector<S> ids(n); for (int i = 0; i < n; i++) ids[i] = g.fromU64(id[i]);
        for (int i = 1; i < n; i++) for (int j = 0; j < n; j++) { a[i][j] = fixed ? g.fromU64(fa[i][j]) : rnd(); Ae[i][j] = g.enc(g.powGen(a[i][j])); }
        for (int i = 1; i < n; i++) for (int r = 0; r < n; r++) y[i][r] = eval(a[i], ids[r]);
        P base = g.powGen(rnd()); S ex = rnd(); vector<S> w(n); installOk = true;
        // --- pojedyncze potęgowanie; dla małych liczb średnia z 1000, bo jedno trwa krócej niż rozdzielczość zegara
        { int rep = G::demo ? 1000 : 1; Clock c; for (int i = 0; i < rep; i++) base = g.pow(base, ex); t[E_POW] = c.lap() / rep; sink ^= g.eq(base, g.one()); }
        // --- instalacja
        u64 p0 = g.pows; Clock c;
        for (int j = 0; j < n; j++) a[0][j] = fixed ? g.fromU64(fa[0][j]) : rnd();
        t[I_RAND] = c.lap();
        for (int j = 0; j < n; j++) { A[0][j] = g.pow(g.gen(), a[0][j]); Ae[0][j] = g.enc(A[0][j]); }
        t[I_COMMIT] = c.lap();
        for (int r = 0; r < n; r++) y[0][r] = eval(a[0], ids[r]);
        t[I_SHARES] = c.lap();
        w[0] = g.fromU64(1); for (int j = 1; j < n; j++) w[j] = g.mulS(w[j - 1], ids[0]);
        for (int i = 1; i < n; i++) {
            for (int j = 0; j < n; j++) if (!g.dec(Ae[i][j], A[i][j])) installOk = false;
            P right = A[i][0]; for (int j = 1; j < n; j++) right = g.mul(right, g.pow(A[i][j], w[j]));
            if (!g.eq(g.pow(g.gen(), y[i][0]), right)) installOk = false;
        }
        t[I_CHECK] = c.lap();
        x[0] = y[0][0]; for (int i = 1; i < n; i++) x[0] = g.add(x[0], y[i][0]);
        for (int j = 0; j < n; j++) { Ag[j] = A[0][j]; for (int i = 1; i < n; i++) Ag[j] = g.mul(Ag[j], A[i][j]); }
        t[I_SUM] = c.lap();
        for (int r = 0; r < n; r++) { S v = ids[r]; C[r] = Ag[0]; for (int j = 1; j < n; j++) { C[r] = g.mul(C[r], g.pow(Ag[j], v)); v = g.mulS(v, ids[r]); } }
        t[I_KEYS] = c.lap(); pInstall = g.pows - p0;
        // --- przygotowanie sesji po stronie pozostałych urządzeń (poza pomiarem)
        for (int r = 1; r < n; r++) { x[r] = y[0][r]; for (int i = 1; i < n; i++) x[r] = g.add(x[r], y[i][r]); }
        Sha256 gh; for (int j = 0; j < n; j++) gh.add(g.enc(Ag[j])); gid = gh.end(); for (int i = 0; i < n; i++) Ce[i] = g.enc(C[i]);
    }
    void auth() {                                 // jedna sesja z udziałem pierwszych k urządzeń
        for (int i = 1; i < k; i++) { nonce(i); De[i] = g.enc(g.powGen(kk[i])); Ee[i] = g.enc(g.powGen(ll[i])); }
        u64 p0; Clock c; vector<S> used(x); if (cheat >= 0) used[cheat] = g.fromU64(0); for (int i = 0; i < k; i++) if (sub[i] >= 0) used[i] = g.fromU64((u64)sub[i]);
        // --- autoryzacja
        p0 = g.pows; c.lap();
        nonce(0); D[0] = g.pow(g.gen(), kk[0]); E[0] = g.pow(g.gen(), ll[0]); De[0] = g.enc(D[0]); Ee[0] = g.enc(E[0]);
        t[A_ROUND1] = c.lap(); bool points = true;
        for (int i = 1; i < k; i++) if (!g.dec(De[i], D[i]) || !g.dec(Ee[i], E[i])) points = false;
        { Sha256 h, z; h.add(gid); for (int i = 0; i < k; i++) { h.add64(id[i]).add(N[i]); z.add(De[i]).add(Ee[i]); } h.add("otwarcie zamka", 14); m = h.end(); Enc B = z.end();
          u64 xs = 0; if (hashMode == 1) for (int i = 0; i < k; i++) xs += 3 * id[i] + no[i] * load64(De[i].data()) + (no[i] + n) * load64(Ee[i].data());
          for (int i = 0; i < k; i++) { Enc ie; ie.fill(0); store64(ie.data(), id[i]); rho[i] = hashMode == 2 ? g.fromU64(frho[i]) : hashMode == 1 ? plain(7 * load64(N[i].data()) + xs) : hash("rho", ie, m, B); Rj[i] = g.mul(D[i], g.pow(E[i], rho[i])); R = i ? g.mul(R, Rj[i]) : Rj[i]; CS = i ? g.mul(CS, C[i]) : C[i]; }
          e = challenge(g.enc(R), g.enc(CS)); }
        t[A_LOCAL] = c.lap();
        s[0] = answer(0, used[0]);
        t[A_ROUND2] = c.lap();
        for (int i = 1; i < k; i++) s[i] = answer(i, used[i]);          // odpowiedzi innych (poza pomiarem)
        c.lap();
        for (int i = 0; i < k; i++) ok[i] = points && g.eq(g.pow(g.gen(), s[i]), g.mul(Rj[i], g.pow(C[i], e)));
        t[A_VERIFY] = c.lap(); pSession = g.pows - p0;
        sum = s[0]; for (int i = 1; i < k; i++) sum = g.add(sum, s[i]);
        // --- weryfikator zewnętrzny: dostaje dowód (R, s), opis sesji i zna klucze C członków
        Enc Rb = g.enc(R); p0 = g.pows; c.lap();
        { P r, cs = C[0]; bool good = g.dec(Rb, r); for (int i = 1; i < k; i++) cs = g.mul(cs, C[i]); S ch = challenge(Rb, g.enc(cs)); proofOk = good && g.eq(g.pow(g.gen(), sum), g.mul(r, g.pow(cs, ch))); }
        t[V_PROOF] = c.lap(); pProof = g.pows - p0;
        // --- porównanie: zamiast wspólnego dowodu każdy uczestnik podpisuje opis sesji zwykłym podpisem Schnorra
        for (int i = 1; i < k; i++) { S w = rnd(); Se[i] = g.enc(g.powGen(w)); ss[i] = g.add(w, g.mulS(hash("podpis", Se[i], Ce[i], m), used[i])); }
        p0 = g.pows; c.lap();
        { S w = rnd(); Se[0] = g.enc(g.pow(g.gen(), w)); ss[0] = g.add(w, g.mulS(hash("podpis", Se[0], Ce[0], m), used[0])); }
        t[B_SIGN] = c.lap();
        for (int i = 0; i < k; i++) sepOk[i] = checkSignature(i);
        t[B_VERIFY] = c.lap(); pSep = g.pows - p0;
        p0 = g.pows; c.lap(); sepExt = true; for (int i = 0; i < k; i++) if (!checkSignature(i)) sepExt = false;
        t[B_EXT] = c.lap(); pSepExt = g.pows - p0;
    }
    bool accepted() const { for (int i = 0; i < k; i++) if (!ok[i]) return false; return true; }
    bool sessionGood() const { for (int i = 0; i < k; i++) if (!sepOk[i]) return false; return accepted() && proofOk && sepExt && pSession == (u64)(3 * k + 2) && pProof == 2 && pSep == (u64)(2 * k + 1) && pSepExt == (u64)(2 * k); }
    bool allGood() const { return installOk && pInstall == (u64)(2 * n * n - n) && sessionGood(); }
    volatile bool sink = false;
private:
    S challenge(const Enc& r, const Enc& cs) {
        if (hashMode == 2) return g.fromU64(fe); if (hashMode == 0) return hash("e", r, cs, m);
        u64 v = 5 * load64(r.data()) + 3 * load64(cs.data()); for (int i = 0; i < k; i++) v += load64(N[i].data()); return plain(v);
    }
    bool checkSignature(int i) { P r; if (!g.dec(Se[i], r)) return false; S h = hash("podpis", Se[i], Ce[i], m); return g.eq(g.pow(g.gen(), ss[i]), g.mul(r, g.pow(C[i], h))); }
    S plain(u64 v) { u8 b[64] = {}; store64(b, v); return g.fromBytes(b); }      // 1 + v mod (q-1), tylko dla małych liczb
    S eval(const vector<S>& c, const S& at) { S r = c[n - 1]; for (int j = n - 2; j >= 0; j--) r = g.add(g.mulS(r, at), c[j]); return r; }
    void nonce(int i) { if (fixed) { N[i].fill(0); store64(N[i].data(), fN[i]); kk[i] = g.fromU64(fk[i]); ll[i] = g.fromU64(fl[i]); } else { randomBytes(N[i].data(), 16); memset(N[i].data() + 16, 0, 16); kk[i] = rnd(); ll[i] = rnd(); } }
    S answer(int i, const S& xi) { return g.add(kk[i], g.add(g.mulS(rho[i], ll[i]), g.mulS(e, xi))); }
};

// ------------------------------------------------------------------ Zapis XLSX (bez bibliotek)
static string num(double v) { char b[40]; snprintf(b, 40, "%.15g", v); return b; }
static string esc(const string& s) { string o; for (char c : s) { if (c == '&') o += "&amp;"; else if (c == '<') o += "&lt;"; else if (c == '>') o += "&gt;"; else if (c == '"') o += "&quot;"; else o += c; } return o; }
static string col(int c) { string s; for (c++; c; c = (c - 1) / 26) s = string(1, (char)('A' + (c - 1) % 26)) + s; return s; }
struct Zip {
    struct F { string n, d; u32 crc, off; }; vector<F> f;
    void add(const string& n, const string& d) {
        static u32 T[256]; if (!T[1]) for (u32 i = 0; i < 256; i++) { u32 c = i; for (int k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320u ^ c >> 1 : c >> 1; T[i] = c; }
        u32 c = ~0u; for (char h : d) c = T[(c ^ (u8)h) & 255] ^ c >> 8; F x = { n, d, ~c, 0 }; f.push_back(x);
    }
    static void w(string& o, u32 v, int n) { while (n--) { o += (char)(v & 255); v >>= 8; } }
    bool save(const string& path) {
        string o, c;
        for (F& x : f) { string h; w(h, 20, 2); w(h, 0x800, 2); w(h, 0, 2); w(h, 0, 2); w(h, 33, 2); w(h, x.crc, 4); w(h, (u32)x.d.size(), 4); w(h, (u32)x.d.size(), 4); w(h, (u32)x.n.size(), 2); w(h, 0, 2);
            x.off = (u32)o.size(); w(o, 0x04034b50, 4); o += h + x.n + x.d; w(c, 0x02014b50, 4); w(c, 20, 2); c += h; w(c, 0, 2); w(c, 0, 2); w(c, 0, 2); w(c, 0, 4); w(c, x.off, 4); c += x.n; }
        u32 co = (u32)o.size(); o += c; w(o, 0x06054b50, 4); w(o, 0, 4); w(o, (u32)f.size(), 2); w(o, (u32)f.size(), 2); w(o, (u32)c.size(), 4); w(o, co, 4); w(o, 0, 2);
        std::ofstream s(path.c_str(), std::ios::binary); s.write(o.data(), (std::streamsize)o.size()); s.close(); return !s.fail();
    }
};
// style: 0 zwykły, 1 tytuł, 2 nagłówek, 3 etykieta, 4 czas z 8 miejscami po przecinku, 5 całkowita, 6 uwaga, 7 procent, 8 nagłówek sekcji
struct Sheet {
    vector<std::pair<int, string>> rows; string cols; bool drawing = false; int freeze = 0, freezeCols = 0;       // ile górnych wierszy i lewych kolumn nie przewija się
    string& at(int r) { if (rows.empty() || rows.back().first != r) rows.push_back({ r, "" }); return rows.back().second; }
    static string ref(int r, int c) { return col(c) + std::to_string(r); }
    void text(int r, int c, const string& s, int st = 0) { at(r) += "<c r=\"" + ref(r, c) + "\" s=\"" + std::to_string(st) + "\" t=\"inlineStr\"><is><t xml:space=\"preserve\">" + esc(s) + "</t></is></c>"; }
    void val(int r, int c, double v, int st = 4) { at(r) += "<c r=\"" + ref(r, c) + "\" s=\"" + std::to_string(st) + "\"><v>" + num(v) + "</v></c>"; }
    void form(int r, int c, const string& f, double v, int st = 4) { at(r) += "<c r=\"" + ref(r, c) + "\" s=\"" + std::to_string(st) + "\"><f>" + esc(f) + "</f><v>" + num(v) + "</v></c>"; }
    // plik przechowuje szerokość z marginesem komórki (5 pikseli, czyli 0,72), a Excel pokazuje ją bez niego
    void width(int a, int b, double w) { cols += "<col min=\"" + std::to_string(a) + "\" max=\"" + std::to_string(b) + "\" width=\"" + num(w + .72) + "\" customWidth=\"1\"/>"; }
    string merges; std::map<int, double> high;       // scalone komórki i wysokości wierszy
    string xml() const {
        string o = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheetPr><pageSetUpPr fitToPage=\"1\"/></sheetPr><sheetViews><sheetView showGridLines=\"0\" workbookViewId=\"0\">";
        if (freeze) { string p = freezeCols ? "bottomRight" : "bottomLeft"; o += "<pane"; if (freezeCols) o += " xSplit=\"" + std::to_string(freezeCols) + "\""; o += " ySplit=\"" + std::to_string(freeze) + "\" topLeftCell=\"" + ref(freeze + 1, freezeCols) + "\" activePane=\"" + p + "\" state=\"frozen\"/><selection pane=\"" + p + "\"/>"; }
        o += "</sheetView></sheetViews><sheetFormatPr defaultRowHeight=\"14\"/>"; if (!cols.empty()) o += "<cols>" + cols + "</cols>"; o += "<sheetData>";
        for (auto& r : rows) { auto h = high.find(r.first); o += "<row r=\"" + std::to_string(r.first) + "\"" + (h == high.end() ? string() : " ht=\"" + num(h->second) + "\" customHeight=\"1\"") + ">" + r.second + "</row>"; }
        o += "</sheetData>" + merges + "<pageSetup paperSize=\"9\" orientation=\"landscape\" fitToHeight=\"0\"/>"; if (drawing) o += "<drawing r:id=\"rId1\"/>"; return o + "</worksheet>";
    }
};
static const string XMLHEAD = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>";
// Wykres w stylu artykułu: jedna lub dwie serie punktów z liniami, legenda w rogu, wartość przy ostatnim punkcie
enum Look { SOLID, DASHED, NO_MARKS, CIRCLES };
struct Series { string name, x, y; Look look; int label; };       // odwołania do komórek; label = numer opisanego punktu (-1 = brak)
const double SC = 1.42;                            // wykresy mają proporcje z artykułu (2192000 x 1944000 EMU) i są SC razy większe
static string chart(const string& title, const string& xt, const vector<Series>& se, int nMax, double yMax, bool demo) {
    auto z = [](double v) { return std::to_string((int)(v * SC + .5)); }; bool pair = se[0].name == "pomiar"; double step = pow(10, floor(log10(yMax * 1.15 / 8))); for (double m : { 1., 2., 5., 10. }) if (m * step * 8 >= yMax * 1.15) { step *= m; break; } double top = ceil(yMax * 1.15 / step) * step;
    auto rp = [](const char* tag, int sz, bool b, const string& c) { return "<a:" + string(tag) + (string(tag) == "rPr" ? " lang=\"pl-PL\"" : "") + " sz=\"" + std::to_string((int)(sz * SC / 100 + .5) * 100) + "\" b=\"" + (b ? "1" : "0") + "\"><a:solidFill><a:srgbClr val=\"" + c + "\"/></a:solidFill><a:latin typeface=\"Times New Roman\"/><a:cs typeface=\"Times New Roman\"/></a:" + tag + ">"; };
    auto place = [](double x, double y, double w, double h, bool inner) { string o = "<c:layout><c:manualLayout>"; if (inner) o += "<c:layoutTarget val=\"inner\"/>"; o += "<c:xMode val=\"edge\"/><c:yMode val=\"edge\"/><c:x val=\"" + num(x) + "\"/><c:y val=\"" + num(y) + "\"/>"; if (w > 0) o += "<c:w val=\"" + num(w) + "\"/><c:h val=\"" + num(h) + "\"/>"; return o + "</c:manualLayout></c:layout>"; };
    auto text = [&](const string& t, int sz, bool b, double x, double y) { return "<c:title><c:tx><c:rich><a:bodyPr/><a:p><a:pPr>" + rp("defRPr", sz, b, "000000") + "</a:pPr><a:r>" + rp("rPr", sz, b, "000000") + "<a:t>" + esc(t) + "</a:t></a:r></a:p></c:rich></c:tx>" + place(x, y, 0, 0, false) + "<c:overlay val=\"0\"/></c:title>"; };
    auto txt = [&](int sz, bool b, const string& c) { return "<c:txPr><a:bodyPr/><a:p><a:pPr>" + rp("defRPr", sz, b, c) + "</a:pPr><a:endParaRPr lang=\"pl-PL\"/></a:p></c:txPr>"; };
    const char* color[2] = { "005322", "D9730D" }; const string none = "<a:ln><a:noFill/></a:ln>"; string o; double left = demo ? .17 : pair ? .125 : .095;
    for (size_t i = 0; i < se.size(); i++) {
        const Series& q = se[i]; string k = std::to_string(i), c = color[i % 2], fill = "<a:solidFill><a:srgbClr val=\"" + c + "\"/></a:solidFill>", flags;
        for (const char* f : { "LegendKey", "Val", "CatName", "SerName", "Percent", "BubbleSize" }) flags += string("<c:show") + f + " val=\"" + (string(f) == "Val" ? "V" : "0") + "\"/>"; string on = flags, off = flags; on.replace(on.find("\"V\""), 3, "\"1\""); off.replace(off.find("\"V\""), 3, "\"0\"");
        o += "<c:ser><c:idx val=\"" + k + "\"/><c:order val=\"" + k + "\"/><c:tx><c:v>" + esc(q.name) + "</c:v></c:tx><c:spPr>" + (q.look == CIRCLES ? "<a:ln w=\"19050\"><a:noFill/></a:ln>" : "<a:ln w=\"" + z(19050) + "\" cap=\"rnd\">" + fill + "<a:prstDash val=\"" + (q.look == SOLID ? "solid" : "dash") + "\"/></a:ln>") + "</c:spPr><c:marker>";
        if (q.look == NO_MARKS) o += "<c:symbol val=\"none\"/>"; else if (q.look == CIRCLES) o += "<c:symbol val=\"circle\"/><c:size val=\"" + z(7) + "\"/><c:spPr><a:noFill/><a:ln w=\"" + z(12700) + "\">" + fill + "</a:ln></c:spPr>"; else o += string("<c:symbol val=\"") + (q.look == SOLID ? "circle" : "triangle") + "\"/><c:size val=\"" + z(6) + "\"/><c:spPr>" + fill + "<a:ln w=\"" + z(6350) + "\"><a:solidFill><a:srgbClr val=\"FFFFFF\"/></a:solidFill></a:ln></c:spPr>";
        o += "</c:marker>"; if (q.label >= 0) o += "<c:dLbls><c:dLbl><c:idx val=\"" + std::to_string(q.label) + "\"/><c:numFmt formatCode=\"" + (demo ? "0.00000" : "0.00") + "\" sourceLinked=\"0\"/><c:spPr><a:noFill/>" + none + "</c:spPr>" + txt(800, true, c) + "<c:dLblPos val=\"t\"/>" + on + "</c:dLbl>" + off + "</c:dLbls>";
        o += "<c:xVal><c:numRef><c:f>" + q.x + "</c:f></c:numRef></c:xVal><c:yVal><c:numRef><c:f>" + q.y + "</c:f></c:numRef></c:yVal><c:smooth val=\"0\"/></c:ser>";
    }
    auto axis = [&](bool x) { string a = string("<c:valAx><c:axId val=\"") + (x ? "11" : "12") + "\"/><c:scaling><c:orientation val=\"minMax\"/>"; if (x) a += "<c:max val=\"" + std::to_string(nMax + std::max(1, nMax * 7 / 100 + 1)) + "\"/>"; else a += "<c:max val=\"" + num(top) + "\"/>"; a += string("<c:min val=\"0\"/></c:scaling><c:delete val=\"0\"/><c:axPos val=\"") + (x ? "b" : "l") + "\"/>"; if (!x) a += "<c:majorGridlines><c:spPr><a:ln w=\"" + z(6350) + "\"><a:solidFill><a:srgbClr val=\"E4E4E4\"/></a:solidFill></a:ln></c:spPr></c:majorGridlines>"; else a += text(xt, 800, false, xt.find("k = n") != string::npos ? .33 : .37, .905);
        a += "<c:numFmt formatCode=\"General\" sourceLinked=\"0\"/><c:majorTickMark val=\"out\"/><c:minorTickMark val=\"none\"/><c:tickLblPos val=\"nextTo\"/><c:spPr><a:ln w=\"" + z(6350) + "\"><a:solidFill><a:srgbClr val=\"8C8C8C\"/></a:solidFill></a:ln></c:spPr>" + txt(800, false, "000000") + "<c:crossAx val=\"" + (x ? "12" : "11") + "\"/><c:crosses val=\"autoZero\"/><c:crossBetween val=\"midCat\"/>"; if (x) a += "<c:majorUnit val=\"" + std::to_string(nMax <= 8 ? 1 : nMax <= 16 ? 2 : nMax <= 25 ? 5 : 10) + "\"/>"; else a += "<c:majorUnit val=\"" + num(step) + "\"/>"; return a + "</c:valAx>"; };
    return XMLHEAD + "<c:chartSpace xmlns:c=\"http://schemas.openxmlformats.org/drawingml/2006/chart\" xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><c:roundedCorners val=\"0\"/><c:chart>" + text(title, 900, true, left, .005) + "<c:autoTitleDeleted val=\"0\"/><c:plotArea>" + place(left, .115, .97 - left, .7, true) + "<c:scatterChart><c:scatterStyle val=\"lineMarker\"/><c:varyColors val=\"0\"/>" + o + "<c:axId val=\"11\"/><c:axId val=\"12\"/></c:scatterChart>" + axis(true) + axis(false) + "</c:plotArea><c:legend><c:legendPos val=\"r\"/>" + place(left + .02, .125, se[1].name == "osobne podpisy" ? .51 : .4, .19, false) + "<c:overlay val=\"1\"/><c:spPr><a:solidFill><a:srgbClr val=\"FFFFFF\"/></a:solidFill></c:spPr>" + txt(800, false, "000000") + "</c:legend><c:plotVisOnly val=\"0\"/><c:dispBlanksAs val=\"span\"/></c:chart><c:spPr><a:solidFill><a:srgbClr val=\"FFFFFF\"/></a:solidFill>" + none + "</c:spPr></c:chartSpace>";
}
static double quant(vector<double> v, double q) { std::sort(v.begin(), v.end()); double p = q * (v.size() - 1); size_t i = (size_t)p; return i + 1 < v.size() ? v[i] + (p - i) * (v[i + 1] - v[i]) : v[i]; }
struct Group { int n; vector<Times> t; int k = 0; string name; };        // k > 0: seria ze stałą grupą n i k uczestnikami
struct Info { string params, cpu, date, stamp; bool demo; };
static string outDir() {
    string d = "wyniki";
#ifdef _WIN32
    _mkdir(d.c_str());
#else
    mkdir(d.c_str(), 0755);
#endif
    return d + "/";
}
static vector<double> pick(const Group& g, int what) { vector<double> v; v.reserve(g.t.size()); for (auto& t : g.t) v.push_back(what == -1 ? install(t) : what == -2 ? session(t) : what == -3 ? separate(t) : t[what]); return v; }
static bool saveCsv(const string& path, const vector<Group>& gs) {
    string o = "\xEF\xBB\xBF" "Członków grupy n;Uczestników k;Powtórzenie"; for (int i = 0; i < STAGES; i++) o += string(";") + STAGE[i] + " [ms]"; o += ";INSTALACJA razem [ms];AUTORYZACJA razem [ms];OSOBNE PODPISY razem [ms]\r\n";
    for (auto& g : gs) for (size_t r = 0; r < g.t.size(); r++) { o += std::to_string(g.n) + ";" + std::to_string(g.k ? g.k : g.n) + ";" + std::to_string(r + 1); char b[40]; auto put = [&](double v) { snprintf(b, 40, ";%.8f", v); for (char* p = b; *p; p++) if (*p == '.') *p = ','; o += b; }; for (int i = 0; i < STAGES; i++) if (g.k && i <= I_KEYS) o += ";"; else put(g.t[r][i]); if (g.k) o += ";"; else put(install(g.t[r])); put(session(g.t[r])); put(separate(g.t[r])); o += "\r\n"; }
    std::ofstream s(path.c_str(), std::ios::binary); s << o; s.close(); return !s.fail();
}
static string stylesXml() {           // numery stylów: 1 tytuł, 2 nagłówek, 4 czas, 5 liczba całkowita, 6 uwaga, 8 podtytuł, 10 nazwa, 11-16 tabela jak w artykule (tytuł, nagłówek, nazwa i czas, nazwa i czas w ostatnim wierszu), 17-18 to samo dla małych liczb
    string bd = "<left style=\"thin\"><color rgb=\"FFBFBFBF\"/></left><right style=\"thin\"><color rgb=\"FFBFBFBF\"/></right><top style=\"thin\"><color rgb=\"FFBFBFBF\"/></top><bottom style=\"thin\"><color rgb=\"FFBFBFBF\"/></bottom><diagonal/>"; auto font = [](const string& x) { return "<font>" + x + "<name val=\"Arial\"/></font>"; }; auto tnr = [](const string& x) { return "<font>" + x + "<sz val=\"12\"/><name val=\"Times New Roman\"/></font>"; }; auto line = [](bool t) { string l = " style=\"thin\"><color rgb=\"FF000000\"/>"; return "<border><left/><right/>" + (t ? "<top" + l + "</top>" : string("<top/>")) + "<bottom" + l + "</bottom><diagonal/></border>"; }; auto xf = [](int nf, int fo, int fi, int bo, bool c) { return "<xf numFmtId=\"" + std::to_string(nf) + "\" fontId=\"" + std::to_string(fo) + "\" fillId=\"" + std::to_string(fi) + "\" borderId=\"" + std::to_string(bo) + "\" xfId=\"0\" applyNumberFormat=\"1\" applyFont=\"1\" applyFill=\"1\" applyBorder=\"1\"" + (c ? " applyAlignment=\"1\"><alignment horizontal=\"center\" vertical=\"center\" wrapText=\"1\"/></xf>" : "/>"); };
    return XMLHEAD + "<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"0.00000000\"/></numFmts><fonts count=\"7\">" + font("<sz val=\"10\"/>") + font("<b/><sz val=\"14\"/>") + font("<b/><sz val=\"10\"/><color rgb=\"FFFFFFFF\"/>") + font("<i/><sz val=\"10\"/><color rgb=\"FF595959\"/>") + font("<b/><sz val=\"11\"/><color rgb=\"FF005322\"/>") + tnr("<b/>") + tnr("") + "</fonts><fills count=\"4\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill><fill><patternFill patternType=\"solid\"><fgColor rgb=\"FF005322\"/></patternFill></fill><fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFF2F2F2\"/></patternFill></fill></fills><borders count=\"4\"><border><left/><right/><top/><bottom/><diagonal/></border><border>" + bd + "</border>" + line(true) + line(false) + "</borders><cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs><cellXfs count=\"19\">"
        + xf(0,0,0,0,false) + xf(0,1,0,0,false) + xf(0,2,2,1,true) + xf(0,0,3,1,false) + xf(164,0,0,1,true) + xf(1,0,0,1,true) + xf(0,3,0,0,false) + xf(10,0,0,1,true) + xf(0,4,0,0,false) + xf(2,0,3,1,true) + xf(0,0,3,1,true) + xf(0,5,0,0,true) + xf(0,6,0,2,true) + xf(0,6,0,0,true) + xf(2,6,0,0,true) + xf(0,6,0,3,true) + xf(2,6,0,3,true) + xf(164,6,0,0,true) + xf(164,6,0,3,true) + "</cellXfs><cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles></styleSheet>";
}
// Pomiary jako XLSX: te same kolumny co w CSV, nagłówek i trzy pierwsze kolumny nie przewijają się
static const size_t XLSX_ROWS = 40000;             // przy większej liczbie wierszy zostaje sam CSV
static size_t rowsOf(const vector<Group>& gs) { size_t n = 0; for (auto& g : gs) n += g.t.size(); return n; }
static bool saveTimes(const string& path, const vector<Group>& gs) {
    Sheet T; T.freeze = 1; T.freezeCols = 3; T.width(1, STAGES + 6, 15); const char* h[] = { "Członków grupy n", "Uczestników k", "Powtórzenie" }; for (int i = 0; i < 3; i++) T.text(1, i, h[i], 2);
    for (int i = 0; i < STAGES; i++) T.text(1, 3 + i, string(STAGE[i]) + " [ms]", 2); const char* e[] = { "INSTALACJA razem [ms]", "AUTORYZACJA razem [ms]", "OSOBNE PODPISY razem [ms]" }; for (int i = 0; i < 3; i++) T.text(1, 3 + STAGES + i, e[i], 2);
    int q = 2; for (auto& g : gs) for (size_t r = 0; r < g.t.size(); r++, q++) {
        const Times& t = g.t[r]; T.val(q, 0, g.n, 5); T.val(q, 1, g.k ? g.k : g.n, 5); T.val(q, 2, (double)(r + 1), 5);
        for (int i = 0; i < STAGES; i++) if (!g.k || i > I_KEYS) T.val(q, 3 + i, t[i]); if (!g.k) T.val(q, 3 + STAGES, install(t)); T.val(q, 4 + STAGES, session(t)); T.val(q, 5 + STAGES, separate(t));
    }
    const string P = "http://schemas.openxmlformats.org/", A = "application/vnd.openxmlformats-", R = XMLHEAD + "<Relationships xmlns=\"" + P + "package/2006/relationships\">", RT = P + "officeDocument/2006/relationships/"; Zip z;
    z.add("[Content_Types].xml", XMLHEAD + "<Types xmlns=\"" + P + "package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"" + A + "package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"" + A + "officedocument.spreadsheetml.sheet.main+xml\"/><Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"" + A + "officedocument.spreadsheetml.worksheet+xml\"/><Override PartName=\"/xl/styles.xml\" ContentType=\"" + A + "officedocument.spreadsheetml.styles+xml\"/></Types>");
    z.add("_rels/.rels", R + "<Relationship Id=\"rId1\" Type=\"" + RT + "officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>");
    z.add("xl/workbook.xml", XMLHEAD + "<workbook xmlns=\"" + P + "spreadsheetml/2006/main\" xmlns:r=\"" + P + "officeDocument/2006/relationships\"><sheets><sheet name=\"Pomiary\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>");
    z.add("xl/_rels/workbook.xml.rels", R + "<Relationship Id=\"rId1\" Type=\"" + RT + "worksheet\" Target=\"worksheets/sheet1.xml\"/><Relationship Id=\"rId2\" Type=\"" + RT + "styles\" Target=\"styles.xml\"/></Relationships>");
    z.add("xl/styles.xml", stylesXml()); z.add("xl/worksheets/sheet1.xml", T.xml()); return z.save(path);
}
// Wyniki: tabela median i cztery wykresy, takie jak w artykule. Dane do wykresów (n, model, stała grupa) są w ukrytej zakładce
static bool saveXlsx(const string& path, const vector<Group>& gs, const vector<Group>& ks, const Info& in) {
    int G = (int)gs.size(), K = (int)ks.size(), reps = (int)gs[0].t.size(), a = 3, b = G + 2, c = b + 3, d = c + K - 1; Sheet S, U; S.width(1, 6, 15); U.width(1, 8, 15); auto med = [](const Group& g, int what) { return quant(pick(g, what), .5); }; double top1[9] = {}, kTop = 0;
    string rs = std::to_string(reps); S.text(1, 0, string("Mediany czasów obliczeń [ms] ") + (rs.size() == 3 && rs[0] == '1' ? "ze " : "z ") + rs + " powtórzeń", 11); S.merges = "<mergeCells count=\"1\"><mergeCell ref=\"A1:F1\"/></mergeCells>"; S.high[1] = 24; S.high[2] = 48;
    { const char* h[] = { "Grupa (liczba członków)", "Instalacja", "Autoryzacja", "Osobne podpisy", "Weryfikator: wspólny dowód", "Weryfikator: osobne podpisy" }; for (int i = 0; i < 6; i++) S.text(2, i, h[i], 12); }
    U.text(1, 0, "Dane do wykresów", 1); { const char* h[] = { "Grupa", "n", "Instalacja", "Instalacja: model", "Autoryzacja", "Osobne podpisy", "Weryfikator: wspólny dowód", "Weryfikator: osobne podpisy" }; for (int i = 0; i < 8; i++) U.text(2, i, h[i], 2); }
    for (int g = 0; g < G; g++) {
        int r = a + g; bool end = g == G - 1; double n = gs[g].n; double v[] = { med(gs[g], -1), (2 * n * n - n) * med(gs[g], E_POW), med(gs[g], -2), med(gs[g], -3), med(gs[g], V_PROOF), med(gs[g], B_EXT) };
        S.high[r] = 18; S.text(r, 0, gs[g].name + " (" + std::to_string(gs[g].n) + ")", end ? 15 : 13); U.text(r, 0, gs[g].name, 10); U.val(r, 1, n, 5);
        for (int i = 0, k = 1; i < 6; i++) { top1[2 + i] = std::max(top1[2 + i], v[i]); if (i == 1) U.val(r, 3, v[1]); else { S.val(r, k, v[i], (in.demo ? 17 : 14) + (end ? in.demo ? 1 : 2 : 0)); U.form(r, 2 + i, "Wyniki!" + Sheet::ref(r, k++), v[i]); } }
    }
    if (K) { U.text(c - 1, 0, "k", 2); U.text(c - 1, 1, "Autoryzacja przy n = " + std::to_string(ks[0].n), 2); for (int i = 0; i < K; i++) { double v = med(ks[i], -2); kTop = std::max(kTop, v); U.val(c + i, 0, ks[i].k, 5); U.val(c + i, 1, v); } }
    const int top = b + 2, H = 17; auto at = [](int col0, int r1, int r2) { string k = "$" + col(col0) + "$"; return "Dane!" + k + std::to_string(r1) + (r2 > r1 ? ":" + k + std::to_string(r2) : ""); };
    const char* leg[] = { "pomiar", "model", "wspólny dowód", "osobne podpisy", "n = k" }; vector<string> ch; int nm = gs[G - 1].n;
    auto lit = [&](int i) { return string(leg[i]); };
    auto two = [&](const string& t, const string& x, double Y, int y1, int y2, int l1, int l2, Look k2, int lab2) { ch.push_back(chart(t, x, { { lit(l1), at(1, a, b), at(y1, a, b), SOLID, G - 1 }, { lit(l2), at(1, a, b), at(y2, a, b), k2, lab2 } }, nm, Y, in.demo)); };
    two("a) Instalacja [ms]", "liczba członków n", std::max(top1[2], top1[3]), 2, 3, 0, 1, NO_MARKS, -1); two("b) Autoryzacja [ms]", "liczba uczestników k = n", std::max(top1[4], top1[5]), 4, 5, 2, 3, DASHED, G - 1); two("c) Weryfikator zewnętrzny [ms]", "liczba uczestników k = n", std::max(top1[6], top1[7]), 6, 7, 2, 3, DASHED, G - 1);
    if (K) ch.push_back(chart("d) Wpływ wielkości grupy [ms]", "liczba uczestników k", { { lit(4), at(1, a, b), at(4, a, b), SOLID, G - 1 }, { "n = " + std::to_string(ks[0].n), at(0, c, d), at(1, c, d), CIRCLES, -1 } }, nm, std::max(top1[4], kTop), in.demo));
    S.drawing = true;
    const string P = "http://schemas.openxmlformats.org/", A = "application/vnd.openxmlformats-", RB = XMLHEAD + "<Relationships xmlns=\"" + P + "package/2006/relationships\">", RT = P + "officeDocument/2006/relationships/"; Zip z; auto rel = [&](int i, const string& t, const string& to) { return "<Relationship Id=\"rId" + std::to_string(i) + "\" Type=\"" + RT + t + "\" Target=\"" + to + "\"/>"; }; auto part = [&](const string& p, const string& t) { return "<Override PartName=\"/xl/" + p + "\" ContentType=\"" + A + "officedocument." + t + "+xml\"/>"; };
    string ct = XMLHEAD + "<Types xmlns=\"" + P + "package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"" + A + "package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/>" + part("workbook.xml", "spreadsheetml.sheet.main") + part("worksheets/sheet1.xml", "spreadsheetml.worksheet") + part("worksheets/sheet2.xml", "spreadsheetml.worksheet") + part("styles.xml", "spreadsheetml.styles") + part("drawings/drawing1.xml", "drawing");
    string dr = XMLHEAD + "<xdr:wsDr xmlns:xdr=\"" + P + "drawingml/2006/spreadsheetDrawing\" xmlns:a=\"" + P + "drawingml/2006/main\">", drr = RB;
    for (size_t i = 0; i < ch.size(); i++) { string k = std::to_string(i + 1); bool right = i % 2 == 1; int rr = top - 1 + (int)(i / 2) * (H + 1);
        dr += "<xdr:oneCellAnchor><xdr:from><xdr:col>" + string(right ? "3" : "0") + "</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>" + std::to_string(rr) + "</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from><xdr:ext cx=\"" + std::to_string((int)(2192000 * SC)) + "\" cy=\"" + std::to_string((int)(1944000 * SC)) + "\"/><xdr:graphicFrame macro=\"\"><xdr:nvGraphicFramePr><xdr:cNvPr id=\"" + std::to_string(i + 2) + "\" name=\"Wykres " + k + "\"/><xdr:cNvGraphicFramePr/></xdr:nvGraphicFramePr><xdr:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"0\" cy=\"0\"/></xdr:xfrm><a:graphic><a:graphicData uri=\"" + P + "drawingml/2006/chart\"><c:chart xmlns:c=\"" + P + "drawingml/2006/chart\" xmlns:r=\"" + P + "officeDocument/2006/relationships\" r:id=\"rId" + k + "\"/></a:graphicData></a:graphic></xdr:graphicFrame><xdr:clientData/></xdr:oneCellAnchor>";
        drr += rel((int)i + 1, "chart", "../charts/chart" + k + ".xml"); ct += part("charts/chart" + k + ".xml", "drawingml.chart"); z.add("xl/charts/chart" + k + ".xml", ch[i]); }
    z.add("xl/drawings/drawing1.xml", dr + "</xdr:wsDr>"); z.add("xl/drawings/_rels/drawing1.xml.rels", drr + "</Relationships>"); z.add("xl/worksheets/sheet1.xml", S.xml()); z.add("xl/worksheets/sheet2.xml", U.xml()); z.add("xl/worksheets/_rels/sheet1.xml.rels", RB + rel(1, "drawing", "../drawings/drawing1.xml") + "</Relationships>");
    z.add("xl/workbook.xml", XMLHEAD + "<workbook xmlns=\"" + P + "spreadsheetml/2006/main\" xmlns:r=\"" + P + "officeDocument/2006/relationships\"><sheets><sheet name=\"Wyniki\" sheetId=\"1\" r:id=\"rId1\"/><sheet name=\"Dane\" sheetId=\"2\" state=\"hidden\" r:id=\"rId3\"/></sheets></workbook>"); z.add("xl/_rels/workbook.xml.rels", RB + rel(1, "worksheet", "worksheets/sheet1.xml") + rel(3, "worksheet", "worksheets/sheet2.xml") + rel(2, "styles", "styles.xml") + "</Relationships>"); z.add("_rels/.rels", RB + rel(1, "officeDocument", "xl/workbook.xml") + "</Relationships>"); z.add("xl/styles.xml", stylesXml());
    z.add("[Content_Types].xml", ct + "</Types>"); return z.save(path);
}

// ------------------------------------------------------------------ Odczyt XLSX (rozpakowanie ZIP i odczyt komórek, bez bibliotek)
#ifdef _WIN32
typedef std::wstring Path;
#else
typedef string Path;
#endif
struct Inflate {                                   // format DEFLATE (RFC 1951)
    const u8* s; size_t n, i = 0; u32 bb = 0; int bc = 0; string o; bool bad = false;
    struct Huff { int cnt[16]; int sym[320]; };
    Inflate(const u8* s_, size_t n_) : s(s_), n(n_) {}
    int bits(int k) { while (bc < k) { if (i >= n) { bad = true; return 0; } bb |= (u32)s[i++] << bc; bc += 8; } int v = (int)(bb & ((1u << k) - 1)); bb >>= k; bc -= k; return v; }
    static void build(Huff& h, const u8* len, int m) { memset(h.cnt, 0, sizeof h.cnt); for (int j = 0; j < m; j++) h.cnt[len[j]]++; int off[16]; off[1] = 0; for (int j = 1; j < 15; j++) off[j + 1] = off[j] + h.cnt[j]; for (int j = 0; j < m; j++) if (len[j]) h.sym[off[len[j]]++] = j; h.cnt[0] = 0; }
    int decode(const Huff& h) { int code = 0, first = 0, idx = 0; for (int l = 1; l <= 15 && !bad; l++) { code |= bits(1); int c = h.cnt[l]; if (code - c < first) return h.sym[idx + code - first]; idx += c; first = (first + c) << 1; code <<= 1; } bad = true; return 0; }
    void codes(const Huff& L, const Huff& D) {
        static const int lb[] = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 }, le[] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 }, db[] = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 }, de[] = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };
        while (!bad) { int c = decode(L); if (c == 256) return; if (c < 256) { o += (char)c; continue; } c -= 257; if (c > 28) { bad = true; return; } int len = lb[c] + bits(le[c]), d = decode(D); if (d > 29) { bad = true; return; } size_t dist = db[d] + bits(de[d]); if (bad || dist > o.size() || o.size() > (1u << 28)) { bad = true; return; } while (len--) o += o[o.size() - dist]; }
    }
    bool run() {
        int last; do {
            last = bits(1); int t = bits(2);
            if (t == 0) { bb = 0; bc = 0; if (i + 4 > n) return false; size_t l = s[i] | s[i + 1] << 8; i += 4; if (i + l > n) return false; o.append((const char*)s + i, l); i += l; }
            else if (t == 1) { u8 l[320]; for (int j = 0; j < 288; j++) l[j] = j < 144 ? 8 : j < 256 ? 9 : j < 280 ? 7 : 8; Huff L, D; build(L, l, 288); memset(l, 5, 30); build(D, l, 30); codes(L, D); }
            else if (t == 2) { static const int ord[19] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 }; int nl = bits(5) + 257, nd = bits(5) + 1, nc = bits(4) + 4; u8 l[320] = {}; for (int j = 0; j < nc; j++) l[ord[j]] = (u8)bits(3); Huff H, D; build(H, l, 19); u8 m[320] = {}; int j = 0;
                while (j < nl + nd && !bad) { int c = decode(H); if (c < 16) { m[j++] = (u8)c; continue; } u8 v = 0; int r; if (c == 16) { if (!j) return false; v = m[j - 1]; r = 3 + bits(2); } else r = c == 17 ? 3 + bits(3) : 11 + bits(7); if (j + r > nl + nd) return false; while (r--) m[j++] = v; }
                if (bad) return false; build(H, m, nl); build(D, m + nl, nd); codes(H, D); }
            else return false;
        } while (!last && !bad); return !bad;
    }
};
struct Book {
    std::map<string, std::map<string, string>> cell; string err;      // cell["Dane"]["B6"]
    static string attr(const string& t, const string& a) { size_t p = t.find(" " + a + "=\""); if (p == string::npos) return ""; p += a.size() + 3; return t.substr(p, t.find('"', p) - p); }
    static string plain(string s) { static const char* a[5][2] = { { "&lt;", "<" }, { "&gt;", ">" }, { "&quot;", "\"" }, { "&apos;", "'" }, { "&amp;", "&" } }; for (auto& r : a) for (size_t p = 0; (p = s.find(r[0], p)) != string::npos; p++) s.replace(p, strlen(r[0]), r[1]); return s; }
    static string inner(const string& s, const string& tag) { string o; for (size_t p = 0; (p = s.find("<" + tag, p)) != string::npos;) { size_t e = s.find('>', p); char c = s[p + tag.size() + 1]; if (e == string::npos) break; if ((c != '>' && c != ' ') || s[e - 1] == '/') { p = e; continue; } size_t z = s.find("</" + tag + ">", e); if (z == string::npos) break; o += s.substr(e + 1, z - e - 1); p = z; } return plain(o); }
    template <class F> static void each(const string& s, const string& tag, F f) { for (size_t p = 0; (p = s.find("<" + tag + " ", p)) != string::npos;) { size_t e = s.find('>', p); if (e == string::npos) return; string head = s.substr(p, e - p), body; if (s[e - 1] != '/') { size_t z = s.find("</" + tag + ">", e); if (z != string::npos) { body = s.substr(e + 1, z - e - 1); e = z; } } f(head, body); p = e; } }
    bool load(const Path& path) {
        std::ifstream f(path.c_str(), std::ios::binary); if (!f) { err = "nie można otworzyć pliku"; return false; }
        string d((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>()); const u8* b = (const u8*)d.data(); std::map<string, string> z; auto u = [&](size_t p, int k) { u32 v = 0; while (k--) v = v << 8 | b[p + k]; return v; };
        err = "to nie jest plik XLSX albo jest uszkodzony"; if (d.size() < 22) return false; size_t e = d.rfind("PK\5\6"); if (e == string::npos || e + 22 > d.size()) return false; size_t p = u(e + 16, 4); int cnt = u(e + 10, 2);
        while (cnt--) { if (p + 46 > d.size() || u(p, 4) != 0x02014b50) return false; int m = u(p + 10, 2); size_t cs = u(p + 20, 4), nl = u(p + 28, 2), lo = u(p + 42, 4); string nm = d.substr(p + 46, nl); p += 46 + nl + u(p + 30, 2) + u(p + 32, 2); if (nm.find(".xml") == string::npos) continue; if (lo + 30 > d.size()) return false; size_t q = lo + 30 + u(lo + 26, 2) + u(lo + 28, 2); if (q + cs > d.size()) return false; if (m == 0) z[nm] = d.substr(q, cs); else { Inflate i(b + q, cs); if (m != 8 || !i.run()) return false; z[nm].swap(i.o); } }
        vector<string> ss; { const string& s = z["xl/sharedStrings.xml"]; for (size_t a = 0; (a = s.find("<si>", a)) != string::npos;) { size_t c = s.find("</si>", a); if (c == string::npos) break; ss.push_back(inner(s.substr(a, c - a), "t")); a = c; } }
        std::map<string, string> rel; each(z["xl/_rels/workbook.xml.rels"], "Relationship", [&](const string& h, const string&) { string t = attr(h, "Target"); rel[attr(h, "Id")] = t[0] == '/' ? t.substr(1) : "xl/" + t; });
        each(z["xl/workbook.xml"], "sheet", [&](const string& h, const string&) { auto& c = cell[plain(attr(h, "name"))]; each(z[rel[attr(h, "r:id")]], "c", [&](const string& h2, const string& body) { string t = attr(h2, "t"), v = t == "inlineStr" ? inner(body, "t") : inner(body, "v"); if (t == "s") { size_t i = (size_t)atoi(v.c_str()); v = i < ss.size() ? ss[i] : ""; } if (!v.empty()) c[attr(h2, "r")] = v; }); });
        err.clear(); return !cell.empty();
    }
};

// ------------------------------------------------------------------ Rozmowa z użytkownikiem
static bool eof = false;
static size_t len8(const string& s) { size_t w = 0; for (char c : s) w += (c & 0xC0) != 0x80; return w; }
static string padR(const string& s, size_t w) { size_t l = len8(s); return l < w ? s + string(w - l, ' ') : s; }
static string padL(const string& s, size_t w) { size_t l = len8(s); return l < w ? string(w - l, ' ') + s : s; }
static string ms8(double v) { char b[40]; snprintf(b, 40, "%.8f", v); for (char* p = b; *p; p++) if (*p == '.') *p = ','; return b; }
static void head(const string& t) { string l; for (size_t i = len8(t) + 6; i < 78; i++) l += "─"; std::cout << "\n── " << t << " " << l << "\n\n"; }
static void info(const string& a, const string& b) { std::cout << "   " << padR(a, 34) << b << "\n"; }
struct Table {                                   // kolumny wyrównane; pierwsza do lewej, pozostałe do prawej
    vector<vector<string>> r;
    void print() const { vector<size_t> w; for (auto& x : r) for (size_t i = 0; i < x.size(); i++) { if (w.size() <= i) w.push_back(0); w[i] = std::max(w[i], len8(x[i])); }
        for (size_t k = 0; k < r.size(); k++) { std::cout << "   "; for (size_t i = 0; i < r[k].size(); i++) std::cout << (i ? "  " + padL(r[k][i], w[i]) : padR(r[k][i], w[0])); std::cout << "\n"; if (!k) { std::cout << "   "; for (size_t i = 0; i < w.size(); i++) { if (i) std::cout << "  "; for (size_t j = 0; j < w[i]; j++) std::cout << "─"; } std::cout << "\n"; } } }
};
static string ask(const string& q, const string& def) { size_t nl = q.find_first_not_of('\n'); std::cout << q.substr(0, nl) << "   " << padR(q.substr(nl), 50) << " [" << def << "]: " << std::flush; string s; if (!std::getline(std::cin, s)) { eof = true; std::cout << "\n"; return def; } size_t a = s.find_first_not_of(" \t\r"), b = s.find_last_not_of(" \t\r"); return a == string::npos ? def : s.substr(a, b - a + 1); }
static bool parse(const string& s, u64& v) { if (s.empty() || s.size() > 10) return false; v = 0; for (char c : s) { if (c < '0' || c > '9') return false; v = v * 10 + (c - '0'); } return true; }
static u64 askNum(const string& q, u64 def, u64 lo, u64 hi) { for (;;) { u64 v; if (parse(ask(q, std::to_string(def)), v) && v >= lo && v <= hi) return v; std::cout << "      Wpisz liczbę od " << lo << " do " << hi << ".\n"; if (eof) exit(1); } }
static bool askYes(const string& q, bool def) { string s = ask(q + " (t/n)", def ? "t" : "n"); return s[0] == 't' || s[0] == 'T' || s[0] == 'y' || s[0] == 'Y'; }
static vector<int> parseList(const string& s, u64 hi) { vector<int> r; std::stringstream ss(s); string t; while (std::getline(ss, t, ',')) { size_t a = t.find_first_not_of(' '), b = t.find_last_not_of(' '); u64 v; if (a == string::npos || !parse(t.substr(a, b - a + 1), v) || v < 2 || v > hi) return vector<int>(); r.push_back((int)v); } std::sort(r.begin(), r.end()); r.erase(std::unique(r.begin(), r.end()), r.end()); return r; }
static bool isPrime(u64 n) { if (n < 2) return false; for (u64 i = 2; i * i <= n; i++) if (n % i == 0) return false; return true; }
static string cpuName() {
#ifdef _WIN32
    int r[4]; char b[49] = {}; __cpuid(r, 0x80000000); if ((unsigned)r[0] < 0x80000004) return "nieznany"; for (int i = 0; i < 3; i++) { __cpuid(r, 0x80000002 + i); memcpy(b + 16 * i, r, 16); } string s, o; s = b; for (char c : s) if (c != ' ' || (!o.empty() && o.back() != ' ')) o += c; return o;
#else
    std::ifstream f("/proc/cpuinfo"); string s; while (std::getline(f, s)) if (s.compare(0, 10, "model name") == 0) return s.substr(s.find(':') + 2); return "nieznany";
#endif
}
static void steady() {    // jeden rdzeń i wyższy priorytet: mniej zakłóceń pomiaru
#ifdef _WIN32
    DWORD_PTR p, s; if (GetProcessAffinityMask(GetCurrentProcess(), &p, &s)) { DWORD_PTR m = 1; for (DWORD_PTR b = 1; b; b <<= 1) if (p & b) m = b; SetThreadAffinityMask(GetCurrentThread(), m); } SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
#endif
}
static string now(const char* f) { time_t t = time(nullptr); char b[40]; strftime(b, 40, f, localtime(&t)); return b; }
static string clock2(double s) { char b[40]; int m = (int)(s / 60); if (m) snprintf(b, 40, "%d min %02d s", m, (int)s % 60); else snprintf(b, 40, "%d s", (int)s); return b; }

template <class G> static vector<u64> randomIds(G& g, int n) {
    vector<u64> r; u64 lim = G::demo ? std::min<u64>(g.maxDevices(), 1000000) : 0xffffffffULL; while ((int)r.size() < n) { u32 v; randomBytes(&v, 4); u64 x = 1 + v % lim; if (std::find(r.begin(), r.end(), x) == r.end()) r.push_back(x); } return r;
}
static void line(const char* s, double ms) { size_t w = 0; for (const char* p = s; *p; p++) w += (*p & 0xC0) != 0x80; std::cout << "  " << s << string(w < 40 ? 40 - w : 1, '.'); if (ms < 1) printf(" %10.3f µs\n", ms * 1000); else printf(" %10.3f ms\n", ms); fflush(stdout); }
template <class G> static void verdict(const Protocol<G>& p) {
    string s = "AKCEPTACJA"; if (!p.accepted()) { s = "ODRZUCENIE, nie zna swojego udziału:"; for (int i = 0; i < p.k; i++) if (!p.ok[i]) s += " U" + std::to_string(p.no[i]); }
    info("Instalacja", p.installOk ? "wszystkie wartości zgodne z odciskami" : "BŁĄD"); info("Sesja, wzór (8)", s); info("Dowód zbiorczy, wzór (9)", p.proofOk ? "poprawny" : "niepoprawny");
}
template <class G> static void printTimes(const Protocol<G>& p) {
    head("Czas pracy jednego urządzenia (U" + std::to_string(p.no[0]) + ")"); auto ln = [](const string& s, double v, const string& e) { std::cout << "   " << padR(s, 42) << padL(ms8(v), 16) << " ms" << (e.empty() ? "" : "   " + e) << "\n"; }; string rule; for (int i = 0; i < 61; i++) rule += "─";
    ln(STAGE[E_POW], p.t[E_POW], ""); std::cout << "\n   INSTALACJA\n"; for (int i = I_RAND; i <= I_KEYS; i++) ln(string("  ") + STAGE[i], p.t[i], ""); std::cout << "   " << rule << "\n"; ln("  razem", install(p.t), std::to_string(p.pInstall) + " potęgowań (2n²-n)");
    std::cout << "\n   AUTORYZACJA\n"; for (int i = A_ROUND1; i <= A_VERIFY; i++) ln(string("  ") + STAGE[i], p.t[i], ""); std::cout << "   " << rule << "\n"; ln("  razem", session(p.t), std::to_string(p.pSession) + " potęgowań (3k+2)");
    std::cout << "\n   POZA GRUPĄ\n"; ln(string("  ") + STAGE[V_PROOF], p.t[V_PROOF], std::to_string(p.pProof) + " potęgowania");
    std::cout << "\n   DLA PORÓWNANIA: OSOBNE PODPISY SCHNORRA KAŻDEGO UCZESTNIKA\n"; ln("  Urządzenie: podpis i sprawdzenie", separate(p.t), std::to_string(p.pSep) + " potęgowań (2k+1)"); ln("  Weryfikator zewnętrzny", p.t[B_EXT], std::to_string(p.pSepExt) + " potęgowań (2k)"); std::cout << std::flush;
}
template <class G> static void printRun(const Protocol<G>& p) {
    const G& g = p.g; vector<int> o(p.n); for (int i = 0; i < p.n; i++) o[p.no[i] - 1] = i; auto U = [&](int i) { return "U" + std::to_string(p.no[i]); };
    if (G::demo && p.n > 15) std::cout << "\n   Współczynniki i wartości y są w zakładce Instalacja (za szerokie na to okno).\n";
    else if (G::demo) {
        head("Instalacja: współczynniki wielomianów (tajne)"); Table a; a.r.push_back({ "", "ID" }); for (int j = 0; j < p.n; j++) a.r[0].push_back("a" + std::to_string(j)); for (int i : o) { a.r.push_back({ U(i), std::to_string(p.id[i]) }); for (int j = 0; j < p.n; j++) a.r.back().push_back(g.strS(p.a[i][j])); } a.print();
        head("Instalacja: wartości y (wiersz = nadawca, kolumna = odbiorca)"); Table y; y.r.push_back({ "" }); for (int j : o) y.r[0].push_back(U(j)); for (int i : o) { y.r.push_back({ U(i) }); for (int j : o) y.r.back().push_back(g.strS(p.y[i][j])); } y.print();
    }
    head("Autoryzacja"); if (!G::demo) std::cout << "   Liczby 256-bitowe: pokazany początek zapisu szesnastkowego.\n\n";
    Table t; t.r.push_back({ "", "ID", "udział x", "klucz C", "k", "l", "rho", "s", "zgodne (8)" }); for (int i : o) { t.r.push_back({ U(i), std::to_string(p.id[i]), g.strS(p.x[i]), g.str(p.C[i]) }); auto& r = t.r.back(); if (i < p.k) { for (auto& v : { p.kk[i], p.ll[i], p.rho[i], p.s[i] }) r.push_back(g.strS(v)); r.push_back(p.ok[i] ? "TAK" : "NIE"); } else { for (int j = 0; j < 4; j++) r.push_back("-"); r.push_back("poza sesją"); } } t.print(); std::cout << "\n";
    info("R", g.str(p.R)); info("C_S (iloczyn kluczy)", g.str(p.CS)); info("e", g.strS(p.e)); info("s (suma odpowiedzi)", g.strS(p.sum)); info("Dowód zbiorczy", "(R, s) = (" + g.str(p.R) + ", " + g.strS(p.sum) + ")");
    head("Wynik"); verdict(p);
}
static bool article();
// Dane domyślne: te same, co w żółtych polach arkusza Schnorr_dane.xlsx (N, k, l, a0 … a14)
static const u64 XL[15][18] = {
    { 17, 4, 7, 3, 2, 2, 10, 5, 6, 9, 1, 8, 4, 1, 3, 2, 6, 8 },
    { 42, 9, 3, 5, 7, 4, 4, 7, 9, 2, 10, 4, 1, 4, 7, 5, 3, 7 },
    { 8, 5, 6, 2, 4, 6, 3, 2, 3, 10, 10, 8, 3, 3, 1, 1, 4, 4 },
    { 22, 3, 5, 6, 4, 9, 4, 3, 4, 7, 5, 1, 6, 7, 3, 3, 5, 2 },
    { 43, 5, 10, 10, 1, 10, 6, 2, 5, 6, 5, 8, 6, 3, 8, 8, 3, 1 },
    { 33, 1, 6, 7, 1, 9, 7, 6, 7, 10, 1, 8, 1, 3, 10, 4, 2, 4 },
    { 60, 6, 9, 6, 9, 5, 8, 2, 10, 6, 5, 1, 7, 2, 4, 6, 9, 10 },
    { 47, 3, 6, 5, 9, 2, 5, 6, 5, 3, 2, 3, 5, 8, 3, 1, 2, 10 },
    { 69, 7, 1, 4, 10, 6, 5, 8, 7, 3, 1, 1, 8, 6, 4, 3, 10, 3 },
    { 81, 7, 2, 3, 7, 6, 3, 1, 7, 5, 3, 8, 10, 3, 9, 8, 8, 6 },
    { 62, 5, 5, 8, 7, 3, 2, 7, 9, 3, 8, 6, 3, 2, 8, 5, 9, 9 },
    { 65, 6, 2, 6, 10, 1, 5, 6, 9, 5, 8, 5, 5, 6, 3, 10, 1, 8 },
    { 71, 5, 6, 5, 8, 5, 9, 6, 6, 5, 6, 7, 6, 3, 8, 6, 6, 9 },
    { 19, 9, 3, 4, 6, 8, 5, 2, 7, 3, 10, 10, 9, 7, 5, 10, 9, 5 },
    { 93, 1, 4, 3, 10, 8, 10, 3, 4, 3, 1, 8, 4, 3, 1, 3, 2, 6 } };
template <class G> static bool series(G& g, const vector<int>& ns, int reps, const string& params) {
    steady(); head("Pomiar"); info("Powtórzeń dla każdej grupy", std::to_string(reps)); info("Liczby", params); std::cout << "\n   Każde powtórzenie to nowe losowanie, pełna instalacja i jedna sesja.\n   Nie obciążaj w tym czasie komputera. Ctrl+C przerywa bez zapisu wyników.\n\n"; vector<Group> gs; Info in = { params, cpuName(), now("%Y-%m-%d %H:%M"), now("%Y%m%d_%H%M%S"), G::demo };
    int number = 0; if (std::find(ns.begin(), ns.end(), 3) != ns.end()) std::cout << "   Grupa G0 (3 członków) używa danych z artykułu; przykład przy p = 23: " << (article() ? "zgodny" : "NIEZGODNY") << "\n\n";
    for (int n : ns) {
        Protocol<G> p(g, n, n); p.id = randomIds(g, n); Group gr; gr.n = n; gr.name = n == 3 ? "G0" : "G" + std::to_string(++number);
        if (n == 3) { p.id = { 1, 2, 3 }; p.fixed = true; p.fa.resize(3); for (int i = 0; i < 3; i++) { p.fN.push_back(XL[i][0]); p.fk.push_back(XL[i][1]); p.fl.push_back(XL[i][2]); p.fa[i].assign(&XL[i][3], &XL[i][6]); } }       // G0: dane z artykułu
        gr.t.reserve(reps); for (int i = 0; i < std::min(10, reps); i++) p.run(); Clock c; double el = 0, shown = -10;    // rozgrzewka: 10 przebiegów bez zapisu
        for (int i = 0; i < reps; i++) { p.run(); if (!p.allGood()) { std::cout << "\nBŁĄD: niepoprawny wynik protokołu w powtórzeniu " << i + 1 << ". Przerywam.\n"; return false; } gr.t.push_back(p.t); el += c.lap() / 1000;
            if (el - shown > 1 || i + 1 == reps) { shown = el; std::cout << "\r   " << padR(gr.name, 3) << " n = " << padL(std::to_string(n), 2) << "   " << padL(std::to_string(i + 1), 6) << " / " << reps << "   " << padR("pozostało około " + clock2(el / (i + 1) * (reps - i - 1)), 40) << std::flush; } }
        std::cout << "\r   " << padR(gr.name, 3) << " n = " << padL(std::to_string(n), 2) << "   " << padR("gotowe w " + clock2(el) + ", wszystkie sesje poprawne", 58) << "\n"; gs.push_back(gr);
    }
    vector<Group> ks; int big = ns.back();       // drugi pomiar: największa grupa, coraz więcej uczestników sesji
    if (big > 2) {
        std::cout << "\n   Stała grupa n = " << big << ", różna liczba uczestników sesji (k)\n\n"; vector<int> kv; int step = big <= 8 ? 1 : big <= 20 ? 2 : 4; for (int k = 2; k < big; k += step) kv.push_back(k); kv.push_back(big);
        for (int k : kv) {
            Protocol<G> p(g, big, k); p.id = randomIds(g, big); p.setup(); if (!p.installOk) { std::cout << "\nBŁĄD instalacji. Przerywam.\n"; return false; } Group gr; gr.n = big; gr.k = k; gr.t.reserve(reps); for (int i = 0; i < std::min(50, reps); i++) p.auth(); Clock c;
            for (int i = 0; i < reps; i++) { p.auth(); if (!p.sessionGood()) { std::cout << "\nBŁĄD: niepoprawny wynik protokołu. Przerywam.\n"; return false; } gr.t.push_back(p.t); }
            std::cout << "   k = " << padL(std::to_string(k), 2) << "   gotowe w " << clock2(c.lap() / 1000) << "\n" << std::flush; ks.push_back(gr);
        }
    }
    head("Mediana czasu jednego urządzenia [ms]"); Table m; m.r.push_back({ "", "n", "instalacja", "autoryzacja", "jedno potęgowanie" }); for (auto& q : gs) m.r.push_back({ q.name, std::to_string(q.n), ms8(quant(pick(q, -1), .5)), ms8(quant(pick(q, -2), .5)), ms8(quant(pick(q, E_POW), .5))}); m.print();
    head("Wspólny dowód a osobne podpisy: mediana [ms]"); Table b; b.r.push_back({ "", "n", "urządzenie: nasz", "urządzenie: osobne", "weryfikator: nasz", "weryfikator: osobne" }); for (auto& q : gs) b.r.push_back({ q.name, std::to_string(q.n), ms8(quant(pick(q, -2), .5)), ms8(quant(pick(q, -3), .5)), ms8(quant(pick(q, V_PROOF), .5)), ms8(quant(pick(q, B_EXT), .5)) }); b.print();
    if (!ks.empty()) { head("Stała grupa n = " + std::to_string(big) + ": autoryzacja, mediana [ms]"); Table z; z.r.push_back({ "k", "autoryzacja", "potęgowań" }); for (auto& q : ks) z.r.push_back({ std::to_string(q.k), ms8(quant(pick(q, -2), .5)), std::to_string(3 * q.k + 2) }); z.print(); }
    vector<Group> allg(gs); allg.insert(allg.end(), ks.begin(), ks.end()); string base = outDir(), c = base + "pomiary_" + in.stamp + ".csv", p = base + "pomiary_" + in.stamp + ".xlsx", x = base + "wyniki_" + in.stamp + ".xlsx"; bool a = saveCsv(c, allg), bb = saveXlsx(x, gs, ks, in), tooMany = rowsOf(allg) > XLSX_ROWS, cc = tooMany || saveTimes(p, allg);
    std::cout << "\n"; if (tooMany) info("Zapisano czasy", c + " (za dużo wierszy na wygodny XLSX)"); else info(cc ? "Zapisano czasy" : "NIE UDAŁO SIĘ zapisać", p); if (!tooMany || !a) info(a ? "Te same czasy w CSV" : "NIE UDAŁO SIĘ zapisać", c); info(bb ? "Zapisano wykresy" : "NIE UDAŁO SIĘ zapisać", x); return a && bb && cc;
}
static const char* EDNAME = "krzywa Ed25519, klucze 256-bitowe";
static vector<u64> askRow(const string& q, const vector<u64>& def, u64 lo) {
    string d; for (u64 v : def) d += (d.empty() ? "" : " ") + std::to_string(v);
    for (;;) { std::stringstream ss(ask(q, d)); vector<u64> r; string t; u64 v; bool ok = true; while (ss >> t) { if (parse(t, v) && v >= lo && v <= 4294967295ULL) r.push_back(v); else ok = false; } if (ok && r.size() == def.size()) return r; std::cout << "      Potrzeba liczb całkowitych od " << lo << " w ilości " << def.size() << ", oddzielonych spacjami.\n"; if (eof) return def; }
}
static bool series(const string& params, bool demo, u64 p, u64 q, u64 gg) {
    u64 hi = demo ? std::min<u64>(q - 1, 50) : 50; vector<int> ns; string def = hi >= 42 ? "3,4,8,15,16,23,42" : hi >= 8 ? "3,4,8" : "2";
    std::cout << "\n   Jedna seria wystarczy: program sam zbada po kolei grupę o każdej podanej liczbie członków.\n";
    while (ns.empty()) { ns = parseList(ask("Liczby członków grupy do zbadania", def), hi); if (ns.empty()) { std::cout << "      Wpisz liczby od 2 do " << hi << ", np. " << def << ".\n"; if (eof) return false; } }
    int reps = (int)askNum("Liczba powtórzeń dla każdej z nich (10-10000)", 100, 10, 10000);
    if (demo) { SmallGroup g(p, q, gg); return series(g, ns, reps, params); } EdGroup g; return series(g, ns, reps, params);
}
template <class G> static void dialog(G& g, int n, const string& params, bool art) {
    std::cout << "\n   Dane urządzeń (ID, współczynniki wielomianów, N, k, l):\n     1  takie same jak w arkuszu XLSX" << (art ? ", czyli przykład z artykułu" : "") << "\n     2  takie same jak w XLSX, ale z możliwością zmiany każdej liczby\n     3  losowe\n\n";
    int src = (int)askNum("Wybór", 1, 1, 3); Protocol<G> p(g, n, n); p.fixed = src < 3; p.hashMode = G::demo ? 1 : 0; p.fa.resize(n);
    for (int i = 0; i < n; i++) { p.id.push_back(i + 1); p.fN.push_back(XL[i][0]); p.fk.push_back(XL[i][1]); p.fl.push_back(XL[i][2]); p.fa[i].assign(&XL[i][3], &XL[i][3] + n); }
    if (src == 3) p.id = randomIds(g, n);
    if (src == 1 && art) { p.hashMode = 2; p.frho = { 3, 6, 5 }; p.fe = 5; }
    if (src == 2) {
        u64 q = G::demo ? g.maxDevices() + 1 : 0; std::cout << "\n   Enter zostawia liczby z nawiasu." << (q ? " Większe od q zostaną zredukowane modulo q." : "") << "\n";
        for (;;) { vector<u64> v = askRow("  ID wszystkich urządzeń", p.id, 1); bool bad = false; for (int i = 0; i < n; i++) { if (q && v[i] % q == 0) bad = true; for (int j = 0; j < i; j++) if (q ? v[i] % q == v[j] % q : v[i] == v[j]) bad = true; } if (!bad) { p.id = v; break; } std::cout << "      ID nie mogą się powtarzać" << (q ? " ani dawać zera modulo q" : "") << ".\n"; }
        for (int i = 0; i < n; i++) { string u = "  U" + std::to_string(i + 1); p.fa[i] = askRow(u + " współczynniki a0…a" + std::to_string(n - 1), p.fa[i], 0); vector<u64> v = askRow(u + " N k l", { p.fN[i], p.fk[i], p.fl[i] }, 0); p.fN[i] = v[0]; p.fk[i] = v[1]; p.fl[i] = v[2]; }
    }
    p.k = (int)askNum("Ilu członków bierze udział w sesji (k)", n, 1, n);
    for (int i = 0; i < 5; i++) p.run(); printRun(p);
    if (p.hashMode == 1) std::cout << "   rho i e są liczone tym samym prostym wzorem, co w arkuszu XLSX.\n"; if (p.hashMode == 2) std::cout << "   rho i e są przyjęte jak w artykule.\n";
    printTimes(p); if (G::demo) std::cout << "\n   Przy tak małych liczbach czasy są tylko poglądowe.\n";
    if (askYes("\nPokazać próbę oszustwa (podstawiony udział 0)?", true)) { p.cheat = p.k - 1; p.run(); std::cout << "\n"; verdict(p); if (G::demo && p.accepted()) std::cout << "   Jego prawdziwy udział też wynosił 0. Przy małych liczbach to się zdarza.\n"; }
}
static string setName(u64 p, u64 q, u64 g) { return "p = " + std::to_string(p) + ", q = " + std::to_string(q) + ", g = " + std::to_string(g) + " (liczby pokazowe)"; }

// ------------------------------------------------------------------ Dane z arkusza Schnorr_dane.xlsx
static bool fromXlsx(const Path& path) {
    Book b; std::cout << "\n   Wczytuję dane z arkusza...\n"; if (!b.load(path)) { std::cout << "   Nie udało się: " << b.err << ".\n"; return false; }
    auto& D = b.cell["Dane"]; auto& W = b.cell["Współczynniki"]; auto& A = b.cell["Autoryzacja"]; bool bad = false;
    auto num = [&](std::map<string, string>& s, const string& c) { u64 v = 0; if (!parse(s[c], v)) bad = true; return v; }; auto at = [](const char* c, int r) { return c + std::to_string(r); };
    // ustawienia pomiaru: liczby członków grup (B4) i liczba powtórzeń (B5)
    vector<int> ns0; u64 reps0 = 0; auto settings = [&](std::map<string, string>& U) -> bool {
        string t = U["B4"]; for (char& c : t) if (c == ';' || c == ' ' || c == '.') c = ','; for (size_t x; (x = t.find(",,")) != string::npos;) t.erase(x, 1); while (!t.empty() && t.back() == ',') t.pop_back(); ns0 = parseList(t.empty() ? "3,4,8,15,16,23,42" : t, 50);
        if (ns0.empty()) { std::cout << "   Niepoprawne liczby członków grup: " << U["B4"] << "\n   Wpisz liczby od 2 do 50 po przecinku, np. 3,4,8.\n"; return false; }
        if (!parse(U["B5"], reps0) || reps0 < 10 || reps0 > 10000) { std::cout << "   Niepoprawna liczba powtórzeń: " << U["B5"] << "\n   Wpisz liczbę od 10 do 10000.\n"; return false; }
        return true;
    };
    auto& U = b.cell["Ustawienia"]; if (!U.empty()) { if (!settings(U)) return false; EdGroup eg; return series(eg, ns0, (int)reps0, EDNAME); }      // starszy, prosty plik ustawień
    auto& O = b.cell["Obliczenia"]; auto& H = b.cell["Rachunki"]; auto& M = b.cell["Pomiar"];
    if (!O.empty() && !H.empty() && !M.empty()) {    // Schnorr_arkusz.xlsx: dane, wyniki do porównania i ustawienia pomiaru w jednym pliku
        if (!settings(M)) return false;
        if (O["B7"] == "POPRAW ID") { std::cout << "   Identyfikatory w arkuszu powtarzają się albo są równe 0.\n   Popraw je, zapisz plik i uruchom program ponownie.\n"; return false; }
        std::map<string, int> row; for (int i = 9; i < 40; i++) { string t = O[at("A", i)]; if (!t.empty()) row[t] = i; }      // wiersze po nazwach, nie po numerach
        auto find = [&](const char* t) { if (!row.count(t)) bad = true; return row.count(t) ? row[t] : 1; };
        int rx = find("Tajny udział x"), rC = find("Klucz publiczny C"), rs = find("Odpowiedź s"), rok = find("Urządzenie z grupy?"), rch = find("Fałszywy udział (oszustwo)"), rR = find("Wspólne R"), rCS = find("Iloczyn kluczy C_S"), rsum = find("Suma odpowiedzi s");
        u64 mode = num(H, "B1"), p = num(H, "B3"), q = num(H, "B4"), gg = num(H, "B5"); int n = (int)num(H, "B2");
        if (bad || n < 1 || n > 42 || p < 7 || p > 4294967295ULL || q < 3 || q >= p || (u64)n >= q || SmallGroup::powmod(gg, q, p) != 1) { std::cout << "   W arkuszu brakuje danych. Otwórz go w Excelu, zapisz i spróbuj ponownie.\n"; return false; }
        vector<int> ord; int k = 0; for (int part = 1; part >= 0; part--) for (int i = 0; i < n; i++) if ((num(H, at("M", 2 + i)) != 0) == (part == 1)) { ord.push_back(i); k += part; }      // najpierw uczestnicy sesji
        if (!k) { std::cout << "   W sesji nie ma żadnego urządzenia. Zmień wiersz „Bierze udział w sesji?”, zapisz plik i uruchom program ponownie.\n"; return false; }
        SmallGroup g(p, q, gg); Protocol<SmallGroup> P(g, n, k); P.fixed = true; P.hashMode = 2; P.fa.resize(n); P.no.clear(); P.fe = num(H, "B6"); string cheat;
        for (int i = 0; i < n; i++) { int o = ord[i]; P.no.push_back(o + 1); P.id.push_back(num(H, at("I", 2 + o))); P.fN.push_back(0); P.fk.push_back(num(H, at("J", 2 + o))); P.fl.push_back(num(H, at("K", 2 + o))); P.frho.push_back(num(H, at("L", 2 + o))); for (int j = 0; j < n; j++) P.fa[i].push_back(num(H, at(col(1 + j).c_str(), 50 + o)));
            string c = at(col(2 + o).c_str(), rch); if (i < k && !O[c].empty()) { P.sub[i] = (long long)num(O, c); cheat += (cheat.empty() ? "U" : ", U") + std::to_string(o + 1); } }
        if (bad) { std::cout << "   W arkuszu brakuje liczb. Otwórz go w Excelu, zapisz i spróbuj ponownie.\n"; return false; }
        head("Dane z arkusza"); info("Dane", mode == 1 ? "przykład z artykułu" : mode == 2 ? "losowe, zapisane w arkuszu" : "własne z arkusza"); info("Członków grupy", std::to_string(n)); info("Uczestników sesji", std::to_string(k)); info("p, q, g", std::to_string(p) + ", " + std::to_string(q) + ", " + std::to_string(gg)); if (!cheat.empty()) info("Podstawiony udział", cheat);
        P.run(); printRun(P); int all = 0, same = 0; auto cmp = [&](const string& c, u64 v) { all++; same += O[c] == std::to_string(v); };
        for (int i = 0; i < n; i++) { string c = col(2 + ord[i]); cmp(at(c.c_str(), rx), P.x[i]); cmp(at(c.c_str(), rC), P.C[i]); if (i < k) { cmp(at(c.c_str(), rs), P.s[i]); all++; same += O[at(c.c_str(), rok)] == (P.ok[i] ? "TAK" : "NIE"); } }
        cmp(at("C", rR), P.R); cmp(at("C", rCS), P.CS); cmp(at("C", rsum), P.sum); all++; same += O["B7"] == (P.accepted() ? "AKCEPTACJA" : "ODRZUCENIE");
        info("Zgodność z arkuszem", string(all == same ? "TAK" : "SĄ RÓŻNICE") + ", " + std::to_string(same) + " z " + std::to_string(all) + " wartości");
        string l; for (int v : ns0) l += (l.empty() ? "" : ", ") + std::to_string(v);
        if (!askYes("\nZmierzyć teraz czasy? Grupy: " + l + "; powtórzeń: " + std::to_string(reps0), true)) return all == same;
        EdGroup eg; return series(eg, ns0, (int)reps0, EDNAME) && all == same;
    }
    if (D["A10"] != "n" || W.empty() || A.empty()) { std::cout << "   To nie jest arkusz tego programu. Użyj pliku Schnorr_arkusz.xlsx.\n"; return false; }
    if (D["B16"] != "TAK") { std::cout << "   Arkusz zgłasza problem z danymi: " << D["B16"] << "\n   Popraw go, zapisz plik i uruchom program ponownie.\n"; return false; }
    u64 mode = num(D, "B5"), p = num(D, "B11"), q = num(D, "B12"), gg = num(D, "B13"); int n = (int)num(D, "B10");
    if (bad || n < 2 || n > 15 || p < 7 || p > 4294967295ULL || q < 3 || q >= p || (u64)n >= q || SmallGroup::powmod(gg, q, p) != 1) { std::cout << "   Niepoprawne parametry w arkuszu.\n"; return false; }
    vector<int> ord; for (int s = 0; s < 2; s++) for (int i = 1; i <= n; i++) if ((D[at("F", 25 + i)] == "TAK") == (s == 0)) ord.push_back(i);     // najpierw uczestnicy sesji
    SmallGroup g(p, q, gg); int k = 0; for (int i : ord) k += D[at("F", 25 + i)] == "TAK"; Protocol<SmallGroup> P(g, n, k); P.fixed = true; P.hashMode = mode == 1 ? 2 : 1; P.fa.resize(n); P.no = ord; bool cheat = false;
    for (int i = 0; i < n; i++) { int o = ord[i]; P.id.push_back(num(D, at("E", 25 + o))); P.fN.push_back(num(W, at("B", 5 + o))); P.fk.push_back(num(W, at("C", 5 + o))); P.fl.push_back(num(W, at("D", 5 + o))); for (int j = 0; j < n; j++) P.fa[i].push_back(num(W, col(4 + j) + std::to_string(5 + o))); if (mode == 1) P.frho.push_back(num(W, at("H", 23 + o))); if (i < k && !D[at("D", 25 + o)].empty()) { P.sub[i] = (long long)num(D, at("D", 25 + o)); cheat = true; } }
    if (mode == 1) P.fe = num(W, "I24"); if (bad) { std::cout << "   W arkuszu brakuje liczb. Otwórz go w Excelu, zapisz i spróbuj ponownie.\n"; return false; }
    head("Ustawienia z arkusza"); info("Członków grupy", std::to_string(n)); info("Uczestników sesji", std::to_string(k)); info("p, q, g", std::to_string(p) + ", " + std::to_string(q) + ", " + std::to_string(gg)); info("Dane", mode == 1 ? "przykład z artykułu" : mode == 2 ? "losowe, zapisane w arkuszu" : "własne z arkusza"); if (cheat) info("Próba oszustwa", "tak");
    for (int i = 0; i < 5; i++) P.run(); printRun(P); int all = 0, same = 0; auto cmp = [&](std::map<string, string>& s, const string& c, u64 v) { all++; same += s[c] == std::to_string(v); };
    for (int i = 0; i < n; i++) { cmp(D, at("I", 25 + ord[i]), P.x[i]); cmp(D, at("J", 25 + ord[i]), P.C[i]); if (i < k) { cmp(A, at("I", 5 + ord[i]), P.rho[i]); cmp(D, at("K", 25 + ord[i]), P.s[i]); all++; same += (D[at("L", 25 + ord[i])] == "TAK") == P.ok[i]; } }
    cmp(A, "A24", P.R); cmp(A, "B24", P.CS); cmp(A, "C24", P.e); cmp(A, "B31", P.sum); info("Zgodność z wynikami w arkuszu", string(all == same ? "TAK" : "SĄ RÓŻNICE") + ", " + std::to_string(same) + " z " + std::to_string(all) + " wartości"); printTimes(P);
    bool demo = D["K14"] == "2"; u64 reps; if (!parse(D["K13"], reps) || reps < 10 || reps > 10000) { std::cout << "\n"; reps = askNum("Liczba powtórzeń pomiaru", 100, 10, 10000); }
    string t = D["K15"]; for (char& c : t) if (c == ';' || c == ' ' || c == '.') c = ','; for (size_t x; (x = t.find(",,")) != string::npos;) t.erase(x, 1); while (!t.empty() && t.back() == ',') t.pop_back(); u64 hi = demo ? std::min<u64>(q - 1, 50) : 50; vector<int> ns; if (!t.empty()) { ns = parseList(t, hi); if (ns.empty()) std::cout << "\n   Pole K15 (grupy do porównania) ma niepoprawną wartość: " << D["K15"] << ". Dozwolone liczby od 2 do " << hi << ". Mierzę tylko grupę z arkusza.\n"; } if (t.empty() && !demo) { ns = { 3, 4, 8, 15, 16, 23, 42 }; if (std::find(ns.begin(), ns.end(), n) == ns.end()) ns.insert(std::lower_bound(ns.begin(), ns.end(), n), n); }      // puste pole: grupy z artykułu
    if (ns.empty()) ns.push_back(n);
    if (demo) return series(g, ns, (int)reps, setName(p, q, gg)); EdGroup eg; return series(eg, ns, (int)reps, EDNAME);
}

// ------------------------------------------------------------------ Autotest: przykład z artykułu i dane do sprawdzenia innym programem
static bool article() {
    SmallGroup g(23, 11, 2); Protocol<SmallGroup> p(g, 3, 3); p.id = { 1, 2, 3 }; p.fixed = true; p.fa = { { 3, 2, 2 }, { 5, 7, 4 }, { 2, 4, 6 } }; p.fN = { 17, 42, 8 }; p.fk = { 4, 9, 5 }; p.fl = { 7, 3, 6 }; p.frho = { 3, 6, 5 }; p.fe = 5; p.hashMode = 2; p.run();
    bool r = p.x == vector<u64>({ 2, 7, 3 }) && p.C == vector<u64>({ 4, 13, 8 }) && p.Rj == vector<u64>({ 8, 9, 4 }) && p.R == 12 && p.CS == 2 && p.s == vector<u64>({ 2, 7, 6 }) && p.sum == 4 && p.allGood();
    p.cheat = 2; p.run(); return r && p.s[2] == 2 && !p.ok[2] && p.ok[0] && p.ok[1];
}
static void dump(int n, int k) {                 // pełne wartości jednego przebiegu, do sprawdzenia niezależnym programem
    EdGroup g; Protocol<EdGroup> p(g, n, k); p.id = randomIds(g, n); p.run(); auto H = [](const Enc& e) { return EdGroup::hex(e, 32); };
    std::cout << "n " << n << "\nk " << k << "\nsha " << H(Sha256().add("abc", 3).end()) << "\n"; for (int i = 0; i < n; i++) { std::cout << "id " << p.id[i] << "\nx " << H(g.encS(p.x[i])) << "\nC " << H(g.enc(p.C[i])) << "\n"; for (int j = 0; j < n; j++) std::cout << "a " << H(g.encS(p.a[i][j])) << "\nA " << H(g.enc(p.A[i][j])) << "\ny " << H(g.encS(p.y[i][j])) << "\n"; }
    for (int i = 0; i < k; i++) std::cout << "N " << H(p.N[i]) << "\nkk " << H(g.encS(p.kk[i])) << "\nll " << H(g.encS(p.ll[i])) << "\nD " << H(p.De[i]) << "\nE " << H(p.Ee[i]) << "\nrho " << H(g.encS(p.rho[i])) << "\ns " << H(g.encS(p.s[i])) << "\n";
    std::cout << "R " << H(g.enc(p.R)) << "\nCS " << H(g.enc(p.CS)) << "\ne " << H(g.encS(p.e)) << "\nsum " << H(g.encS(p.sum)) << "\nm " << H(p.m) << "\n"; for (int i = 0; i < k; i++) std::cout << "sR " << H(p.Se[i]) << "\nss " << H(g.encS(p.ss[i])) << "\n"; std::cout << "good " << p.allGood() << "\n"; for (int c = 0; c < k; c++) { p.cheat = c; p.run(); std::cout << "cheat " << c; for (int i = 0; i < k; i++) std::cout << " " << p.ok[i]; std::cout << " " << p.proofOk << "\n"; }
}
int main(int argc, char** argv) {
#ifdef _WIN32
    SetConsoleOutputCP(65001);
    int wc; wchar_t** wv = CommandLineToArgvW(GetCommandLineW(), &wc); wchar_t full[1024] = {}; if (argc > 1 && argv[1][0] != '-') GetFullPathNameW(wv[1], 1024, full, nullptr); Path file = full, def = L"Schnorr_arkusz.xlsx";
    wchar_t me[1024]; GetModuleFileNameW(nullptr, me, 1024); if (wchar_t* e = wcsrchr(me, L'\\')) { *e = 0; SetCurrentDirectoryW(me); }      // wyniki zawsze obok programu
#else
    Path file = argc > 1 && argv[1][0] != '-' ? argv[1] : "", def = "Schnorr_arkusz.xlsx";
#endif
    string shown = "Schnorr_arkusz.xlsx"; for (const char* older : { "Ustawienia.xlsx", "Schnorr_dane.xlsx" }) if (!std::ifstream(def.c_str())) { shown = older; def = Path(shown.begin(), shown.end()); }      // starsze pliki też działają
    if (!file.empty()) { bool r = fromXlsx(file); std::cout << "\n   Koniec. Naciśnij Enter, aby zamknąć okno. " << std::flush; string z; std::getline(std::cin, z); return r ? 0 : 1; }
    if (argc > 1) {
        string c = argv[1];
        if (c == "--test") { bool a = article(); std::cout << "Przykład z artykułu: " << (a ? "zgodny" : "NIEZGODNY") << "\n"; EdGroup g; bool b = true; for (int n = 2; n <= 15; n++) for (int k = 1; k <= n; k += 3) { Protocol<EdGroup> p(g, n, k); p.id = randomIds(g, n); p.run(); b = b && p.allGood(); p.cheat = k - 1; p.run(); b = b && !p.ok[k - 1] && !p.proofOk && !p.sepOk[k - 1] && !p.sepExt; } std::cout << "Krzywa Ed25519, grupy 2-15: " << (b ? "poprawnie" : "BŁĄD") << "\n"; return a && b ? 0 : 1; }
        if (c == "--dane" && argc > 3) { dump(atoi(argv[2]), atoi(argv[3])); return 0; }
        if (c == "--seria" && argc > 3) { EdGroup g; vector<int> ns = parseList(argv[2], 50); u64 r; if (!ns.empty() && parse(argv[3], r) && r >= 2) return series(g, ns, (int)r, EDNAME) ? 0 : 1; }
        std::cout << "Użycie: schnorr_symulator                       rozmowa z programem\n        schnorr_symulator plik.xlsx              dane i ustawienia z arkusza\n        schnorr_symulator --seria 3,4,8,15,16,23,42 100   sama seria pomiarów\n        schnorr_symulator --test                 sprawdzenie obliczeń\n"; return 1;
    }
    std::cout << "\n   SYMULATOR GRUPOWEJ AUTORYZACJI WĘZŁÓW IoT (SCHNORR)\n   Enter przyjmuje wartość z nawiasu [ ].\n";
    if (std::ifstream(def.c_str()) && askYes("\nWczytać dane i ustawienia z pliku " + shown + "?", true)) { fromXlsx(def); if (!askYes("\nPrzejść do ręcznego ustawiania?", false)) return 0; }
    do {
        int n = (int)askNum("\nLiczba członków grupy, np. 2, 3, 4, 8 lub 15 (n)", 3, 2, 15);
        head("Parametry systemu"); std::cout <<
            "   p   moduł potęg: duża liczba pierwsza; wyniki potęgowania to reszty z dzielenia przez p\n"
            "   q   moduł wykładników: tyle różnych wartości mają potęgi g; tajne liczby są mniejsze od q\n"
            "   g   generator: jego potęgi tworzą całą grupę; klucz publiczny to g do potęgi tajnej liczby\n\n";
        { auto row = [](const char* a, const char* p, const char* q, const char* g, const char* t) { std::cout << "   " << padR(a, 4) << padR(p, 12) << padR(q, 10) << padR(g, 14) << t << "\n"; };
          row("", "p", "q", "g", ""); row("1", "23", "11", "2", "jak w artykule, najwyżej 10 członków"); row("2", "227", "113", "4", "pokazowe"); row("3", "2039", "1019", "4", "pokazowe"); row("4", "własne", "własne", "własne", ""); row("5", "2^255-19", "≈2^252", "punkt bazowy", "krzywa Ed25519, prawdziwy rozmiar (czasy do artykułu)"); std::cout << "\n"; }
        int w = (int)askNum("Wybór", n == 3 ? 1 : 2, 1, 5); u64 p = 0, q = 0, g = 0;
        if (w == 5) { EdGroup eg; dialog(eg, n, EDNAME, false); }
        else {
            if (w == 1) { p = 23; q = 11; g = 2; } else if (w == 2) { p = 227; q = 113; g = 4; } else if (w == 3) { p = 2039; q = 1019; g = 4; }
            else for (;;) { p = askNum("  p (liczba pierwsza)", 2039, 7, 4294967295ULL); q = askNum("  q (liczba pierwsza, dzielnik p-1)", 1019, 3, 4294967295ULL); g = askNum("  g (od 2 do p-1, g^q mod p = 1)", 4, 2, 4294967295ULL); const char* e = !isPrime(p) ? "p nie jest liczbą pierwszą" : !isPrime(q) ? "q nie jest liczbą pierwszą" : (p - 1) % q ? "q nie dzieli p-1" : g >= p ? "g musi być mniejsze od p" : SmallGroup::powmod(g, q, p) != 1 ? "g^q mod p nie wynosi 1" : nullptr; if (!e) break; std::cout << "      Nie pasuje: " << e << ". Spróbuj jeszcze raz.\n"; if (eof) return 1; }
            if ((u64)n > q - 1) { std::cout << "      Dla q=" << q << " grupa ma najwyżej " << q - 1 << " członków, bo identyfikatory muszą być różne modulo q.\n"; continue; }
            SmallGroup sg(p, q, g); dialog(sg, n, setName(p, q, g), w == 1 && n == 3);
        }
        if (askYes("\nWykonać serię pomiarów z wykresami?", true)) {
            bool demo = w != 5 && askNum("Liczby: 1 = prawdziwy rozmiar, 2 = małe z góry", 1, 1, 2) == 2;
            series(demo ? setName(p, q, g) : EDNAME, demo, p, q, g);
        }
    } while (!eof && askYes("\nJeszcze raz?", false));
    return 0;
}
