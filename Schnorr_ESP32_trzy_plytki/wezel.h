// Jedno urządzenie protokołu grupowej autoryzacji Schnorra (U1, U2 albo U3) z danymi z przykładu w artykule.
// Urządzenia wymieniają wiadomości przez radio. Ten plik nie zależy od radia: program główny podaje funkcję
// wysyłania i przekazuje odebrane pakiety. Dzięki temu ten sam kod można sprawdzić na PC.
#pragma once
#include "schnorr.h"
#include <stdio.h>

typedef Sc S_;
static const int NW = 3;                                                        // liczba urządzeń w grupie
// Dane z artykułu dla U1, U2, U3: N, k, l, a0, a1, a2
static const u64 DANE[NW][6] = { { 17, 4, 7, 3, 2, 2 }, { 42, 9, 3, 5, 7, 4 }, { 8, 5, 6, 2, 4, 6 } };
// Oczekiwany dowód (R, s) dla tych danych, obliczony niezależnym programem w Pythonie (ten sam co w Schnorr_ESP32)
static const char* WZORZEC = "843b55021404e79ee2911599b7b6a26cd2ff3a3fda12c716d1b3c4cba87343d4a26fcd429c8d962fa5a92db69a7784c89eb6b0324655e1572bd827f021713301";

#ifndef PRZERWA_MS
#define PRZERWA_MS 500                                                          // odstęp między kolejnymi powtórzeniami
#endif
#ifndef POWTORZEN
#define POWTORZEN 100                                                           // po tylu powtórzeniach program kończy pracę
#endif
#define POWTARZAJ_MS 25                                                         // ponowne wysłanie, gdy pakiet zginie

enum { M_HELLO = 0, M_INST = 1, M_R1 = 2, M_R2 = 3 };
#pragma pack(push, 1)
struct Pakiet { u8 znak[2]; u8 typ, od; u32 runda; u8 dane[192]; };
#pragma pack(pop)
static int dlugosc(int typ) { return 8 + (typ == M_HELLO ? 6 : typ == M_INST ? 192 : typ == M_R1 ? 96 : 32); }
// INST: odciski A0..A2 (3 x 32 B) i wartości P(ID) dla U1..U3 (3 x 32 B); R1: N, D, E; R2: odpowiedź s

// ---------------------------------------------------------------- podsumowanie w ramce (to samo na PC i na ESP32)
// v: mediany [ms] w kolejności: instalacja, autoryzacja, weryfikator, instalacja z komunikacją, autoryzacja z komunikacją
static const int SZER = 41;
static int znaki(const char* s) { int n = 0; for (; *s; s++) if (((u8)*s & 0xC0) != 0x80) n++; return n; }   // litery, nie bajty (UTF-8)
static void dopisz(char*& o, char* e, const char* s, int razy = 1) { while (razy-- > 0) for (const char* p = s; *p && o < e - 1; p++) *o++ = *p; *o = 0; }
static void wiersz(char*& o, char* e, const char* bok, const char* txt) {
    dopisz(o, e, "   "); dopisz(o, e, bok); dopisz(o, e, "  "); dopisz(o, e, txt); dopisz(o, e, " ", SZER - znaki(txt)); dopisz(o, e, "  "); dopisz(o, e, bok); dopisz(o, e, "\n");
}
static void kreska(char*& o, char* e, const char* l, const char* c, const char* r, const char* tytul = nullptr) {
    dopisz(o, e, "   "); dopisz(o, e, l); int zost = SZER + 4;
    if (tytul) { dopisz(o, e, c); dopisz(o, e, " "); dopisz(o, e, tytul); dopisz(o, e, " "); zost -= znaki(tytul) + 3; }
    dopisz(o, e, c, zost); dopisz(o, e, r); dopisz(o, e, "\n");
}
static void podsumowanie(char* out, size_t cap, int u, int od, int doo, const double v[5], int bledow, bool koniec) {
    static const char* NAZWA[5] = { "instalacja", "autoryzacja", "weryfikator zewnętrzny", "instalacja z komunikacją", "autoryzacja z komunikacją" };
    char* o = out; char* e = out + cap; char t[96]; *o = 0;
    const char* bok = koniec ? "║" : "│";
    dopisz(o, e, "\n");
    if (koniec) {
        kreska(o, e, "╔", "═", "╗");
        snprintf(t, sizeof t, "U%d · KONIEC po %d powtórzeniach", u, doo); wiersz(o, e, bok, t);
        snprintf(t, sizeof t, "mediany z powtórzeń %d-%d", od, doo); wiersz(o, e, bok, t);
        kreska(o, e, "╟", "─", "╢");
    } else {
        snprintf(t, sizeof t, "U%d · mediany z powtórzeń %d-%d", u, od, doo); kreska(o, e, "┌", "─", "┐", t);
    }
    for (int i = 0; i < 6; i++) {
        const char* nazwa = i < 5 ? NAZWA[i] : "błędów";
        if (i < 5) { snprintf(t, sizeof t, "%8.3f ms", v[i]); for (char* p = t; *p; p++) if (*p == '.') *p = ','; }
        else snprintf(t, sizeof t, "%8d%s", bledow, bledow ? "  ← !" : "");
        char w[160]; char* q = w; char* k = w + sizeof w; dopisz(q, k, nazwa); dopisz(q, k, " ", 28 - znaki(nazwa)); dopisz(q, k, t); wiersz(o, e, bok, w);
    }
    if (koniec) kreska(o, e, "╚", "═", "╝"); else kreska(o, e, "└", "─", "┘");
}

struct Wezel {
    enum { START, CZEKA_INST, CZEKA_R1, CZEKA_R2, PRZERWA, KONIEC };          // w KONIEC urządzenie dalej odsyła ostatnie wiadomości, żeby pozostałe mogły skończyć
    EdGroup g; void (*wyslij)(const void* d, int len);
    u8 mac[NW][6]; int znanych, ja; u64 id[NW];
    u32 runda; int faza; double doKiedy, ostHello, ostPowt;
    Pakiet moje[2][4]; bool mamMoje[2][4]; u32 tagMoje[2];
    Pakiet obce[2][4][NW]; bool mam[2][4][NW]; u32 tagObce[2];
    S_ ids[NW], a[NW], w[NW], x, kk, ll, rho[NW], s[NW], e, sum; Pt A[NW][NW], Ag[NW], C[NW], D[NW], E[NW], Rj[NW], R, CS; Enc gid, m, N[NW], De[NW], Ee[NW];
    bool punkty;
    // wyniki ostatniego powtórzenia
    double tInstObl, tAutObl, tWer, tInstKom, tAutKom, t0, tA0; u64 p0; u32 pInst, pAut; bool instOk, akcept, zgodny, werOk, wynikGotowy;
    char dowod[129];

    void begin(const u8* mojMac_) {
        g.begin(); wyslij = nullptr; znanych = 1; ja = -1; memcpy(mac[0], mojMac_, 6); memcpy(mojMac, mojMac_, 6);
        runda = 0; faza = START; ostHello = ostPowt = -1e9; tagMoje[0] = tagMoje[1] = tagObce[0] = tagObce[1] = 0xFFFFFFFF; wynikGotowy = false;
    }
    // ---------------------------------------------------------------- odbiór
    void odbierz(const u8* d, int len) {
        if (len < 8) return; const Pakiet& p = *(const Pakiet*)d;
        if (p.znak[0] != 'S' || p.znak[1] != '3' || p.typ > M_R2 || len != dlugosc(p.typ)) return;
        if (p.typ == M_HELLO) {
            for (int i = 0; i < znanych; i++) if (!memcmp(mac[i], p.dane, 6)) return;
            if (znanych < NW && ja < 0) memcpy(mac[znanych++], p.dane, 6); return;
        }
        if (ja < 0 || p.od >= NW || p.od == ja) return;
        u32 r = p.runda; if (r != runda && r != runda + 1) return;           // inni mogą być najwyżej o jedno powtórzenie dalej
        int sl = r & 1; if (tagObce[sl] != r) { memset(mam[sl], 0, sizeof mam[sl]); tagObce[sl] = r; }
        memcpy(&obce[sl][p.typ][p.od], d, len); mam[sl][p.typ][p.od] = true;
    }
    // ---------------------------------------------------------------- praca; wywoływać jak najczęściej
    void krok() {
        double t = nowMs();
        if (t - ostHello > (ja < 0 ? 100 : 1000)) { ostHello = t; Pakiet h; naglowek(h, M_HELLO); memcpy(h.dane, mojMac, 6); wyslij(&h, dlugosc(M_HELLO)); }
        if (ja < 0) { if (znanych == NW) ustalKolejnosc(); else return; }
        switch (faza) {
        case START: instalacja1(); break;
        case CZEKA_INST: if (wszystkie(M_INST)) { instalacja2(); runda1(); } break;
        case CZEKA_R1: if (wszystkie(M_R1)) runda2(); break;
        case CZEKA_R2: if (wszystkie(M_R2)) koniec(); break;
        case PRZERWA: if (t >= doKiedy) { runda++; faza = START; } break;
        }
        if (t - ostPowt > POWTARZAJ_MS) {                                    // ponowne wysłanie bieżących i poprzednich wiadomości
            ostPowt = t;
            for (int sl = 0; sl < 2; sl++) if (tagMoje[sl] == runda || (runda > 0 && tagMoje[sl] == runda - 1))
                for (int ty = M_INST; ty <= M_R2; ty++) if (mamMoje[sl][ty]) wyslij(&moje[sl][ty], dlugosc(ty));
        }
    }
    int numer() const { return ja; }
    bool skonczony() const { return faza == KONIEC; }
private:
    u8 mojMac[6];
    void ustalKolejnosc() {                                                 // wszystkie płytki sortują adresy MAC tak samo
        for (int i = 0; i < NW; i++) for (int j = i + 1; j < NW; j++) if (memcmp(mac[j], mac[i], 6) < 0) { u8 t[6]; memcpy(t, mac[i], 6); memcpy(mac[i], mac[j], 6); memcpy(mac[j], t, 6); }
        for (int i = 0; i < NW; i++) { if (!memcmp(mac[i], mojMac, 6)) ja = i; id[i] = (u64)(i + 1); ids[i] = g.fromU64(id[i]); }
    }
    void naglowek(Pakiet& p, int typ) { memset(&p, 0, sizeof p); p.znak[0] = 'S'; p.znak[1] = '3'; p.typ = (u8)typ; p.od = (u8)(ja < 0 ? 0xFF : ja); p.runda = runda; }
    void nadaj(Pakiet& p) {
        int sl = runda & 1; if (tagMoje[sl] != runda) { memset(mamMoje[sl], 0, sizeof mamMoje[sl]); tagMoje[sl] = runda; }
        moje[sl][p.typ] = p; mamMoje[sl][p.typ] = true; wyslij(&p, dlugosc(p.typ));
    }
    bool wszystkie(int typ) const { int sl = runda & 1; if (tagObce[sl] != runda) return false; for (int j = 0; j < NW; j++) if (j != ja && !mam[sl][typ][j]) return false; return true; }
    const u8* od(int typ, int j) const { return obce[runda & 1][typ][j].dane; }
    S_ czytajS(const u8* b) const { S_ r; for (int i = 0; i < 8; i++) r.v[i] = load32(b + 4 * i); if (EdGroup::ge(r, QL)) EdGroup::subIn(r, QL); return r; }
    Enc czytajE(const u8* b) const { Enc e; memcpy(e.data(), b, 32); return e; }
    S_ wartosc(const S_* c, const S_& at) { S_ r = c[NW - 1]; for (int j = NW - 2; j >= 0; j--) r = g.add(g.mulS(r, at), c[j]); return r; }
    S_ hash(const char* tag, const Enc& p1, const Enc& p2, const Enc& p3) {
        u8 b[64]; for (u8 i = 0; i < 2; i++) { Enc h = Sha256().add(&i, 1).add(tag, strlen(tag)).add(p1).add(p2).add(p3).end(); memcpy(b + 32 * i, h.data(), 32); } return g.fromBytes(b);
    }
    // ---------------------------------------------------------------- instalacja: odciski (2) i wartości dla pozostałych
    void instalacja1() {
        wynikGotowy = false; instOk = true; p0 = g.pows; t0 = nowMs(); Clock c;
        Pakiet p; naglowek(p, M_INST);
        for (int j = 0; j < NW; j++) { a[j] = g.fromU64(DANE[ja][3 + j]); A[ja][j] = g.pow(g.gen(), a[j]); Enc e = g.enc(A[ja][j]); memcpy(p.dane + 32 * j, e.data(), 32); }
        for (int r = 0; r < NW; r++) { Enc e = g.encS(wartosc(a, ids[r])); memcpy(p.dane + 96 + 32 * r, e.data(), 32); }
        tInstObl = c.lap(); nadaj(p); faza = CZEKA_INST;
    }
    // sprawdzenie wartości (3), udział x i odciski grupy (4), klucze publiczne członków (5)
    void instalacja2() {
        Clock c;
        w[0] = g.fromU64(1); for (int j = 1; j < NW; j++) w[j] = g.mulS(w[j - 1], ids[ja]);
        x = wartosc(a, ids[ja]);
        for (int i = 0; i < NW; i++) {
            if (i == ja) continue;
            for (int j = 0; j < NW; j++) if (!g.dec(czytajE(od(M_INST, i) + 32 * j), A[i][j])) instOk = false;
            S_ y = czytajS(od(M_INST, i) + 96 + 32 * ja);
            Pt prawa = A[i][0]; for (int j = 1; j < NW; j++) prawa = g.mul(prawa, g.pow(A[i][j], w[j]));
            if (!g.eq(g.pow(g.gen(), y), prawa)) instOk = false;
            x = g.add(x, y);
        }
        for (int j = 0; j < NW; j++) { Ag[j] = A[0][j]; for (int i = 1; i < NW; i++) Ag[j] = g.mul(Ag[j], A[i][j]); }
        for (int r = 0; r < NW; r++) { S_ v = ids[r]; C[r] = Ag[0]; for (int j = 1; j < NW; j++) { C[r] = g.mul(C[r], g.pow(Ag[j], v)); v = g.mulS(v, ids[r]); } }
        Sha256 gh; for (int j = 0; j < NW; j++) gh.add(g.enc(Ag[j])); gid = gh.end();
        tInstObl += c.lap(); pInst = (u32)(g.pows - p0); tInstKom = nowMs() - t0;
    }
    // ---------------------------------------------------------------- autoryzacja, runda 1: N, D, E
    void runda1() {
        tA0 = nowMs(); p0 = g.pows; Clock c;
        N[ja].fill(0); N[ja][0] = (u8)DANE[ja][0]; kk = g.fromU64(DANE[ja][1]); ll = g.fromU64(DANE[ja][2]);
        D[ja] = g.pow(g.gen(), kk); E[ja] = g.pow(g.gen(), ll); De[ja] = g.enc(D[ja]); Ee[ja] = g.enc(E[ja]);
        Pakiet p; naglowek(p, M_R1); memcpy(p.dane, N[ja].data(), 32); memcpy(p.dane + 32, De[ja].data(), 32); memcpy(p.dane + 64, Ee[ja].data(), 32);
        tAutObl = c.lap(); nadaj(p); faza = CZEKA_R1;
    }
    // obliczenia lokalne: ρ, R, C_S, e (6) i runda 2: odpowiedź s (7)
    void runda2() {
        Clock c; punkty = true;
        for (int i = 0; i < NW; i++) if (i != ja) {
            N[i] = czytajE(od(M_R1, i)); De[i] = czytajE(od(M_R1, i) + 32); Ee[i] = czytajE(od(M_R1, i) + 64);
            if (!g.dec(De[i], D[i]) || !g.dec(Ee[i], E[i])) punkty = false;
        }
        Sha256 h, z; h.add(gid); for (int i = 0; i < NW; i++) { h.add64(id[i]).add(N[i]); z.add(De[i]).add(Ee[i]); } h.add("otwarcie zamka", 14); m = h.end(); Enc B = z.end();
        for (int i = 0; i < NW; i++) {
            Enc ie; ie.fill(0); store32(ie.data(), (u32)id[i]); store32(ie.data() + 4, (u32)(id[i] >> 32));
            rho[i] = hash("rho", ie, m, B); Rj[i] = g.mul(D[i], g.pow(E[i], rho[i])); R = i ? g.mul(R, Rj[i]) : Rj[i]; CS = i ? g.mul(CS, C[i]) : C[i];
        }
        e = hash("e", g.enc(R), g.enc(CS), m);
        s[ja] = g.add(kk, g.add(g.mulS(rho[ja], ll), g.mulS(e, x)));
        Pakiet p; naglowek(p, M_R2); Enc se = g.encS(s[ja]); memcpy(p.dane, se.data(), 32);
        tAutObl += c.lap(); nadaj(p); faza = CZEKA_R2;
    }
    // sprawdzenie odpowiedzi wszystkich (8), dowód zbiorczy i weryfikator zewnętrzny (9)
    void koniec() {
        Clock c; akcept = punkty;
        for (int i = 0; i < NW; i++) {
            if (i != ja) s[i] = czytajS(od(M_R2, i));
            if (!g.eq(g.pow(g.gen(), s[i]), g.mul(Rj[i], g.pow(C[i], e)))) akcept = false;
        }
        tAutObl += c.lap(); pAut = (u32)(g.pows - p0); tAutKom = nowMs() - tA0;
        sum = s[0]; for (int i = 1; i < NW; i++) sum = g.add(sum, s[i]);
        static const char* H = "0123456789abcdef"; Enc r = g.enc(R), sb = g.encS(sum);
        for (int i = 0; i < 64; i++) { u8 b = i < 32 ? r[i] : sb[i - 32]; dowod[2 * i] = H[b >> 4]; dowod[2 * i + 1] = H[b & 15]; } dowod[128] = 0;
        zgodny = strcmp(dowod, WZORZEC) == 0;
        c.lap();                                                            // weryfikator zewnętrzny: dowód (R, s), opis sesji, klucze C
        { Pt rr, cs = C[0]; bool dobre = g.dec(r, rr); for (int i = 1; i < NW; i++) cs = g.mul(cs, C[i]); S_ ch = hash("e", r, g.enc(cs), m); werOk = dobre && g.eq(g.pow(g.gen(), sum), g.mul(rr, g.pow(cs, ch))); }
        tWer = c.lap();
        wynikGotowy = true; faza = runda + 1 >= POWTORZEN ? KONIEC : PRZERWA; doKiedy = nowMs() + PRZERWA_MS;
    }
public:
    bool poprawne() const { return instOk && akcept && zgodny && werOk && pInst == (u32)(2 * NW * NW - NW) && pAut == (u32)(3 * NW + 2); }
};
