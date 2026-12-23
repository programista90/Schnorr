// Pomiar czasu protokołu grupowej autoryzacji Schnorra na ESP32-S3
//
// Jedna płytka liczy to, co w protokole robi JEDNO urządzenie (U1). Dane pozostałych członków grupy
// płytka przygotowuje sobie sama, poza pomiarem. Radio jest wyłączone, więc to czas samych obliczeń.
// Ten sam program wgrywa się na każdą płytkę. Nie trzeba niczego ustawiać osobno.
//
// Arduino IDE: płytka "ESP32S3 Dev Module", CPU Frequency 240 MHz, USB CDC On Boot: Enabled
// (gdy kabel jest w gnieździe USB, a nie UART), Monitor portu szeregowego: 115200.
// Polecenia w monitorze:   t = sprawdzenie obliczeń,   liczba (np. 3 lub 100) = pomiar z tyloma powtórzeniami

#include <Arduino.h>
#include <algorithm>
#include "esp_timer.h"
#include "esp_random.h"
#include "schnorr.h"

// ---------------- ustawienia
static const int GRUPY[] = { 3, 4, 8, 15, 16, 23, 42 };                 // G0 ... G6
static const int UCZESTNICY[] = { 2, 6, 10, 14, 18, 22, 26, 30, 34, 38, 42 };   // sesje w największej grupie
static const int NAJWIEKSZA = 42, NAJWIECEJ_POWTORZEN = 500;

// Grupa G0: dane z przykładu w artykule (N, k, l, a0, a1, a2)
static const u64 ARTYKUL[3][6] = { { 17, 4, 7, 3, 2, 2 }, { 42, 9, 3, 5, 7, 4 }, { 8, 5, 6, 2, 4, 6 } };
// Oczekiwany dowód (R, s) dla tych danych, obliczony niezależnym programem w Pythonie
static const char* WZORZEC = "843b55021404e79ee2911599b7b6a26cd2ff3a3fda12c716d1b3c4cba87343d4a26fcd429c8d962fa5a92db69a7784c89eb6b0324655e1572bd827f021713301";

SET_LOOP_TASK_STACK_SIZE(32 * 1024);

void randomBytes(void* p, size_t n) { esp_fill_random(p, n); }           // przy wyłączonym radiu wystarcza do pomiaru, nie do prawdziwych kluczy
double nowMs() { return esp_timer_get_time() / 1000.0; }

static Protocol<NAJWIEKSZA> p;
static float wynik[6][NAJWIECEJ_POWTORZEN];                             // instalacja, autoryzacja, E, weryfikator, osobne podpisy, osobne: weryfikator
static char plytka[8];
struct Wiersz { int n, k; float med[6]; };
static Wiersz tabela[sizeof(GRUPY) / sizeof(int) + sizeof(UCZESTNICY) / sizeof(int)];
static int wierszy;

static String liczba(double v) { String s(v, 3); s.replace('.', ','); return s; }

static void ustawGrupe(int n) {
    p.cheat = -1; p.fixed = n == 3 ? ARTYKUL : nullptr;
    for (int i = 0; i < n; i++) {
        if (p.fixed) { p.id[i] = i + 1; continue; }
        bool nowy; do { u32 v; randomBytes(&v, 4); p.id[i] = 1 + v % 1000000; nowy = true; for (int j = 0; j < i; j++) if (p.id[j] == p.id[i]) nowy = false; } while (!nowy);
    }
}

static bool sprawdz() {                                                 // wzorzec, sesje poprawne i próba oszustwa
    static const char* H = "0123456789abcdef"; char h[129]; h[128] = 0; bool dobrze = true;
    ustawGrupe(3); p.setup(3); p.auth(3); Enc r = p.g.enc(p.R), s = p.g.encS(p.sum);
    for (int i = 0; i < 64; i++) { u8 b = i < 32 ? r[i] : s[i - 32]; h[2 * i] = H[b >> 4]; h[2 * i + 1] = H[b & 15]; }
    bool wz = strcmp(h, WZORZEC) == 0 && p.installGood() && p.sessionGood(); Serial.println(wz ? "# dane z artykulu, wzorzec: zgodny" : "# dane z artykulu, wzorzec: NIEZGODNY"); dobrze = wz;
    for (int n = 2; n <= 8; n += 3) {
        ustawGrupe(n); p.setup(n); p.auth(n); bool ok = p.installGood() && p.sessionGood();
        p.cheat = n - 1; p.auth(n); ok = ok && !p.ok[n - 1] && !p.proofOk && !p.sepExt; for (int i = 0; i < n - 1; i++) ok = ok && p.ok[i]; p.cheat = -1;
        Serial.println("# grupa " + String(n) + (ok ? ": poprawnie, oszust wykryty" : ": BLAD")); dobrze = dobrze && ok; delay(1);
    }
    Serial.println(dobrze ? "# SPRAWDZENIE: OK" : "# SPRAWDZENIE: BLAD, nie uzywaj wynikow"); return dobrze;
}

static void wypisz(int nr, bool zInstalacja) {                          // ten sam układ kolumn co plik pomiary_....csv z PC, na końcu numer płytki
    String o = String(p.n) + ";" + String(p.k) + ";" + String(nr);
    for (int i = 0; i < STAGES; i++) o += (!zInstalacja && i <= I_KEYS) ? String(";") : String(";" + liczba(p.t[i]));
    o += zInstalacja ? String(";" + liczba(p.install())) : String(";"); o += ";" + liczba(p.session()) + ";" + liczba(p.separate()) + ";" + plytka; Serial.println(o);
}
static void zapamietaj(int r) { double v[6] = { p.install(), p.session(), p.t[E_POW], p.t[V_PROOF], p.separate(), p.t[B_EXT] }; for (int j = 0; j < 6; j++) wynik[j][r] = (float)v[j]; }
static void mediany(int powt) {
    Wiersz& w = tabela[wierszy++]; w.n = p.n; w.k = p.k;
    for (int j = 0; j < 6; j++) { std::sort(wynik[j], wynik[j] + powt); w.med[j] = powt % 2 ? wynik[j][powt / 2] : (wynik[j][powt / 2 - 1] + wynik[j][powt / 2]) / 2; }
}

static void pomiar(int powt) {
    double start = nowMs(); wierszy = 0; int grup = sizeof(GRUPY) / sizeof(int), ile = sizeof(UCZESTNICY) / sizeof(int);
    Serial.println("# uklad " + String(ESP.getChipModel()) + ", " + String(getCpuFrequencyMhz()) + " MHz, plytka " + plytka + ", powtorzen " + String(powt));
    Serial.println("Członków grupy n;Uczestników k;Powtórzenie;Jedno potęgowanie (E) [ms];Losowanie wielomianu [ms];Odciski współczynników (2) [ms];Wartości dla odbiorców [ms];Sprawdzenie wartości (3) [ms];Udział x i odciski grupy (4) [ms];Klucze publiczne członków (5) [ms];Runda 1: N, k, l, D, E [ms];Obliczenia lokalne: ρ, R, C_S, e (6) [ms];Runda 2: odpowiedź s (7) [ms];Sprawdzenie odpowiedzi (8) [ms];Weryfikator zewnętrzny (9) [ms];Osobne podpisy: podpisanie [ms];Osobne podpisy: sprawdzenie k podpisów [ms];Osobne podpisy: weryfikator zewnętrzny [ms];INSTALACJA razem [ms];AUTORYZACJA razem [ms];OSOBNE PODPISY razem [ms];Płytka");
    for (int i = 0; i < grup; i++) {
        int n = GRUPY[i]; double t0 = nowMs();
        for (int r = 0; r < powt; r++) {
            ustawGrupe(n); p.setup(n); delay(1); p.auth(n);
            if (!p.installGood() || !p.sessionGood()) { Serial.println("# BLAD obliczen, przerywam"); return; }
            wypisz(r + 1, true); zapamietaj(r); delay(1);
            if (r == 0) Serial.println("# grupa " + String(n) + ": okolo " + String((nowMs() - t0) * powt / 60000.0, 1) + " min");
        }
        mediany(powt);
    }
    int n = GRUPY[grup - 1];                                            // największa grupa, coraz więcej uczestników; instalacja raz
    for (int i = 0; i < ile; i++) {
        if (UCZESTNICY[i] > n) break;
        for (int r = 0; r < powt; r++) { p.auth(UCZESTNICY[i]); if (!p.sessionGood()) { Serial.println("# BLAD obliczen, przerywam"); return; } wypisz(r + 1, false); zapamietaj(r); delay(1); }
        mediany(powt);
    }
    Serial.println("# MEDIANY [ms]"); Serial.println("# n;k;instalacja;autoryzacja;jedno potegowanie;weryfikator;osobne podpisy;osobne weryfikator");
    for (int i = 0; i < wierszy; i++) { Wiersz& w = tabela[i]; String o = "# " + String(w.n) + ";" + String(w.k); for (int j = 0; j < 6; j++) o += i >= grup && (j == 0 || j == 2) ? String(";") : String(";" + liczba(w.med[j])); Serial.println(o); }
    Serial.println("# KONIEC, czas calkowity " + String((nowMs() - start) / 60000.0, 1) + " min, najmniej wolnej pamieci " + String(ESP.getMinFreeHeap()) + " B");
}

void setup() {
    Serial.begin(115200); setCpuFrequencyMhz(240); delay(1500);
    snprintf(plytka, sizeof plytka, "%04X", (unsigned)(ESP.getEfuseMac() >> 32 & 0xFFFF)); p.begin();
}

void loop() {
    static String wpis; static double kiedy = -1e9;
    if (nowMs() - kiedy > 5000) { kiedy = nowMs(); Serial.println(String("# plytka ") + plytka + " gotowa. Wpisz t (sprawdzenie) albo liczbe powtorzen, np. 3 lub 100"); }
    while (Serial.available()) {
        char c = (char)Serial.read();
        if (c != '\n' && c != '\r') { wpis += c; continue; }
        wpis.trim(); if (wpis.length() == 0) continue;
        long ile = wpis.toInt(); if (wpis == "t") sprawdz(); else if (ile >= 1 && ile <= NAJWIECEJ_POWTORZEN) { if (sprawdz()) pomiar((int)ile); } else Serial.println("# nie rozumiem: " + wpis);
        wpis = ""; kiedy = nowMs();
    }
    delay(20);
}
