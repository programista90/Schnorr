// Grupowa autoryzacja Schnorra: trzy urządzenia jako trzy okna konsoli na jednym komputerze.
// Uruchom ten program trzy razy. Okna znajdują się same (UDP na adresie 127.0.0.1, porty 47001-47003),
// ustalają, które jest U1, U2 i U3, a potem w pętli wykonują instalację i autoryzację z przykładu w artykule.
// Logika urządzenia jest ta sama co na ESP32 (plik wezel.h w folderze Schnorr_ESP32_trzy_plytki).
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <conio.h>
#include <vector>
#include <algorithm>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#include "../Schnorr_ESP32_trzy_plytki/wezel.h"

void randomBytes(void* p, size_t n) { BCryptGenRandom(nullptr, (PUCHAR)p, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG); }
double nowMs() { static LARGE_INTEGER f = {}; LARGE_INTEGER c; if (!f.QuadPart) QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c); return c.QuadPart * 1000.0 / f.QuadPart; }

static const int PORT0 = 47001;
static SOCKET gniazdo; static int mojPort;
static Wezel w;

static void wyslij(const void* d, int len) {
    for (int i = 0; i < NW; i++) {
        if (PORT0 + i == mojPort) continue;
#ifdef UTRATA
        if (rand() % 100 < UTRATA) continue;                                 // test: gubienie części pakietów, jak w radiu
#endif
        sockaddr_in a = {}; a.sin_family = AF_INET; a.sin_port = htons((u_short)(PORT0 + i)); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sendto(gniazdo, (const char*)d, len, 0, (sockaddr*)&a, sizeof a);
    }
}
static void liczba(char* b, double v) { sprintf(b, "%.3f", v); for (char* p = b; *p; p++) if (*p == '.') *p = ','; }
static double mediana(std::vector<double> v) { std::sort(v.begin(), v.end()); size_t n = v.size(); return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2; }

int main() {
    SetConsoleOutputCP(CP_UTF8);
    DWORD tryb = 0; HANDLE ekran = GetStdHandle(STD_OUTPUT_HANDLE);                // kolory tylko w oknie, nie w pliku
    bool kolory = GetConsoleMode(ekran, &tryb) && SetConsoleMode(ekran, tryb | 0x0004 /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */);
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    gniazdo = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    for (mojPort = PORT0; mojPort < PORT0 + NW; mojPort++) {
        sockaddr_in a = {}; a.sin_family = AF_INET; a.sin_port = htons((u_short)mojPort); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(gniazdo, (sockaddr*)&a, sizeof a) == 0) break;
    }
    if (mojPort == PORT0 + NW) { printf("Działają już trzy okna (porty %d-%d zajęte). Zamknij jedno i spróbuj ponownie.\n", PORT0, PORT0 + NW - 1); getchar(); return 1; }
    u_long nb = 1; ioctlsocket(gniazdo, FIONBIO, &nb);
    BOOL nie = FALSE; DWORD zw = 0; WSAIoctl(gniazdo, _WSAIOW(IOC_VENDOR, 12), &nie, sizeof nie, nullptr, 0, &zw, nullptr, nullptr);   // brak błędów, gdy inne okno jeszcze nie działa

#ifdef UTRATA
    srand((unsigned)GetTickCount() ^ (unsigned)mojPort * 7919u);
#endif
    u8 mac[6] = { 0, 0, 0, 0, (u8)(mojPort >> 8), (u8)mojPort };
    w.begin(mac); w.wyslij = wyslij;
    printf("# okno na porcie %d, czekam na pozostałe dwa okna...\n", mojPort);

    bool naglowek = false, koniec = false; std::vector<double> kol[5], wszystkie[5]; int bledow = 0;
    char ramka[4096];
    auto pokaz = [&](std::vector<double>* k, int od, int doo, bool kon) {
        double m[5]; for (int i = 0; i < 5; i++) m[i] = mediana(k[i]);
        podsumowanie(ramka, sizeof ramka, w.numer() + 1, od, doo, m, bledow, kon);
        printf("%s%s%s", kolory ? (kon ? "\x1b[1;32m" : "\x1b[36m") : "", ramka, kolory ? "\x1b[0m" : "");
    };
    for (;;) {
        fd_set fs; FD_ZERO(&fs); FD_SET(gniazdo, &fs); timeval tv = { 0, 1000 }; select(0, &fs, nullptr, nullptr, &tv);
        u8 buf[256]; int n;
        while ((n = recv(gniazdo, (char*)buf, sizeof buf, 0)) > 0) w.odbierz(buf, n);
        w.krok();                                                         // także po końcu: pozostałe okna mogą jeszcze czekać na nasze wiadomości
        if (koniec && _kbhit() && _getch() == '\r') break;
        if (w.numer() >= 0 && !naglowek) {
            naglowek = true;
            printf("# jestem U%d (ID = %d), dane z przykładu w artykule\n", w.numer() + 1, w.numer() + 1);
            printf("Urządzenie;Powtórzenie;Instalacja: obliczenia [ms];Autoryzacja: obliczenia [ms];Weryfikator zewnętrzny [ms];Instalacja z komunikacją [ms];Autoryzacja z komunikacją [ms];Akceptacja;Dowód zgodny z artykułem\n");
        }
        if (w.wynikGotowy) {
            w.wynikGotowy = false;
            double v[5] = { w.tInstObl, w.tAutObl, w.tWer, w.tInstKom, w.tAutKom }; char b[5][32];
            for (int i = 0; i < 5; i++) { liczba(b[i], v[i]); if (w.runda > 0) { kol[i].push_back(v[i]); wszystkie[i].push_back(v[i]); } }   // pierwsze powtórzenie obejmuje czekanie na start okien
            bool ok = w.poprawne(); if (!ok) bledow++;
            printf("U%d;%u;%s;%s;%s;%s;%s;%s;%s\n", w.numer() + 1, w.runda + 1, b[0], b[1], b[2], b[3], b[4], w.akcept && w.werOk ? "tak" : "NIE", w.zgodny ? "tak" : "NIE");
            if (w.runda == 0) printf("# dowód (R, s): %s\n", w.dowod);
            if ((w.runda + 1) % 10 == 0) {                                        // mediany z powtórzeń 2-10, 11-20, ...
                pokaz(kol, w.runda < 10 ? 2 : (int)w.runda - 8, (int)w.runda + 1, false); for (int i = 0; i < 5; i++) kol[i].clear();
                if (!w.skonczony()) printf("\n");
            }
            if (w.skonczony()) {
                pokaz(wszystkie, 2, POWTORZEN, true);
                printf("\n     Naciśnij Enter, aby zamknąć okno.\n"); koniec = true;
            }
            fflush(stdout);
        }
    }
}
