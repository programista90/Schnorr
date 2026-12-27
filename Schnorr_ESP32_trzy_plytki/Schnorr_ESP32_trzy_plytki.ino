// Grupowa autoryzacja Schnorra na trzech płytkach ESP32, które wymieniają wiadomości przez radio (ESP-NOW).
//
// Ten sam program wgrywa się na trzy płytki. Nie trzeba niczego ustawiać osobno: płytki znajdują się same,
// sortują swoje adresy MAC i na tej podstawie ustalają, która jest U1, U2 i U3 (ID = 1, 2, 3).
// Potem w pętli wykonują instalację i autoryzację z danymi z przykładu w artykule, tak jak program na PC.
// Każda płytka wypisuje w monitorze portu szeregowego swoje czasy i to, czy dowód (R, s) zgadza się z artykułem.
//
// Arduino IDE: płytka "ESP32S3 Dev Module" (albo inna płytka ESP32), USB CDC On Boot: Enabled
// (gdy kabel jest w gnieździe USB, a nie UART), Monitor portu szeregowego: 115200.
// Po resecie jednej płytki trzeba zresetować wszystkie trzy (przycisk RST).
// Do pomiarów i nauki: wartości dla innych urządzeń idą przez radio jawnie, a dane są z przykładu w artykule.

#include <Arduino.h>
#include <algorithm>
#include <WiFi.h>
#include <esp_now.h>
#include <esp_wifi.h>
#include <esp_arduino_version.h>
#include "esp_timer.h"
#include "esp_random.h"
#include "wezel.h"

SET_LOOP_TASK_STACK_SIZE(32 * 1024);

void randomBytes(void* p, size_t n) { esp_fill_random(p, n); }
double nowMs() { return esp_timer_get_time() / 1000.0; }

static Wezel w;
static const uint8_t WSZYSCY[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
struct Odebrany { int len; uint8_t b[250]; };
static QueueHandle_t kolejka;

static void wyslij(const void* d, int len) { esp_now_send(WSZYSCY, (const uint8_t*)d, len); }
static void dodaj(const uint8_t* d, int len) { if (len <= 0 || len > 250) return; Odebrany o; o.len = len; memcpy(o.b, d, len); xQueueSend(kolejka, &o, 0); }
#if ESP_ARDUINO_VERSION_MAJOR >= 3
static void odbior(const esp_now_recv_info_t* info, const uint8_t* d, int len) { dodaj(d, len); }
#else
static void odbior(const uint8_t* mac, const uint8_t* d, int len) { dodaj(d, len); }
#endif

static String liczba(double v) { String s(v, 3); s.replace('.', ','); return s; }
static const int OKNO = 10;                                                  // mediany co 10 powtórzeń
static float kol[5][OKNO], wszystkie[5][POWTORZEN]; static int wKol, wWsz, bledow;
static float mediana(float* v, int n) { std::sort(v, v + n); return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2; }
template <int M> static String mediany(float (&k)[5][M], int n) {
    return "instalacja " + liczba(mediana(k[0], n)) + ", autoryzacja " + liczba(mediana(k[1], n)) + ", weryfikator " + liczba(mediana(k[2], n))
         + ", instalacja z komunikacja " + liczba(mediana(k[3], n)) + ", autoryzacja z komunikacja " + liczba(mediana(k[4], n)) + "; bledow: " + String(bledow);
}

void setup() {
    Serial.begin(115200); setCpuFrequencyMhz(240); delay(1500);
    kolejka = xQueueCreate(32, sizeof(Odebrany));
    WiFi.mode(WIFI_STA); WiFi.disconnect();
    esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE);                     // wszystkie płytki na kanale 1
    if (esp_now_init() != ESP_OK) { Serial.println("# BLAD: ESP-NOW nie wystartowal"); for (;;) delay(1000); }
    esp_now_register_recv_cb(odbior);
    esp_now_peer_info_t peer = {}; memcpy(peer.peer_addr, WSZYSCY, 6); peer.channel = 0; peer.ifidx = WIFI_IF_STA; peer.encrypt = false; esp_now_add_peer(&peer);
    uint8_t mac[6]; WiFi.macAddress(mac);
    w.begin(mac); w.wyslij = wyslij;
    Serial.printf("# plytka %02X:%02X:%02X:%02X:%02X:%02X, %s, %d MHz, czekam na pozostale dwie plytki...\n", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], ESP.getChipModel(), getCpuFrequencyMhz());
}

void loop() {
    static bool naglowek = false; Odebrany o;
    while (xQueueReceive(kolejka, &o, 0) == pdTRUE) w.odbierz(o.b, o.len);
    w.krok();                                                           // także po końcu: pozostałe płytki mogą jeszcze czekać na nasze wiadomości
    if (w.numer() >= 0 && !naglowek) {
        naglowek = true;
        Serial.printf("# jestem U%d (ID = %d), dane z przykladu w artykule\n", w.numer() + 1, w.numer() + 1);
        Serial.println("Urządzenie;Powtórzenie;Instalacja: obliczenia [ms];Autoryzacja: obliczenia [ms];Weryfikator zewnętrzny [ms];Instalacja z komunikacją [ms];Autoryzacja z komunikacją [ms];Akceptacja;Dowód zgodny z artykułem");
    }
    if (w.wynikGotowy) {
        w.wynikGotowy = false;
        double v[5] = { w.tInstObl, w.tAutObl, w.tWer, w.tInstKom, w.tAutKom };
        bool ok = w.poprawne(); if (!ok) bledow++;
        String s = "U" + String(w.numer() + 1) + ";" + String(w.runda + 1);
        for (int i = 0; i < 5; i++) s += ";" + liczba(v[i]);
        s += String(";") + (w.akcept && w.werOk ? "tak" : "NIE") + ";" + (w.zgodny ? "tak" : "NIE");
        Serial.println(s);
        if (w.runda == 0) Serial.println(String("# dowod (R, s): ") + w.dowod);
        else { for (int i = 0; i < 5; i++) { kol[i][wKol] = (float)v[i]; wszystkie[i][wWsz] = (float)v[i]; } wKol++; wWsz++; }   // pierwsze powtórzenie obejmuje czekanie na start płytek
        if ((w.runda + 1) % OKNO == 0) {                                    // mediany z powtórzeń 2-10, 11-20, ...
            Serial.println("# mediany z powtorzen " + String(w.runda < OKNO ? 2 : (int)w.runda - OKNO + 2) + "-" + String(w.runda + 1) + " [ms]: " + mediany(kol, wKol)); wKol = 0;
        }
        if (w.skonczony()) Serial.println("# KONIEC po " + String(POWTORZEN) + " powtorzeniach. MEDIANY z powtorzen 2-" + String(POWTORZEN) + " [ms]: " + mediany(wszystkie, wWsz) + ". Ponowny pomiar: RST na wszystkich trzech plytkach.");
    }
    delay(1);
}
