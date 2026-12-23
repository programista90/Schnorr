# Grupowa autoryzacja urządzeń IoT (Schnorr)

Implementacje i pomiary do artykułu „Lekkie uwierzytelnianie grupowe urządzeń IoT oparte na rozproszonym protokole Schnorra”.

Autorzy: Tomasz Krokosz [0000-0003-1518-5848], Jarogniew Rykowski [0000-0001-7944-6061], Uniwersytet Ekonomiczny w Poznaniu

| Projekt | Opis |
|---|---|
| [Schnorr_symulator](Schnorr_symulator) | Program konsolowy w C++ na Windows. Czyta dane i ustawienia z `Schnorr_arkusz.xlsx`, pokazuje obliczenia i mierzy czasy na krzywej Ed25519. |
| [Schnorr_ESP32](Schnorr_ESP32) | Program na ESP32-S3 (Arduino IDE). Mierzy na płytce te same etapy co program na PC. |

## Program konsolowy

1. Ustaw dane w `Schnorr_arkusz.xlsx` i zapisz plik.
2. Uruchom `schnorr_symulator.exe` i naciśnij Enter.

Po zmianie kodu uruchom `zbuduj.bat` (Visual Studio z obsługą C++). Szczegóły: [CZYTAJ_TO.txt](Schnorr_symulator/CZYTAJ_TO.txt).

## ESP32

1. Otwórz `Schnorr_ESP32.ino` w Arduino IDE i wybierz płytkę „ESP32S3 Dev Module”, 240 MHz.
2. Wgraj program i otwórz monitor portu szeregowego (115200).
3. Wpisz `t`, aby sprawdzić obliczenia, albo liczbę powtórzeń, np. `100`, aby zacząć pomiar.

Szczegóły: [comm.txt](Schnorr_ESP32/comm.txt).

Programy służą do pomiarów i nauki, a nie do ochrony prawdziwych danych.
