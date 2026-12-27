# Grupowa autoryzacja urządzeń IoT (Schnorr)

Implementacje i pomiary do artykułu „Lekkie uwierzytelnianie grupowe urządzeń IoT oparte na rozproszonym protokole Schnorra”.

Autorzy: Tomasz Krokosz [0000-0003-1518-5848], Jarogniew Rykowski [0000-0001-7944-6061], Uniwersytet Ekonomiczny w Poznaniu

| Projekt | Opis |
|---|---|
| [Schnorr_symulator](Schnorr_symulator) | Program konsolowy w C++ na Windows. Czyta dane i ustawienia z `Schnorr_arkusz.xlsx`, pokazuje obliczenia i mierzy czasy na krzywej Ed25519. |
| [Schnorr_ESP32](Schnorr_ESP32) | Program na ESP32-S3 (Arduino IDE). Mierzy na płytce te same etapy co program na PC. |
| [Schnorr_trzy_konsola](Schnorr_trzy_konsola) | Trzy okna konsoli na jednym PC, które wymieniają wiadomości przez UDP i razem wykonują protokół z przykładu w artykule. |
| [Schnorr_ESP32_trzy_plytki](Schnorr_ESP32_trzy_plytki) | To samo na trzech płytkach ESP32, które rozmawiają przez radio (ESP-NOW). Ten sam program na każdej płytce. |
| [Schnorr_przyklad_v2.xlsx](Schnorr_przyklad_v2.xlsx) | Arkusz do samodzielnych obliczeń w Excelu, bez programu: przykład z artykułu, dane losowe albo własne, z objaśnieniem krok po kroku. |

## Program konsolowy

1. Ustaw dane w `Schnorr_arkusz.xlsx` i zapisz plik.
2. Uruchom `schnorr_symulator.exe` i naciśnij Enter.

Po zmianie kodu uruchom `zbuduj.bat` (Visual Studio z obsługą C++). Szczegóły: [comm.txt](Schnorr_symulator/comm.txt).

## ESP32

1. Otwórz `Schnorr_ESP32.ino` w Arduino IDE i wybierz płytkę „ESP32S3 Dev Module”, 240 MHz.
2. Wgraj program i otwórz monitor portu szeregowego (115200).
3. Wpisz `t`, aby sprawdzić obliczenia, albo liczbę powtórzeń, np. `100`, aby zacząć pomiar.

Szczegóły: [comm.txt](Schnorr_ESP32/comm.txt).

## Trzy urządzenia

- PC: uruchom `Schnorr_trzy_konsola\schnorr_trzy_konsola.exe` trzy razy.
- ESP32: wgraj `Schnorr_ESP32_trzy_plytki.ino` na trzy płytki i otwórz monitor portu szeregowego (115200) jednej z nich.

Urządzenia same ustalają, które jest U1, U2 i U3, i w pętli wykonują instalację i autoryzację z danymi z artykułu. Szczegóły: [konsola](Schnorr_trzy_konsola/comm.txt), [ESP32](Schnorr_ESP32_trzy_plytki/comm.txt).

Programy służą do pomiarów i nauki, a nie do ochrony prawdziwych danych.
