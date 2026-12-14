# D.A.L.A.Y.A. Cold-Chain Monitor

An ESP32-based truck monitor that records temperature, humidity and GPS position, estimates remaining shelf life, keeps a tamper-evident log on a microSD card, and publishes live data to a Firebase Realtime Database. A static web dashboard shows the result.

**Live dashboard:** https://kurasaaa.github.io/food-logistic/ (served from `index.html` in this repository).

## Project Overview

- Reads temperature and humidity every 10 s (`READ_EVERY_MS = 10000`).
- Raises a local buzzer alarm when temperature exceeds a configurable limit (default 8.0 C), or on sensor fault / shelf life used up.
- Estimates shelf life consumed with a Q10 spoilage model.
- Stores every reading permanently on microSD, each record chained to the previous one with an HMAC-SHA256 hash.
- Uploads over WiFi and backfills records captured while offline.
- `verify_dalaya.py` checks a log for tampering, recomputes shelf life and finds gaps.

## Engineering Background

_Not documented in the project files_ beyond the design intent above: a log that is kept permanently (not deleted after upload), works offline, and can be proven untampered.

## Components and Hardware

| Part | Purpose | Notes |
|---|---|---|
| ESP32 Dev Module | Controller, WiFi | Arduino partition scheme "Huge APP (3MB No OTA/1MB SPIFFS)" required |
| SHT20 (SHT2x library) | Temperature and humidity | I2C address 0x40 |
| GPS module (TinyGPSPlus) | Position and time | UART2; baud auto-detected from 115200, 9600, 38400, 57600 |
| DS3231 RTC | Battery-backed clock | I2C address 0x68, shares the SHT20 bus |
| microSD module | Permanent log | SPI, chip select GPIO5 |
| Active buzzer (3-pin module) | Alarm | GPIO4 |
| BOOT button / on-board LED | Mute alarm, open setup portal / status | GPIO0 / GPIO2 |

Exact part numbers, power supply and enclosure: _Not documented in the project files._

## Software and Technologies

Arduino C++ (ESP32 core, mbedTLS for HMAC); libraries WiFiManager (tzapu), SHT2x (Rob Tillaart), TinyGPSPlus (Mikal Hart), ArduinoJson 7.x. Firebase Realtime Database via REST (HTTPS). Dashboard: single-page HTML/JS. Verifier: Python 3 (standard library only).

## System Architecture

```mermaid
flowchart LR
  SHT20 --> ESP32
  GPS --> ESP32
  DS3231 --> ESP32
  ESP32 --> SD[(microSD log .jsonl)]
  ESP32 --> BZ[Buzzer]
  ESP32 -- HTTPS REST --> FB[(Firebase RTDB)]
  FB --> DASH[index.html dashboard]
  SD -. copied off card .-> VER[verify_dalaya.py]
```

Database paths used: `/trucks/<id>/current`, `/trucks/<id>/history/<key>`, `/trucks/<id>/meta`.

## Working Principle

1. On boot the device loads settings from flash, creates a 32-hex-character chain key if none exists (printed once on the serial monitor, never uploaded), initialises SD, RTC, GPS and WiFi, and resumes the chain and shelf-life total from the SD log.
2. Every 10 s it reads the SHT20 and GPS, picks a timestamp (priority: GPS, then DS3231, then internet NTP, then estimate from flash), and updates shelf life.
3. It builds a JSON record with `seq`, `prev` hash and its own `hash`, appends it to `/dalaya.jsonl` on the SD card, and sets the alarm level.
4. If online, it PUTs the record to `/current` and `/history`; otherwise records wait in the log and are sent in batches of 10 once WiFi returns (reconnect back-off 10 s up to 300 s).
5. The dashboard polls Firebase and displays current and historical data for `?truck=<id>` (default `truck01`).

## Circuit Connections and Pin Configuration

| Signal | ESP32 GPIO |
|---|---|
| I2C SDA (SHT20 + DS3231) | 21 |
| I2C SCL (SHT20 + DS3231) | 22 |
| GPS RX (ESP32 receives) | 16 |
| GPS TX (ESP32 transmits) | 17 |
| microSD CS | 5 |
| BOOT button (active low) | 0 |
| LED | 2 |
| Buzzer | 4 |

Other microSD SPI pins and supply wiring: _Not documented in the project files_ (not set in the firmware, so presumably the ESP32 default SPI pins).

## Control Logic and Algorithms

**Alarm levels** (`setAlarm`): 2 = temperature above limit (beep 300 ms on within every 1 s); 1 = sensor fault or shelf life >= 100 % (150 ms every 10 s); 0 = quiet. A short BOOT press mutes; a worse level un-mutes; it re-arms when the problem clears. Holding BOOT for 3 s opens the setup portal (`TruckMonitor-Setup`).

**Shelf life (Q10 model):**

```cpp
rate    = pow(Q10, (tempC - refT) / 10.0);
usedH  += rate * (READ_EVERY_MS / 3600000.0);
usedPct = 100.0 * usedH / refH;
leftH   = (refH - usedH) / rate;
```

Defaults: reference shelf life 240 h at 0 C, Q10 = 2.5, limit 8.0 C; all editable in the portal.

**Hash chain:** each record's hash is the first 8 bytes (16 hex chars) of HMAC-SHA256 over the canonical string
`seq|truck|ts|time_src|temp*100|hum*100|sensor_ok|fix|lat*1e6|lng*1e6|usedH*1e6|prev_hash`. The first record uses `prev = 0000000000000000`.

**Offline sync:** the SD log is never trimmed; a position file (`/synced.pos`) tracks what has been uploaded. Sensor failures: reboot after 180 consecutive failures.

## Installation and Setup

1. Install the libraries above in the Arduino IDE; select board "ESP32 Dev Module" and partition scheme "Huge APP".
2. `cp dalaya/secrets.example.h dalaya/secrets.h` and put your Firebase Database Secret in it (or enter it later in the setup portal).
3. Flash `dalaya/dalaya.ino`.
4. Join the `TruckMonitor-Setup` WiFi access point (hold BOOT 3 s to reopen it) and set truck ID, database URL, secret, temperature limit and shelf-life settings. Note the chain key printed on the serial monitor at 115200 baud.
5. Set Firebase rules so the public can read but only the device can write:
   `{"rules":{"trucks":{".read":true,".write":"auth != null"}}}`
6. Verify a log: `python verify_dalaya.py dalaya.jsonl --key <chain key> [--compare firebase_export.json] [--csv out.csv]`

## Testing and Validation

`tester/dalaya.jsonl` is a sample log (firmware 3.2.0, truck01). Whether its records were measured on hardware or simulated is _not documented in the project files_; no pass/fail results are claimed here. Test procedures and results tables exist only in documents not included in this repository.

## Limitations and Future Improvements

- Connectivity is WiFi only.
- The Firebase Database Secret grants full access; it must stay on the device (`secrets.h` / portal), never in the dashboard.
- The setup-portal password is hard-coded in the firmware.
- Future improvements: _Not documented in the project files._

## Repository Structure

```
index.html              live dashboard (GitHub Pages)
README.md
.gitignore
dalaya/dalaya.ino       ESP32 firmware (v3.2.0)
dalaya/secrets.example.h  template; copy to secrets.h (ignored)
verify_dalaya.py        log verifier
tester/dalaya.jsonl     sample log
EXTERNAL_DESIGN.png     external design diagram
INTERNA_DESIGN.png      internal design diagram
```
