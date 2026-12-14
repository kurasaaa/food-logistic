/* D.A.L.A.Y.A. firmware v3.1
   Libraries: WiFiManager (tzapu), SHT2x (Rob Tillaart), TinyGPSPlus (Mikal Hart), ArduinoJson 7.x
   Board: ESP32 Dev Module
   Partition Scheme: Huge APP (3MB No OTA/1MB SPIFFS)  <- required, or it will not fit

   New in v3.2: buzzer alarm on GPIO4 (fast beep = over the temp limit, slow chirp =
   sensor fault or shelf life used up). Short-press BOOT to mute; it re-arms by itself
   once the problem clears. Alarm state is published in /meta.
   v3.1: DS3231 real-time clock (no extra library), human-readable
   local_time on every record, and time_src now covered by the hash.
   v3.0: permanent evidence log, HMAC-SHA256 hash chain, Q10 shelf life. */


#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <WiFiManager.h>
#include <Preferences.h>
#include <ArduinoJson.h>
#include <Wire.h>
#include <SHT2x.h>
#include <TinyGPSPlus.h>
#include <SPI.h>
#include <SD.h>
#include <time.h>
#include <math.h>
#include "mbedtls/md.h"
#include "secrets.h"


#define FW_VERSION "3.2.0"

const int PIN_SDA = 21, PIN_SCL = 22;
const int PIN_GPS_RX = 16, PIN_GPS_TX = 17;
const int PIN_SD_CS = 5;
const int PIN_BUTTON = 0, PIN_LED = 2;   
const int PIN_BUZZER = 4;    


const uint32_t READ_EVERY_MS      = 10000;
const uint32_t GPS_MAX_AGE_MS     = 5000;
const uint32_t WIFI_RETRY_MIN     = 10000;
const uint32_t WIFI_RETRY_MAX     = 300000;
const uint32_t BACKLOG_BATCH      = 10;
const uint32_t SENSOR_FAIL_REBOOT = 180;
const uint32_t LOG_WARN_BYTES     = 1932735283UL;
const uint8_t  RTC_ADDR           = 0x68;      
const long     LOCAL_OFFSET_S     = 8 * 3600;  
const char *AP_NAME  = "TruckMonitor-Setup";
const char *AP_PASS  = "truck1234";
const char *LOG_FILE = "/dalaya.jsonl";
const char *POS_FILE = "/synced.pos";
const char *GENESIS  = "0000000000000000";

String truckId = "truck01";
String dbUrl   = "https://logistic-truck-66111-default-rtdb.asia-southeast1.firebasedatabase.app";
String dbKey   = "";
String chainKey = "";
float  tempMax = 8.0;
float  slRefH  = 240.0;
float  slRefT  = 0.0;
float  slQ10   = 2.5;

Preferences prefs;
WiFiManager wm;
WiFiManagerParameter pTruck("truck", "Truck ID", "", 23);
WiFiManagerParameter pUrl  ("dburl", "Firebase Database URL", "", 127);
WiFiManagerParameter pKey  ("dbkey", "Firebase Database Secret", "", 79);
WiFiManagerParameter pTmax ("tmax",  "Max safe temp (C)", "", 7);
WiFiManagerParameter pSlH  ("slh",   "Shelf life at ref temp (hours)", "", 9);
WiFiManagerParameter pSlT  ("slt",   "Shelf life reference temp (C)", "", 7);
WiFiManagerParameter pSlQ  ("slq",   "Q10 spoilage factor", "", 7);

SHT2x            sht;
HardwareSerial   gpsSerial(2);
TinyGPSPlus      gps;

WiFiClientSecure tls;
HTTPClient       http;

bool       sdOk = false, sensorOk = false, logFull = false;
uint32_t   sensorFails = 0, bootId = 0, sentCount = 0, backfilledCount = 0;
time_t     bootEpoch = 0;
const char *timeSrc  = "none";
time_t     lastCurrentTs = 0;
uint32_t   lastReadMs = 0, lastClockSave = 0, nextWifiTry = 0;
uint32_t   wifiBackoff = WIFI_RETRY_MIN;
uint32_t   sentPos = 0, logBytes = 0;

bool       rtcOk = false;
uint32_t   lastRtcSync = 0;
uint32_t   seqNo = 0;
char       prevHash[17];
bool       chainFresh = true;
double     slUsedH = 0.0;
float      lastGoodTemp = NAN;
uint8_t    alarmLevel = 0;            // 0 quiet, 1 warning (sensor/shelf), 2 temperature breach
bool       alarmMuted = false;

void loadSettings() {
  prefs.begin("truckcfg", true);
  truckId  = prefs.getString("truck", truckId);
  dbUrl    = prefs.getString("dburl", dbUrl);
  dbKey    = prefs.getString("dbkey", dbKey);
  chainKey = prefs.getString("ckey", chainKey);
  tempMax  = prefs.getFloat("tmax", tempMax);
  slRefH   = prefs.getFloat("slh", slRefH);
  slRefT   = prefs.getFloat("slt", slRefT);
  slQ10    = prefs.getFloat("slq", slQ10);
  prefs.end();
  if (dbKey.length() == 0) dbKey = FIREBASE_SECRET;   // fallback from secrets.h
  if (dbUrl.endsWith("/")) dbUrl.remove(dbUrl.length() - 1);
  if (slRefH < 1) slRefH = 240;
  if (slQ10 < 1.05) slQ10 = 2.5;
}

void saveSettings() {
  prefs.begin("truckcfg", false);
  prefs.putString("truck", truckId);
  prefs.putString("dburl", dbUrl);
  prefs.putString("dbkey", dbKey);
  prefs.putString("ckey", chainKey);
  prefs.putFloat("tmax", tempMax);
  prefs.putFloat("slh", slRefH);
  prefs.putFloat("slt", slRefT);
  prefs.putFloat("slq", slQ10);
  prefs.end();
  Serial.println("[CFG] Settings saved to flash");
}

void onPortalSave() {
  if (strlen(pTruck.getValue())) truckId = pTruck.getValue();
  if (strlen(pUrl.getValue()))   dbUrl   = pUrl.getValue();
  if (strlen(pKey.getValue()))   dbKey   = pKey.getValue();
  if (strlen(pTmax.getValue()))  tempMax = atof(pTmax.getValue());
  if (strlen(pSlH.getValue()))   slRefH  = atof(pSlH.getValue());
  if (strlen(pSlT.getValue()))   slRefT  = atof(pSlT.getValue());
  if (strlen(pSlQ.getValue()))   slQ10   = atof(pSlQ.getValue());
  if (dbUrl.endsWith("/")) dbUrl.remove(dbUrl.length() - 1);
  saveSettings();
}

void fillPortalFields() {
  pTruck.setValue(truckId.c_str(), 23);
  pUrl.setValue(dbUrl.c_str(), 127);
  pKey.setValue(dbKey.c_str(), 79);
  pTmax.setValue(String(tempMax, 1).c_str(), 7);
  pSlH.setValue(String(slRefH, 1).c_str(), 9);
  pSlT.setValue(String(slRefT, 1).c_str(), 7);
  pSlQ.setValue(String(slQ10, 2).c_str(), 7);
}

void ensureChainKey() {
  // serial only (needs a USB cable to the board), so printing it each boot is safe enough
  if (chainKey.length() >= 16) { Serial.print("[CHAIN] Verification key: "); Serial.println(chainKey); return; }
  char buf[33];
  for (int i = 0; i < 32; i++) buf[i] = "0123456789abcdef"[esp_random() & 0xF];
  buf[32] = 0;
  chainKey = buf;
  saveSettings();
  Serial.println("===========================================================");
  Serial.print  ("[CHAIN] New verification key generated: ");
  Serial.println(chainKey);
  Serial.println("[CHAIN] WRITE THIS DOWN. The verifier tool needs it and it");
  Serial.println("[CHAIN] is never uploaded. Losing it means the recorded log");
  Serial.println("[CHAIN] can no longer be proven untampered.");
  Serial.println("===========================================================");
}

void hmacHex(const String &msg, char *out17) {
  uint8_t mac[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, (const uint8_t *)chainKey.c_str(), chainKey.length());
  mbedtls_md_hmac_update(&ctx, (const uint8_t *)msg.c_str(), msg.length());
  mbedtls_md_hmac_finish(&ctx, mac);
  mbedtls_md_free(&ctx);
  for (int i = 0; i < 8; i++) sprintf(out17 + i * 2, "%02x", mac[i]);
  out17[16] = 0;
}

String intOrNull(bool present, long long v) {
  return present ? String((long)v) : String("null");
}

String canonical(uint32_t seq, long ts, const char *tsrc, bool sok, float t, float h,
                 bool fix, double lat, double lng, double usedH, const char *prev) {
  String s;
  s.reserve(176);
  s += seq;                                      s += '|';
  s += truckId;                                  s += '|';
  s += ts;                                       s += '|';
  s += tsrc;                                     s += '|';
  s += intOrNull(sok, llround((double)t * 100)); s += '|';
  s += intOrNull(sok, llround((double)h * 100)); s += '|';
  s += (sok ? '1' : '0');                        s += '|';
  s += (fix ? '1' : '0');                        s += '|';
  s += intOrNull(fix, llround(lat * 1000000.0)); s += '|';
  s += intOrNull(fix, llround(lng * 1000000.0)); s += '|';
  s += String((long)llround(usedH * 1000000.0)); s += '|';
  s += prev;
  return s;
}

double spoilRate(float tempC) {
  return pow((double)slQ10, ((double)tempC - (double)slRefT) / 10.0);
}

long daysFromCivil(int y, int m, int d) {
  y -= (m <= 2);
  long era = (y >= 0 ? y : y - 399) / 400;
  long yoe = y - era * 400;
  long doy = (153L * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097L + doe - 719468L;
}

void civilFromDays(long z, int &y, int &m, int &d) {
  z += 719468;
  long era = (z >= 0 ? z : z - 146096) / 146097;
  long doe = z - era * 146097;
  long yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365;
  long yy  = yoe + era * 400;
  long doy = doe - (365*yoe + yoe/4 - yoe/100);
  long mp  = (5*doy + 2) / 153;
  d = (int)(doy - (153*mp + 2)/5 + 1);
  m = (int)(mp + (mp < 10 ? 3 : -9));
  y = (int)(yy + (m <= 2));
}

// "2026-09-29 19:45:03" in Philippine time, for reading the log by eye.
String localStamp(time_t utc) {
  time_t lt = utc + (time_t)LOCAL_OFFSET_S;
  long days = (long)(lt / 86400L);
  long secs = (long)(lt % 86400L);
  if (secs < 0) { secs += 86400L; days -= 1; }
  int y, m, d;
  civilFromDays(days, y, m, d);
  char b[24];
  snprintf(b, sizeof b, "%04d-%02d-%02d %02d:%02d:%02d",
           y, m, d, (int)(secs/3600), (int)((secs%3600)/60), (int)(secs%60));
  return String(b);
}

// ---- DS3231 real-time clock (I2C 0x68, shares SDA/SCL with the SHT20) ----
static uint8_t bcd2dec(uint8_t v) { return (uint8_t)((v >> 4) * 10 + (v & 0x0F)); }
static uint8_t dec2bcd(uint8_t v) { return (uint8_t)(((v / 10) << 4) | (v % 10)); }

bool rtcReadReg(uint8_t reg, uint8_t *buf, uint8_t n) {
  Wire.beginTransmission(RTC_ADDR);
  Wire.write(reg);
  if (Wire.endTransmission() != 0) return false;
  if (Wire.requestFrom((int)RTC_ADDR, (int)n) != n) return false;
  for (uint8_t i = 0; i < n; i++) buf[i] = Wire.read();
  return true;
}

bool rtcPresent() {
  uint8_t s;
  return rtcReadReg(0x0F, &s, 1);
}

// Returns false if the module is missing OR its oscillator stopped (battery
// dead / never set), in which case whatever it holds is not real time.
bool rtcTime(time_t &out) {
  uint8_t st;
  if (!rtcReadReg(0x0F, &st, 1)) return false;
  if (st & 0x80) return false;                       // OSF: time is not valid
  uint8_t r[7];
  if (!rtcReadReg(0x00, r, 7)) return false;
  int sec = bcd2dec(r[0] & 0x7F), min = bcd2dec(r[1] & 0x7F);
  int hr  = bcd2dec(r[2] & 0x3F);
  int day = bcd2dec(r[4] & 0x3F), mon = bcd2dec(r[5] & 0x1F);
  int yr  = 2000 + bcd2dec(r[6]) + ((r[5] & 0x80) ? 100 : 0);
  if (yr < 2024 || mon < 1 || mon > 12 || day < 1 || day > 31) return false;
  out = (time_t)daysFromCivil(yr, mon, day) * 86400L + hr * 3600L + min * 60L + sec;
  return true;
}

bool rtcSet(time_t utc) {
  long days = (long)(utc / 86400L), secs = (long)(utc % 86400L);
  if (secs < 0) { secs += 86400L; days -= 1; }
  int y, m, d;
  civilFromDays(days, y, m, d);
  Wire.beginTransmission(RTC_ADDR);
  Wire.write(0x00);
  Wire.write(dec2bcd((uint8_t)(secs % 60)));
  Wire.write(dec2bcd((uint8_t)((secs / 60) % 60)));
  Wire.write(dec2bcd((uint8_t)(secs / 3600)));
  Wire.write(1);
  Wire.write(dec2bcd((uint8_t)d));
  Wire.write(dec2bcd((uint8_t)m));
  Wire.write(dec2bcd((uint8_t)(y - 2000)));
  if (Wire.endTransmission() != 0) return false;
  uint8_t st;                                        // clear the oscillator-stop flag
  if (rtcReadReg(0x0F, &st, 1)) {
    Wire.beginTransmission(RTC_ADDR);
    Wire.write(0x0F);
    Wire.write(st & 0x7F);
    Wire.endTransmission();
  }
  rtcOk = true;
  return true;
}

bool gpsTime(time_t &out) {
  if (!gps.date.isValid() || !gps.time.isValid()) return false;
  if (gps.time.age() > 3000 || gps.date.year() < 2024) return false;
  out = (time_t)daysFromCivil(gps.date.year(), gps.date.month(), gps.date.day()) * 86400L
      + gps.time.hour() * 3600L + gps.time.minute() * 60L + gps.time.second()
      + gps.time.age() / 1000;
  return true;
}

// Clock priority: GPS satellites > DS3231 > internet > estimate from flash.
// Whenever GPS or NTP is available it also corrects the DS3231, so the RTC
// stays accurate and every offline reading gets a real timestamp.
time_t nowEpoch() {
  time_t t;
  if (gpsTime(t)) {
    bootEpoch = t - (time_t)(millis() / 1000);
    timeSrc = "gps";
    time_t r;
    if (millis() - lastRtcSync > 3600000UL || !rtcTime(r) || labs((long)(r - t)) > 2) {
      lastRtcSync = millis();
      if (rtcSet(t)) Serial.println("[RTC] Corrected from GPS");
    }
    return t;
  }
  if (rtcTime(t)) {
    rtcOk = true;
    bootEpoch = t - (time_t)(millis() / 1000);
    timeSrc = "rtc";
    return t;
  }
  return bootEpoch ? bootEpoch + (time_t)(millis() / 1000) : 0;
}

void syncNtp() {
  static bool started = false;
  if (!strcmp(timeSrc, "gps") || !strcmp(timeSrc, "ntp")) return;
  if (WiFi.status() != WL_CONNECTED) return;
  if (!started) { configTime(0, 0, "pool.ntp.org", "time.google.com"); started = true; }
  time_t now = time(nullptr);
  if (now > 1700000000) {
    bootEpoch = now - (time_t)(millis() / 1000);
    timeSrc = "ntp";
    Serial.println("[TIME] Synced from internet");
    if (rtcSet(now)) Serial.println("[RTC] Set from internet time");
  }
}

void restoreClock() {
  prefs.begin("truckrt", true);
  uint32_t last = prefs.getULong("lastEpoch", 0);
  prefs.end();
  if (last > 1700000000) { bootEpoch = last; timeSrc = "estimated"; }
}

void saveClockSometimes() {
  if (!bootEpoch || millis() - lastClockSave < 60000) return;
  lastClockSave = millis();
  prefs.begin("truckrt", false);
  prefs.putULong("lastEpoch", (uint32_t)nowEpoch());
  prefs.end();
}

uint32_t readPosFromCard() {
  if (!sdOk) return 0;
  File f = SD.open(POS_FILE, FILE_READ);
  if (!f) return 0;
  long v = f.readStringUntil('\n').toInt();
  f.close();
  return v > 0 ? (uint32_t)v : 0;
}

void writePos(uint32_t pos) {
  sentPos = pos;
  if (!sdOk) return;
  SD.remove(POS_FILE);
  File f = SD.open(POS_FILE, FILE_WRITE);
  if (f) { f.print(pos); f.close(); }
}

uint32_t readPos() { return sentPos; }
uint32_t logSize()  { return logBytes; }

void recoverChainFromLog() {
  File f = SD.open(LOG_FILE, FILE_READ);
  if (!f) return;
  uint32_t size = f.size();
  logBytes = size;
  if (size == 0) { f.close(); return; }

  uint32_t back = size > 2048 ? 2048 : size;
  f.seek(size - back);
  String tail;
  while (f.available()) tail += (char)f.read();
  bool torn = !tail.endsWith("\n");
  f.close();

  tail.trim();
  if (torn) {                       // drop the half-written line, keep the one before it
    int cut = tail.lastIndexOf('\n');
    tail = (cut >= 0) ? tail.substring(0, cut) : String("");
    tail.trim();
  }
  int start = tail.lastIndexOf('\n');
  String last = (start >= 0) ? tail.substring(start + 1) : tail;
  last.trim();

  if (torn) {
    File a = SD.open(LOG_FILE, FILE_APPEND);
    if (a) { a.print("\n"); logBytes = a.size(); a.close(); }
    Serial.println("[SD] Closed off a line cut short by a power loss");
  }

  JsonDocument d;
  if (last.length() && !deserializeJson(d, last) && d["hash"].is<const char*>()) {
    seqNo  = d["seq"].as<uint32_t>();
    slUsedH = d["shelf"]["used_h"].as<double>();
    strncpy(prevHash, d["hash"].as<const char*>(), 16);
    prevHash[16] = 0;
    chainFresh = false;
    Serial.printf("[CHAIN] Resuming at seq %u, prev %s\n", (unsigned)seqNo, prevHash);
    Serial.printf("[SHELF] Resuming at %.2f h of shelf life already used\n", slUsedH);
  }
}

void initSD() {
  strcpy(prevHash, GENESIS);
  for (int i = 0; i < 3 && !sdOk; i++) { sdOk = SD.begin(PIN_SD_CS); if (!sdOk) delay(300); }
  if (!sdOk) { Serial.println("[SD] FAILED - check VCC is 5V, CS on GPIO5, card is FAT32"); return; }
  if (!SD.exists(LOG_FILE)) { File f = SD.open(LOG_FILE, FILE_WRITE); f.close(); }
  if (!SD.exists(POS_FILE)) { File f = SD.open(POS_FILE, FILE_WRITE); f.print(0); f.close(); }
  recoverChainFromLog();
  sentPos = readPosFromCard();
  if (sentPos > logBytes) sentPos = 0;
  Serial.printf("[SD] Ready - log %u bytes, %u waiting to upload\n",
                (unsigned)logBytes, (unsigned)(logBytes - sentPos));
}

void appendSD(const String &line) {
  if (!sdOk) return;
  File f = SD.open(LOG_FILE, FILE_APPEND);
  if (!f) { Serial.println("[SD] Append FAILED - record not saved"); return; }
  size_t w = f.println(line);
  logBytes = f.size();
  f.close();
  if (w == 0) { logFull = true; Serial.println("[SD] Card appears FULL - records are being lost"); }
  else if (logBytes > LOG_WARN_BYTES && !logFull) {
    logFull = true;
    Serial.println("[SD] Log is very large - copy it off and start a fresh card");
  }
}

void openPortal() {
  Serial.printf("[WIFI] Setup portal open: join '%s' (pass %s), go to 192.168.4.1\n", AP_NAME, AP_PASS);
  fillPortalFields();
  wm.startConfigPortal(AP_NAME, AP_PASS);
}

void startNet() {
  wm.setDebugOutput(false);
  wm.setConfigPortalTimeout(180);
  wm.setConfigPortalBlocking(false);
  wm.setConnectTimeout(10);
  wm.setSaveParamsCallback(onPortalSave);
  wm.addParameter(&pTruck);
  wm.addParameter(&pUrl);
  wm.addParameter(&pKey);
  wm.addParameter(&pTmax);
  wm.addParameter(&pSlH);
  wm.addParameter(&pSlT);
  wm.addParameter(&pSlQ);
  fillPortalFields();

  if (digitalRead(PIN_BUTTON) == LOW) {
    openPortal();
  } else if (wm.autoConnect(AP_NAME, AP_PASS)) {
    Serial.print("[WIFI] Connected, IP ");
    Serial.println(WiFi.localIP());
  } else {
    Serial.printf("[WIFI] No network - logging to SD. Setup hotspot '%s' open for 3 min\n", AP_NAME);
  }
  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
}

void serviceNet() {
  wm.process();
  digitalWrite(PIN_LED, wm.getConfigPortalActive() ? HIGH : LOW);
  if (wm.getConfigPortalActive()) return;
  if (WiFi.status() == WL_CONNECTED) { wifiBackoff = WIFI_RETRY_MIN; nextWifiTry = 0; return; }
  if (nextWifiTry && (int32_t)(millis() - nextWifiTry) < 0) return;
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  WiFi.begin();
  nextWifiTry = millis() + wifiBackoff;
  wifiBackoff = (wifiBackoff * 2 > WIFI_RETRY_MAX) ? WIFI_RETRY_MAX : wifiBackoff * 2;
}

void serviceButton() {
  static uint32_t pressedAt = 0;
  if (digitalRead(PIN_BUTTON) != LOW) {
    // a short press (not the 3 s setup hold) silences the alarm that is sounding now
    if (pressedAt && millis() - pressedAt > 50 && millis() - pressedAt < 1000 && alarmLevel) {
      alarmMuted = true;
      Serial.println("[ALARM] Muted by button - re-arms when the problem clears");
    }
    pressedAt = 0;
    return;
  }
  if (!pressedAt) pressedAt = millis();
  if (millis() - pressedAt > 3000) { pressedAt = 0; openPortal(); }
}

bool online() {
  return WiFi.status() == WL_CONNECTED && dbKey.length() > 0;
}

bool fbSend(const char *method, const String &path, const String &body) {
  if (!online()) return false;
  String url = dbUrl + path + ".json?auth=" + dbKey;
  if (!http.begin(tls, url)) return false;
  http.addHeader("Content-Type", "application/json");
  int code = http.sendRequest(method, body);
  http.end();
  if (code != 200) Serial.printf("[FB] %s %s -> HTTP %d\n", method, path.c_str(), code);
  return code == 200;
}

bool pushCurrent(const String &line, time_t ts) {
  if (ts <= lastCurrentTs) return true;
  if (!fbSend("PUT", "/trucks/" + truckId + "/current", line)) return false;
  lastCurrentTs = ts;
  return true;
}

String historyKey(long ts, long boot, long up) {
  return String(ts) + "_" + String(boot) + "_" + String(up);
}

bool pushHistory(const String &line, const String &key) {
  return fbSend("PUT", "/trucks/" + truckId + "/history/" + key, line);
}

void flushBacklog() {
  if (!sdOk || !online()) return;
  uint32_t pos = readPos(), size = logSize();
  if (pos >= size) return;

  File f = SD.open(LOG_FILE, FILE_READ);
  if (!f) return;
  f.seek(pos);
  JsonDocument batch;
  uint32_t rows = 0, newPos = pos;
  time_t now = nowEpoch();

  while (f.available() && rows < BACKLOG_BATCH) {
    String line = f.readStringUntil('\n');
    newPos = f.position();
    line.trim();
    if (!line.length()) continue;
    JsonDocument row;
    if (deserializeJson(row, line) || row["timestamp"].as<long>() <= 0) {
      Serial.println("[SD] Skipped a line that could not be read");
      continue;
    }
    long ts = row["timestamp"].as<long>();
    if (now - ts > 60) row["buffered"] = true;
    batch[historyKey(ts, row["boot_id"].as<long>(), row["uptime_s"].as<long>())] = row;
    rows++;
  }
  f.close();

  if (rows == 0) { writePos(newPos); return; }
  String body;
  serializeJson(batch, body);
  if (fbSend("PATCH", "/trucks/" + truckId + "/history", body)) {
    writePos(newPos);
    backfilledCount += rows;
    Serial.printf("[FB] Backfilled %u reading(s)\n", (unsigned)rows);
  }
}

void feedGPS() {
  while (gpsSerial.available()) gps.encode(gpsSerial.read());
}

void detectGpsBaud() {
  const uint32_t rates[] = {115200, 9600, 38400, 57600};
  for (int i = 0; i < 4; i++) {
    gpsSerial.setRxBufferSize(2048);
    gpsSerial.begin(rates[i], SERIAL_8N1, PIN_GPS_RX, PIN_GPS_TX);
    uint32_t start = millis();
    uint32_t okBefore = gps.passedChecksum();
    while (millis() - start < 2500) {
      feedGPS();
      if (gps.passedChecksum() > okBefore + 2) {
        Serial.printf("[GPS] Found at %u baud\n", (unsigned)rates[i]);
        return;
      }
    }
    gpsSerial.end();
  }
  Serial.println("[GPS] Silent - check GPS TX -> GPIO16 and 5V power");
  gpsSerial.setRxBufferSize(2048);
  gpsSerial.begin(115200, SERIAL_8N1, PIN_GPS_RX, PIN_GPS_TX);
}

void readSensor(float &t, float &h) {
  bool ok = sht.read();
  t = sht.getTemperature();
  h = sht.getHumidity();
  sensorOk = ok && !isnan(t) && !isnan(h) && t > -40 && t < 125 && h >= 0 && h <= 100;
  if (sensorOk) { sensorFails = 0; lastGoodTemp = t; return; }

  sensorFails++;
  Serial.println("[SHT] Read failed - check the I2C wires");
  if (sensorFails % 6 == 0) { Wire.end(); delay(50); Wire.begin(PIN_SDA, PIN_SCL); sht.begin(); }
  if (sensorFails > SENSOR_FAIL_REBOOT) { Serial.println("[SYS] Restarting"); delay(200); ESP.restart(); }
}

String buildLine(float t, float h, time_t ts, String &key, double &usedPct, double &leftH) {
  bool fix = gps.location.isValid() && gps.location.age() < GPS_MAX_AGE_MS;
  double lat = fix ? gps.location.lat() : 0.0;
  double lng = fix ? gps.location.lng() : 0.0;

  float slTemp = sensorOk ? t : lastGoodTemp;
  double rate = isnan(slTemp) ? 0.0 : spoilRate(slTemp);
  slUsedH += rate * ((double)READ_EVERY_MS / 3600000.0);
  if (slUsedH < 0) slUsedH = 0;
  slUsedH = (double)llround(slUsedH * 1000000.0) / 1000000.0;
  usedPct = 100.0 * slUsedH / slRefH;
  leftH = (rate > 0) ? (slRefH - slUsedH) / rate : -1.0;
  if (leftH < 0) leftH = 0;

  seqNo++;
  long up = (long)(millis() / 1000);
  char hash[17];
  hmacHex(canonical(seqNo, (long)ts, timeSrc, sensorOk, t, h, fix, lat, lng, slUsedH, prevHash), hash);
  key = historyKey((long)ts, (long)bootId, up);

  JsonDocument d;
  d["seq"] = seqNo;
  d["truck_id"] = truckId;
  if (sensorOk) {
    d["sht20_temp_c"] = llround((double)t * 100) / 100.0;
    d["sht20_humidity_pct"] = llround((double)h * 100) / 100.0;
  } else {
    d["sht20_temp_c"] = nullptr;
    d["sht20_humidity_pct"] = nullptr;
  }
  d["sensor_ok"] = sensorOk;
  d["gps"]["fix"] = fix;
  if (fix) {
    d["gps"]["lat"] = llround(lat * 1000000.0) / 1000000.0;
    d["gps"]["lng"] = llround(lng * 1000000.0) / 1000000.0;
  } else {
    d["gps"]["lat"] = nullptr;
    d["gps"]["lng"] = nullptr;
  }
  d["gps"]["speed_kmph"] = (gps.speed.isValid() && gps.speed.age() < GPS_MAX_AGE_MS) ? gps.speed.kmph() : 0.0;
  d["gps"]["satellites"] = gps.satellites.isValid() ? (int)gps.satellites.value() : 0;
  d["gps"]["hdop"]       = gps.hdop.isValid() ? gps.hdop.hdop() : 0.0;
  d["shelf"]["used_h"]   = llround(slUsedH * 1000000.0) / 1000000.0;
  d["shelf"]["used_pct"] = llround(usedPct * 100) / 100.0;
  d["shelf"]["left_h"]   = llround(leftH * 100) / 100.0;
  d["shelf"]["model"]    = "q10";
  d["timestamp"]  = (long)ts;
  d["local_time"] = localStamp(ts);
  d["time_src"]   = timeSrc;
  d["uptime_s"]  = up;
  d["boot_id"]   = (long)bootId;
  d["fw"]        = FW_VERSION;
  d["prev"]      = prevHash;
  d["hash"]      = hash;
  if (chainFresh && seqNo == 1) d["chain_start"] = true;

  strncpy(prevHash, hash, 17);
  String out;
  serializeJson(d, out);
  return out;
}

void takeReading() {
  float t, h;
  readSensor(t, h);
  time_t ts = nowEpoch();
  if (ts == 0) {
    Serial.println("[TIME] No clock yet (waiting for GPS/internet)");
    setAlarm((sensorOk && t > tempMax) ? 2 : !sensorOk ? 1 : 0);   // the alarm must not wait for the clock
    return;
  }

  String key;
  double usedPct = 0, leftH = 0;
  String line = buildLine(t, h, ts, key, usedPct, leftH);
  bool backlogEmpty = readPos() >= logSize();
  appendSD(line);
  sentCount++;

  if (online()) {
    if (backlogEmpty) {
      if (pushHistory(line, key)) { writePos(logSize()); pushCurrent(line, ts); Serial.print("[LIVE] "); }
      else Serial.print("[QUEUED] ");
    } else {
      pushCurrent(line, ts);
      Serial.print("[CATCHING UP] ");
    }
  } else {
    Serial.print("[OFFLINE->SD] ");
  }
  Serial.println(line);
  if (!online()) {
    if (WiFi.status() != WL_CONNECTED) Serial.printf("  (why: WiFi not connected, status %d)\n", (int)WiFi.status());
    if (dbKey.length() == 0) Serial.println("  (why: no Firebase Database Secret saved - hold BOOT 3 s to open setup)");
  }

  if (sensorOk && t > tempMax) {
    Serial.printf("  !! TEMP ALERT %.2f C > %.1f C\n", t, tempMax);
    for (int i = 0; i < 2; i++) { digitalWrite(PIN_LED, HIGH); delay(200); digitalWrite(PIN_LED, LOW); delay(120); }
  }
  if (usedPct >= 100.0) Serial.println("  !! SHELF LIFE ESTIMATE EXHAUSTED (model, not a measurement)");

  setAlarm((sensorOk && t > tempMax) ? 2 : (!sensorOk || usedPct >= 100.0) ? 1 : 0);
}

void setAlarm(uint8_t level) {
  if (level > alarmLevel) alarmMuted = false;   // a worse problem always sounds, even if muted
  if (level == 0) alarmMuted = false;
  alarmLevel = level;
}

void serviceAlarm() {
  bool on = false;
  if (alarmLevel && !alarmMuted) {
    uint32_t ph = millis() % (alarmLevel == 2 ? 1000 : 10000);
    on = ph < (alarmLevel == 2 ? 300 : 150);
  }
  digitalWrite(PIN_BUZZER, on ? HIGH : LOW);
}

void publishMeta() {
  if (!online()) return;
  uint32_t pos = readPos(), size = logSize();
  JsonDocument m;
  m["fw"] = FW_VERSION;           m["boot_id"] = (long)bootId;
  m["uptime_s"] = (long)(millis() / 1000);
  m["link"] = "wifi";             m["wifi_ssid"] = WiFi.SSID();
  m["wifi_rssi"] = WiFi.RSSI();
  m["time_src"] = timeSrc;        m["sd_ready"] = sdOk;
  m["rtc_ok"] = rtcOk;            m["local_time"] = localStamp(nowEpoch());
  m["sensor_ok"] = sensorOk;      m["temp_max"] = tempMax;
  m["backlog_bytes"] = (long)(size > pos ? size - pos : 0);
  m["log_bytes"] = (long)size;    m["log_full"] = logFull;
  m["published"] = (long)sentCount;
  m["alarm"] = alarmLevel;        m["alarm_muted"] = alarmMuted;
  m["flushed"] = (long)backfilledCount;
  m["seq"] = seqNo;
  m["sl_ref_h"] = slRefH;         m["sl_ref_t"] = slRefT;   m["sl_q10"] = slQ10;
  String body;
  serializeJson(m, body);
  fbSend("PUT", "/trucks/" + truckId + "/meta", body);
}

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println("\n=== D.A.L.A.Y.A. firmware v" FW_VERSION " ===");
  pinMode(PIN_LED, OUTPUT);
  pinMode(PIN_BUTTON, INPUT_PULLUP);
  pinMode(PIN_BUZZER, OUTPUT);
  digitalWrite(PIN_BUZZER, LOW);
  bootId = esp_random() & 0x7FFFFFFF;

  loadSettings();
  ensureChainKey();
  Serial.printf("[CFG] Truck %s, limit %.1f C\n", truckId.c_str(), tempMax);
  Serial.printf("[SHELF] %.0f h at %.1f C, Q10 %.2f\n", slRefH, slRefT, slQ10);

  Wire.begin(PIN_SDA, PIN_SCL);
  sht.begin();
  if (!sht.isConnected()) Serial.println("[SHT] Not found yet - will keep trying");

  if (!rtcPresent()) {
    Serial.println("[RTC] DS3231 NOT FOUND - check SDA=21, SCL=22, VCC=3.3V");
  } else {
    time_t r;
    if (rtcTime(r)) { rtcOk = true; Serial.print("[RTC] Time is "); Serial.println(localStamp(r)); }
    else Serial.println("[RTC] Present but never set (or battery dead) - will set from GPS/internet");
  }

  detectGpsBaud();
  initSD();
  restoreClock();

  tls.setInsecure();
  http.setReuse(true);
  http.setTimeout(8000);

  startNet();
  lastReadMs = millis() - READ_EVERY_MS;
  lastClockSave = millis();
}

void loop() {
  feedGPS();
  serviceButton();
  serviceAlarm();
  serviceNet();
  syncNtp();

  if (millis() - lastReadMs >= READ_EVERY_MS) {
    lastReadMs = millis();
    takeReading();
    saveClockSometimes();
    static uint8_t tick = 0;
    if (++tick >= 6) { tick = 0; publishMeta(); }
  }

  flushBacklog();
  delay(5);
}
