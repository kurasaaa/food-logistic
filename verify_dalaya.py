#!/usr/bin/env python3
"""
D.A.L.A.Y.A. log verifier.

Checks a recorded log (the dalaya.jsonl file copied off the microSD card, or a
Firebase history export) for three things:

  1. TAMPER EVIDENCE  - every record carries an HMAC-SHA256 fingerprint computed
                        from its own values plus the previous record's
                        fingerprint. Changing any value, deleting a record, or
                        inserting a fake one breaks the chain from that point on.
  2. SHELF LIFE       - independently recomputes the Q10 spoilage accumulator
                        from the temperature series and compares it with what
                        the device stored.
  3. COMPLETENESS     - counts gaps in the sequence numbers and in the clock.

Usage:
    python3 verify_dalaya.py dalaya.jsonl --key <chain key printed by the device>
    python3 verify_dalaya.py dalaya.jsonl --key <key> --compare firebase_export.json

The chain key never leaves the device on its own; read it from the serial
monitor on first boot and keep it somewhere safe. Without the key an attacker
cannot forge a record; without it, neither can you verify one.
"""

import argparse
import csv
import hashlib
import hmac
import json
import sys
import time
from decimal import Decimal, ROUND_HALF_UP

GENESIS = "0000000000000000"
LOCAL_OFFSET_S = 8 * 3600          # Philippine time, UTC+8


def local_stamp(utc_epoch):
    """Same rendering the firmware writes into local_time."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(utc_epoch) + LOCAL_OFFSET_S))


def q(value, scale):
    """Quantise exactly the way the firmware's llround() does."""
    if value is None:
        return "null"
    d = Decimal(str(value)) * Decimal(scale)
    return str(int(d.quantize(Decimal("1"), rounding=ROUND_HALF_UP)))


def canonical(rec):
    sok = bool(rec.get("sensor_ok"))
    gps = rec.get("gps") or {}
    fix = bool(gps.get("fix"))
    shelf = rec.get("shelf") or {}
    return "|".join([
        str(rec["seq"]),
        str(rec["truck_id"]),
        str(rec["timestamp"]),
        str(rec.get("time_src", "")),
        q(rec.get("sht20_temp_c"), 100) if sok else "null",
        q(rec.get("sht20_humidity_pct"), 100) if sok else "null",
        "1" if sok else "0",
        "1" if fix else "0",
        q(gps.get("lat"), 1000000) if fix else "null",
        q(gps.get("lng"), 1000000) if fix else "null",
        q(shelf.get("used_h", 0), 1000000),
        str(rec["prev"]),
    ])


def fingerprint(key, rec):
    mac = hmac.new(key.encode(), canonical(rec).encode(), hashlib.sha256).digest()
    return mac[:8].hex()


def load(path):
    """Accepts the device's JSON-lines log or a Firebase JSON export."""
    out = []
    with open(path, "r", errors="replace") as fh:
        text = fh.read()
    try:
        blob = json.loads(text)
        if isinstance(blob, dict) and blob and all(isinstance(v, dict) for v in blob.values()):
            return [v for _, v in sorted(blob.items(), key=lambda kv: kv[1].get("seq", 0))], 0
    except Exception:
        pass
    bad = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except Exception:
            bad += 1
    return out, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logfile")
    ap.add_argument("--key", required=True, help="chain key printed by the device on first boot")
    ap.add_argument("--compare", help="Firebase export to compare against the card")
    ap.add_argument("--interval", type=float, default=10.0, help="sampling interval in seconds")
    ap.add_argument("--sl-ref-h", type=float, default=240.0, help="shelf life in hours at the reference temperature")
    ap.add_argument("--sl-ref-t", type=float, default=0.0, help="reference temperature in C")
    ap.add_argument("--sl-q10", type=float, default=2.5, help="Q10 spoilage factor")
    ap.add_argument("--csv", help="write the log out as a spreadsheet-friendly CSV")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    recs, unreadable = load(args.logfile)
    if not recs:
        print("No records found.")
        return 2

    ref_h, ref_t, q10 = args.sl_ref_h, args.sl_ref_t, args.sl_q10
    broken, relinked, seq_gaps, time_gaps = [], [], [], []
    prev_hash, prev_seq, prev_ts = None, None, None
    shelf_err = 0.0
    used = 0.0
    last_temp = None

    bad_stamp = []
    for r in recs:
        # --- human-readable timestamp must agree with the epoch -------------
        if r.get("local_time") and r.get("local_time") != local_stamp(r["timestamp"]):
            bad_stamp.append((r.get("seq"), r.get("local_time"), local_stamp(r["timestamp"])))

        # --- chain ---------------------------------------------------------
        want = fingerprint(args.key, r)
        if want != r.get("hash"):
            broken.append((r.get("seq"), r.get("timestamp"), "fingerprint does not match this record's values"))
        elif prev_hash is not None and r.get("prev") != prev_hash:
            if r.get("prev") == GENESIS and r.get("chain_start"):
                relinked.append(r.get("seq"))
            else:
                broken.append((r.get("seq"), r.get("timestamp"), "does not link to the previous record"))
        prev_hash = r.get("hash")

        # --- sequence and clock -------------------------------------------
        s = r.get("seq")
        if prev_seq is not None and s != prev_seq + 1 and not r.get("chain_start"):
            seq_gaps.append((prev_seq, s))
        prev_seq = s
        ts = r.get("timestamp")
        if prev_ts is not None and ts - prev_ts > args.interval * 3:
            time_gaps.append((prev_ts, ts, ts - prev_ts))
        prev_ts = ts

    # --- shelf life recomputed from scratch --------------------------------
    for r in recs:
        t = r.get("sht20_temp_c")
        if t is None:
            t = last_temp
        else:
            last_temp = t
        if t is not None:
            used += (q10 ** ((t - ref_t) / 10.0)) * (args.interval / 3600.0)
            used = float(Decimal(str(used)).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP))
        stored = (r.get("shelf") or {}).get("used_h")
        if stored is not None:
            shelf_err = max(shelf_err, abs(stored - used))

    n = len(recs)
    ok = not broken
    print(f"Records read              : {n}")
    if unreadable:
        print(f"Unreadable lines          : {unreadable}")
    print(f"Sequence range            : {recs[0].get('seq')} to {recs[-1].get('seq')}")
    print(f"Chain restarts (reboots)  : {len(relinked)}")
    print(f"Sequence gaps             : {len(seq_gaps)}")
    print(f"Recording gaps > {args.interval*3:.0f}s     : {len(time_gaps)}")
    print(f"Shelf-life recompute error: {shelf_err:.6f} h")
    if recs[0].get("local_time"):
        print(f"Covers                    : {recs[0]['local_time']} to {recs[-1]['local_time']}")
    print(f"Clock sources used        : "
          f"{', '.join(sorted({r.get('time_src','?') for r in recs}))}")
    live = sum(1 for r in recs if not r.get("buffered"))
    held = sum(1 for r in recs if r.get("buffered"))
    if held:
        print(f"Recorded offline, uploaded later: {held}   (sent immediately: {live})")
    if bad_stamp:
        print(f"Timestamp mismatches      : {len(bad_stamp)}  e.g. seq {bad_stamp[0][0]} "
              f"says {bad_stamp[0][1]} but the epoch is {bad_stamp[0][2]}")
    print()
    if ok:
        print(f"TAMPER CHECK: PASS - all {n} records verify against the chain key.")
    else:
        print(f"TAMPER CHECK: FAIL - {len(broken)} record(s) do not verify:")
        for seq, ts, why in broken[:20]:
            print(f"   seq {seq} (timestamp {ts}): {why}")
        if len(broken) > 20:
            print(f"   ... and {len(broken)-20} more")

    if args.compare:
        cloud, _ = load(args.compare)
        card_keys = {(r.get("seq"), r.get("hash")) for r in recs}
        cloud_keys = {(r.get("seq"), r.get("hash")) for r in cloud}
        missing = card_keys - cloud_keys
        extra = cloud_keys - card_keys
        print()
        print(f"On card   : {len(card_keys)}")
        print(f"In cloud  : {len(cloud_keys)}")
        print(f"Recovered : {len(card_keys & cloud_keys)}  "
              f"({100.0*len(card_keys & cloud_keys)/max(1,len(card_keys)):.2f}% of card records)")
        print(f"Not in cloud (unrecovered): {len(missing)}")
        print(f"In cloud but not on card  : {len(extra)}")

    if args.csv:
        with open(args.csv, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["seq", "local_time", "timestamp", "time_src", "temp_c", "humidity_pct",
                        "sensor_ok", "gps_fix", "lat", "lng", "speed_kmph", "satellites",
                        "shelf_used_pct", "recorded_offline", "boot_id", "hash"])
            for r in recs:
                g = r.get("gps") or {}
                s = r.get("shelf") or {}
                w.writerow([r.get("seq"), r.get("local_time"), r.get("timestamp"),
                            r.get("time_src"), r.get("sht20_temp_c"), r.get("sht20_humidity_pct"),
                            r.get("sensor_ok"), g.get("fix"), g.get("lat"), g.get("lng"),
                            g.get("speed_kmph"), g.get("satellites"), s.get("used_pct"),
                            bool(r.get("buffered")), r.get("boot_id"), r.get("hash")])
        print(f"\nWrote {len(recs)} rows to {args.csv}")

    if not args.quiet and time_gaps:
        print()
        print("Recording gaps:")
        for a, b, d in time_gaps[:10]:
            print(f"   {d:.0f}s between timestamp {a} and {b}")

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
