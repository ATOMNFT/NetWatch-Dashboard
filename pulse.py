"""Local rolling scan baselines. Scores and alerting are intentionally separate."""
import hashlib
import json
from collections import Counter

WINDOW = 30
MIN_SAMPLES = 5
MAX_OBSERVATIONS = 3000


def coverage_key(command):
    """Hash the actual Nmap arguments; conservative exact-match comparability."""
    return hashlib.sha256(json.dumps(list(command), separators=(",", ":")).encode()).hexdigest()


def init_schema(con):
    con.execute("""CREATE TABLE IF NOT EXISTS pulse_observations (
        id INTEGER PRIMARY KEY, target TEXT NOT NULL, coverage TEXT NOT NULL,
        observed_at TEXT NOT NULL, devices_json TEXT NOT NULL
    )""")
    con.execute("""CREATE INDEX IF NOT EXISTS idx_pulse_scope
        ON pulse_observations(target, coverage, id)""")


def record_observation(con, target, coverage, stamp, devices, device_key, port_set):
    """Called within Guardian's successful-scan transaction."""
    if not coverage:
        return
    compact = {}
    for device in devices:
        key = device_key(device)
        if key in ("ip:", "mac:"):
            continue
        compact[key] = {"ports": sorted(port_set(device)),
                        "ip": str(device.get("ip") or "")}
    con.execute("""INSERT INTO pulse_observations(target,coverage,observed_at,devices_json)
        VALUES(?,?,?,?)""", (target, coverage, stamp, json.dumps(compact)))
    con.execute("""DELETE FROM pulse_observations WHERE id IN (
        SELECT id FROM pulse_observations WHERE target=? AND coverage=?
        ORDER BY id DESC LIMIT -1 OFFSET ?)""", (target, coverage, WINDOW))
    con.execute("""DELETE FROM pulse_observations WHERE id IN (
        SELECT id FROM pulse_observations ORDER BY id DESC LIMIT -1 OFFSET ?)""",
        (MAX_OBSERVATIONS,))


def baseline(con, target, coverage, before_id=None):
    """Summarize comparable observations, optionally excluding a candidate scan."""
    rows = con.execute("""SELECT id, devices_json FROM pulse_observations
        WHERE target=? AND coverage=? AND (? IS NULL OR id < ?)
        ORDER BY id DESC LIMIT ?""",
        (target, coverage, before_id, before_id, WINDOW)).fetchall()
    counts = Counter()
    ports = {}
    ips = {}
    for row in rows:
        for key, device in json.loads(row["devices_json"]).items():
            counts[key] += 1
            ports.setdefault(key, Counter()).update(set(device["ports"]))
            ips.setdefault(key, Counter()).update([device["ip"]])
    total = len(rows)
    return {"sample_count": total, "learning": total < MIN_SAMPLES,
            "devices": {key: {"observations": count,
                "learning": count < MIN_SAMPLES,
                "presence_frequency": count / total,
                "port_frequency": {p: n / count for p, n in sorted(ports[key].items())},
                "ip_frequency": {ip: n / count for ip, n in sorted(ips[key].items())}}
                for key, count in sorted(counts.items())}}
