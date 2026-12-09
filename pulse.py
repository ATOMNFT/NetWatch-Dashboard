"""Local rolling scan baselines and explainable anomaly episodes."""
import hashlib
import json
import os
import urllib.request
from datetime import datetime, timedelta
from urllib.parse import urlsplit
from collections import Counter

WINDOW = 30
MIN_SAMPLES = 5
MAX_OBSERVATIONS = 3000
MAX_ANOMALIES = 5000


DEFAULTS = {"enabled": True, "sensitivity": "balanced", "minimum_samples": 5,
            "window": 30, "retention_days": 90, "notify": False, "notify_level": "high"}
LEVELS = ("low", "moderate", "high", "critical")


def normalize_options(raw=None):
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("Pulse settings must be an object")
    opts = {**DEFAULTS, **{k: v for k, v in raw.items() if k in DEFAULTS}}
    for k in ("enabled", "notify"):
        if type(opts[k]) is not bool:
            raise ValueError("Invalid Pulse boolean: " + k)
    for k, lo, hi in (("minimum_samples", 3, 100), ("window", 5, 100), ("retention_days", 1, 365)):
        if type(opts[k]) is not int or not lo <= opts[k] <= hi:
            raise ValueError("Invalid Pulse setting: " + k)
    if opts["minimum_samples"] > opts["window"]:
        raise ValueError("Learning scans cannot exceed baseline window")
    if opts["sensitivity"] not in ("low", "balanced", "high") or opts["notify_level"] not in LEVELS:
        raise ValueError("Invalid Pulse sensitivity or notification severity")
    return opts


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

    con.execute("""CREATE TABLE IF NOT EXISTS pulse_anomalies (
        id INTEGER PRIMARY KEY, target TEXT NOT NULL, coverage TEXT NOT NULL,
        device_key TEXT NOT NULL, signature TEXT NOT NULL, score INTEGER NOT NULL,
        evidence_json TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
        occurrences INTEGER NOT NULL DEFAULT 1, resolved_at TEXT
    )""")
    con.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_pulse_active
        ON pulse_anomalies(target, coverage, device_key, signature)
        WHERE resolved_at IS NULL""")
    con.execute("""CREATE INDEX IF NOT EXISTS idx_pulse_anomaly_scope
        ON pulse_anomalies(target, coverage, id)""")
    if "notification_claimed" not in {r[1] for r in con.execute("PRAGMA table_info(pulse_anomalies)")}:
        con.execute("ALTER TABLE pulse_anomalies ADD COLUMN notification_claimed INTEGER NOT NULL DEFAULT 0")


def record_observation(con, target, coverage, stamp, devices, device_key, port_set, options=None):
    """Called within Guardian's successful-scan transaction."""
    opts = normalize_options(options)
    if not coverage or not opts['enabled']:
        return
    compact = {}
    for device in devices:
        key = device_key(device)
        if key in ("ip:", "mac:"):
            continue
        compact[key] = {"ports": sorted(port_set(device)),
                        "ip": str(device.get("ip") or "")}
    prior = baseline(con, target, coverage, options=opts)
    reconcile_anomalies(con, target, coverage, stamp, score_observation(prior, compact, opts))
    cutoff = (datetime.fromisoformat(stamp) - timedelta(days=opts['retention_days'])).isoformat()
    con.execute('DELETE FROM pulse_anomalies WHERE resolved_at IS NOT NULL AND resolved_at < ?', (cutoff,))
    con.execute("""INSERT INTO pulse_observations(target,coverage,observed_at,devices_json)
        VALUES(?,?,?,?)""", (target, coverage, stamp, json.dumps(compact)))
    con.execute("""DELETE FROM pulse_observations WHERE id IN (
        SELECT id FROM pulse_observations WHERE target=? AND coverage=?
        ORDER BY id DESC LIMIT -1 OFFSET ?)""", (target, coverage, opts['window']))
    con.execute("""DELETE FROM pulse_observations WHERE id IN (
        SELECT id FROM pulse_observations ORDER BY id DESC LIMIT -1 OFFSET ?)""",
        (MAX_OBSERVATIONS,))


def baseline(con, target, coverage, before_id=None, options=None):
    """Summarize comparable observations, optionally excluding a candidate scan."""
    opts = normalize_options(options)
    rows = con.execute("""SELECT id, devices_json FROM pulse_observations
        WHERE target=? AND coverage=? AND (? IS NULL OR id < ?)
        ORDER BY id DESC LIMIT ?""",
        (target, coverage, before_id, before_id, opts['window'])).fetchall()
    counts = Counter()
    ports = {}
    ips = {}
    for row in rows:
        for key, device in json.loads(row["devices_json"]).items():
            counts[key] += 1
            ports.setdefault(key, Counter()).update(set(device["ports"]))
            ips.setdefault(key, Counter()).update([device["ip"]])
    total = len(rows)
    return {"sample_count": total, "learning": total < opts["minimum_samples"],
            "devices": {key: {"observations": count,
                "learning": count < opts["minimum_samples"],
                "presence_frequency": count / total,
                "port_frequency": {p: n / count for p, n in sorted(ports[key].items())},
                "ip_frequency": {ip: n / count for ip, n in sorted(ips[key].items())}}
                for key, count in sorted(counts.items())}}


def severity(score):
    return "critical" if score >= 75 else "high" if score >= 50 else "moderate" if score >= 25 else "low"


def score_observation(prior, current, options=None):
    """Score deviations against prior observations only; no threat verdict."""
    opts = normalize_options(options)
    rare, presence = {"low": (0.1, 0.95), "balanced": (0.2, 0.8), "high": (0.35, 0.65)}[opts["sensitivity"]]
    if prior["learning"]:
        return []
    results = []
    for key in sorted(set(prior["devices"]) | set(current)):
        old = prior["devices"].get(key)
        new = current.get(key)
        evidence = []

        def add(kind, subject, points, frequency, samples):
            evidence.append({"kind": kind, "subject": subject, "points": points,
                             "frequency": frequency, "samples": samples})

        if old is None:
            add("new_device", key, 40, 0, prior["sample_count"])
        elif not old["learning"]:
            n = old["observations"]
            if new is None:
                if old["presence_frequency"] >= presence:
                    add("missing_device", key, 20, old["presence_frequency"], prior["sample_count"])
            else:
                for port in sorted(set(new["ports"])):
                    f = old["port_frequency"].get(port, 0)
                    if f == 0:
                        add("unseen_port", port, 30, f, n)
                    elif f <= rare:
                        add("rare_port", port, 15, f, n)
                ip = new["ip"]
                if key.startswith("mac:") and ip and ip not in old["ip_frequency"]:
                    add("unexpected_ip", ip, 10, 0, n)
        if not evidence:
            continue
        # Treat unseen and rare variants of the same port as one episode.
        signature_parts = sorted(("port" if e["kind"] in ("unseen_port", "rare_port")
                                  else e["kind"], e["subject"]) for e in evidence)
        signature = hashlib.sha256(json.dumps(signature_parts).encode()).hexdigest()
        if len(evidence) > 1:
            evidence.append({"kind": "multiple_deviations", "subject": "", "points": 10,
                             "frequency": None, "samples": prior["sample_count"]})
        score = min(100, sum(e["points"] for e in evidence))
        results.append({"device_key": key, "signature": signature, "score": score,
                        "severity": severity(score), "evidence": evidence})
    return results


def reconcile_anomalies(con, target, coverage, stamp, anomalies):
    """One active episode per device/evidence signature in each scan scope."""
    active = {(r["device_key"], r["signature"]): r["id"] for r in con.execute(
        "SELECT id,device_key,signature FROM pulse_anomalies WHERE target=? AND coverage=? AND resolved_at IS NULL",
        (target, coverage))}
    for item in anomalies:
        key = (item["device_key"], item["signature"])
        evidence = json.dumps(item["evidence"])
        if key in active:
            con.execute("""UPDATE pulse_anomalies SET last_seen=?, occurrences=occurrences+1,
                score=?, evidence_json=? WHERE id=?""",
                (stamp, item["score"], evidence, active.pop(key)))
        else:
            con.execute("""INSERT INTO pulse_anomalies
                (target,coverage,device_key,signature,score,evidence_json,first_seen,last_seen)
                VALUES(?,?,?,?,?,?,?,?)""",
                (target, coverage, *key, item["score"], evidence, stamp, stamp))
    for event_id in active.values():
        con.execute("UPDATE pulse_anomalies SET resolved_at=? WHERE id=?", (stamp, event_id))
    # Retain active episodes preferentially; hard cap includes all scopes.
    con.execute("""DELETE FROM pulse_anomalies WHERE id IN (
        SELECT id FROM pulse_anomalies ORDER BY (resolved_at IS NULL) DESC,
        last_seen DESC, id DESC LIMIT -1 OFFSET ?)""", (MAX_ANOMALIES,))


def anomaly_history(con, target, coverage, limit=100):
    limit = max(1, min(500, int(limit)))
    rows = con.execute("""SELECT * FROM pulse_anomalies WHERE target=? AND coverage=?
        ORDER BY last_seen DESC, id DESC LIMIT ?""", (target, coverage, limit))
    result = []
    for row in rows:
        item = dict(row)
        item["evidence"] = json.loads(item.pop("evidence_json"))
        item["severity"] = severity(item["score"])
        result.append(item)
    return result


def claim_notifications(con, target, coverage, options):
    """At-most-once delivery attempt per episode, persisted before network I/O."""
    opts = normalize_options(options)
    if not opts["enabled"] or not opts["notify"]:
        return []
    rows = con.execute("""SELECT id,score FROM pulse_anomalies WHERE target=? AND coverage=?
        AND resolved_at IS NULL AND notification_claimed=0 ORDER BY score DESC,id LIMIT 100""",
        (target, coverage)).fetchall()
    claimed = []
    for row in rows:
        if LEVELS.index(severity(row["score"])) >= LEVELS.index(opts["notify_level"]):
            con.execute("UPDATE pulse_anomalies SET notification_claimed=1 WHERE id=?", (row["id"],))
            claimed.append(dict(row))
    return claimed


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def send_notification(message):
    # Destination and token are deployment-admin configuration, never browser input.
    url = os.getenv("PULSE_NTFY_URL", "")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("Configure PULSE_NTFY_URL with a valid ntfy topic URL")
    headers = {"Content-Type": "text/plain; charset=utf-8", "Title": "NetWatch Pulse"}
    token = os.getenv("PULSE_NTFY_TOKEN", "")
    if token:
        if parsed.scheme != "https":
            raise ValueError("HTTPS required for notification token")
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=message.encode(), headers=headers, method="POST")
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=5) as response:
        if not 200 <= response.status < 300:
            raise RuntimeError("Notification rejected")
