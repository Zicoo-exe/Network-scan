import csv
import io
import json
import os
import platform
import random
import re
import socket
import subprocess
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PUBLIC_DIR = os.path.join(BASE_DIR, "public")
HOST = "127.0.0.1"
PORT = 8080

LOCK = threading.Lock()

SETTINGS = {
    "mode": "hybrid",  # "live", "hybrid", "simulation"
    "refresh_seconds": 4,
    "conn_threshold": 12,
    "auto_monitor": True,
}

BLOCKED_IPS = set()

ALERT_TEMPLATES = [
    ("Multiple Failed Login Attempts", "Medium", "auth"),
    ("Brute Force Attack", "High", "auth"),
    ("Suspicious File Download", "Medium", "malware"),
    ("Phishing Email Detected", "High", "phishing"),
    ("Unusual Network Activity", "Low", "network"),
    ("Port Scan Detected", "High", "network"),
    ("Outbound C2 Beacon Attempt", "Critical", "malware"),
    ("Privilege Escalation Attempt", "Critical", "auth"),
    ("Repeated SYN Flood Pattern", "High", "network"),
    ("Unusual Login Location", "Medium", "auth"),
]

def now_time():
    return datetime.now().strftime("%I:%M %p").lstrip("0")

def now_iso():
    return datetime.now().isoformat(timespec="seconds")

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def sample_connections():
    """Parse real active TCP connections from netstat on Windows (or fallback)."""
    conns = []
    if platform.system().lower() == "windows":
        try:
            out = subprocess.check_output(
                ["netstat", "-ano", "-p", "TCP"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=4,
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0].upper() == "TCP":
                    local_addr, foreign_addr, state, pid = parts[1], parts[2], parts[3], parts[4]
                    if ":" in foreign_addr:
                        f_ip, f_port = foreign_addr.rsplit(":", 1)
                    else:
                        f_ip, f_port = foreign_addr, "0"
                    f_ip = f_ip.strip("[]")
                    if f_ip not in ("0.0.0.0", "*", "::"):
                        conns.append({
                            "local": local_addr,
                            "remote": foreign_addr,
                            "remote_ip": f_ip,
                            "remote_port": f_port,
                            "state": state,
                            "pid": pid,
                        })
        except Exception:
            pass
    return conns

def sample_net_bytes():
    """Read total bytes received/sent via netstat -e on Windows."""
    if platform.system().lower() == "windows":
        try:
            out = subprocess.check_output(
                ["netstat", "-e"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            for line in out.splitlines():
                if line.strip().lower().startswith("bytes"):
                    parts = line.split()
                    if len(parts) >= 3:
                        return int(parts[1]), int(parts[2])
        except Exception:
            pass
    return 0, 0

def get_gateway_and_adapter():
    """Best-effort adapter name and default gateway from ipconfig."""
    adapter, gateway = "Unknown", "—"
    if platform.system().lower() == "windows":
        try:
            out = subprocess.check_output(
                ["ipconfig"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            current_adapter = "Unknown"
            for line in out.splitlines():
                if line.endswith(":") and not line.startswith(" "):
                    current_adapter = line.strip().rstrip(":")
                elif "Default Gateway" in line and ":" in line:
                    gw = line.split(":", 1)[1].strip()
                    if gw and gw != "0.0.0.0":
                        gateway = gw
                        adapter = current_adapter
                        break
        except Exception:
            pass
    return adapter, gateway

def measure_latency():
    try:
        start = time.perf_counter()
        s = socket.create_connection(("1.1.1.1", 443), timeout=1.5)
        s.close()
        return round((time.perf_counter() - start) * 1000, 1)
    except Exception:
        return None

def seed_initial_state():
    base_alerts = [
        {
            "id": 1001,
            "time": "2:17 AM",
            "timestamp": (datetime.now() - timedelta(minutes=8)).isoformat(timespec="seconds"),
            "type": "Multiple Failed Login Attempts",
            "severity": "Medium",
            "source": "197.162.38.20",
            "status": "Open",
            "category": "auth",
            "username": "jsmith",
            "details": "5 consecutive authentication failures detected within 90 seconds from remote host.",
            "origin": "sensor",
        },
        {
            "id": 1002,
            "time": "12:00 AM",
            "timestamp": (datetime.now() - timedelta(minutes=22)).isoformat(timespec="seconds"),
            "type": "Brute Force Attack",
            "severity": "High",
            "source": "197.162.38.20",
            "status": "Under Review",
            "category": "auth",
            "username": "jsmith",
            "details": "High-rate credential stuffing pattern targeting SSH/VPN gateway.",
            "origin": "sensor",
        },
        {
            "id": 1003,
            "time": "11:45 PM",
            "timestamp": (datetime.now() - timedelta(minutes=37)).isoformat(timespec="seconds"),
            "type": "Suspicious File Download",
            "severity": "Medium",
            "source": "10.1.20.25",
            "status": "Resolved",
            "category": "malware",
            "username": "amiller",
            "details": "Executable payload downloaded over non-standard port; quarantined by policy.",
            "origin": "sensor",
        },
        {
            "id": 1004,
            "time": "11:30 PM",
            "timestamp": (datetime.now() - timedelta(minutes=52)).isoformat(timespec="seconds"),
            "type": "Phishing Email Detected",
            "severity": "High",
            "source": "162.255.150.140",
            "status": "Open",
            "category": "phishing",
            "username": "finance-team",
            "details": "Inbound message matched spoofed domain heuristic and suspicious redirect link.",
            "origin": "sensor",
        },
        {
            "id": 1005,
            "time": "11:15 PM",
            "timestamp": (datetime.now() - timedelta(minutes=67)).isoformat(timespec="seconds"),
            "type": "Unusual Network Activity",
            "severity": "Low",
            "source": "172.16.8.12",
            "status": "Resolved",
            "category": "network",
            "username": "system",
            "details": "Minor outbound burst to newly observed destination IP.",
            "origin": "sensor",
        },
        {
            "id": 1006,
            "time": "10:48 PM",
            "timestamp": (datetime.now() - timedelta(minutes=94)).isoformat(timespec="seconds"),
            "type": "Port Scan Detected",
            "severity": "High",
            "source": "185.220.101.44",
            "status": "Open",
            "category": "network",
            "username": "scanner",
            "details": "Sequential SYN probes observed across 28 destination ports.",
            "origin": "sensor",
        },
        {
            "id": 1007,
            "time": "10:12 PM",
            "timestamp": (datetime.now() - timedelta(minutes=130)).isoformat(timespec="seconds"),
            "type": "Unusual Login Location",
            "severity": "Medium",
            "source": "91.198.174.192",
            "status": "Under Review",
            "category": "auth",
            "username": "mchen",
            "details": "Impossible-travel login alert from unrecognized autonomous system.",
            "origin": "sensor",
        },
    ]

    logs = [
        {"time": "2:45 AM", "event": "Login Failures", "username": "jsmith", "source": "197.162.38.20", "outcome": "Login Failure", "severity": "Medium"},
        {"time": "1:30 PM", "event": "Password Reset", "username": "jsmith", "source": "197.162.38.20", "outcome": "Login Failure", "severity": "High"},
        {"time": "1:20 PM", "event": "Login Failures", "username": "jsmith", "source": "197.162.38.20", "outcome": "Login Failure", "severity": "Medium"},
        {"time": "1:30 AM", "event": "Login Failures", "username": "jsmith", "source": "197.162.38.20", "outcome": "Login Failure", "severity": "Medium"},
        {"time": "11:45 AM", "event": "Login Failures", "username": "jsmith", "source": "197.162.38.20", "outcome": "Login Failure", "severity": "Low"},
        {"time": "9:00 AM", "event": "Login Failures", "username": "jsmith", "source": "197.162.38.20", "outcome": "Login Failure", "severity": "Medium"},
        {"time": "6:05 AM", "event": "Login Failures", "username": "jsmith", "source": "197.162.38.20", "outcome": "Login Failure", "severity": "Low"},
    ]

    incidents = [
        {"id": "INC-204", "title": "Failed Logins After Password Reset", "severity": "Medium", "time": "14m ago"},
        {"id": "INC-203", "title": "Suspicious File Downloaded", "severity": "High", "time": "37m ago"},
        {"id": "INC-202", "title": "Brute Force on VPN Account", "severity": "High", "time": "1h ago"},
    ]

    return base_alerts, logs, incidents

ALERTS, LOGS, INCIDENTS = seed_initial_state()
NEXT_ID = 1010
_ADAPTER, _GATEWAY = get_gateway_and_adapter()
_INIT_RX, _INIT_TX = sample_net_bytes()

LIVE_STATS = {
    "hostname": socket.gethostname(),
    "local_ip": get_local_ip(),
    "adapter": _ADAPTER,
    "gateway": _GATEWAY,
    "os": f"{platform.system()} {platform.release()}",
    "active_connections": 0,
    "unique_remote_ips": 0,
    "listening_ports": 0,
    "latency_ms": None,
    "rx_bytes": _INIT_RX,
    "tx_bytes": _INIT_TX,
    "rx_kbps": 0.0,
    "tx_kbps": 0.0,
    "last_scan": now_time(),
    "connections_sample": [],
}

TIME_SERIES = [
    {"label": "10:00 PM", "high": 3, "low": 2},
    {"label": "11:00 PM", "high": 4, "low": 3},
    {"label": "12:00 AM", "high": 6, "low": 4},
    {"label": "1:00 AM", "high": 5, "low": 2},
    {"label": "2:00 AM", "high": 4, "low": 2},
    {"label": "3:00 AM", "high": 5, "low": 4},
]

BREAKDOWN_SERIES = [
    {"label": "Day 1", "critical": 0, "high": 1, "medium": 2, "low": 1},
    {"label": "Day 2", "critical": 1, "high": 2, "medium": 3, "low": 2},
    {"label": "Day 3", "critical": 0, "high": 7, "medium": 4, "low": 1},
    {"label": "Day 4", "critical": 1, "high": 5, "medium": 3, "low": 2},
    {"label": "Day 5", "critical": 0, "high": 2, "medium": 4, "low": 1},
]

def add_alert(alert_type, severity, source, category="network", username="system", details="", origin="live"):
    global NEXT_ID
    with LOCK:
        alert = {
            "id": NEXT_ID,
            "time": now_time(),
            "timestamp": now_iso(),
            "type": alert_type,
            "severity": severity,
            "source": source,
            "status": "Blocked" if source in BLOCKED_IPS else "Open",
            "category": category,
            "username": username,
            "details": details or f"Observed by SIEM real-time sensor from {source}.",
            "origin": origin,
        }
        NEXT_ID += 1
        ALERTS.insert(0, alert)
        if len(ALERTS) > 80:
            ALERTS.pop()

        outcome = "Alert Raised" if severity in ("Critical", "High") else "Observed"
        LOGS.insert(0, {
            "time": alert["time"],
            "event": alert_type,
            "username": username,
            "source": source,
            "outcome": outcome,
            "severity": severity,
        })
        if len(LOGS) > 200:
            LOGS.pop()

        if severity in ("Critical", "High"):
            INCIDENTS.insert(0, {
                "id": f"INC-{random.randint(205, 999)}",
                "title": f"{alert_type} ({source})",
                "severity": severity,
                "time": "Just now",
            })
            if len(INCIDENTS) > 8:
                INCIDENTS.pop()
        return alert

def monitor_loop():
    tick = 0
    prev_rx, prev_tx = sample_net_bytes()
    prev_t = time.perf_counter()
    while True:
        sleep_s = max(2, int(SETTINGS.get("refresh_seconds", 4)))
        time.sleep(sleep_s)
        if not SETTINGS.get("auto_monitor", True):
            continue

        tick += 1
        conns = sample_connections()
        latency = measure_latency() if tick % 2 == 1 else LIVE_STATS["latency_ms"]
        rx, tx = sample_net_bytes()
        now_t = time.perf_counter()
        dt = max(0.5, now_t - prev_t)
        rx_kbps = round(max(0, rx - prev_rx) / 1024.0 / dt, 1)
        tx_kbps = round(max(0, tx - prev_tx) / 1024.0 / dt, 1)
        prev_rx, prev_tx, prev_t = rx, tx, now_t

        remote_counter = Counter(c["remote_ip"] for c in conns if c["remote_ip"] not in ("127.0.0.1", "::1"))
        listening = sum(1 for c in conns if c["state"].upper() == "LISTENING")

        with LOCK:
            LIVE_STATS["active_connections"] = len(conns)
            LIVE_STATS["unique_remote_ips"] = len(remote_counter)
            LIVE_STATS["listening_ports"] = listening
            LIVE_STATS["latency_ms"] = latency
            LIVE_STATS["rx_bytes"] = rx
            LIVE_STATS["tx_bytes"] = tx
            LIVE_STATS["rx_kbps"] = rx_kbps
            LIVE_STATS["tx_kbps"] = tx_kbps
            LIVE_STATS["last_scan"] = now_time()
            LIVE_STATS["connections_sample"] = conns[:40]

        # Real host-based alerts
        mode = SETTINGS.get("mode", "hybrid")
        if mode in ("live", "hybrid"):
            threshold = int(SETTINGS.get("conn_threshold", 12))
            for ip, count in remote_counter.most_common(2):
                if count >= threshold and tick % 3 == 0:
                    add_alert(
                        "High Connection Burst",
                        "High" if count >= threshold + 6 else "Medium",
                        ip,
                        category="network",
                        username=LIVE_STATS["hostname"],
                        details=f"{count} concurrent TCP connections observed to/from {ip}.",
                        origin="live",
                    )
            if conns and tick % 4 == 0:
                sample = random.choice(conns[:10])
                with LOCK:
                    LOGS.insert(0, {
                        "time": now_time(),
                        "event": f"TCP {sample['state']}",
                        "username": f"PID {sample['pid']}",
                        "source": sample["remote_ip"],
                        "outcome": f"Port {sample['remote_port']}",
                        "severity": "Low",
                    })
                    if len(LOGS) > 200:
                        LOGS.pop()

        # Optional lightweight timeline update
        if tick % 5 == 0:
            with LOCK:
                sev_counts = Counter(a["severity"] for a in ALERTS if a["status"] != "Resolved")
                TIME_SERIES.append({
                    "label": now_time(),
                    "high": sev_counts["High"] + sev_counts["Critical"],
                    "low": max(1, sev_counts["Low"]),
                })
                if len(TIME_SERIES) > 8:
                    TIME_SERIES.pop(0)

def compute_dashboard():
    with LOCK:
        counts = Counter(a["severity"] for a in ALERTS if a["status"] != "Resolved")
        total = max(1, sum(counts.values()))
        dist = {
            "Critical": round((counts["Critical"] / total) * 100),
            "High": round((counts["High"] / total) * 100),
            "Medium": round((counts["Medium"] / total) * 100),
            "Low": round((counts["Low"] / total) * 100),
        }

        offense_counts = Counter(a["type"] for a in ALERTS)
        top_offenses = [
            {"name": name, "count": cnt}
            for name, cnt in offense_counts.most_common(4)
        ]

        return {
            "kpis": {
                "Critical": counts["Critical"],
                "High": counts["High"],
                "Medium": counts["Medium"],
                "Low": counts["Low"],
            },
            "alerts": ALERTS[:20],
            "distribution": dist,
            "time_series": TIME_SERIES,
            "breakdown_series": BREAKDOWN_SERIES,
            "top_offenses": top_offenses,
            "recent_incidents": INCIDENTS[:5],
            "log_timeline": LOGS[:10],
            "live_stats": LIVE_STATS,
            "settings": SETTINGS,
            "blocked_ips": sorted(BLOCKED_IPS),
        }

def compute_threats():
    with LOCK:
        by_ip = defaultdict(lambda: {"count": 0, "severities": Counter(), "types": set(), "last_seen": ""})
        for a in ALERTS:
            ip = a["source"]
            by_ip[ip]["count"] += 1
            by_ip[ip]["severities"][a["severity"]] += 1
            by_ip[ip]["types"].add(a["type"])
            if not by_ip[ip]["last_seen"]:
                by_ip[ip]["last_seen"] = a["time"]

        weights = {"Critical": 40, "High": 25, "Medium": 12, "Low": 5}
        items = []
        for ip, info in by_ip.items():
            score = min(100, sum(weights[s] * c for s, c in info["severities"].items()))
            items.append({
                "ip": ip,
                "alerts": info["count"],
                "risk_score": score,
                "top_type": next(iter(info["types"])),
                "last_seen": info["last_seen"],
                "blocked": ip in BLOCKED_IPS,
            })
        items.sort(key=lambda x: x["risk_score"], reverse=True)
        return {"threats": items, "blocked_ips": sorted(BLOCKED_IPS)}

class SIEMHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=PUBLIC_DIR, **kwargs)

    def log_message(self, format, *args):
        pass  # Keep console clean

    def send_json(self, data, status=200):
        raw = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/dashboard":
            return self.send_json(compute_dashboard())
        if path == "/api/logs":
            q = parse_qs(parsed.query).get("q", [""])[0].lower()
            sev = parse_qs(parsed.query).get("severity", ["all"])[0]
            with LOCK:
                filtered = [
                    l for l in LOGS
                    if (sev == "all" or l["severity"].lower() == sev.lower())
                    and (not q or q in json.dumps(l).lower())
                ]
                return self.send_json({"logs": filtered, "connections": LIVE_STATS["connections_sample"]})
        if path == "/api/threats":
            return self.send_json(compute_threats())
        if path == "/api/reports":
            return self.send_json(compute_dashboard())
        if path == "/api/export.csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["ID", "Time", "Alert Type", "Severity", "Source IP", "Status", "Username", "Details"])
            with LOCK:
                for a in ALERTS:
                    writer.writerow([a["id"], a["time"], a["type"], a["severity"], a["source"], a["status"], a["username"], a["details"]])
            raw = buf.getvalue().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="siem-alerts-report.csv"')
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if path == "/":
            self.path = "/index.html"
        return super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        body = self.read_json()

        m = re.match(r"^/api/alerts/(\d+)/status$", path)
        if m:
            aid = int(m.group(1))
            new_status = body.get("status", "Resolved")
            with LOCK:
                for a in ALERTS:
                    if a["id"] == aid:
                        a["status"] = new_status
                        if new_status == "Blocked":
                            BLOCKED_IPS.add(a["source"])
                        return self.send_json({"ok": True, "alert": a})
            return self.send_json({"ok": False, "error": "Alert not found"}, 404)

        if path == "/api/threats/toggle-block":
            ip = body.get("ip", "").strip()
            if not ip:
                return self.send_json({"ok": False, "error": "IP required"}, 400)
            with LOCK:
                if ip in BLOCKED_IPS:
                    BLOCKED_IPS.remove(ip)
                    blocked = False
                else:
                    BLOCKED_IPS.add(ip)
                    blocked = True
                for a in ALERTS:
                    if a["source"] == ip and blocked:
                        a["status"] = "Blocked"
            return self.send_json({"ok": True, "ip": ip, "blocked": blocked})

        if path == "/api/simulate":
            tpl = random.choice(ALERT_TEMPLATES)
            src = f"{random.randint(11, 223)}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"
            alert = add_alert(
                body.get("type", tpl[0]),
                body.get("severity", tpl[1]),
                body.get("source", src),
                category=tpl[2],
                username=random.choice(["jsmith", "admin", "svc-backup", "mchen"]),
                details="Simulated SOC test event injected from dashboard controls.",
                origin="simulation",
            )
            return self.send_json({"ok": True, "alert": alert})

        if path == "/api/settings":
            with LOCK:
                for k in ("mode", "refresh_seconds", "conn_threshold", "auto_monitor"):
                    if k in body:
                        SETTINGS[k] = body[k]
            return self.send_json({"ok": True, "settings": SETTINGS})

        return self.send_json({"ok": False, "error": "Not found"}, 404)

def main():
    os.makedirs(PUBLIC_DIR, exist_ok=True)
    t = threading.Thread(target=monitor_loop, daemon=True)
    t.start()
    server = ThreadingHTTPServer((HOST, PORT), SIEMHandler)
    print(f"SIEM SOC Dashboard running at http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.server_close()

if __name__ == "__main__":
    main()
