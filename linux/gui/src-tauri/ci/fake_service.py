#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stands in for nettled in the smoke test: made-up answers, and a log of what was asked. It is locked with FAKE_LOCKED=1.

fake_service.py SOCKET LOG [NEWEST_ALERT_ID]
"""
import json
import os
import socketserver
import sys
import time

SOCKET, LOG = sys.argv[1:3]
NEWEST = int(sys.argv[3]) if len(sys.argv) > 3 else 1
LOCKED = os.environ.get("FAKE_LOCKED") == "1"
STARTED = time.time()
MB = 1_000_000

APPS = [
    ("firefox", "/usr/lib/firefox/firefox", 3.2 * MB, 180_000),
    ("rsync", "/usr/bin/rsync", 40_000, 1.4 * MB),
    ("sshd", "/usr/sbin/sshd", 9_000, 21_000),
]


def flow(i):
    name, path, down, up = APPS[i]
    return {
        "app": name, "exe_path": path, "pid": 1000 + i, "user": "root" if name == "sshd" else "demo",
        "service": "ssh.service" if name == "sshd" else "user session", "proto": "tcp", "incoming": name == "sshd",
        "remote_addr": f"203.0.113.{10 + i}", "domain": None if i == 2 else f"host{i}.example.com",
        "country": "NL", "port": 22 if i else 443, "service_name": "ssh" if i else "https",
        "down_bps": int(down), "up_bps": int(up),
    }


def alert(number):
    """1 to 12 share one mark with their count in the graph of the last hour. The next ones have a mark of their own."""
    minutes, kind = {13: (32, "spike"), 14: (21, "new-device")}.get(number, (45, "new-app") if number < 13 else (10, "new-app"))
    return {
        "id": number, "kind": kind, "severity": "warning" if kind == "spike" else "info", "app": "rsync", "exe_path": "/usr/bin/rsync",
        "title": f"Smoke alert {number}", "body": "<b>rsync</b> & friends used the network for the first time",
        "created_at": int(STARTED) - 60 * minutes, "read": False, "notify": True,
    }


STEPS = {"1m": 60, "1h": 3600, "1d": 86_400}


def history(ask):
    """The three apps with a wave that differs for each, like nettled answers it."""
    start, end = ask["from"], ask["to"]
    wanted = ask["resolution"]
    if wanted == "auto":
        wanted = "1m" if end - start <= 6 * 3600 else "1h" if end - start <= 14 * 86_400 else "1d"
    step = STEPS[wanted]
    start -= start % step
    series = [{
        "name": name, "exe_path": path,
        "points": [
            [ts, int(down * step * (0.3 + (ts // step * (i + 2)) % 7 / 10)), int(up * step * (0.3 + (ts // step * (i + 3)) % 5 / 8))]
            for ts in range(start, end, step)
        ],
    } for i, (name, path, down, up) in enumerate(APPS) if ask.get("app") in (None, path)]
    return {"from": start, "to": end, "resolution": wanted, "bucket_secs": step, "series": series}


CHANGES = {"block", "unblock", "limit", "panic", "computer_limit_set", "auto_rule_save", "auto_rule_delete",
           "countries_set", "ask_set", "ask_answer", "ask_forget", "vpn_guard_set", "sites_set", "plan_set", "plan_off", "alerts_mute", "alerts_kind", "device_rename", "device_watch"}

QUESTION = {
    "id": 1, "path": "/opt/backup/backup-tool", "name": "backup-tool", "publisher": None, "remote_ip": "203.0.113.9",
    "host": None, "country": "NL", "port": 443, "protocol": "tcp", "tries": 4,
}


def lock_state():
    return {
        "available": True, "locked": LOCKED, "open_until": None, "owner": {"id": "ab" * 32, "name": "Smoke PC"} if LOCKED else None,
        "has_passcode": LOCKED, "wait_until": None, "admin_account": False,
    }


def answer(ask):
    cmd, now = ask.get("cmd"), int(time.time())
    names = [{"name": n, "exe_path": p} for n, p, _, _ in APPS]
    size = lambda i: {"bytes_down": int(APPS[i][2] * 900), "bytes_up": int(APPS[i][3] * 900)}
    flows = [flow(i) for i in range(len(APPS))]
    total = {"ts": now, "total_down_bps": sum(f["down_bps"] for f in flows), "total_up_bps": sum(f["up_bps"] for f in flows)}
    if cmd == "status":
        return {
            "version": "0.5.0", "uptime_secs": int(time.time() - STARTED), "today_bytes_down": 4_100 * MB,
            "today_bytes_up": 700 * MB, "down_bps": total["total_down_bps"], "up_bps": total["total_up_bps"],
            "blocked_apps": 1, "limited_apps": 1, "uncounted_packets": 0, "reverse_dns": True, "include_loopback": False,
            "geoip_auto_download": True, "geoip_date": now - 86_400, "unread_alerts": 12, "database_bytes": 5 * MB,
            "metrics_listen": None, "computer_limit_down": 5 * MB, "computer_limit_up": None, "active_auto_rules": 1,
            "blocked_countries": 1, "ask": True, "waiting_programs": 1, "vpn_guard": False, "vpn_guard_blocking": False,
            "sites": True, "blocked_sites_today": 3,
        }
    if cmd == "lock":
        return lock_state()
    if cmd == "live":
        apps = [{**n, "down_bps": f["down_bps"], "up_bps": f["up_bps"]} for n, f in zip(names, flows)]
        return {**total, "dropped_events": 0, "apps": apps}
    if cmd == "recent":
        apps = lambda ts: [
            {**n, "down_bps": f["down_bps"] * (3 + (ts // (5 + i)) % 5) // 8, "up_bps": f["up_bps"] * (3 + (ts // (4 + i)) % 5) // 8}
            for i, (n, f) in enumerate(zip(names, flows))
        ]
        ticks = [{"ts": ts, "dropped_events": 0, "apps": apps(ts)} for ts in range(now - 300, now)]
        for tick in ticks:
            tick["total_down_bps"] = sum(a["down_bps"] for a in tick["apps"])
            tick["total_up_bps"] = sum(a["up_bps"] for a in tick["apps"])
        return {"ticks": ticks}
    if cmd == "history":
        return history(ask)
    if cmd == "flows":
        return {**total, "truncated": False, "flows": flows}
    if cmd == "feed":
        return {"last": 3, "connections": []}
    if cmd == "ports":
        return {"ports": [{
            "proto": "tcp", "address": "0.0.0.0", "port": 22, "reach": "all", "app": "sshd", "exe_path": "/usr/sbin/sshd",
            "pid": 1002, "user": "root", "service": "ssh.service", "service_name": "ssh",
        }]}
    if cmd == "apps":
        return {"apps": [
            {"app_id": i, **n, "today_bytes_down": size(i)["bytes_down"], "today_bytes_up": size(i)["bytes_up"]}
            for i, n in enumerate(names)
        ]}
    if cmd == "usage":
        return {"from": now - 86_400, "apps": [{**n, **size(i)} for i, n in enumerate(names)], "by_day": [{"day": now - now % 86_400, **size(0)}]}
    if cmd == "breakdown":
        by = ask.get("by")
        hours = [now - now % 3600 - 3600 * h for h in range(12, -1, -1)]
        keys = hours if by in ("hour", "day") else ["one", "two", "three"]
        rows = [{"key": k, "label": str(k), **size(i % 3)} for i, k in enumerate(keys)]
        return {"from": now - 86_400, "by": by, "rows": rows}
    if cmd == "connections":
        return {"connections": [{
            "app": f["app"], "proto": "tcp", "incoming": f["incoming"], "remote_addr": f["remote_addr"], "remote_port": f["port"],
            "domain": f["domain"], "domain_source": None, "country": "NL", "organization": "Example", "service": f["service_name"],
            "first_seen": now - 600, "last_seen": now, **size(i),
        } for i, f in enumerate(flows)]}
    if cmd == "alerts":
        after = ask.get("after") or 0
        kinds = dict.fromkeys(["new-app", "new-hosts", "spike", "data-plan", "new-device"], True)
        alerts = [alert(n) for n in range(NEWEST, 0, -1) if n > after][: ask.get("limit") or 50]
        return {"unread": 12, "last_id": NEWEST, "kinds": kinds, "muted": [], "alerts": alerts, "questions": [{
            "id": 1, "kind": "ask", "severity": "warning", "path": QUESTION["path"], "name": QUESTION["name"],
            "title": "backup-tool wants to connect", "body": "It cannot use the internet until you allow it.", "created_at": int(STARTED),
        }]}
    if cmd == "plan":
        return {
            "enabled": False, "limit_bytes": 0, "cycle": "monthly", "reset_day": 1, "include_lan": False, "cycle_start": now,
            "cycle_end": None, "bytes_down": 0, "bytes_up": 0, "used_bytes": 0, "remaining_bytes": 0, "overage_bytes": 0, "used_pct": 0,
        }
    if cmd == "devices":
        return {
            "network": None, "auto_scan": False, "every_minutes": 15, "last_scan": None, "scanning": False, "progress": 0,
            "error": None, "devices": [],
        }
    if cmd == "computer_limit":
        return {
            "download_bps": 5 * MB, "upload_bps": None, "active_download_bps": 5 * MB, "active_upload_bps": None,
            "source": "manual", "available": True, "error": None,
        }
    if cmd == "auto_rules":
        return {"error": None, "rules": [{
            "id": 1, "name": "", "enabled": True, "target": {"kind": "apps", "apps": [APPS[1][1]]},
            "when": {"kind": "allowance", "bytes": 1000 * MB, "period": "day", "reset_day": 1}, "then": {"kind": "limit", "down": None, "up": MB},
            "app_names": ["rsync"], "active": True, "next_change": now + 3600, "used_bytes": 1296 * MB,
            "period_start": now - 7200, "period_end": now + 3600, "error": None,
        }]}
    if cmd == "countries":
        return {
            "enabled": True, "codes": ["KP"], "except_apps": [], "available": True, "error": None, "data_date": now - 86_400,
            "ranges": 12, "blocked_today": [{"code": "KP", "count": 3, "last_app": "rsync", "last_time": now - 60}],
        }
    if cmd == "ask":
        question = {**QUESTION, "first": int(STARTED), "last": now}
        return {"mode": "ask", "available": True, "error": None, "waiting": [question], "answers": []}
    if cmd == "sites":
        return {
            "enabled": True, "blocked": ["video.example.com"], "allowed": [], "block_encrypted_dns": False, "available": True, "error": None,
            "note": None, "scheduled": [], "blocked_today": 3,
            "lists": [{
                "id": "ads", "name": "Ads and trackers", "author": "HaGeZi", "url": "https://github.com/hagezi/dns-blocklists", "licence": "GPL-3.0",
                "on": True, "state": "ready", "domains": 100_899, "skipped": 0, "updated": now - 7200, "error": None,
            }],
            "recent": [{"name": "metrics.ads.example", "count": 3, "reason": "list", "entry": "ads", "last": now - 60}],
        }
    if cmd == "sites_check":
        return {"name": ask.get("name"), "blocked": False, "reason": None, "entry": None}
    if cmd == "vpn_guard":
        return {
            "enabled": False, "adapter": None, "adapter_name": None, "programs": [], "allow_lan": True, "available": True, "error": None,
            "adapter_up": False, "blocking": False, "adapters": [{"id": "wg0", "name": "wg0", "up": True, "likely_vpn": True, "program": None}],
        }
    return {"rules": {"rules": []}, "limits": {"limits": [], "error": None}, "log": {"log": []}}.get(cmd)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        ask = json.loads(self.rfile.readline(64 * 1024))
        with open(LOG, "a", encoding="utf-8") as log:
            log.write(f"{ask['cmd']}\n")
        ok = answer(ask)
        if LOCKED and ask["cmd"] in CHANGES:
            reply = {"error": "Nettle is locked on this PC."}
        else:
            reply = {"error": "Unknown request. Are `nettle` and `nettled` the same version?"} if ok is None else {"ok": ok}
        self.wfile.write(json.dumps(reply).encode() + b"\n")


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


if __name__ == "__main__":
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    Server(SOCKET, Handler).serve_forever()
