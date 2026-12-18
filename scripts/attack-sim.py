#!/usr/bin/env python3
"""Simulate a noisy scanner against a local http-pot and report what each request got.

Usage: python3 scripts/attack-sim.py [base_url] [timeout_s]
Every request gets a client-side timeout; a timeout means the pot held the connection.
"""
import concurrent.futures as cf
import gzip
import sys
import time
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
TIMEOUT = float(sys.argv[2]) if len(sys.argv) > 2 else 12.0
UA = "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))"

JOBS = []
for i in range(12):
    JOBS.append(("GET", "/", None, {}))
for u, p in [("admin", "admin"), ("root", "toor"), ("admin", "Password1"), ("test", "test123"), ("svc_portal_admin", "Nw!Portal2026#prod")]:
    JOBS.append(("POST", "/login", f"username={u}&password={p}&csrf_token=x", {"Content-Type": "application/x-www-form-urlencoded"}))
JOBS.append(("POST", "/wp-login.php", "log=wpadmin&pwd=letmein&wp-submit=Log+In", {"Content-Type": "application/x-www-form-urlencoded"}))
JOBS.append(("POST", "/phpmyadmin/index.php", "pma_username=root&pma_password=mysql", {"Content-Type": "application/x-www-form-urlencoded"}))
JOBS.append(("POST", "/api/login", '{"email":"ops@example.com","password":"hunter2"}', {"Content-Type": "application/json"}))
for path in ["/.env", "/.git/config", "/wp-config.php.bak", "/.aws/credentials", "/phpinfo.php", "/backup.sql"] * 2:
    JOBS.append(("GET", path, None, {"Accept-Encoding": "gzip"}))
for path in ["/robots.txt", "/internal/secrets", "/api/users", "/cgi-bin/luci", "/r/abc", "/sitemap.xml", "/xmlrpc.php", "/m/deadbeef"]:
    JOBS.append(("GET", path, None, {}))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


opener = urllib.request.build_opener(NoRedirect)


def run(i, job):
    method, path, body, hdrs = job
    headers = {"User-Agent": UA, "CF-Connecting-IP": f"203.0.113.{10 + i % 5}", "CF-IPCountry": ["NL", "CN", "US", "RU", "BR"][i % 5], **hdrs}
    req = urllib.request.Request(BASE + path, data=body.encode() if body else None, headers=headers, method=method)
    t0 = time.time()
    got = 0
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            status, enc = r.status, r.headers.get("Content-Encoding")
            raw = b""
            while time.time() - t0 < TIMEOUT:
                chunk = r.read1(65536)
                if not chunk:
                    break
                raw += chunk
            got = len(raw)
            note = f"enc={enc}" if enc else ""
            if enc == "gzip":
                # Only inflate the first 64 MiB, to show the ratio without blowing ourselves up.
                d = gzip.GzipFile(fileobj=__import__("io").BytesIO(raw)).read(64 << 20)
                note += f" wire={got}B inflates>={len(d) >> 20}MiB (of ~10GiB)"
            elif time.time() - t0 >= TIMEOUT:
                note += " STILL STREAMING (tarpit)"
            else:
                note += f" {raw[:60]!r}"
    except urllib.error.HTTPError as e:
        status, note = e.code, (e.headers.get("Location") or "")
    except Exception as e:  # timeout -> held connection
        status, note = "HELD", type(e).__name__
    return f"{method:4} {path:24} -> {status!s:5} {time.time() - t0:5.1f}s {note}"[:150]


with cf.ThreadPoolExecutor(64) as ex:
    for line in ex.map(lambda a: run(*a), enumerate(JOBS)):
        print(line)
