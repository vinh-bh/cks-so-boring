#!/usr/bin/env python3
"""Dashboard công khai cho Cowrie: đọc cowrie.json (read-only), lưu SQLite, phục vụ HTML + /api/stats + SSE /events.

Chỉ dùng stdlib + maxminddb. Một tiến trình, một thread (asyncio): ingest log, query, HTTP.
Container chạy KHÔNG có egress (network internal); chỉ cloudflared nói chuyện được với nó.

Biến môi trường:
  LOG_DIR      thư mục log Cowrie (mount ro)              mặc định /logs
  DB_PATH      file SQLite                                /data/events.db
  GEO_CITY     dbip-city-lite.mmdb                        /geoip/dbip-city-lite.mmdb
  GEO_ASN      dbip-asn-lite.mmdb                         /geoip/dbip-asn-lite.mmdb
  EXCLUDE_IPS  IP bỏ qua (test của mình), phẩy ngăn cách   172.30.99.1
  TARGET       "lat,lon,CC,City" của server trên bản đồ   -33.87,151.21,AU,Sydney
  SHELL_PROMPT prompt hiển thị ở bot session log          root@server:~#
  PORT                                                    8080
"""
import asyncio
import gzip
import hashlib
import ipaddress
import json
import mimetypes
import os
import re
import sqlite3
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

try:
    import maxminddb
except ImportError:  # chạy thử không có GeoIP
    maxminddb = None

LOG_DIR = Path(os.environ.get("LOG_DIR", "/logs"))
DB_PATH = os.environ.get("DB_PATH", "/data/events.db")
GEO_CITY = os.environ.get("GEO_CITY", "/geoip/dbip-city-lite.mmdb")
GEO_ASN = os.environ.get("GEO_ASN", "/geoip/dbip-asn-lite.mmdb")
EXCLUDE = {x.strip() for x in os.environ.get("EXCLUDE_IPS", "172.30.99.1").split(",") if x.strip()}
_t = os.environ.get("TARGET", "-33.87,151.21,AU,Sydney").split(",")
TARGET = {"lat": float(_t[0]), "lon": float(_t[1]), "cc": _t[2], "city": _t[3]}
PROMPT = os.environ.get("SHELL_PROMPT", "root@server:~#")
PORT = int(os.environ.get("PORT", "8080"))
STATIC = Path(__file__).with_name("static")
MAX_SSE = 300            # tổng số client SSE
MAX_SSE_PER_IP = 4
FEED_TYPES = ("failed", "login", "cmd", "probe", "download", "upload", "tunnel")
RANGES = {"24h": (86400, 3600), "7d": (7 * 86400, 6 * 3600), "30d": (30 * 86400, 86400)}


def log(*a):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *a, flush=True)


# ------------------------------------------------------------------ database
db = sqlite3.connect(DB_PATH, isolation_level=None)
db.row_factory = sqlite3.Row
db.executescript("""
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, type TEXT NOT NULL, session TEXT, ip TEXT NOT NULL,
  user TEXT, pass TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_type_ts ON events(type, ts);
CREATE INDEX IF NOT EXISTS ev_ip ON events(ip);
CREATE TABLE IF NOT EXISTS sessions(
  session TEXT PRIMARY KEY, ip TEXT, ts REAL, ts_end REAL, client TEXT, hassh TEXT,
  attempts INTEGER DEFAULT 0, logins INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS se_ts ON sessions(ts);
CREATE TABLE IF NOT EXISTS ips(
  ip TEXT PRIMARY KEY, cc TEXT, country TEXT, city TEXT, lat REAL, lon REAL, asn TEXT, first REAL, last REAL);
CREATE TABLE IF NOT EXISTS files(inode INTEGER PRIMARY KEY, name TEXT, offset INTEGER);
""")

# ------------------------------------------------------------------ geoip
geo_city = geo_asn = None
if maxminddb:
    for var, path in (("geo_city", GEO_CITY), ("geo_asn", GEO_ASN)):
        try:
            globals()[var] = maxminddb.open_database(path, maxminddb.MODE_MMAP)
        except Exception as e:  # noqa: BLE001
            log("geoip: không mở được", path, e)


def geo(ip):
    r = {"cc": None, "country": None, "city": None, "lat": None, "lon": None, "asn": None}
    try:
        if geo_city:
            g = geo_city.get(ip) or {}
            c = g.get("country") or {}
            r["cc"] = c.get("iso_code")
            r["country"] = (c.get("names") or {}).get("en")
            r["city"] = ((g.get("city") or {}).get("names") or {}).get("en")
            loc = g.get("location") or {}
            r["lat"], r["lon"] = loc.get("latitude"), loc.get("longitude")
        if geo_asn:
            a = geo_asn.get(ip) or {}
            if a.get("autonomous_system_number"):
                r["asn"] = f"AS{a['autonomous_system_number']} {a.get('autonomous_system_organization', '')}".strip()
    except Exception:  # noqa: BLE001
        pass
    return r


ip_cache = {}


def ip_info(ip, ts):
    """Thông tin địa lý của IP; ghi vào bảng ips lần đầu thấy."""
    if ip in ip_cache:
        db.execute("UPDATE ips SET last=? WHERE ip=? AND last<?", (ts, ip, ts))
        return ip_cache[ip]
    row = db.execute("SELECT * FROM ips WHERE ip=?", (ip,)).fetchone()
    if row:
        info = dict(row)
        db.execute("UPDATE ips SET last=max(last,?) WHERE ip=?", (ts, ip))
    else:
        info = {"ip": ip, **geo(ip), "first": ts, "last": ts}
        db.execute("INSERT INTO ips VALUES(:ip,:cc,:country,:city,:lat,:lon,:asn,:first,:last)", info)
    ip_cache[ip] = info
    return info


# ------------------------------------------------------------------ ingest cowrie.json
def excluded(ip):
    if not ip or ip in EXCLUDE:
        return True
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return True


def parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


skip_sessions = set()
live_queue = []          # event mới để đẩy qua SSE (rỗng khi backfill)
BACKFILL = True


def add_event(ts, typ, session, ip, user=None, pw=None, detail=None):
    cur = db.execute("INSERT INTO events(ts,type,session,ip,user,pass,detail) VALUES(?,?,?,?,?,?,?)",
                     (ts, typ, session, ip, user, pw, detail))
    info = ip_info(ip, ts)
    if not BACKFILL:
        cl = db.execute("SELECT client FROM sessions WHERE session=?", (session,)).fetchone()
        live_queue.append({"id": cur.lastrowid, "ts": ts, "type": typ, "ip": ip, "user": user, "pw": pw,
                           "detail": detail, "client": cl["client"] if cl else None,
                           **{k: info.get(k) for k in ("cc", "country", "city", "lat", "lon", "asn")}})


def handle(e):
    eid, sess, ip = e.get("eventid", ""), e.get("session"), e.get("src_ip")
    if sess in skip_sessions:
        if eid == "cowrie.session.closed":
            skip_sessions.discard(sess)
        return
    if eid == "cowrie.session.connect" and excluded(ip):
        skip_sessions.add(sess)
        return
    if excluded(ip):
        return
    ts = parse_ts(e["timestamp"])
    if eid == "cowrie.session.connect":
        db.execute("INSERT OR IGNORE INTO sessions(session,ip,ts) VALUES(?,?,?)", (sess, ip, ts))
        ip_info(ip, ts)
    elif eid == "cowrie.client.version":
        db.execute("UPDATE sessions SET client=? WHERE session=?", (str(e.get("version", ""))[:120], sess))
    elif eid == "cowrie.client.kex":
        db.execute("UPDATE sessions SET hassh=? WHERE session=?", (e.get("hassh"), sess))
    elif eid in ("cowrie.login.failed", "cowrie.login.success"):
        ok = eid.endswith("success")
        db.execute("UPDATE sessions SET attempts=attempts+1, logins=logins+? WHERE session=?", (int(ok), sess))
        add_event(ts, "login" if ok else "failed", sess, ip, str(e.get("username", ""))[:200], str(e.get("password", ""))[:200])
    elif eid == "cowrie.command.input":
        add_event(ts, "cmd", sess, ip, detail=str(e.get("input", ""))[:2000])
    elif eid == "cowrie.session.file_download":
        add_event(ts, "download", sess, ip, detail=json.dumps({"url": e.get("url"), "sha": e.get("shasum")}))
    elif eid == "cowrie.session.file_upload":
        add_event(ts, "upload", sess, ip, detail=json.dumps({"url": e.get("filename"), "sha": e.get("shasum")}))
    elif eid == "cowrie.direct-tcpip.request":
        add_event(ts, "tunnel", sess, ip, detail=f"{e.get('dst_ip')}:{e.get('dst_port')}")
    elif eid == "cowrie.session.closed":
        row = db.execute("SELECT attempts, client FROM sessions WHERE session=?", (sess,)).fetchone()
        db.execute("UPDATE sessions SET ts_end=? WHERE session=?", (ts, sess))
        if row is not None and row["attempts"] == 0:
            add_event(ts, "probe", sess, ip, detail=row["client"])


def log_files():
    """cowrie.json.YYYY-MM-DD (cũ → mới) rồi cowrie.json."""
    files = sorted(p for p in LOG_DIR.glob("cowrie.json.*") if re.fullmatch(r"cowrie\.json\.\d{4}-\d{2}-\d{2}", p.name))
    cur = LOG_DIR / "cowrie.json"
    return files + ([cur] if cur.exists() else [])


def ingest_once():
    """Đọc phần mới của mọi file log. Theo dõi theo inode nên chịu được xoay log (đổi tên)."""
    n = 0
    for p in log_files():
        try:
            st = p.stat()
        except FileNotFoundError:
            continue
        row = db.execute("SELECT offset FROM files WHERE inode=?", (st.st_ino,)).fetchone()
        off = row["offset"] if row else 0
        if st.st_size < off:           # file bị cắt/thay → đọc lại từ đầu
            off = 0
        if st.st_size == off:
            continue
        with open(p, "rb") as f:
            f.seek(off)
            chunk = f.read(32 * 1024 * 1024)
        end = chunk.rfind(b"\n")
        if end < 0:
            continue
        db.execute("BEGIN")
        for line in chunk[:end].split(b"\n"):
            try:
                handle(json.loads(line))
                n += 1
            except Exception:  # noqa: BLE001  dòng hỏng / thiếu trường
                pass
        db.execute("INSERT OR REPLACE INTO files VALUES(?,?,?)", (st.st_ino, p.name, off + end + 1))
        db.execute("COMMIT")
    return n


# ------------------------------------------------------------------ stats
def q(sql, *a):
    return [dict(r) for r in db.execute(sql, a)]


def q1(sql, *a):
    r = db.execute(sql, a).fetchone()
    return r[0] if r else None


def defang(u):
    return (u or "").replace("http", "hxxp").replace(".", "[.]")


def stats(rng):
    span, bucket = RANGES[rng]
    now = time.time()
    since = now - span
    T = "type IN ('failed','login','cmd','probe','download','upload','tunnel')"
    s = {"range": rng, "now": now, "target": TARGET, "prompt": PROMPT}
    c = dict(db.execute(f"SELECT type, count(*) FROM events WHERE ts>=? GROUP BY type", (since,)).fetchall())
    s["hostile"] = sum(c.values())
    s["attempts"] = c.get("failed", 0) + c.get("login", 0)
    s["probes"] = c.get("probe", 0)
    s["logins"] = c.get("login", 0)
    s["cmd_total"] = c.get("cmd", 0)
    s["downloads"] = c.get("download", 0) + c.get("upload", 0)
    s["tunnels"] = c.get("tunnel", 0)
    s["last_60s"] = q1(f"SELECT count(*) FROM events WHERE ts>=? AND {T}", now - 60)
    s["rate_5m"] = q1(f"SELECT count(*) FROM events WHERE ts>=? AND {T}", now - 300)
    s["sessions"] = q1("SELECT count(*) FROM sessions WHERE ts>=?", since)
    s["unique_ips"] = q1("SELECT count(DISTINCT ip) FROM sessions WHERE ts>=?", since)
    s["new_ips"] = q1("SELECT count(*) FROM ips WHERE first>=?", since)
    s["returning_ips"] = max(0, (s["unique_ips"] or 0) - (s["new_ips"] or 0))
    s["unique_countries"] = q1("SELECT count(DISTINCT i.cc) FROM ips i JOIN (SELECT DISTINCT ip FROM sessions WHERE ts>=?) x USING(ip)", since)
    s["unique_asns"] = q1("SELECT count(DISTINCT i.asn) FROM ips i JOIN (SELECT DISTINCT ip FROM sessions WHERE ts>=?) x USING(ip)", since)

    # chuỗi thời gian
    start = (int(now) // bucket - (span // bucket) + 1) * bucket
    n = span // bucket
    series = {"start": start, "bucket": bucket, "n": n, "data": {"auth": [0] * n, "probe": [0] * n, "shell": [0] * n}}
    grp = {"failed": "auth", "login": "auth", "probe": "probe", "cmd": "shell", "download": "shell", "upload": "shell", "tunnel": "shell"}
    for r in db.execute("SELECT CAST((ts-?)/? AS INT) b, type, count(*) FROM events WHERE ts>=? GROUP BY b, type", (start, bucket, start)):
        if 0 <= r[0] < n and r[1] in grp:
            series["data"][grp[r[1]]][r[0]] += r[2]
    s["series"] = series
    s["series_minute"] = [0] * 30
    for r in db.execute(f"SELECT CAST((?-ts)/60 AS INT) m, count(*) FROM events WHERE ts>=? AND {T} GROUP BY m", (now, now - 1800)):
        if 0 <= r[0] < 30:
            s["series_minute"][29 - r[0]] = r[1]
    heat = [[0] * 24 for _ in range(7)]
    for r in db.execute("SELECT (CAST(strftime('%w',ts,'unixepoch') AS INT)+6)%7 d, CAST(strftime('%H',ts,'unixepoch') AS INT) h, count(*) "
                        f"FROM events WHERE ts>=? AND {T} GROUP BY d,h", (now - 7 * 86400,)):
        heat[r[0]][r[1]] = r[2]
    s["heat"] = heat

    # thông tin đăng nhập
    A = "type IN ('failed','login') AND ts>=?"
    s["top_users"] = q(f"SELECT user, count(*) count FROM events WHERE {A} GROUP BY user ORDER BY count DESC LIMIT 10", since)
    s["top_passwords"] = q(f"SELECT pass password, count(*) count FROM events WHERE {A} GROUP BY pass ORDER BY count DESC LIMIT 10", since)
    s["top_combos"] = q(f"SELECT user||' : '||pass combo, count(*) count FROM events WHERE {A} GROUP BY user, pass ORDER BY count DESC LIMIT 10", since)
    s["pw_distinct"] = q1(f"SELECT count(DISTINCT pass) FROM events WHERE {A}", since)
    s["user_distinct"] = q1(f"SELECT count(DISTINCT user) FROM events WHERE {A}", since)
    L = [0] * 21
    for r in db.execute(f"SELECT min(length(pass),20) l, count(*) FROM events WHERE {A} GROUP BY l", (since,)):
        L[r[0] or 0] += r[1]
    s["pw_lengths"] = L
    s["working_creds"] = q("SELECT user||' : '||pass combo, count(*) count FROM events WHERE type='login' AND ts>=? GROUP BY user, pass ORDER BY count DESC LIMIT 6", since)

    # sau khi vào shell
    s["commands"] = q("SELECT detail cmd, count(*) count FROM events WHERE type='cmd' AND ts>=? GROUP BY detail ORDER BY count DESC LIMIT 12", since)
    s["recent_commands"] = q("SELECT e.ts, e.ip, e.session, e.detail cmd, i.cc, i.asn FROM events e LEFT JOIN ips i USING(ip) "
                             "WHERE e.type='cmd' ORDER BY e.id DESC LIMIT 160")
    dl = []
    for r in q("SELECT detail, type, count(*) count, max(ts) last FROM events WHERE type IN ('download','upload') AND ts>=? GROUP BY detail ORDER BY last DESC LIMIT 10", since):
        d = json.loads(r["detail"] or "{}")
        dl.append({"url": defang(d.get("url")), "sha": d.get("sha"), "kind": r["type"], "count": r["count"], "last": r["last"]})
    s["malware"] = dl
    s["tunnel_targets"] = q("SELECT detail target, count(*) count FROM events WHERE type='tunnel' AND ts>=? GROUP BY detail ORDER BY count DESC LIMIT 6", since)

    # ai tấn công
    s["clients"] = q("SELECT coalesce(client,'(no banner sent)') client, count(*) count FROM sessions WHERE ts>=? GROUP BY client ORDER BY count DESC LIMIT 8", since)
    s["hassh"] = q("SELECT hassh, max(client) client, count(*) count FROM sessions WHERE ts>=? AND hassh IS NOT NULL GROUP BY hassh ORDER BY count DESC LIMIT 5", since)
    s["countries"] = q("SELECT coalesce(i.cc,'??') cc, coalesce(i.country,'Unknown') country, count(*) count FROM sessions x LEFT JOIN ips i USING(ip) "
                       "WHERE x.ts>=? GROUP BY i.cc ORDER BY count DESC LIMIT 60", since)
    s["asns"] = q("SELECT coalesce(i.asn,'?') asn, count(*) count FROM sessions x LEFT JOIN ips i USING(ip) WHERE x.ts>=? GROUP BY i.asn ORDER BY count DESC LIMIT 8", since)
    s["top_ips"] = q("SELECT x.ip, count(*) count, i.cc, i.asn, i.first, i.last, "
                     "(SELECT count(DISTINCT date(ts,'unixepoch')) FROM sessions WHERE ip=x.ip) days "
                     "FROM sessions x LEFT JOIN ips i USING(ip) WHERE x.ts>=? GROUP BY x.ip ORDER BY count DESC LIMIT 10", since)
    s["sources"] = [[r["lon"], r["lat"], r["c"]] for r in db.execute(
        "SELECT round(i.lon,1) lon, round(i.lat,1) lat, count(*) c FROM sessions x JOIN ips i USING(ip) "
        "WHERE x.ts>=? AND i.lat IS NOT NULL GROUP BY 1,2", (since,))]

    # kỷ lục mọi thời điểm
    rd = db.execute(f"SELECT date(ts,'unixepoch') d, count(*) c FROM events WHERE {T} GROUP BY d ORDER BY c DESC LIMIT 1").fetchone()
    pi = db.execute("SELECT ip, count(DISTINCT date(ts,'unixepoch')) d FROM sessions GROUP BY ip ORDER BY d DESC, count(*) DESC LIMIT 1").fetchone()
    bh = db.execute(f"SELECT ip, strftime('%Y-%m-%d %H',ts,'unixepoch') h, count(*) c FROM events WHERE {T} GROUP BY ip, h ORDER BY c DESC LIMIT 1").fetchone()
    s["records"] = {
        "record_day": {"day": rd[0], "count": rd[1]} if rd else None,
        "persistent_ip": {"ip": pi[0], "days": pi[1], "cc": (ip_cache.get(pi[0]) or {}).get("cc") or q1("SELECT cc FROM ips WHERE ip=?", pi[0])} if pi else None,
        "busiest_hour_ip": {"ip": bh[0], "count": bh[2]} if bh else None,
        "all_ips": q1("SELECT count(*) FROM ips"),
        "all_passwords": q1("SELECT count(DISTINCT pass) FROM events WHERE type IN ('failed','login')"),
        "all_sessions": q1("SELECT count(*) FROM sessions"),
    }
    s["total_all"] = q1(f"SELECT count(*) FROM events WHERE {T}")
    s["first_ts"] = q1("SELECT min(ts) FROM sessions")
    s["last_hit"] = q1(f"SELECT max(ts) FROM events WHERE {T}")
    s["recent"] = feed_rows("ORDER BY e.id DESC LIMIT 80")
    return s


def feed_rows(tail, *a):
    return q("SELECT e.id, e.ts, e.type, e.ip, e.user, e.pass pw, e.detail, s.client, i.cc, i.country, i.city, i.lat, i.lon, i.asn "
             "FROM events e LEFT JOIN ips i USING(ip) LEFT JOIN sessions s USING(session) "
             f"WHERE e.type IN {FEED_TYPES} " + tail, *a)


_cache = {}


def cached_stats(rng):
    hit = _cache.get(rng)
    if hit and time.time() - hit[0] < 5:
        return hit[1]
    t = time.time()
    body = json.dumps(stats(rng), separators=(",", ":"), default=str).encode()
    _cache[rng] = (time.time(), body, gzip.compress(body, 6))
    if time.time() - t > 0.5:
        log(f"stats {rng} chậm: {time.time() - t:.2f}s")
    return body


# ------------------------------------------------------------------ HTTP
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
SEC_HEADERS = {
    "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY", "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin", "Server": "telemetry",
}
static_files = {}


def load_static():
    for p in STATIC.rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            ctype = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
                ctype += "; charset=utf-8"
            rel = "/" + str(p.relative_to(STATIC))
            static_files[rel] = (ctype, data, gzip.compress(data, 9), '"' + hashlib.sha256(data).hexdigest()[:16] + '"')
    static_files["/"] = static_files["/index.html"]


sse_clients = {}   # queue -> client ip


async def send(w, status, headers, body=b"", head=False):
    h = {**SEC_HEADERS, **headers, "Content-Length": str(len(body))}
    w.write((f"HTTP/1.1 {status}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode())
    if not head:
        w.write(body)
    await w.drain()


async def handle_http(reader, writer):
    try:
        while True:
            try:
                raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
                return
            lines = raw.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) != 3:
                return
            method, target, _ = parts
            hdr = {}
            for l in lines[1:]:
                if ":" in l:
                    k, v = l.split(":", 1)
                    hdr[k.strip().lower()] = v.strip()
            if method not in ("GET", "HEAD"):
                await send(writer, "405 Method Not Allowed", {"Allow": "GET, HEAD"})
                continue
            url = urlsplit(target)
            gz = "gzip" in hdr.get("accept-encoding", "")
            head = method == "HEAD"
            if url.path == "/events":
                await sse(writer, hdr.get("cf-connecting-ip") or "local")
                return
            if url.path == "/api/stats":
                rng = (parse_qs(url.query).get("range") or ["24h"])[0]
                if rng not in RANGES:
                    await send(writer, "400 Bad Request", {"Content-Type": "text/plain"}, b"bad range")
                    continue
                body = cached_stats(rng)
                _, plain, zipped = _cache[rng]
                h = {"Content-Type": "application/json", "Cache-Control": "no-store"}
                if gz:
                    h["Content-Encoding"] = "gzip"
                await send(writer, "200 OK", h, zipped if gz else plain, head)
            elif url.path == "/healthz":
                await send(writer, "200 OK", {"Content-Type": "text/plain"}, b"ok", head)
            elif url.path in static_files:
                ctype, data, zipped, etag = static_files[url.path]
                if hdr.get("if-none-match") == etag:
                    await send(writer, "304 Not Modified", {"ETag": etag})
                    continue
                h = {"Content-Type": ctype, "ETag": etag,
                     "Cache-Control": "public, max-age=86400" if url.path.startswith("/vendor/") else "no-cache"}
                if gz:
                    h["Content-Encoding"] = "gzip"
                await send(writer, "200 OK", h, zipped if gz else data, head)
            else:
                await send(writer, "404 Not Found", {"Content-Type": "text/plain"}, b"not found", head)
            if hdr.get("connection", "").lower() == "close":
                return
    except ConnectionError:
        pass
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass


async def sse(writer, cip):
    if len(sse_clients) >= MAX_SSE or sum(1 for v in sse_clients.values() if v == cip) >= MAX_SSE_PER_IP:
        await send(writer, "503 Service Unavailable", {"Content-Type": "text/plain", "Retry-After": "30"}, b"busy")
        return
    qu = asyncio.Queue(maxsize=200)
    sse_clients[qu] = cip
    try:
        writer.write(("HTTP/1.1 200 OK\r\n" + "".join(f"{k}: {v}\r\n" for k, v in SEC_HEADERS.items()) +
                      "Content-Type: text/event-stream\r\nCache-Control: no-cache, no-transform\r\n"
                      "X-Accel-Buffering: no\r\nConnection: keep-alive\r\n\r\nretry: 5000\n\n").encode())
        await writer.drain()
        while True:
            try:
                msg = await asyncio.wait_for(qu.get(), 20)
                writer.write(b"data: " + msg + b"\n\n")
            except asyncio.TimeoutError:
                writer.write(b": ping\n\n")
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        sse_clients.pop(qu, None)


def broadcast(events):
    for ev in events:
        msg = json.dumps({"kind": "event", "event": ev}, separators=(",", ":"), default=str).encode()
        for qu in list(sse_clients):
            try:
                qu.put_nowait(msg)
            except asyncio.QueueFull:
                pass


async def ingest_loop():
    global BACKFILL
    t = time.time()
    n = ingest_once()
    log(f"backfill: {n} dòng log trong {time.time() - t:.1f}s; {q1('SELECT count(*) FROM events')} event, {q1('SELECT count(*) FROM ips')} IP")
    BACKFILL = False
    while True:
        await asyncio.sleep(1)
        try:
            ingest_once()
        except Exception as e:  # noqa: BLE001
            log("ingest lỗi:", repr(e))
        if live_queue:
            evs = live_queue[:]
            live_queue.clear()
            broadcast(evs)


async def main():
    load_static()
    asyncio.create_task(ingest_loop())
    srv = await asyncio.start_server(handle_http, "0.0.0.0", PORT, limit=16 * 1024, backlog=256)
    log(f"listening :{PORT}; geoip city={'ok' if geo_city else 'none'} asn={'ok' if geo_asn else 'none'}; exclude={sorted(EXCLUDE)}")
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
