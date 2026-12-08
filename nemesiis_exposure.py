#!/usr/bin/env python3
"""NemesIIS (CVE-2026-142748) exposure check: fingerprints IIS + ASP.NET Framework.

Non-intrusive: sends only benign GETs. It does not exploit anything; a positive
result means "affected platform present", to be confirmed by host-side patch check.
Verdicts: LIKELY_EXPOSED (ASP.NET Framework handles requests), POSSIBLE_ASPNET (only the ':' 400
signal, no IIS hint: could be a WAF/proxy), ASPNET_CORE (not affected), IIS_ONLY, NOT_DETECTED,
UNREACHABLE (no HTTP response), TLS_LEGACY_UNSUPPORTED (server needs a TLS version/cipher the local
OpenSSL refuses: rescan from another host), ERROR (bad input).
Exit: 1 any LIKELY_EXPOSED/POSSIBLE_ASPNET, else 3 any ERROR/TLS_LEGACY_UNSUPPORTED, else 0; 130 on Ctrl-C.
Output in --outdir: index_<ts>.csv (one row per target) and per target <ts>_<target>_<id>.json
(all probes) + .http.txt (requests as sent, responses rebuilt from parsed headers; body_sha256
covers the bytes received). TLS is not verified. URL userinfo is ignored, never sent. Paths shaped
like the exploit (quotes, line breaks, dot runs, %u, cookieless segments) are refused, also in redirects.
--resolve follows curl: HOST:PORT:ADDR applies to that port only, HOST:ADDR to all; IPv6 in [].
Python 3.9+, stdlib only.
"""
import argparse, csv, hashlib, ipaddress, json, os, re, socket, ssl, sys, threading, uuid, zlib
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import suppress
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
from urllib.parse import quote, unquote, urljoin, urlsplit

UA = "Mozilla/5.0 (compatible; exposure-check)"
IIS_OS = {"7.5": "2008 R2", "8.0": "2012", "8.5": "2012 R2", "10.0": "2016/2019/2022/2025"}
YSOD = re.compile(r"Server Error in '[^']*' Application|System\.Web\.HttpException|ASP\.NET is configured|Version Information:\s*Microsoft \.NET Framework|potentially dangerous Request\.Path", re.I)
WEBFORMS = re.compile(r'name="__VIEWSTATE|name="__EVENTVALIDATION|/(?:Web|Script)Resource\.axd\?d=', re.I)
FW_COOKIE = re.compile(r"(?:^|[\s,])(ASP\.NET_SessionId|\.ASPXAUTH|\.ASPXANONYMOUS|__AntiXsrfToken)=", re.I)
REDIRECTS = (301, 302, 303, 307, 308)
BODY_MAX = 262144
SAFE = "".join(map(chr, range(33, 127)))
# never send the CVE's request shapes (quotes, line breaks, dot runs, %u, cookieless segment, WinSxS), even if a target or redirect has them
EXPLOITY = re.compile(r"['\"\u2018-\u201f\uff02\uff07\x00-\x1f\x7f-\x9f\u2028\u2029\\]|%u|winsxs|(?:^|/)\.+(?:/|$)|/\([a-z]\(", re.I)
# OpenSSL 4 renamed the SSLV3_/TLSV1_ alert reasons to TLS_
TLS_LEGACY = {"UNSUPPORTED_PROTOCOL", "NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE", "WRONG_SSL_VERSION", "VERSION_TOO_LOW",
              "SSLV3_ALERT_HANDSHAKE_FAILURE", "TLS_ALERT_HANDSHAKE_FAILURE", "TLSV1_ALERT_PROTOCOL_VERSION", "TLS_ALERT_PROTOCOL_VERSION"}
FIELDS = ("ts", "target", "verdict", "iis_version", "windows_server", "signals", "hints", "error", "evidence")
STOP = threading.Event()
CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
CTX.check_hostname, CTX.verify_mode = False, ssl.CERT_NONE
# unpatchable 2008 R2/2012 hosts often only speak TLS 1.0
CTX.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
with suppress(ssl.SSLError):
    CTX.set_ciphers("ALL:@SECLEVEL=0")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clean(s):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", lambda m: f"\\x{ord(m.group()):02x}", s)


def hget(p, name):
    return ", ".join(v for k, v in p.get("headers", []) if k.lower() == name)


def is_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def hostname(h):
    h = h.encode("idna").decode().lower()
    if not (is_ip(h) or re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?", h)):
        raise ValueError(f"invalid host: {h!r}")
    return h


def endpoint(url, resolve):
    if re.search(r"[\x00-\x20\x7f-\x9f\\]", url):
        raise ValueError(f"control character, space or backslash in URL: {url!r}")
    if "://" not in url:
        url = ("https://" if re.match(r"[^/]*:443(?:/|$)", url) else "http://") + url
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError(f"unsupported URL: {url}")
    if any(EXPLOITY.search(x) for x in (u.path, u.query, unquote(u.path), unquote(u.query))):
        raise ValueError(f"refused path shape: {url}")
    # http.sys answers "Invalid Hostname" to a trailing-dot Host header
    host, port = hostname(u.hostname).rstrip("."), u.port or (443 if u.scheme == "https" else 80)
    hosthdr = f"[{host}]" if ":" in host else host
    if port != (443 if u.scheme == "https" else 80):
        hosthdr += f":{port}"
    path = quote(u.path or "/", safe=SAFE)
    last = path.rsplit("/", 1)[1]
    prefix = path if not last else (path[: -len(last)] if "." in last else path + "/")
    return {"scheme": u.scheme, "host": host, "port": port, "hosthdr": hosthdr, "prefix": prefix,
            "sni": None if is_ip(host) else host, "connect": resolve.get((host, port), resolve.get((host, None), host)),
            "path": path + (f"?{quote(u.query, safe=SAFE)}" if u.query else "")}


def kill(s):
    with suppress(OSError):
        s.shutdown(socket.SHUT_RDWR)


def fetch(ep, path, timeout):
    if STOP.is_set():
        raise KeyboardInterrupt
    hdrs = [("Host", ep["hosthdr"]), ("User-Agent", UA), ("Accept", "*/*"), ("Connection", "close")]
    ip = f"[{ep['connect']}]" if ":" in ep["connect"] else ep["connect"]
    p = {"ts": now(), "url": f"{ep['scheme']}://{ep['hosthdr']}{path}", "connect": f"{ip}:{ep['port']}",
         "raw_request": f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs)}
    try:
        sock = socket.create_connection((ep["connect"], ep["port"]), timeout=timeout)
    except OSError as e:
        p.pop("raw_request")
        return {**p, "error": repr(e), "connect_failed": True}
    # shutdown via a dup: http.client closes its socket object early on Connection: close
    killer = sock.dup()
    # per-recv timeouts alone never stop a server that drips bytes
    watchdog = threading.Timer(timeout * 2, kill, (killer,))
    watchdog.start()
    try:
        if ep["scheme"] == "https":
            try:
                sock = CTX.wrap_socket(sock, server_hostname=ep["sni"])
            except OSError as e:
                p.pop("raw_request")
                return {**p, "error": repr(e), "connect_failed": True, "tls_legacy": getattr(e, "reason", None) in TLS_LEGACY}
            p["tls"] = {"version": sock.version(), "cipher": sock.cipher()[0],
                        "cert_sha256": hashlib.sha256(sock.getpeercert(binary_form=True) or b"").hexdigest()}
        conn = HTTPConnection(ep["host"], ep["port"])
        conn.sock = sock
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        for k, v in hdrs:
            conn.putheader(k, v)
        conn.endheaders()
        r = conn.getresponse()
        raw, p["truncated"] = b"", False
        try:
            while len(raw) < BODY_MAX and (chunk := r.read(8192)):
                raw += chunk
            p["truncated"] = len(raw) >= BODY_MAX or watchdog.finished.is_set()
        except (OSError, HTTPException):
            p["truncated"] = True
    except Exception as e:
        return {**p, "error": repr(e)}
    finally:
        watchdog.cancel()
        killer.close()
        sock.close()
    data = raw
    # some servers compress even without Accept-Encoding; 47 = gzip or zlib header
    if (r.getheader("content-encoding") or "").lower() in ("gzip", "x-gzip", "deflate"):
        with suppress(zlib.error):
            data = zlib.decompressobj(47).decompress(raw, BODY_MAX)
    cs = re.search(r"charset=([\w-]+)", r.getheader("content-type", ""))
    try:
        body = data.decode(cs.group(1) if cs else "utf-8")
    except (LookupError, UnicodeDecodeError):
        body = data.decode("latin-1")
    p.update(status=r.status, reason=r.reason, headers=r.getheaders(), body=body[:65536], body_bytes=len(raw),
             body_sha256=hashlib.sha256(raw).hexdigest(), ts_response=now(),
             raw_response=f"HTTP/{r.version // 10}.{r.version % 10} {r.status} {r.reason}\r\n"
             + "".join(f"{k}: {v}\r\n" for k, v in r.getheaders()) + "\r\n" + body[:4000])
    return p


def check(target, timeout, resolve):
    ep = endpoint(target, resolve)
    rnd = uuid.uuid4().hex[:12]
    probes, strong, weak = {}, set(), set()

    url = f"{ep['scheme']}://{ep['hosthdr']}{ep['path']}"
    p = probes["root"] = fetch(ep, ep["path"], timeout)
    for hop in range(1, 4):
        loc = hget(p, "location")
        if p.get("status") not in REDIRECTS or not loc:
            break
        try:
            url = urljoin(url, loc)
            nxt = endpoint(url, resolve)
        except ValueError:
            weak.add(f"redirect-invalid:{clean(loc)}")
            break
        if nxt["host"] != ep["host"]:
            weak.add(f"redirect-offhost:{nxt['hosthdr']}")
            break
        weak.add(f"redirect:{url}")
        p = probes[f"root{hop}"] = fetch(nxt, nxt["path"], timeout)
        # keep probing the endpoint that answered if the redirect target is dead
        if p.get("connect_failed"):
            break
        ep = nxt

    base = ep["prefix"]
    for key, rel in (("aspx", f"{rnd}.aspx"), ("webresource", "WebResource.axd"), ("trace", "trace.axd"),
                     ("badchar", f"{rnd}:"), ("control", rnd)):
        probes[key] = {} if probes["root"].get("connect_failed") else fetch(ep, base + rel, timeout)

    for key, p in probes.items():
        if "status" not in p:
            continue
        server, loc = hget(p, "server"), hget(p, "location")
        if m := re.search(r"Microsoft-IIS/([\d.]+)", server):
            weak.add(f"iis:{m.group(1)}")
        if server.startswith("Microsoft-HTTPAPI"):
            weak.add("httpapi:invalid-hostname" if "Invalid Hostname" in p["body"] else "httpapi")
        if "asp.net" in hget(p, "x-powered-by").lower():
            weak.add("x-powered-by:asp.net")
        if "kestrel" in server.lower() or ".AspNetCore." in hget(p, "set-cookie"):
            weak.add("aspnetcore")
        for h in ("x-aspnet-version", "x-aspnetmvc-version"):
            if v := hget(p, h):
                strong.add(f"{h}:{clean(v)}")
        if YSOD.search(p["body"]):
            strong.add(f"aspnet-error-page:{key}")
        if "aspxerrorpath=" in loc:
            strong.add(f"aspxerrorpath-redirect:{key}")
        for c in FW_COOKIE.findall(hget(p, "set-cookie")):
            strong.add(f"cookie:{c}")
        if key.startswith("root") and WEBFORMS.search(p["body"]):
            strong.add("webforms-markup")
    t, b, c = probes["trace"], probes["badchar"], probes["control"]
    if t.get("status") == 403 and "trace error" in t["body"].lower():
        strong.add("trace.axd-handler")
    # ASP.NET request validation rejects ':' in the path; status survives customErrors and httpErrors Replace
    if b.get("status") == 400 and c.get("status") not in (None, 400) and not hget(b, "server").startswith("Microsoft-HTTPAPI"):
        strong.add(f"request-validation:400/{c['status']}")

    iis = next((s.split(":")[1] for s in weak if s.startswith("iis:")), None)
    iis_hint = bool(iis) or any(s.startswith(("httpapi", "x-powered-by")) for s in weak)
    only_rv = bool(strong) and all(s.startswith("request-validation") for s in strong)
    tls = {k: p for k, p in probes.items() if p.get("tls_legacy")}
    weak.update(f"tls-legacy:{k}" for k in tls)
    verdict = ("POSSIBLE_ASPNET" if only_rv and not iis_hint
               else "LIKELY_EXPOSED" if strong
               else "TLS_LEGACY_UNSUPPORTED" if tls
               else "UNREACHABLE" if not any("status" in p for p in probes.values())
               else "ASPNET_CORE" if "aspnetcore" in weak
               else "IIS_ONLY" if iis_hint
               else "NOT_DETECTED")
    res = {"target": target, "effective_base": f"{ep['scheme']}://{ep['hosthdr']}{base}", "ts": now(), "verdict": verdict,
           "iis_version": iis, "windows_server": IIS_OS.get(iis), "signals": sorted(strong), "hints": sorted(weak),
           "probes": {k: p for k, p in probes.items() if p}}
    if verdict == "TLS_LEGACY_UNSUPPORTED":
        p = next(iter(tls.values()))
        res["error"] = f"{p['url']}: {p['error']} (local {ssl.OPENSSL_VERSION})"
    elif verdict == "UNREACHABLE":
        res["error"] = probes["root"]["error"]
    return res


def write(path, text):
    with open(path + ".tmp", "w", encoding="utf-8", errors="backslashreplace") as fh:
        fh.write(text)
    os.replace(path + ".tmp", path)


def run(t, a, resolve):
    try:
        res = check(t, a.timeout, resolve)
    except Exception as e:
        res = {"target": t, "ts": now(), "verdict": "ERROR", "error": repr(e), "iis_version": None,
               "windows_server": None, "signals": [], "hints": [], "probes": {}}
    name = re.sub(r"[-:]", "", res["ts"])[:15] + "Z_" + re.sub(r"[^A-Za-z0-9.-]+", "_", t).strip("_")[:80] + "_" + uuid.uuid4().hex[:6]
    base = os.path.join(a.outdir, name)
    write(base + ".http.txt", "".join(
        f"### {p['ts']} [{k}] {p['url']}" + (f" (connect {p['connect']})" if "connect" in p else "") + "\n"
        + p.get("raw_request", "") + "\n" + p.get("raw_response", p.get("error", "")) + "\n\n" for k, p in res["probes"].items()))
    write(base + ".json", json.dumps(res, indent=2))
    return {"ts": res["ts"], "target": clean(t), "verdict": res["verdict"], "iis_version": res["iis_version"] or "",
            "windows_server": res["windows_server"] or "", "signals": ",".join(res["signals"]), "hints": ",".join(res["hints"]),
            "error": res.get("error", ""), "evidence": name + ".json"}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="*", help="base URLs, e.g. https://host or http://host:8080/app/ (no scheme = http)")
    ap.add_argument("-f", "--file", help="file with one URL per line (# comments)")
    ap.add_argument("-o", "--outdir", default="evidence/scan")
    ap.add_argument("-t", "--timeout", type=float, default=10, help="socket timeout; a probe is aborted after 2x this")
    ap.add_argument("-w", "--workers", type=int, default=8)
    ap.add_argument("--jsonl", action="store_true", help="print one JSON object per target instead of text")
    ap.add_argument("--resolve", action="append", default=[], metavar="HOST[:PORT]:ADDR",
                    help="connect to ADDR for HOST (only on PORT if given), keeping HOST as Host header and SNI")
    a = ap.parse_args()
    sys.stdout.reconfigure(errors="backslashreplace")
    targets = list(a.targets)
    if a.file:
        with open(a.file, encoding="utf-8-sig") as fh:
            targets += [s for s in map(str.strip, fh) if s and not s.startswith("#")]
    if not targets:
        ap.error("no targets")
    if a.timeout <= 0:
        ap.error("timeout must be > 0")
    resolve = {}
    for r in a.resolve:
        m = re.fullmatch(r"([^:\[\]]+):(?:(\d{1,5}):)?(\[[^\]]+\]|[^:]+)", r)
        try:
            ok = m and is_ip(m[3].strip("[]")) and (":" in m[3]) == m[3].startswith("[")
            key = ok and (hostname(m[1]).rstrip("."), int(m[2]) if m[2] else None)
        except ValueError:
            ok = False
        if not ok:
            ap.error(f"--resolve {r}: expected HOST:ADDR or HOST:PORT:ADDR, IPv6 as [ADDR]")
        resolve[key] = m[3].strip("[]")
    os.makedirs(a.outdir, exist_ok=True)
    verdicts = []
    ex = ThreadPoolExecutor(max(1, a.workers))
    futs = {ex.submit(run, t, a, resolve) for t in targets}
    with open(os.path.join(a.outdir, f"index_{re.sub(r'[-:]', '', now())[:15]}Z_{uuid.uuid4().hex[:6]}.csv"), "w",
              newline="", encoding="utf-8") as fh:
        idx = csv.DictWriter(fh, FIELDS)
        idx.writeheader()

        def record(row):
            verdicts.append(row["verdict"])
            idx.writerow(row)
            fh.flush()
            print(json.dumps(row) if a.jsonl else
                  f"{row['ts']}  {row['verdict']:<22} {row['target']}  IIS={row['iis_version'] or None} ({row['windows_server'] or None})  "
                  f"signals={row['signals'] or '-'}  hints={row['hints'] or '-'}" + (f"  {row['error']}" if row["error"] else ""), flush=True)

        try:
            while futs:
                # timed wait: lock waits without timeout ignore Ctrl-C on Windows
                for f in wait(futs, 1, FIRST_COMPLETED).done:
                    record(f.result())
                    futs.discard(f)
        except KeyboardInterrupt:
            STOP.set()
            ex.shutdown(cancel_futures=True)
            for f in futs:
                if not f.cancelled() and f.exception() is None:
                    record(f.result())
            print(f"interrupted after {len(verdicts)}/{len(targets)} targets; index and evidence files written so far are complete", file=sys.stderr)
            return 130
    ex.shutdown()
    return 1 if {"LIKELY_EXPOSED", "POSSIBLE_ASPNET"} & set(verdicts) else 3 if {"ERROR", "TLS_LEGACY_UNSUPPORTED"} & set(verdicts) else 0


if __name__ == "__main__":
    sys.exit(main())
