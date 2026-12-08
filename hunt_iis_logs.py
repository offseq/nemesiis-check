#!/usr/bin/env python3
"""Hunt IIS W3C and HTTP.sys HTTPERR logs for NemesIIS (CVE-2026-142748) request shapes.

HIGH   Azure WAF custom rule CVE2026142748, regexes verbatim: Azure:FrontDoor, Azure:AppGwV3[n] (CRS 3.2,
       DRS 2.x), Azure:AppGwModSec[n] (CRS 3.1); Corelight Code_Injection_Path, sid 7709907/7709908 equivalents.
MEDIUM Corelight Suspicious_Path (noncanonical dot dir + Unicode quote), sid 7709904/7709905/7709906;
       Azure:plus-as-space (an Azure regex matches only if '+' in a raw URI is read as a space).
LOW    single weak indicators: noncanonical dot dir, Unicode quote in path, WinSxS segment,
       VB keyword, backslash traversal.

Inputs: files, globs or directories (recursive); .gz/.bz2/.zip read transparently. Fields come from
each #Fields header, so mid-file restarts, custom field sets, central W3C (s-sitename) and HTTPERR layouts
all parse. HTTPERR matters: http.sys rejects encoded CR/LF/NUL and %u in the path with 400 before IIS logs
anything. With --json-field, lines starting with '{' are JSON (e.g. Front Door, Cloudflare exports) and the
named field is checked as a raw request URI. Records without a date are always scanned, even with --since.
Exit: 1 HIGH hit(s); else 3 if coverage is incomplete (missing path, unreadable file, no records,
over-long line truncated); else 0. 2 = usage.
Python 3.9+, stdlib only.
"""
import argparse, bz2, glob, gzip, json, os, re, sys, zipfile, zlib
from collections import Counter, defaultdict
from urllib.parse import unquote_to_bytes

# Verbatim from the Microsoft Azure WAF custom rules (2026-12-08); non-ASCII written as \\uXXXX.
AFD = [
    r'(["\x93\x94]|\u201c|\u201d|\uff02|%u(0022|201[cd]|ff02))\s*(,|\uff0c|%u(002|ff0)c)\s*(\d|\uff10|\uff11|\uff12|\uff13|\uff14|\uff15|\uff16|\uff17|\uff18|\uff19|%u(003|ff1)\d)+((u|%u00[57]5)?([sil]|%u00([46][9c]|[57]3))|[%&]|%u002[56])?\s*(\)|\uff09|%u(002|ff0)9)\s*([\0\r\n\x85]|\u0085|\u2028|\u2029|%u(000[0ad]|0085|202[89]))',
]
APPGW_V3 = [
    r'(?i)%u(0022|201[cd]|ff02)[\s\v]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\v]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|(u|%u00[57]5)?([ils]|%u00([46][9c]|[57]3))|%u002[56])?[\s\v]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\v]*%u(000[0ad]|0085|202[89])',
    r'(["\x93\x94]|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3)[\s\v]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\v]*%u(000[0ad]|0085|202[89]))',
    r'(["\x93\x94]|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils])?[\s\v]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\v]*%u(000[0ad]|0085|202[89]))',
    r'["\x93\x94][\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|(u|%u00[57]5)?([ils]|%u00([46][9c]|[57]3))|%u002[56]))?[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'%(?i:u(0022|201[cd]|ff02)[\s\v]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\v]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'%(?i:u(0022|201[cd]|ff02)[\s\v]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\v]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|%u002[56]|(u|%u00[57]5)?[ils])?)[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'(\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'(\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils]))?[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
]
APPGW_MODSEC = [
    r'(?i:([\x22\x93]|%u(0022|ff02|201[cd]))[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+(u|%u00[57]5)?%u00([46][9c]|[57]3)[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
    r'(\x94|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3)[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
    r'%(?i:u(0022|201[cd]|ff02)[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'(\x93|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'([\x22\x94]|\xef\xbc\x82)[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'(?i:([\x22\x93]|%u(0022|ff02|201[cd]))[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|%u002[56]|(u|%u00[57]5)?[ils])?[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
    r'(\x94|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils])?[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
    r'%(?i:u(0022|201[cd]|ff02)[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|%u002[56]|(u|%u00[57]5)?[ils])?)[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'(\x93|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils]))?[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'([\x22\x94]|\xef\xbc\x82)[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils]))?[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
]

RX_AFD = [re.compile(p, re.ASCII) for p in AFD]
RX_APPGW = [(f"AppGwV3[{i}]", re.compile(p.encode())) for i, p in enumerate(APPGW_V3)] + \
           [(f"AppGwModSec[{i}]", re.compile(p.encode())) for i, p in enumerate(APPGW_MODSEC)]
QUOTEISH = re.compile(rb'["\x93\x94]|\xef\xbc\x82|\xe2\x80[\x9c\x9d]|%u', re.I)

PCT = re.compile(rb"%([uU][0-9a-fA-F]{4}|[0-9a-fA-F]{2})")
NONCANON = re.compile(rb"[/\\](?:\.\.\x20+|\.{3,}\x20*)[/\\]")
UQUOTE = re.compile(rb"\xe2\x80[\x9c\x9d]|\xef\xbc\x82")
GENPUNCT = re.compile(rb"\xe2\x80[\x80-\xbf]")
VB = re.compile(rb"shared[ \t]+sub[ \t]+new|#end[ \t]+externalsource", re.I)
VB_SHARED = re.compile(rb"shared\s+sub\b", re.I)  # with VB_END: linear form of shared\s+sub\b.*\bend\s+sub
VB_END = re.compile(rb"\bend\s+sub", re.I)
WINSXS = re.compile(rb"[/\\]winsxs(?:[/\\]|$)", re.I)
BSLASH = re.compile(rb"\.\.\?\\\.\.|^\\\.\.")
AUTHORITY = re.compile(rb"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/?]*")
PREFILTER = re.compile(rb'[%"\\\x80-\xff]|\.\.|(?i:shared|#end|winsxs)')  # every rule needs one of these
CTRL = re.compile(r"[\x00-\x1f\x7f]")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")

ALIASES = {"uri-stem": "cs-uri-stem", "uri-querystring": "cs-uri-query", "clientip": "c-ip",
           "date-utc": "date", "time-utc": "time", "status": "sc-status", "method": "cs-method",
           "serverport": "s-port", "x-forwarded-for": "cs(x-forwarded-for)"}
RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
LOGNAME = re.compile(r"\.(log|txt|json|jsonl|ndjson)(\.\d+)?(\.(gz|bz2))?$|\.(gz|bz2|zip)$", re.I)


def pct_decode(b, passes=1, pct_u=False):
    for _ in range(passes):
        n = PCT.sub(lambda m: chr(int(m.group(1)[1:], 16)).encode("utf-8", "surrogatepass")
                    if len(m.group(1)) == 5 else bytes([int(m.group(1), 16)]), b) if pct_u else unquote_to_bytes(b)
        if n == b:
            break
        b = n
    return b


def variants(field):
    """Byte forms of a logged stem; IIS writes raw non-ASCII request bytes and U+0085 as cp1252 mojibake."""
    try:
        text = field.decode("utf-8")
    except UnicodeDecodeError:  # ANSI log (logInUTF8=false)
        return [field.decode("cp1252", "replace").encode("utf-8"), field]
    try:
        r = text.encode("cp1252")
        r.decode("utf-8")
    except UnicodeError:
        return [field]
    return [field, r] if r != field else [field]


def views(rec):
    """Azure-equivalent (double URL-decoded) path views, full-URI views and decoded query."""
    if rec["kind"] == "w3c":
        # IIS already decoded the stem once and writes spaces (and %2B) as '+'
        paths = [pct_decode(v.replace(b"+", b" ")) for v in variants(rec["stem"])]
        q = b"" if rec["query"] == b"-" else pct_decode(rec["query"].replace(b"+", b" "), 2)
    else:
        path, sep, query = AUTHORITY.sub(b"", rec["uri"]).partition(b"?")
        paths = [pct_decode(path, 2)]  # raw wire form: '+' in a path is a literal plus
        q = pct_decode(query.replace(b"+", b" "), 2) if sep else b""
    return paths, [p + b"?" + q if q else p for p in paths], q


def detect(rec):
    if not PREFILTER.search(rec["stem"] + rec["query"] if rec["kind"] == "w3c" else rec["uri"]):
        return set(), []
    paths, uris, query = views(rec)
    hits = set()
    for u in uris:
        if QUOTEISH.search(u):
            hits.update(("HIGH", "Azure:" + n) for n, rx in RX_APPGW if rx.search(u))
            if any(rx.search(t) for t in {u.decode("utf-8", "replace").lower(), u.decode("latin-1").lower()}
                   for rx in RX_AFD):
                hits.add(("HIGH", "Azure:FrontDoor"))
        m = VB_SHARED.search(u)
        if m and VB_END.search(u, m.end()):
            hits.add(("HIGH", "Corelight:sid7709907-vb-shared-sub"))
        elif VB.search(u):
            hits.add(("LOW", "vb-keyword"))
    # Azure's UrlDecode maps '+' to space; in a raw path '+' is literal, so only a probe, not a breakout
    if rec["kind"] != "w3c" and not any(h[0] == "HIGH" for h in hits) and b"+" in rec["uri"]:
        u = pct_decode(rec["uri"].replace(b"+", b" "), 2)
        if any(rx.search(u) for _, rx in RX_APPGW):
            hits.add(("MEDIUM", "Azure:plus-as-space"))
    for p in paths:
        zp = pct_decode(p, 4, pct_u=True)  # Corelight Zeek view: up to 4 passes, %uXXXX -> UTF-8
        nc, uq = NONCANON.search(zp), UQUOTE.search(zp)
        if nc and uq:
            hits.add(("MEDIUM", "Corelight:Suspicious_Path"))
            if b"\xe2\x80\xa8" in zp and VB.search(zp):
                hits.add(("HIGH", "Corelight:Code_Injection_Path"))
        elif nc:
            hits.add(("LOW", "noncanonical-dot-dir"))
        elif uq:
            hits.add(("LOW", "unicode-quote-in-path"))
        if nc and GENPUNCT.search(zp):
            hits.add(("MEDIUM", "Corelight:sid7709904-genpunct+dotdir"))
        if b"\xef\xbc\x82" in zp and b"/.." in zp:
            hits.add(("MEDIUM", "Corelight:sid7709906-fullwidth-quote+dotdot"))
        if WINSXS.search(zp):
            hits.add(("LOW", "winsxs-segment"))
            if b"/(" in zp and GENPUNCT.search(zp) and b"/..." in zp and b"\\.." in zp:
                hits.add(("HIGH", "Corelight:sid7709908-full-chain"))
    # IIS canonicalises '/(x)/a/..?\..' to stem '/(x)/' + query '\..', so test the query start too
    if BSLASH.search(rec.get("uri", b"")) or BSLASH.search(query):
        cookieless = b"/(" in (paths[0] if paths else b"")
        hits.add(("MEDIUM", "Corelight:sid7709905-cookieless-bslash") if cookieless else ("LOW", "bslash-dotdot"))
    return hits, uris


def sources(path):
    """Yield (display name, binary file object) for a plain, gzip, bz2 or zip log."""
    low = path.lower()
    if low.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if not n.endswith("/"):
                    with z.open(n) as fh:
                        yield f"{path}!{n}", fh
        return
    opener = gzip.open if low.endswith(".gz") else bz2.open if low.endswith(".bz2") else open
    with opener(path, "rb") as fh:
        yield path, fh


def capped(fh, cap, stats):
    """Yield (line, truncated); an over-long line keeps its first cap bytes and the rest is skipped unread."""
    while True:
        line = fh.readline(cap + 2)
        if not line:
            return
        cut = len(line) == cap + 2 and line[-1:] != b"\n"
        if cut:
            stats["truncated"] += 1
            while True:
                rest = fh.readline(1 << 20)
                if not rest or rest[-1:] == b"\n":
                    break
        yield line[:cap] if cut else line, cut


def dig(obj, path):
    for k in path.split("."):
        obj = obj.get(k) if isinstance(obj, dict) else None
    return obj


def records(name, fh, stats, cap, since=None, jfield=None, jclient=None):
    fields = None
    for n, (line, cut) in enumerate(capped(fh, cap, stats), 1):
        line = line.rstrip(b"\r\n")
        if n == 1 and line.startswith(b"\xef\xbb\xbf"):
            line = line[3:]
        if not line:
            continue
        if line.startswith(b"#"):
            if line.startswith(b"#Fields:"):
                fields = [ALIASES.get(f, f) for f in line[8:].decode("ascii", "replace").lower().split()]
            continue
        stats["lines"] += 1
        rec = {"file": name, "line": n, "raw": line, "row": {}, "truncated": cut}
        if jfield and line[:1] == b"{":
            try:
                obj = json.loads(line)
            except ValueError:
                obj = None
            uri = dig(obj, jfield)
            if isinstance(uri, str):
                c = dig(obj, jclient) if jclient else None
                rec["row"] = {"c-ip": str(c).encode("utf-8", "surrogatepass")} if c is not None else {}
                rec.update(kind="json", uri=uri.encode("utf-8", "surrogatepass"))
                yield rec
                continue
            stats["unparsed"] += 1
            rec.update(kind="raw", uri=line)
            yield rec
            continue
        vals = line.split(b" ")  # IIS never writes a raw space inside a field; split on exactly one
        if fields and (len(vals) == len(fields) or cut and len(vals) < len(fields)):
            row = dict(zip(fields, vals)) if b'"' not in line else \
                {k: v[1:-1] if len(v) > 1 and v[:1] == v[-1:] == b'"' else v for k, v in zip(fields, vals)}
        else:
            stats["unparsed"] += 1
            row = {}
        if since and DATE.match(d := row.get("date", b"").decode("latin-1")) and d < since:
            stats["skipped_since"] += 1
            continue
        rec["row"] = row
        if "cs-uri-stem" in row:
            rec.update(kind="w3c", stem=row["cs-uri-stem"], query=row.get("cs-uri-query", b"-"))
        elif "cs-uri" in row:
            if row["cs-uri"] == b"-":
                continue
            rec.update(kind="httperr", uri=row["cs-uri"])
        else:
            rec.update(kind="raw", uri=line)  # unknown layout: scan the whole line
        yield rec


def s(b):
    return b.decode("utf-8", "backslashreplace") if isinstance(b, bytes) else b


def esc(t):
    """ASCII-only text for the terminal: no ANSI/C1 escapes, bidi overrides or console encoding errors."""
    return CTRL.sub(lambda m: f"\\x{ord(m.group()):02x}", str(t).encode("ascii", "backslashreplace").decode())


def finding(rec, hits, uris):
    r = rec["row"]
    g = lambda k: s(r[k]) if k in r and r[k] != b"-" else None
    sev = max((h[0] for h in hits), key=RANK.get)
    logged = (rec["stem"] + (b"?" + rec["query"] if rec["query"] != b"-" else b"")) if rec["kind"] == "w3c" else rec["uri"]
    return {"severity": sev, "rules": sorted(h[1] for h in hits), "source": rec["kind"],
            "reached_iis": {"w3c": True, "httperr": False}.get(rec["kind"]),
            "ts": f"{g('date')}T{g('time')}Z" if g("date") else None, "client": g("c-ip"),
            "x_forwarded_for": g("cs(x-forwarded-for)"), "site": g("s-sitename"), "host": g("cs-host"),
            "s_port": g("s-port"), "method": g("cs-method"),
            "status": g("sc-status"), "substatus": g("sc-substatus"), "reason": g("s-reason"),
            "uri_logged": s(logged), "uri_decoded": s(uris[0]) if uris else None,
            "file": rec["file"], "line": rec["line"], "truncated": rec["truncated"], "raw_line": s(rec["raw"])}


def expand(args, warn, stats):
    for a in args:
        found = [a] if os.path.exists(a) else sorted(glob.glob(a, recursive=True))
        if not found:
            warn(f"no such path: {a}")
            stats["errors"] += 1
        for m in found:
            if os.path.isdir(m):
                for root, dirs, files in os.walk(m):
                    dirs.sort()
                    yield from (os.path.join(root, f) for f in sorted(files) if LOGNAME.search(f))
            else:
                yield m


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help=r"files, globs or dirs, e.g. C:\inetpub\logs\LogFiles C:\Windows\System32\LogFiles\HTTPERR")
    ap.add_argument("-o", "--output", help="JSONL findings file (default stdout)")
    ap.add_argument("--summary", help="also write the per-client summary as JSON to this file")
    ap.add_argument("--min-severity", choices=list(RANK), default="LOW")
    ap.add_argument("--since", metavar="YYYY-MM-DD", help="skip records dated before this day (log date, UTC)")
    ap.add_argument("--max-line", type=int, default=65536, metavar="BYTES",
                    help="scan only the first BYTES of longer lines and exit 3 (default %(default)s)")
    ap.add_argument("--json-field", metavar="KEY[.KEY]", help="request URI field of JSON lines, e.g. properties.requestUri")
    ap.add_argument("--json-client", metavar="KEY[.KEY]", help="client IP field of JSON lines")
    a = ap.parse_args()
    if a.since and not DATE.match(a.since):
        ap.error("--since must be YYYY-MM-DD")
    if a.max_line < 1024:
        ap.error("--max-line must be at least 1024")
    warn = lambda m: print(esc(f"warning: {m}"), file=sys.stderr)
    stats = Counter()
    by_ip = defaultdict(lambda: {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "first": None, "last": None,
                                 "rules": Counter(), "status": Counter()})
    out = open(a.output, "w", encoding="utf-8") if a.output else sys.stdout
    with out:
        for path in expand(a.paths, warn, stats):
            try:
                for name, fh in sources(path):
                    stats["files"] += 1
                    for rec in records(name, fh, stats, a.max_line, a.since, a.json_field, a.json_client):
                        hits, uris = detect(rec)
                        if not hits or RANK[max((h[0] for h in hits), key=RANK.get)] < RANK[a.min_severity]:
                            continue
                        f = finding(rec, hits, uris)
                        out.write(json.dumps(f, ensure_ascii=True) + "\n")
                        ip = by_ip[f["client"] or "?"]
                        ip[f["severity"]] += 1
                        ip["rules"].update(f["rules"])
                        ip["status"][f["status"] or f["reason"] or "-"] += 1
                        if f["ts"]:
                            ip["first"] = min(filter(None, (ip["first"], f["ts"])))
                            ip["last"] = max(filter(None, (ip["last"], f["ts"])))
                        stats[f["severity"]] += 1
            except (OSError, EOFError, zipfile.BadZipFile, zlib.error) as e:
                stats["errors"] += 1
                warn(f"{path}: {e}")
    summary = {"stats": dict(stats), "clients": {k: {**v, "rules": dict(v["rules"]), "status": dict(v["status"])}
                                                 for k, v in sorted(by_ip.items(), key=lambda kv: (-kv[1]["HIGH"], -kv[1]["MEDIUM"], kv[0]))}}
    if a.summary:
        with open(a.summary, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=1)
    e = sys.stderr
    print(f"# files={stats['files']} records={stats['lines']} unparsed={stats['unparsed']} errors={stats['errors']} "
          f"truncated={stats['truncated']} skipped_since={stats['skipped_since']} "
          f"HIGH={stats['HIGH']} MEDIUM={stats['MEDIUM']} LOW={stats['LOW']}", file=e)
    for ip, v in summary["clients"].items():
        print(esc(f"#  {ip:<40} H={v['HIGH']} M={v['MEDIUM']} L={v['LOW']} {v['first']} .. {v['last']} "
                  f"status={v['status']} rules={sorted(v['rules'])}"), file=e)
    if not stats["lines"]:
        warn("no log records read; check paths and permissions")
    if stats["truncated"]:
        warn(f"{stats['truncated']} line(s) longer than --max-line {a.max_line} were scanned only in part")
    return 1 if stats["HIGH"] else 3 if stats["errors"] or stats["truncated"] or not stats["lines"] else 0


if __name__ == "__main__":
    sys.exit(main())
