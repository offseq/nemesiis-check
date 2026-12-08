"""Offline tests for nemesiis_exposure.py: local raw-socket servers emulate each fingerprint.

Run: python -m unittest discover -s tests/scanner -v
"""
import csv, gzip, importlib.util, json, os, shutil, signal, socket, socketserver, ssl, subprocess, sys, tempfile, threading, time, unittest
from contextlib import suppress
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "nemesiis_exposure.py"
spec = importlib.util.spec_from_file_location("nemesiis_exposure", SCRIPT)
nem = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nem)

# self-signed P-256, CN=localhost, valid to 2126; test-only key
PEM = """-----BEGIN CERTIFICATE-----
MIIBXjCCAQSgAwIBAgIUZjS7fqoJaioSeq/y0Qq0L+z4tgIwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIwODIxMTMzOFoYDzIxMjYxMTE0
MjExMzM4WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAARg8T29agYAkvR9fSKZVnIPeUr/Uwj8YyIVhgGhbs39BNEtq2f88Ctb
t5WMR8xuN5k6FTr8euV5RadocXmS/KQRozIwMDAdBgNVHQ4EFgQUQ/J2F5pU0Oy5
YmEbPMYSyle2flkwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEA
7unc2nQAbkia/PE42vHw1lQ5fTw0xdGkCjj/iSQjlxECIDQ9Xrg2CKRzKVj6b4Wk
j6BBh/DVB4N81mey70pRXfkR
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfXWf2Hcm9EUvZ1qz
uuUf3E5OJ+KhJaism98OawuHmAmhRANCAARg8T29agYAkvR9fSKZVnIPeUr/Uwj8
YyIVhgGhbs39BNEtq2f88Ctbt5WMR8xuN5k6FTr8euV5RadocXmS/KQR
-----END PRIVATE KEY-----
"""
IIS = [("Server", "Microsoft-IIS/10.0"), ("X-Powered-By", "ASP.NET")]
ASPNET = IIS + [("X-AspNet-Version", "4.0.30319"), ("Cache-Control", "private")]
YSOD = b"<title>Runtime Error</title><h1>Server Error in '/' Application.</h1>"


def resp(status, headers=(), body=b"", version="HTTP/1.1", length=True):
    head = f"{version} {status} X\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers)
    return (head + (f"Content-Length: {len(body)}\r\n" if length else "") + "Connection: close\r\n\r\n").encode("latin-1") + body


PERSONAS = {
    "iis_default": lambda p: resp(200, ASPNET, b"fixture") if p == "/" else resp(400, ASPNET, YSOD) if p.endswith(":")
    else resp(404, ASPNET, YSOD) if p.endswith(".aspx") else resp(403, ASPNET, b"Trace Error") if p.endswith("trace.axd")
    else resp(404, IIS, b"404 - File or directory not found."),
    "hardened": lambda p: resp(400, [("Cache-Control", "private")], b"Bad Request") if p.endswith(":") else resp(200, (), b"Not found"),
    "static_iis": lambda p: resp(404, IIS, b"404 - File or directory not found."),
    "kestrel": lambda p: resp(200, [("Server", "Kestrel")], b"Welcome to .NET") if p == "/" else resp(404, [("Server", "Kestrel")]),
    "core_cookie": lambda p: resp(200, [("Set-Cookie", ".AspNetCore.Antiforgery.x1=y; path=/")]) if p == "/" else resp(404),
    "waf400": lambda p: resp(400, [("Server", "nginx")], b"400 Bad Request") if ":" in p else resp(404, [("Server", "nginx")], b"Not Found"),
    "apache": lambda p: resp(404, [("Server", "Apache/2.4.71 (Unix)")], b"Not Found"),
    "httpapi": lambda p: resp(400, [("Server", "Microsoft-HTTPAPI/2.0")], b"<h2>Bad Request - Invalid Hostname</h2>"),
}
EXPECTED = {"iis_default": "LIKELY_EXPOSED", "hardened": "POSSIBLE_ASPNET", "static_iis": "IIS_ONLY", "kestrel": "ASPNET_CORE", "core_cookie": "ASPNET_CORE",
            "waf400": "POSSIBLE_ASPNET", "apache": "NOT_DETECTED", "httpapi": "IIS_ONLY"}


class Server:
    """Raw HTTP/1.x server: route(path) returns response bytes or a callable(sock)."""

    def __init__(self, route, host="127.0.0.1", tls=None):
        self.requests = []
        outer = self

        class H(socketserver.BaseRequestHandler):
            def handle(self):
                s = self.request
                try:
                    if tls:
                        s = tls.wrap_socket(s, server_side=True)
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = s.recv(4096)
                        if not chunk:
                            return
                        data += chunk
                    outer.requests.append(data)
                    out = route(data.split(b" ")[1].decode())
                    out(s) if callable(out) else s.sendall(out)
                except OSError:
                    pass
                finally:
                    s.close()

        class S(socketserver.ThreadingTCPServer):
            daemon_threads = True
            address_family = socket.AF_INET6 if ":" in host else socket.AF_INET

            def handle_error(self, *a):
                pass

        self.srv = S((host, 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Base(unittest.TestCase):
    def serve(self, route, **kw):
        s = Server(route, **kw)
        self.addCleanup(s.close)
        return s

    def scan(self, route, path="/", timeout=2, **kw):
        s = self.serve(route, **kw)
        return nem.check(f"http://127.0.0.1:{s.port}{path}", timeout, {}), s


class Fingerprints(Base):
    def test_personas(self):
        for name, route in PERSONAS.items():
            with self.subTest(name):
                self.assertEqual(self.scan(route)[0]["verdict"], EXPECTED[name])

    def test_iis_default_signals(self):
        res = self.scan(PERSONAS["iis_default"])[0]
        self.assertIn("request-validation:400/404", res["signals"])
        self.assertIn("trace.axd-handler", res["signals"])
        self.assertEqual((res["iis_version"], res["windows_server"]), ("10.0", "2016/2019/2022/2025"))

    def test_waf_400_on_iis_is_likely(self):
        res = self.scan(lambda p: PERSONAS["static_iis"](p) if ":" not in p else resp(400, IIS))[0]
        self.assertEqual(res["verdict"], "LIKELY_EXPOSED")

    def test_unreachable(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        res = nem.check(f"http://127.0.0.1:{port}/", 2, {})
        self.assertEqual(res["verdict"], "UNREACHABLE")
        self.assertEqual(list(res["probes"]), ["root"])

    @unittest.skipUnless(socket.has_ipv6, "no IPv6")
    def test_ipv6_literal(self):
        try:
            s = self.serve(PERSONAS["iis_default"], host="::1")
        except OSError:
            self.skipTest("::1 not bindable")
        res = nem.check(f"http://[::1]:{s.port}/app/", 2, {})
        self.assertEqual(res["verdict"], "LIKELY_EXPOSED")
        self.assertTrue(s.requests[0].startswith(f"GET /app/ HTTP/1.1\r\nHost: [::1]:{s.port}\r\n".encode()))
        self.assertTrue(all(r.split(b" ")[1].startswith(b"/app/") for r in s.requests))


class Wire(Base):
    def test_request_bytes_match_evidence(self):
        res, s = self.scan(PERSONAS["apache"], path="/a/b.aspx?x=1")
        self.assertEqual(s.requests[0], (res["probes"]["root"]["raw_request"] + "\r\n").encode())
        self.assertEqual(s.requests[0], f"GET /a/b.aspx?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{s.port}\r\nUser-Agent: {nem.UA}\r\n"
                         f"Accept: */*\r\nConnection: close\r\n\r\n".encode())
        paths = sorted(r.split(b" ")[1].decode() for r in s.requests)
        self.assertEqual(len(paths), 6)
        self.assertTrue(all(p.startswith("/a/") for p in paths))
        for r in s.requests:
            self.assertNotRegex(r.lower(), rb"accept-encoding|content-length|transfer-encoding|expect")

    def test_rejected_targets_send_nothing(self):
        s = self.serve(PERSONAS["apache"])
        for bad in (f"http://127.0.0.1:{s.port}/a\r\nX-Injected: 1", f"http://127.0.0.1:{s.port}/a b", f"127.0.0.1:{s.port}/\t",
                    f"http://127.0.0.1:{s.port}/a/../b", f"http://127.0.0.1:{s.port}\\a", f"http://ex%0d%0aample:{s.port}/",
                    "ftp://127.0.0.1/", "http://a..b/", *(f"http://127.0.0.1:{s.port}{p}" for p in (
                        "/.../x", "/a'b", "/a%22b", "/%u0027", "/x/WinSxS/", "/(S(abc))/d.aspx", "/a\u2019b", "/a?b=%0a", "/a/%2e%2e/b"))):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                nem.check(bad, 1, {})
        self.assertEqual(s.requests, [])

    def test_idn_userinfo_trailing_dot_resolve(self):
        s = self.serve(PERSONAS["apache"])
        nem.check(f"http://user:secret@Bücher.TEST.:{s.port}/", 2, {("xn--bcher-kva.test", s.port): "127.0.0.1"})
        self.assertTrue(s.requests[0].startswith(f"GET / HTTP/1.1\r\nHost: xn--bcher-kva.test:{s.port}\r\n".encode()))
        self.assertNotIn(b"secret", b"".join(s.requests))

    def test_resolve_port_scoped(self):
        s = self.serve(PERSONAS["apache"])
        res = nem.check(f"http://scoped.invalid:{s.port}/", 2, {("scoped.invalid", s.port + 1): "127.0.0.1"})
        self.assertEqual(res["verdict"], "UNREACHABLE")
        self.assertEqual(s.requests, [])
        res = nem.check(f"http://scoped.invalid:{s.port}/", 2, {("scoped.invalid", None): "127.0.0.1"})
        self.assertEqual(res["verdict"], "NOT_DETECTED")

    def test_non_ascii_path_percent_encoded(self):
        _, s = self.scan(PERSONAS["apache"], path="/ä/")
        self.assertTrue(s.requests[0].startswith(b"GET /%C3%A4/ HTTP/1.1\r\n"))


class Responses(Base):
    def test_gzip_body_decoded(self):
        res = self.scan(lambda p: resp(404, [("Content-Encoding", "gzip")], gzip.compress(YSOD)))[0]
        self.assertIn("aspnet-error-page:root", res["signals"])
        self.assertEqual(res["probes"]["root"]["body_bytes"], len(gzip.compress(YSOD)))

    def test_chunked_http10_and_100_continue(self):
        chunked = (b"HTTP/1.1 404 X\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                   + b"".join(b"%x\r\n%s\r\n" % (len(c), c) for c in (YSOD[:20], YSOD[20:])) + b"0\r\n\r\n")
        for name, raw in (("chunked", chunked), ("http10", resp(404, (), YSOD, version="HTTP/1.0", length=False)),
                          ("continue", b"HTTP/1.1 100 Continue\r\n\r\n" + resp(404, (), YSOD))):
            with self.subTest(name):
                res = self.scan(lambda p: raw)[0]
                self.assertIn("aspnet-error-page:root", res["signals"])
                self.assertEqual(res["probes"]["root"]["status"], 404)

    def test_huge_header_is_probe_error(self):
        res = self.scan(lambda p: resp(200, [("X-Big", "a" * 70000)]))[0]
        self.assertEqual(res["verdict"], "UNREACHABLE")
        self.assertIn("LineTooLong", res["probes"]["root"]["error"])

    def test_slow_drip_bounded(self):
        def drip(s):
            s.sendall(b"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n")
            for _ in range(100):
                s.sendall(b"a")
                time.sleep(0.05)
        t0 = time.monotonic()
        res = self.scan(lambda p: drip, timeout=0.3)[0]
        self.assertLess(time.monotonic() - t0, 6)
        self.assertTrue(res["probes"]["root"]["truncated"])
        self.assertEqual(res["verdict"], "IIS_ONLY")

    def test_redirects(self):
        res = self.scan(lambda p: resp(302, [("Location", p + "a"), ("Server", "Microsoft-IIS/10.0")]))[0]
        self.assertEqual([k for k in res["probes"] if k.startswith("root")], ["root", "root1", "root2", "root3"])
        res = self.scan(lambda p: resp(302, [("Location", "https://elsewhere.invalid/")]))[0]
        self.assertIn("redirect-offhost:elsewhere.invalid", res["hints"])
        for loc, hint in (("/x\x1b[31m y", "/x\\x1b[31m y"), ("/\x9b31m", "/\\x9b31m")):
            res = self.scan(lambda p: resp(302, [("Location", loc)]))[0]
            self.assertIn(f"redirect-invalid:{hint}", res["hints"])

    def test_cookieless_redirect_not_followed(self):
        res, s = self.scan(lambda p: resp(302, [("Location", "/(S(abc))/default.aspx")]))
        self.assertIn("redirect-invalid:/(S(abc))/default.aspx", res["hints"])
        self.assertEqual(len(s.requests), 6)
        self.assertNotIn(b"(S(", b"".join(s.requests))

    def test_too_many_headers_is_probe_error(self):
        res = self.scan(lambda p: resp(200, [(f"X-{i}", "a") for i in range(150)]))[0]
        self.assertEqual(res["verdict"], "UNREACHABLE")
        self.assertIn("more than 100 headers", res["probes"]["root"]["error"])

    def test_header_value_escaped(self):
        res = self.scan(lambda p: resp(200, [("X-AspNet-Version", "4.0\x1b]0;pwn\x07")]))[0]
        self.assertIn("x-aspnet-version:4.0\\x1b]0;pwn\\x07", res["signals"])


class TLS(Base):
    @classmethod
    def setUpClass(cls):
        fd, cls.pem = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as fh:
            fh.write(PEM)

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.pem)

    def ctx(self, **kw):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(self.pem)
        for k, v in kw.items():
            setattr(c, k, v)
        return c

    def test_https(self):
        s = self.serve(PERSONAS["iis_default"], tls=self.ctx())
        res = nem.check(f"https://localhost:{s.port}/", 2, {("localhost", None): "127.0.0.1"})
        self.assertEqual(res["verdict"], "LIKELY_EXPOSED")
        self.assertIn(res["probes"]["root"]["tls"]["version"], ("TLSv1.2", "TLSv1.3"))

    @unittest.skipUnless(ssl.HAS_TLSv1_3, "needs TLS 1.3")
    def test_tls_version_mismatch_is_distinct(self):
        s = self.serve(PERSONAS["iis_default"], tls=self.ctx(minimum_version=ssl.TLSVersion.TLSv1_3))
        old = nem.CTX
        nem.CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        nem.CTX.check_hostname, nem.CTX.verify_mode, nem.CTX.maximum_version = False, ssl.CERT_NONE, ssl.TLSVersion.TLSv1_2
        try:
            res = nem.check(f"https://127.0.0.1:{s.port}/", 2, {})
        finally:
            nem.CTX = old
        self.assertEqual(res["verdict"], "TLS_LEGACY_UNSUPPORTED", res.get("error"))
        self.assertNotIn("raw_request", res["probes"]["root"])

    def test_slow_handshake_bounded(self):
        def drip(s):
            s.sendall(b"\x16\x03\x01\x40\x00")
            for _ in range(100):
                s.sendall(b"\x00")
                time.sleep(0.1)
        s = self.serve(lambda p: drip)
        s.srv.RequestHandlerClass.handle = lambda h: drip(h.request)
        t0 = time.monotonic()
        res = nem.check(f"https://127.0.0.1:{s.port}/", 0.5, {})
        self.assertLess(time.monotonic() - t0, 3)
        self.assertEqual(res["verdict"], "UNREACHABLE")

    @unittest.skipUnless(ssl.HAS_TLSv1_3, "needs TLS 1.3")
    def test_tls_failure_after_redirect_is_distinct(self):
        s = self.serve(PERSONAS["iis_default"], tls=self.ctx(minimum_version=ssl.TLSVersion.TLSv1_3))
        h = self.serve(lambda p: resp(302, [("Location", f"https://127.0.0.1:{s.port}/")]) if p == "/" else resp(404, [("Server", "nginx")]))
        old = nem.CTX
        nem.CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        nem.CTX.check_hostname, nem.CTX.verify_mode, nem.CTX.maximum_version = False, ssl.CERT_NONE, ssl.TLSVersion.TLSv1_2
        try:
            res = nem.check(f"http://127.0.0.1:{h.port}/", 2, {})
        finally:
            nem.CTX = old
        self.assertEqual(res["verdict"], "TLS_LEGACY_UNSUPPORTED")
        self.assertIn("tls-legacy:root1", res["hints"])
        self.assertTrue(res["error"].startswith(f"https://127.0.0.1:{s.port}/: "))

    def test_close_during_handshake_stays_unreachable(self):
        ls = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(ls.close)

        def accept():
            with suppress(OSError):
                while True:
                    ls.accept()[0].close()
        threading.Thread(target=accept, daemon=True).start()
        res = nem.check(f"https://127.0.0.1:{ls.getsockname()[1]}/", 1, {})
        self.assertEqual(res["verdict"], "UNREACHABLE")


class CLI(Base):
    def tmp(self):
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, True)
        return out

    def cli(self, *args, timeout=60):
        out = self.tmp()
        p = subprocess.run([sys.executable, str(SCRIPT), "-o", out, *args], capture_output=True, text=True,
                           encoding="utf-8", timeout=timeout)
        return p, out

    def test_index_jsonl_exit_codes(self):
        a, b = self.serve(PERSONAS["iis_default"]), self.serve(PERSONAS["apache"])
        p, out = self.cli("--jsonl", "-t", "2", f"http://127.0.0.1:{a.port}", f"127.0.0.1:{b.port}", "http://bad host/")
        self.assertEqual(p.returncode, 1, p.stderr)
        rows = [json.loads(l) for l in p.stdout.splitlines()]
        self.assertEqual(sorted(r["verdict"] for r in rows), ["ERROR", "LIKELY_EXPOSED", "NOT_DETECTED"])
        [idx] = [f for f in os.listdir(out) if f.startswith("index_")]
        with open(os.path.join(out, idx), newline="", encoding="utf-8") as fh:
            self.assertEqual(sorted(map(dict, csv.DictReader(fh)), key=lambda r: r["target"]), sorted(rows, key=lambda r: r["target"]))
        for r in rows:
            with open(os.path.join(out, r["evidence"]), encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["verdict"], r["verdict"])
            self.assertTrue(os.path.exists(os.path.join(out, r["evidence"][:-5] + ".http.txt")))
        self.assertFalse([f for f in os.listdir(out) if f.endswith(".tmp")])
        p, _ = self.cli("-t", "2", f"http://127.0.0.1:{b.port}")
        self.assertEqual(p.returncode, 0, p.stderr)
        p, _ = self.cli("http://bad host/")
        self.assertEqual(p.returncode, 3)

    def test_resolve_syntax(self):
        for bad in ("h:2001:db8::1", "h:443:2001:db8::1", "h:bogus", "h:443:[10.0.0.1]", "a..b:10.0.0.1"):
            with self.subTest(bad):
                self.assertEqual(self.cli("--resolve", bad, "http://h/")[0].returncode, 2)
        s = self.serve(PERSONAS["apache"])
        good = [(f"h.invalid:{s.port}:127.0.0.1", s), ("H.Invalid.:127.0.0.1", s)]
        with suppress(OSError):
            v6 = self.serve(PERSONAS["apache"], host="::1")
            good += [(f"h.invalid:{v6.port}:[::1]", v6), ("h.invalid:[::1]", v6)]
        for arg, srv in good:
            with self.subTest(arg):
                p, _ = self.cli("--resolve", arg, "-t", "2", "--jsonl", f"http://h.invalid:{srv.port}/")
                self.assertEqual(json.loads(p.stdout)["verdict"], "NOT_DETECTED", p.stdout + p.stderr)

    @unittest.skipIf(os.name == "nt", "SIGINT delivery differs on Windows")
    def test_sigint_leaves_valid_outputs(self):
        def drip(s):
            s.sendall(b"HTTP/1.1 200 OK\r\n")
            for _ in range(200):
                s.sendall(b"X")
                time.sleep(0.05)
        fast, slow = self.serve(PERSONAS["apache"]), self.serve(lambda p: drip)
        out = self.tmp()
        targets = [f"http://127.0.0.1:{fast.port}/{i}/" for i in range(4)] + [f"http://127.0.0.1:{slow.port}/{i}/" for i in range(40)]
        # a SIGINT ignored by the parent shell would be inherited; restore the default before exec
        reset = "import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); os.execv(sys.executable, [sys.executable] + sys.argv[1:])"
        proc = subprocess.Popen([sys.executable, "-c", reset, str(SCRIPT), "-o", out, "-t", "1", "-w", "4", *targets],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.5)
        t0 = time.monotonic()
        proc.send_signal(signal.SIGINT)
        _, err = proc.communicate(timeout=30)
        self.assertEqual(proc.returncode, 130, err)
        self.assertLess(time.monotonic() - t0, 8)
        self.assertNotIn("Traceback", err)
        files = os.listdir(out)
        self.assertFalse([f for f in files if f.endswith(".tmp")])
        js = [f for f in files if f.endswith(".json")]
        for f in js:
            with open(os.path.join(out, f), encoding="utf-8") as fh:
                json.load(fh)
        [idx] = [f for f in files if f.startswith("index_")]
        with open(os.path.join(out, idx), newline="", encoding="utf-8") as fh:
            self.assertEqual(sorted(r["evidence"] for r in csv.DictReader(fh)), sorted(js))
        self.assertLess(len(js), len(targets))


if __name__ == "__main__":
    unittest.main()
