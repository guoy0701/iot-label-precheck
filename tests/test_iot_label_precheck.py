import hashlib
import io
import json
import os
import socket
import socketserver
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import iot_label_precheck as T  # noqa: E402


def serve(handler_fn):
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(2)
            try:
                data = self.request.recv(4096)
            except OSError:
                data = b""
            reply = handler_fn(data)
            if reply:
                self.request.sendall(reply)

    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def rtsp_open(data):
    if data.startswith(b"DESCRIBE"):
        body = b"v=0\r\nm=video 0 RTP/AVP 96\r\n"
        return (b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nServer: FakeCam RTSP 1.2.3\r\n"
                b"Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n" % len(body)) + body
    return b""


REALM, NONCE, USER, PW = "cam", "abc123", "admin", "12345"


def rtsp_digest(data):
    text = data.decode("latin-1")
    if "Authorization: Digest" not in text:
        return (b'RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\nWWW-Authenticate: Digest realm="%s", nonce="%s"\r\n\r\n'
                % (REALM.encode(), NONCE.encode()))
    import re
    uri = re.search(r'uri="([^"]+)"', text).group(1)
    user = re.search(r'username="([^"]+)"', text).group(1)
    rsp = re.search(r'response="([^"]+)"', text).group(1)
    md5 = lambda s: hashlib.md5(s.encode()).hexdigest()
    good = md5("%s:%s:%s" % (md5("%s:%s:%s" % (USER, REALM, PW)), NONCE, md5("DESCRIBE:%s" % uri)))
    if user == USER and rsp == good:
        return b"RTSP/1.0 200 OK\r\nCSeq: 5\r\nContent-Length: 0\r\n\r\n"
    return b'RTSP/1.0 401 Unauthorized\r\nCSeq: 5\r\nWWW-Authenticate: Digest realm="cam", nonce="abc123"\r\n\r\n'


def http_onvif(data):
    if data.startswith(b"POST /onvif"):
        body = (b"<Envelope><Body><GetDeviceInformationResponse><tds:Manufacturer>Acme</tds:Manufacturer>"
                b"<tds:Model>C1</tds:Model><tds:SerialNumber>SN0001</tds:SerialNumber>"
                b"</GetDeviceInformationResponse></Body></Envelope>")
        return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    return b"HTTP/1.1 200 OK\r\nServer: GoAhead-Webs/2.5.0\r\nContent-Length: 2\r\n\r\nok"


def mqtt_anon(data):
    if data[:1] == b"\x10":
        return b"\x20\x02\x00\x00"
    return b""


def telnet(_data):
    return b"login: "


class NetTests(unittest.TestCase):
    def run_net(self, extra):
        out = T.cmd_net(T.main.__globals__["argparse"].Namespace(**extra))
        return out["findings"]

    def ns(self, ports, **kw):
        d = dict(host="127.0.0.1", ports=",".join(map(str, ports)), all_ports=False, timeout=1.0,
                 declared=None, ports_doc=None, rtsp_path=None, http_path="/", creds=None, delay=0,
                 bruteforce_probe=None, i_own_this_device=False, allow_public=False, no_http_note=False)
        d.update(kw)
        return d

    def setUp(self):
        self._saved = (set(T.RTSP_PORTS), set(T.HTTP_PORTS), dict(T.DEBUG_PORTS))

    def tearDown(self):
        T.RTSP_PORTS.clear(); T.RTSP_PORTS.update(self._saved[0])
        T.HTTP_PORTS.clear(); T.HTTP_PORTS.update(self._saved[1])
        T.DEBUG_PORTS.clear(); T.DEBUG_PORTS.update(self._saved[2])

    def test_open_rtsp_onvif_telnet(self):
        s1, rp = serve(rtsp_open)
        s2, hp = serve(http_onvif)
        s3, tp = serve(telnet)
        T.RTSP_PORTS.add(rp); T.HTTP_PORTS.add(hp); T.DEBUG_PORTS[tp] = "Telnet"
        with tempfile.TemporaryDirectory() as d:
            decl = os.path.join(d, "decl.json")
            with open(decl, "w") as f:
                json.dump({str(rp): "RTSP"}, f)
            doc = os.path.join(d, "ports.md")
            fs = self.run_net(self.ns([rp, hp, tp], declared=decl, ports_doc=doc))
            self.assertTrue(os.path.exists(doc))
        fails = {(f["clause"], f["what"][:4]) for f in fs if f["sev"] == "fail"}
        clauses = {f["clause"] for f in fs if f["sev"] == "fail"}
        self.assertIn("5.2.2c", clauses)   # RTSP 不鉴别
        self.assertIn("6.3.1b", clauses)   # ONVIF 泄露
        self.assertIn("6.1.2a", clauses)   # telnet
        self.assertIn("6.3.1a", clauses)   # 未声明端口
        self.assertTrue(any("GoAhead" in f["what"] for f in fs))
        for s in (s1, s2, s3):
            s.shutdown(); s.server_close()

    def test_default_creds_need_consent_and_digest_works(self):
        s, rp = serve(rtsp_digest)
        T.RTSP_PORTS.add(rp)
        with tempfile.TemporaryDirectory() as d:
            cf = os.path.join(d, "creds.txt")
            with open(cf, "w") as f:
                f.write("# vendor defaults\nadmin:admin\n%s:%s\n" % (USER, PW))
            with self.assertRaises(SystemExit):
                self.run_net(self.ns([rp], creds=cf))
            fs = self.run_net(self.ns([rp], creds=cf, i_own_this_device=True))
        self.assertTrue(any(f["clause"] == "5.2.1b" and f["sev"] == "fail" for f in fs))
        self.assertTrue(any(f["clause"] == "5.2.1a" and f["sev"] == "fail" for f in fs))
        self.assertTrue(any(f["clause"] == "5.2.2c" and f["sev"] == "pass" for f in fs))
        s.shutdown(); s.server_close()

    def test_bruteforce_probe_no_lockout(self):
        s, rp = serve(rtsp_digest)
        T.RTSP_PORTS.add(rp)
        fs = self.run_net(self.ns([rp], bruteforce_probe=5, i_own_this_device=True))
        self.assertTrue(any(f["clause"] == "5.2.1d" and f["sev"] == "warn" for f in fs))
        s.shutdown(); s.server_close()

    def test_mqtt_anonymous(self):
        s, mp = serve(mqtt_anon)
        self.assertEqual(T.probe_mqtt_anonymous("127.0.0.1", mp, 1.0), 0)
        s.shutdown(); s.server_close()

    def test_public_target_refused(self):
        with self.assertRaises(SystemExit):
            T.check_target("8.8.8.8", allow_public=False)


class FwTests(unittest.TestCase):
    def make_rootfs(self, d):
        def w(p, text, mode="w"):
            full = os.path.join(d, p)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, mode) as f:
                f.write(text)
        w("etc/passwd", "root:x:0:0:root:/root:/bin/sh\nguest:x:1000:1000::/home/guest:/bin/sh\n"
                        "daemon:x:1:1::/:/bin/false\n")
        w("etc/shadow", "root:$1$ab$Zq0cXh3HnFq0aGdl1OD7a0:0:0:99999:7:::\nguest::0:0:99999:7:::\n")
        w("etc/inittab", "::sysinit:/etc/init.d/rcS\nttyS0::respawn:-/bin/sh\n")
        w("etc/init.d/rcS", "#!/bin/sh\n/usr/sbin/telnetd -l /bin/sh &\n")
        pem = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIfake\n-----END " + "RSA PRIVATE KEY-----\n"
        w("etc/ssl/dev.key", pem)
        w("etc/app.conf", "cloud_host=example.com\npassword=" + "Cam" + "Pass2026\n")
        w("bin/busybox", b"\x7fELF\x00BusyBox v1.22.1 (2019)".decode("latin-1"))
        w("usr/bin/gdbserver", "x")

    def test_fw_findings(self):
        with tempfile.TemporaryDirectory() as d:
            self.make_rootfs(d)
            ns = T.main.__globals__["argparse"].Namespace(rootfs=d, max_size=16)
            fs = T.cmd_fw(ns)["findings"]
        whats = " ".join(f["what"] for f in fs)
        self.assertIn("MD5", whats)
        self.assertIn("口令为空", whats)
        self.assertIn("telnetd", whats)
        self.assertIn("串口", whats)
        self.assertIn("私钥", whats)
        self.assertIn("BusyBox 1.22.1", whats)
        self.assertTrue(any(f["clause"] == "7.5.2" for f in fs))
        hard = [f for f in fs if "硬编码" in f["what"]]
        self.assertTrue(hard)
        self.assertNotIn("CamPass2026", json.dumps(fs, ensure_ascii=False))  # 不输出值

    def test_report_and_merge(self):
        with tempfile.TemporaryDirectory() as d:
            self.make_rootfs(d)
            j = os.path.join(d, "fw.json")
            md = os.path.join(d, "r.md")
            rc = T.main(["fw", d, "--json", j, "--out", md, "--strict"])
            self.assertEqual(rc, 1)
            text = open(md, encoding="utf-8").read()
            self.assertIn("一星就过不了", text)
            self.assertIn("PSTI 默认口令", text)
            buf = io.StringIO()
            with redirect_stdout(buf):
                T.main(["merge", j, j])
            self.assertIn("不符合", buf.getvalue())

    def test_checklist(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(T.main(["checklist"]), 0)
        self.assertIn("GB 46864", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
