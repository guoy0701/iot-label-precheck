#!/usr/bin/env python3
"""iot-label-precheck: 送检前自查（网络安全标识 TC260-PG-20265A 一星/二星 + EN 18031-1 / PSTI 对照）。

只用于检查你自己拥有或被授权检查的设备。纯 Python 标准库，3.8+。

子命令：
  net HOST        网络侧预检：端口与服务清单、telnet/ADB 等调试服务、RTSP/ONVIF/MQTT 未认证访问、
                  HTTP 头泄露版本、TLS 旧版本；可选 --declared 对比说明书声明端口；
                  可选（必须加 --i-own-this-device）--creds 核对默认口令、--bruteforce-probe 看防暴破
  fw ROOTFS_DIR   固件解包目录静态扫描：烧进固件的口令哈希/空口令、开机起 telnetd、串口免登录 shell、
                  私钥和硬编码口令、调试工具、组件版本
  merge A.json B.json ...   合并多次结果，输出一份按条款排的差距表
  checklist       打印脚本查不了、要人工准备的材料清单
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time

__version__ = "0.1.0"

# ---------------------------------------------------------------- 条款对照
# 条款号来自《网络安全标识 消费类网联摄像头安全要求》TC260-PG-20265A（2026-06-15 发布，7-01 施行）。
# EN 18031-1 只标机制大类（ACM 访问控制 / AUM 鉴别 / SCM 安全通信 / SUM 安全更新 / SSM 安全存储 /
# GEC 通用设备能力），具体条目号以标准原文为准。PSTI 指英国 2024-04-29 起的三条基本要求。
CLAUSES = {
    "5.2.1a": ("一星", "口令≥8位且含数字/小写/大写/特殊字符中的2类，禁止弱口令", "AUM", ""),
    "5.2.1b": ("一星", "每台设备初始口令唯一随机生成，不得使用固定或通用默认口令", "AUM", "PSTI 默认口令"),
    "5.2.1d": ("一星", "具备防暴力破解（错误次数宜10次以下后锁定/延时/验证码）", "AUM", ""),
    "5.2.2b": ("一星", "不存在未公开的账号和登录方式（测试账号、运维账号等）", "ACM", ""),
    "5.2.2c": ("一星", "通过网络登录设备要对访问主体做身份鉴别", "ACM/AUM", ""),
    "5.2.3b": ("一星", "不在设备软件代码中硬编码关键安全参数", "SSM/CCK", ""),
    "5.3.1": ("一星", "提供符合 GB 46864-2025 的信息清除功能", "", ""),
    "5.4.1a": ("一星", "不存在已知高危及以上漏洞（参考 CNVD/CNNVD/NVDB）", "GEC", ""),
    "5.4.1b": ("一星", "公示型号并在承诺期限内持续安全更新", "SUM", "PSTI 更新期限"),
    "5.4.1c": ("一星", "建立漏洞跟踪和应急响应机制", "", "PSTI 漏洞报告渠道"),
    "6.1.2a": ("二星", "出厂关闭非必要物理接口和调试接口", "GEC", ""),
    "6.2.2a": ("二星", "通过物理接口（串口等）登录设备也要鉴别", "ACM/AUM", ""),
    "6.2.7a": ("二星", "固件升级校验真实性和完整性", "SUM", ""),
    "6.3.1a": ("二星", "网络服务/端口最小化，默认关闭非必须的", "GEC", ""),
    "6.3.1b": ("二星", "未认证状态下减少端口暴露的信息", "GEC", ""),
    "6.3.1d": ("二星", "提供文档说明所有网络端口和服务", "GEC", ""),
    "6.3.2a": ("二星", "用加密技术保护关键安全参数和敏感个人信息传输", "SCM", ""),
    "7.5.2": ("三星", "生命周期管理：发布版本删除调试代码、禁用不必要接口和服务", "GEC", ""),
}

SEV_ORDER = {"fail": 0, "warn": 1, "manual": 2, "info": 3, "pass": 4}
SEV_CN = {"fail": "不符合", "warn": "存疑", "manual": "要人工核对", "info": "信息", "pass": "通过"}


def finding(clause, sev, what, evidence="", fix=""):
    return {"clause": clause, "sev": sev, "what": what, "evidence": evidence, "fix": fix}


# ---------------------------------------------------------------- 网络侧
DEFAULT_PORTS = [
    21, 22, 23, 53, 80, 81, 443, 554, 1883, 1900, 2323, 3000, 5000, 5353, 5555, 6668,
    7547, 8000, 8001, 8080, 8081, 8443, 8554, 8883, 8899, 9000, 9527, 10554, 34567, 37777,
]
PORT_HINT = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 81: "HTTP", 443: "HTTPS",
    554: "RTSP", 1883: "MQTT（明文）", 1900: "UPnP/SSDP", 2323: "Telnet（备用）", 3000: "HTTP",
    5000: "HTTP", 5353: "mDNS", 5555: "ADB 调试", 6668: "涂鸦局域网协议", 7547: "TR-069",
    8000: "HTTP/私有协议", 8001: "HTTP", 8080: "HTTP", 8081: "HTTP", 8443: "HTTPS", 8554: "RTSP",
    8883: "MQTT over TLS", 8899: "ONVIF/HTTP", 9000: "HTTP/私有协议", 9527: "厂商调试端口（常见）",
    10554: "RTSP", 34567: "雄迈私有协议（常见）", 37777: "大华私有协议（常见）",
}
DEBUG_PORTS = {23: "Telnet", 2323: "Telnet", 5555: "ADB", 9527: "厂商调试端口"}
HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8001, 8080, 8081, 8899, 9000}
TLS_PORTS = {443, 8443, 8883}
RTSP_PORTS = {554, 8554, 10554}


def check_target(host, allow_public):
    try:
        addr = ipaddress.ip_address(socket.gethostbyname(host))
    except (socket.gaierror, ValueError) as e:
        raise SystemExit("解析不了目标地址：%s（%s）" % (host, e))
    if not (addr.is_private or addr.is_loopback or addr.is_link_local) and not allow_public:
        raise SystemExit(
            "%s 是公网地址。本工具只用于检查你自己的设备，默认只扫局域网；"
            "确认是你自己的设备再加 --allow-public。" % addr)
    return str(addr)


def tcp_open(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def recv_some(sock, limit=4096, timeout=2.0):
    sock.settimeout(timeout)
    chunks = b""
    try:
        while len(chunks) < limit:
            data = sock.recv(limit - len(chunks))
            if not data:
                break
            chunks += data
            if b"\r\n\r\n" in chunks:
                # HTTP/RTSP 头收齐就够了，正文按 Content-Length 再收一点
                m = re.search(rb"content-length:\s*(\d+)", chunks, re.I)
                head, _, body = chunks.partition(b"\r\n\r\n")
                if not m or len(body) >= int(m.group(1)):
                    break
    except OSError:
        pass
    return chunks


def talk(host, port, payload, timeout, read_first=False):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            banner = b""
            if read_first:
                banner = recv_some(s, 512, timeout=1.0)
            if payload:
                s.sendall(payload)
                return banner + recv_some(s, timeout=timeout)
            return banner
    except OSError:
        return b""


def status_code(resp):
    m = re.match(rb"(?:HTTP|RTSP)/\d\.\d\s+(\d{3})", resp or b"")
    return int(m.group(1)) if m else None


def header(resp, name):
    m = re.search(rb"^" + name.encode() + rb":\s*(.+?)\r?$", resp or b"", re.I | re.M)
    return m.group(1).decode("latin-1").strip() if m else ""


def probe_rtsp(host, port, timeout, path="/"):
    url = "rtsp://%s:%d%s" % (host, port, path)
    req = ("DESCRIBE %s RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\n"
           "User-Agent: iot-label-precheck\r\n\r\n" % url).encode()
    resp = talk(host, port, req, timeout)
    return status_code(resp), resp


def probe_http(host, port, timeout, tls=False):
    req = ("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: iot-label-precheck\r\nConnection: close\r\n\r\n"
           % host).encode()
    if not tls:
        return talk(host, port, req, timeout)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                s.sendall(req)
                return recv_some(s, timeout=timeout)
    except (OSError, ssl.SSLError):
        return b""


ONVIF_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
    '<s:Body><GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/></s:Body>'
    '</s:Envelope>')


def probe_onvif(host, port, timeout):
    body = ONVIF_BODY.encode()
    req = ("POST /onvif/device_service HTTP/1.1\r\nHost: %s\r\n"
           "Content-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\n"
           "Connection: close\r\n\r\n" % (host, len(body))).encode() + body
    resp = talk(host, port, req, timeout)
    info = {}
    for tag in ("Manufacturer", "Model", "FirmwareVersion", "SerialNumber"):
        m = re.search(r"<(?:\w+:)?%s>([^<]*)<" % tag, resp.decode("utf-8", "replace"))
        if m:
            info[tag] = m.group(1)
    return status_code(resp), info


def probe_mqtt_anonymous(host, port, timeout):
    """发一个不带用户名密码的 CONNECT，看 CONNACK 返回码；0 表示接受匿名连接。"""
    client_id = b"iot-label-precheck"
    var_header = b"\x00\x04MQTT\x04\x02\x00\x3c"  # MQTT 3.1.1, clean session, keepalive 60
    payload = len(client_id).to_bytes(2, "big") + client_id
    rem = var_header + payload
    pkt = b"\x10" + bytes([len(rem)]) + rem
    resp = talk(host, port, pkt, timeout)
    if len(resp) >= 4 and resp[0] == 0x20:
        return resp[3]
    return None


def probe_ssdp(host, timeout):
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: %s:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
           "ST: ssdp:all\r\n\r\n" % host).encode()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(msg, (host, 1900))
        data, _ = s.recvfrom(4096)
        return data
    except OSError:
        return b""
    finally:
        s.close()


def tls_versions(host, port, timeout):
    """逐个版本握手，返回服务器接受的版本列表。旧版本要放开本机 OpenSSL 的安全级别才能试。"""
    result = []
    for name in ("TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3"):
        ver = getattr(ssl.TLSVersion, name, None)
        if ver is None:
            continue
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            if name in ("TLSv1", "TLSv1_1"):
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host):
                    result.append(name.replace("_", "."))
        except (OSError, ssl.SSLError):
            pass
    return result


def basic_auth_ok(host, port, path, user, pw, timeout, proto="HTTP"):
    tok = base64.b64encode(("%s:%s" % (user, pw)).encode()).decode()
    if proto == "RTSP":
        req = ("DESCRIBE rtsp://%s:%d%s RTSP/1.0\r\nCSeq: 3\r\nAuthorization: Basic %s\r\n\r\n"
               % (host, port, path, tok)).encode()
    else:
        req = ("GET %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Basic %s\r\nConnection: close\r\n\r\n"
               % (path, host, tok)).encode()
    return status_code(talk(host, port, req, timeout))


def digest_auth_ok(host, port, path, user, pw, timeout, proto):
    """先拿 401 里的 realm/nonce，再按 RFC 2617 MD5 算 response。"""
    if proto == "RTSP":
        first = ("DESCRIBE rtsp://%s:%d%s RTSP/1.0\r\nCSeq: 4\r\n\r\n" % (host, port, path)).encode()
    else:
        first = ("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, host)).encode()
    resp = talk(host, port, first, timeout)
    chal = header(resp, "WWW-Authenticate")
    if not chal.lower().startswith("digest"):
        return None
    realm = (re.search(r'realm="([^"]*)"', chal) or [None, ""])[1]
    nonce = (re.search(r'nonce="([^"]*)"', chal) or [None, ""])[1]
    qop = "auth" if re.search(r'qop="?[^"]*auth', chal) else ""
    method = "DESCRIBE" if proto == "RTSP" else "GET"
    uri = "rtsp://%s:%d%s" % (host, port, path) if proto == "RTSP" else path
    md5 = lambda s: hashlib.md5(s.encode()).hexdigest()
    ha1, ha2 = md5("%s:%s:%s" % (user, realm, pw)), md5("%s:%s" % (method, uri))
    if qop:
        nc, cnonce = "00000001", "0a4f113b"
        rsp = md5("%s:%s:%s:%s:%s:%s" % (ha1, nonce, nc, cnonce, qop, ha2))
        auth = ('Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", '
                'qop=%s, nc=%s, cnonce="%s"' % (user, realm, nonce, uri, rsp, qop, nc, cnonce))
    else:
        rsp = md5("%s:%s:%s" % (ha1, nonce, ha2))
        auth = 'Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s"' % (
            user, realm, nonce, uri, rsp)
    if proto == "RTSP":
        req = ("DESCRIBE %s RTSP/1.0\r\nCSeq: 5\r\nAuthorization: %s\r\n\r\n" % (uri, auth)).encode()
    else:
        req = ("GET %s HTTP/1.1\r\nHost: %s\r\nAuthorization: %s\r\nConnection: close\r\n\r\n"
               % (path, host, auth)).encode()
    return status_code(talk(host, port, req, timeout))


def try_login(host, port, proto, path, user, pw, timeout):
    code = digest_auth_ok(host, port, path, user, pw, timeout, proto)
    if code is None:
        code = basic_auth_ok(host, port, path, user, pw, timeout, proto)
    return code


def load_creds(path):
    creds = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            user, _, pw = line.partition(":")
            creds.append((user, pw))
    return creds


def weak_password(pw):
    classes = sum(bool(re.search(p, pw)) for p in (r"\d", r"[a-z]", r"[A-Z]", r"[^0-9a-zA-Z]"))
    return len(pw) < 8 or classes < 2


def cmd_net(a):
    host = check_target(a.host, a.allow_public)
    ports = DEFAULT_PORTS
    if a.ports:
        ports = sorted({int(p) for p in a.ports.split(",") if p.strip()})
    if a.all_ports:
        ports = list(range(1, 65536))
    out = {"tool": "iot-label-precheck", "version": __version__, "mode": "net", "target": host,
           "time": time.strftime("%Y-%m-%d %H:%M:%S"), "open_ports": [], "findings": []}
    F = out["findings"]
    open_ports = [p for p in ports if tcp_open(host, p, a.timeout)]
    services = []
    for p in open_ports:
        svc = {"port": p, "proto": "tcp", "guess": PORT_HINT.get(p, "未知"), "banner": ""}
        services.append(svc)
    ssdp = probe_ssdp(host, a.timeout) if (not a.ports or 1900 in ports) else b""
    if ssdp:
        services.append({"port": 1900, "proto": "udp", "guess": "UPnP/SSDP",
                         "banner": header(ssdp, "SERVER")})
    out["open_ports"] = services

    # 1) 调试服务
    for p in open_ports:
        if p in DEBUG_PORTS:
            banner = talk(host, p, b"", a.timeout, read_first=True)
            F.append(finding("6.1.2a", "fail", "%s 端口 %d 默认开着" % (DEBUG_PORTS[p], p),
                             banner[:80].decode("latin-1", "replace"),
                             "出厂固件关掉；确需售后调试的改成鉴别后临时开启、超时自动关"))
            F.append(finding("5.2.2b", "warn",
                             "%s 是常见的未公开登录方式，若说明书没写就是“未公开账号/登录方式”" % DEBUG_PORTS[p]))

    # 2) RTSP 未认证拉流
    for p in open_ports:
        if p in RTSP_PORTS:
            paths = a.rtsp_path or ["/"]
            for path in paths:
                code, resp = probe_rtsp(host, p, a.timeout, path)
                if code == 200 and b"m=video" in resp or code == 200 and b"application/sdp" in resp.lower():
                    F.append(finding("5.2.2c", "fail", "RTSP %d%s 不鉴别就给出了媒体描述（能直接拉流）" % (p, path),
                                     "DESCRIBE → 200", "RTSP 必须要求 Digest 鉴别，口令每台唯一"))
                elif code == 401:
                    scheme = header(resp, "WWW-Authenticate").split(" ")[0]
                    F.append(finding("5.2.2c", "pass", "RTSP %d%s 要求鉴别（%s）" % (p, path, scheme or "?")))
                    if scheme.lower() == "basic":
                        F.append(finding("6.3.2a", "warn", "RTSP %d 用 Basic 鉴别，口令明文（Base64）过网" % p,
                                         "", "改 Digest 或 RTSPS"))
                server = header(resp, "Server")
                if server:
                    F.append(finding("6.3.1b", "warn", "RTSP %d 未认证就回了 Server 头：%s" % (p, server)))

    # 3) HTTP 头和 ONVIF
    for p in open_ports:
        if p in HTTP_PORTS or p in TLS_PORTS and p != 8883:
            resp = probe_http(host, p, a.timeout, tls=p in TLS_PORTS)
            server, xpb = header(resp, "Server"), header(resp, "X-Powered-By")
            leak = " / ".join(x for x in (server, xpb) if x)
            if leak and re.search(r"\d", leak):
                F.append(finding("6.3.1b", "warn", "HTTP %d 未认证就暴露带版本号的软件信息：%s" % (p, leak),
                                 "", "去掉 Server/X-Powered-By 里的版本号"))
            if p in HTTP_PORTS and status_code(resp) in (200, 301, 302) and not a.no_http_note:
                F.append(finding("6.3.2a", "manual",
                                 "HTTP %d 是明文网页，若登录页走这里则口令明文传输；请人工确认登录是否走 HTTPS" % p))
            if p in HTTP_PORTS:
                code, info = probe_onvif(host, p, a.timeout)
                if code == 200 and info:
                    F.append(finding("6.3.1b", "fail",
                                     "ONVIF %d 未认证就返回了设备信息" % p, json.dumps(info, ensure_ascii=False),
                                     "GetDeviceInformation 要求 WS-UsernameToken 鉴别，或默认关闭 ONVIF"))
                    if info.get("SerialNumber"):
                        F.append(finding("6.3.1b", "warn", "未认证可读到序列号（常被用来推算初始口令或绑定码）"))

    # 4) MQTT 明文匿名
    if 1883 in open_ports:
        rc = probe_mqtt_anonymous(host, 1883, a.timeout)
        if rc == 0:
            F.append(finding("5.2.2c", "fail", "设备上的 MQTT 1883 接受匿名连接", "CONNACK rc=0",
                             "关掉本地 broker 或强制用户名口令+TLS"))
        F.append(finding("6.3.2a", "warn", "MQTT 1883 是明文端口", "", "改 8883 TLS 或只在本机回环监听"))

    # 5) TLS 版本
    for p in open_ports:
        if p in TLS_PORTS:
            vers = tls_versions(host, p, a.timeout)
            old = [v for v in vers if v in ("TLSv1", "TLSv1.1")]
            if old:
                F.append(finding("6.3.2a", "fail", "端口 %d 还接受 %s" % (p, "/".join(old)), "接受：" + ", ".join(vers),
                                 "只留 TLS 1.2/1.3"))
            elif vers:
                F.append(finding("6.3.2a", "pass", "端口 %d 只接受 %s" % (p, ", ".join(vers))))

    # 6) 端口最小化 / 说明书对比
    if a.declared:
        with open(a.declared, encoding="utf-8") as f:
            declared = {int(k): v for k, v in json.load(f).items()}
        extra = [s for s in services if s["proto"] == "tcp" and s["port"] not in declared]
        missing = [p for p in declared if p not in open_ports]
        for s in extra:
            F.append(finding("6.3.1a", "fail", "端口 %d（%s）开着但说明书没写" % (s["port"], s["guess"]),
                             "", "要么关掉，要么写进端口说明文档并说明用途、能否关闭"))
        for p in missing:
            F.append(finding("6.3.1d", "info", "说明书写了端口 %d，默认状态没扫到开着（可能按需开启，核对一下）" % p))
        if not extra:
            F.append(finding("6.3.1a", "pass", "开放端口都在说明书声明范围内"))
    else:
        F.append(finding("6.3.1d", "manual",
                         "没给 --declared：送检时实验室会拿扫描结果和说明书逐个对；可先用 --ports-doc 生成文档草稿"))

    # 7) 默认口令核对 / 防暴破（只对自己的设备）
    login_targets = []
    for p in open_ports:
        if p in RTSP_PORTS:
            login_targets.append((p, "RTSP", (a.rtsp_path or ["/"])[0]))
        elif p in HTTP_PORTS:
            login_targets.append((p, "HTTP", a.http_path))
    if (a.creds or a.bruteforce_probe) and not a.i_own_this_device:
        raise SystemExit("口令核对和防暴破测试会实际登录设备，只能对你自己的设备做：请加 --i-own-this-device")
    if a.creds:
        creds = load_creds(a.creds)
        for p, proto, path in login_targets:
            for user, pw in creds:
                code = try_login(host, p, proto, path, user, pw, a.timeout)
                if code == 200:
                    F.append(finding("5.2.1b", "fail",
                                     "%s %d 用清单里的口令登录成功：账号 %s" % (proto, p, user),
                                     "口令长度 %d" % len(pw),
                                     "出厂改为每台唯一随机初始口令（印在机身标签），或强制激活时设置"))
                    if weak_password(pw):
                        F.append(finding("5.2.1a", "fail", "该口令不满足≥8位且含2类字符"))
                    break
                time.sleep(a.delay)
    if a.bruteforce_probe:
        n = a.bruteforce_probe
        for p, proto, path in login_targets[:1]:
            codes, times = [], []
            for i in range(n):
                t0 = time.time()
                codes.append(try_login(host, p, proto, path, "admin", "wrong-%d-Xy!" % i, a.timeout))
                times.append(round(time.time() - t0, 2))
            locked = any(c in (403, 429, 423) for c in codes) or (codes and codes[-1] is None)
            slowed = len(times) > 3 and times[-1] > 3 * max(0.05, sum(times[:3]) / 3)
            ev = "返回码 %s；耗时 %s 秒" % (codes, times)
            if locked or slowed:
                F.append(finding("5.2.1d", "pass", "%s %d 连续 %d 次错误口令后出现锁定/拒绝/延时" % (proto, p, n), ev))
            else:
                F.append(finding("5.2.1d", "warn",
                                 "%s %d 连续 %d 次错误口令都照常返回，没看到锁定或延时" % (proto, p, n), ev,
                                 "错误次数超过设定值（宜10次以下）后锁账号/锁IP/延时；注意别把真用户永久锁死"))
    if a.ports_doc:
        write_ports_doc(services, a.ports_doc, host)
    return out


def write_ports_doc(services, path, host):
    lines = ["# 网络端口和服务说明（草稿，对应 TC260-PG-20265A 6.3.1d）", "",
             "> 由 iot-label-precheck 根据 %s 默认状态扫描结果生成，“用途/能否关闭/怎么关”三列请研发补全。" % host,
             "", "| 端口 | 协议 | 服务（推测） | 用途 | 是否必需 | 用户能否关闭、怎么关 |",
             "|---|---|---|---|---|---|"]
    for s in services:
        lines.append("| %d | %s | %s |  |  |  |" % (s["port"], s["proto"].upper(), s["guess"]))
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


# ---------------------------------------------------------------- 固件静态扫描
TEXT_EXT = {".sh", ".conf", ".cfg", ".ini", ".json", ".xml", ".txt", ".lua", ".js", ".yaml", ".yml", ""}
DEBUG_BINS = {"gdbserver": "gdbserver", "strace": "strace", "tcpdump": "tcpdump", "adbd": "adbd",
              "telnetd": "telnetd", "utelnetd": "utelnetd"}
VERSION_PATTERNS = [
    ("BusyBox", rb"BusyBox v(\d+\.\d+\.\d+)"),
    ("OpenSSL", rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)"),
    ("Dropbear", rb"dropbear_(\d{4}\.\d+)"),
    ("lighttpd", rb"lighttpd/(\d+\.\d+\.\d+)"),
    ("Boa", rb"Boa/(\d+\.\d+\.\d+)"),
    ("GoAhead", rb"GoAhead-?(?:Webs|http)?/?(\d+\.\d+\.\d+)"),
    ("Linux", rb"Linux version (\d+\.\d+\.\d+)"),
    ("uClibc", rb"uClibc(?:-ng)? (\d+\.\d+\.\d+)"),
    ("mbedTLS", rb"mbed TLS (\d+\.\d+\.\d+)"),
]
PEM_PRIV = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
HARDCODE = re.compile(
    r"""(?i)(?<![a-z])(pass(?:word|wd)?|pwd|secret|token|api_?key)(?![a-z])\s*[:=]\s*["']?([^\s"'#;,<>]{4,})""")


def iter_files(root, max_size):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in ("proc", "sys", "dev")]
        for fn in fns:
            p = os.path.join(dp, fn)
            try:
                if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > max_size:
                    continue
            except OSError:
                continue
            yield p


def rel(root, p):
    return os.path.relpath(p, root).replace("\\", "/")


def read_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []


def scan_accounts(root, F):
    passwd = {l.split(":")[0]: l.split(":") for l in read_lines(os.path.join(root, "etc/passwd")) if l.count(":") >= 6}
    shadow = {l.split(":")[0]: l.split(":") for l in read_lines(os.path.join(root, "etc/shadow")) if ":" in l}
    shells_ok = ("/bin/false", "/sbin/nologin", "/usr/sbin/nologin", "/bin/nologin")
    for user, fields in passwd.items():
        shell = fields[6] if len(fields) > 6 else ""
        pw = fields[1]
        if user in shadow:
            pw = shadow[user][1] if len(shadow[user]) > 1 else ""
        login = shell and not shell.endswith(shells_ok)
        if not login:
            continue
        where = "etc/shadow" if user in shadow else "etc/passwd"
        if pw == "":
            F.append(finding("5.2.1b", "fail", "账号 %s 口令为空且有登录 shell（%s）" % (user, shell), where,
                             "去掉口令为空的可登录账号"))
        elif pw.startswith("$") or (len(pw) == 13 and pw not in ("*", "x")):
            algo = {"$1$": "MD5", "$5$": "SHA-256", "$6$": "SHA-512", "$2": "bcrypt", "$y$": "yescrypt"}
            name = next((v for k, v in algo.items() if pw.startswith(k)), "DES（13位，最多8位口令）")
            F.append(finding("5.2.1b", "fail",
                             "账号 %s 的口令哈希直接烧在固件里（%s）：所有设备同一个口令" % (user, name),
                             "%s 指纹 %s" % (where, hashlib.sha256(pw.encode()).hexdigest()[:12]),
                             "首次开机按设备唯一信息生成随机口令或禁用该账号；哈希别用 DES/MD5"))
            if user not in ("root", "admin"):
                F.append(finding("5.2.2b", "warn", "可登录账号 %s 是否写进了说明书？没写就是未公开账号" % user))


def scan_init(root, F):
    cands = ["etc/inittab", "etc/rc.local", "etc/profile", "etc/init.d/rcS"]
    for d in ("etc/init.d", "etc/rc.d", "etc/rcS.d", "etc/init", "etc/systemd/system"):
        full = os.path.join(root, d)
        if os.path.isdir(full):
            for dp, _, fns in os.walk(full):
                cands += [rel(root, os.path.join(dp, fn)) for fn in fns]
    seen = set()
    for c in cands:
        if c in seen:
            continue
        seen.add(c)
        for i, line in enumerate(read_lines(os.path.join(root, c)), 1):
            s = line.strip()
            if s.startswith("#"):
                continue
            if re.search(r"\b(u?telnetd)\b", s):
                F.append(finding("6.1.2a", "fail", "开机脚本会起 telnetd", "%s:%d  %s" % (c, i, s[:100]),
                                 "发布版固件删掉；售后调试改成鉴别后临时开启"))
            if re.search(r"\badbd\b", s) or "service.adb.tcp.port" in s:
                F.append(finding("6.1.2a", "fail", "开机脚本会起 ADB 调试", "%s:%d  %s" % (c, i, s[:100])))
            if re.search(r"\bdropbear\b.*\s-B\b", s):
                F.append(finding("5.2.1b", "fail", "dropbear 带 -B（允许空口令登录）", "%s:%d" % (c, i)))
            if c.endswith("inittab") and re.search(r"(tty\w*|console)?::?(respawn|askfirst):.*(/bin/sh|-/bin/sh|/bin/ash)", s) \
                    and "getty" not in s and "login" not in s:
                F.append(finding("6.2.2a", "fail", "串口/控制台直接给 shell，不要求登录", "%s:%d  %s" % (c, i, s[:100]),
                                 "改成 getty/login，或发布版关闭串口输出"))


def scan_files(root, F, max_size):
    keys, hard, debug, versions = [], [], [], {}
    for p in iter_files(root, max_size):
        r = rel(root, p)
        base = os.path.basename(p)
        if base in DEBUG_BINS and "/bin" in "/" + r:
            debug.append(r)
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if PEM_PRIV.search(data):
            keys.append(r)
        for name, pat in VERSION_PATTERNS:
            if name not in versions:
                m = re.search(pat, data)
                if m:
                    versions[name] = (m.group(1).decode("latin-1"), r)
        ext = os.path.splitext(base)[1].lower()
        if ext in TEXT_EXT and b"\x00" not in data[:1024] and not r.startswith(("etc/passwd", "etc/shadow")):
            text = data.decode("utf-8", "replace")
            for i, line in enumerate(text.splitlines(), 1):
                m = HARDCODE.search(line)
                if m and not re.match(r"^(\$\{?\w+\}?|%s|null|none|true|false|xxx+|\*+|<.*>)$", m.group(2), re.I):
                    hard.append("%s:%d  %s=（长度 %d，已隐去）" % (r, i, m.group(1), len(m.group(2))))
                    break
    for k in keys:
        F.append(finding("5.2.3b", "fail", "固件里带着私钥文件", k,
                         "私钥按设备唯一生成并放安全存储；共用私钥一台被拆全系列都能被冒充"))
    for h in hard[:30]:
        F.append(finding("5.2.3b", "warn", "疑似硬编码口令/密钥（请人工确认是不是真值）", h))
    if len(hard) > 30:
        F.append(finding("5.2.3b", "info", "另有 %d 处疑似硬编码未列出" % (len(hard) - 30)))
    for d in debug:
        F.append(finding("7.5.2", "warn", "发布版固件里带调试工具", d, "发布版删掉（二星起要关闭调试接口）"))
    for name, (ver, where) in sorted(versions.items()):
        F.append(finding("5.4.1a", "manual", "组件 %s %s：请到 CNNVD/NVD 查有无高危漏洞" % (name, ver), where))
    if not versions:
        F.append(finding("5.4.1a", "manual", "没认出组件版本，需另做 SBOM 后查漏洞库"))


def cmd_fw(a):
    root = a.rootfs
    if not os.path.isdir(root):
        raise SystemExit("不是目录：%s（先用 binwalk/unsquashfs 等把固件解开）" % root)
    out = {"tool": "iot-label-precheck", "version": __version__, "mode": "fw", "target": os.path.abspath(root),
           "time": time.strftime("%Y-%m-%d %H:%M:%S"), "findings": []}
    F = out["findings"]
    scan_accounts(root, F)
    scan_init(root, F)
    scan_files(root, F, a.max_size * 1024 * 1024)
    if not any(f["clause"] in ("5.2.1b", "6.1.2a", "6.2.2a") and f["sev"] == "fail" for f in F):
        F.append(finding("5.2.1b", "pass", "没在固件里发现烧死的口令、空口令账号或开机 telnet"))
    return out


# ---------------------------------------------------------------- 人工清单
MANUAL = [
    ("5.1.1", "设备外观标出型号、名称；每台唯一设备标识"),
    ("5.2.1c", "出厂激活机制：激活前拒绝其他操作；激活时强制设复杂口令"),
    ("5.2.1e", "忘记口令可通过物理按键等安全方式恢复出厂"),
    ("5.2.4", "身份鉴别、安全更新、通信、存储、安全启动用到的密码技术符合国家密码管理规定"),
    ("5.3.1", "信息清除功能符合 GB 46864-2025（清除范围、清除后不可恢复、给用户提示）"),
    ("5.3.2a", "个人信息处理规则在 App/说明书链接处公示，含是否存境内、存多久、怎么删、怎么注销"),
    ("5.3.2d", "未经同意不对画面中的人做身份关联分析"),
    ("5.4.1b", "公示支持安全更新的型号和期限"),
    ("5.4.1c/d", "漏洞跟踪响应机制；按《网络产品安全漏洞管理规定》报送并告知用户"),
    ("6.1.3", "（二星）安全启动：校验固件和启动组件"),
    ("6.2.5", "（二星）绑定交互确认、已绑定拒绝他人再绑、分享权限只给管理员"),
    ("6.2.6", "（二星）日志记录开关机、建用户、改配置、升级、改口令、登录失败"),
    ("6.2.7", "（二星）固件升级校验真实性完整性；有新版本提示用户"),
    ("6.3.1c/d", "（二星）用户可关闭非必要网络服务；文档列出全部端口和服务（net --ports-doc 出草稿）"),
    ("6.3.2b", "（二星）抗重放"),
    ("6.4.1a", "（二星）上传日志做故障诊断要告知采集范围和目的"),
    ("备案", "检测单元划分：同芯片/固件/通信模组/管理方式可合并，抽 10% 型号做一致性；有效期 3 年，关键参数变了要重测"),
]


def cmd_checklist(_a):
    print("# 脚本查不了、要人工准备的项（TC260-PG-20265A；门锁/音箱/儿童手表第二批正式文件出来后以各自要求为准）\n")
    for c, t in MANUAL:
        print("- [ ] %-9s %s" % (c, t))
    return None


# ---------------------------------------------------------------- 输出
def render_md(results):
    lines = ["# 网络安全标识送检前自查结果（iot-label-precheck %s）" % __version__, ""]
    for r in results:
        lines.append("- %s：%s（%s）" % ("网络侧" if r["mode"] == "net" else "固件", r["target"], r["time"]))
    allf = [f for r in results for f in r["findings"]]
    fails = sorted({f["clause"] for f in allf if f["sev"] == "fail"})
    star1 = [c for c in fails if CLAUSES.get(c, ("",))[0] == "一星"]
    star2 = [c for c in fails if CLAUSES.get(c, ("",))[0] == "二星"]
    lines += ["", "**结论：** " + (
        "一星就过不了，卡在 %s。" % "、".join(star1) if star1 else
        ("一星的脚本可查项没发现问题；二星卡在 %s。" % "、".join(star2) if star2 else
         "脚本能查的项没发现“不符合”。还要人工核对的项见下表和 `checklist`。")), ""]
    lines += ["| 结论 | 条款 | 星级 | 要求 | 发现 | 证据 | 怎么改 | EN 18031-1 | PSTI |",
              "|---|---|---|---|---|---|---|---|---|"]
    allf.sort(key=lambda f: (SEV_ORDER[f["sev"]], f["clause"]))
    for f in allf:
        star, req, en, psti = CLAUSES.get(f["clause"], ("", "", "", ""))
        cells = [SEV_CN[f["sev"]], f["clause"], star, req, f["what"], f["evidence"], f["fix"], en, psti]
        lines.append("| " + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in cells) + " |")
    lines += ["", "说明：本工具只做送检前预检，不能代替有资质实验室的检测，也不能据此自称获得标识。"
              "条款号依据 2026-06-15 发布的 TC260-PG-20265A（消费类网联摄像头）。"]
    return "\n".join(lines) + "\n"


def emit(result, a):
    if result is None:
        return 0
    results = result if isinstance(result, list) else [result]
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=1)
    text = render_md(results)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    fails = sum(1 for r in results for f in r["findings"] if f["sev"] == "fail")
    return 1 if (fails and a.strict) else 0


def cmd_merge(a):
    res = []
    for p in a.files:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        res += d if isinstance(d, list) else [d]
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(prog="iot_label_precheck",
                                 description="网络安全标识（TC260-PG-20265A）送检前自查，只用于你自己的设备")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd")

    def common(p):
        p.add_argument("--out", help="Markdown 报告写到文件（默认打印）")
        p.add_argument("--json", help="同时写 JSON 结果，便于 merge")
        p.add_argument("--strict", action="store_true", help="有“不符合”时退出码 1（接 CI）")

    n = sub.add_parser("net", help="网络侧预检")
    n.add_argument("host")
    n.add_argument("--ports", help="逗号分隔端口，覆盖默认的 30 个常见端口")
    n.add_argument("--all-ports", action="store_true", help="扫 1-65535（慢）")
    n.add_argument("--timeout", type=float, default=1.5)
    n.add_argument("--declared", help='说明书声明的端口 JSON，如 {"80":"网页","554":"RTSP"}')
    n.add_argument("--ports-doc", help="把扫描结果写成端口说明文档草稿（Markdown）")
    n.add_argument("--rtsp-path", action="append", help="RTSP 路径，可多次，默认 /")
    n.add_argument("--http-path", default="/", help="HTTP 登录核对用的路径")
    n.add_argument("--creds", help="厂商自带/常见默认口令清单，每行 user:password（需 --i-own-this-device）")
    n.add_argument("--delay", type=float, default=0.3, help="每次登录尝试间隔秒数")
    n.add_argument("--bruteforce-probe", type=int, metavar="N",
                   help="连续 N 次错误口令看是否锁定/延时（需 --i-own-this-device，建议 N=12）")
    n.add_argument("--i-own-this-device", action="store_true", help="确认目标是你自己的设备")
    n.add_argument("--allow-public", action="store_true", help="允许扫公网地址（仅限你自己的设备）")
    n.add_argument("--no-http-note", action="store_true", help="不提示明文 HTTP 登录页")
    common(n)
    f = sub.add_parser("fw", help="固件解包目录静态扫描")
    f.add_argument("rootfs")
    f.add_argument("--max-size", type=int, default=16, help="跳过大于 N MB 的文件")
    common(f)
    m = sub.add_parser("merge", help="合并多份 --json 结果")
    m.add_argument("files", nargs="+")
    common(m)
    c = sub.add_parser("checklist", help="打印人工核对清单")
    a = ap.parse_args(argv)
    if not a.cmd:
        ap.print_help()
        return 2
    fn = {"net": cmd_net, "fw": cmd_fw, "merge": cmd_merge, "checklist": cmd_checklist}[a.cmd]
    result = fn(a)
    if a.cmd == "checklist":
        return 0
    return emit(result, a)


if __name__ == "__main__":
    sys.exit(main())
