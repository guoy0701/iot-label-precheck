"""生成示例报告：造一个“典型白牌摄像头”的假固件目录，跑 fw 扫描，结果写到 examples/sample_fw_report.md。"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import iot_label_precheck as T  # noqa: E402

FILES = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1::/:/bin/false\n",
    "etc/shadow": "root:$1$ab$Zq0cXh3HnFq0aGdl1OD7a0:0:0:99999:7:::\n",
    "etc/inittab": "::sysinit:/etc/init.d/rcS\nttyS0::respawn:-/bin/sh\n",
    "etc/init.d/rcS": "#!/bin/sh\n/usr/sbin/telnetd &\n/app/ipc_main &\n",
    "etc/app.conf": "cloud_host=example.com\nrtsp_password=" + "demo" + "Pass9\n",
    "bin/busybox": "\x7fELF BusyBox v1.22.1 (2019-03-01)",
    "lib/libssl.so.1.0.0": "\x7fELF OpenSSL 1.0.2k  26 Jan 2017",
}

with tempfile.TemporaryDirectory() as d:
    for p, text in FILES.items():
        full = os.path.join(d, p)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="latin-1") as f:
            f.write(text)
    pem = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIdemo\n-----END " + "RSA PRIVATE KEY-----\n"
    with open(os.path.join(d, "etc", "device.key"), "w") as f:
        f.write(pem)
    out = os.path.join(HERE, "sample_fw_report.md")
    T.main(["fw", d, "--out", out])
    text = open(out, encoding="utf-8").read().replace(d.replace("\\", "/"), "<rootfs>").replace(d, "<rootfs>")
    open(out, "w", encoding="utf-8").write(text)
    print("写好了：", out)
