# iot-label-precheck

**结论先说：** 国家网信办、工信部、公安部的“网络安全标识”2026-07-01 起实施（自愿申请），第一批是**消费类网联摄像头**，第二批**消费类智能门锁、智能音箱、儿童智能手表**正在征求意见（2026-11-20 发布，12-20 截止）。大厂已经拿到三星并拿来做宣传，中小厂要拿一星，最先卡住的往往是脚本就能查出来的几项：**全系列共用一个默认口令、开机就起 telnet、串口直接给 shell、RTSP/ONVIF 不鉴别、固件里带着私钥、没有端口说明文档**。

本工具在送检前，对**你自己的设备**做两件事：

- `net`：从局域网扫设备——开放端口和服务、Telnet/ADB 等调试服务、RTSP 不鉴别能否拉流、ONVIF 不鉴别能否读到型号和序列号、MQTT 是否接受匿名、HTTP 头是否暴露版本号、TLS 是否还接受 1.0/1.1；和说明书声明的端口逐个对比（实验室就是这么测的），并生成“端口和服务说明”文档草稿；加 `--i-own-this-device` 后还能核对厂商默认口令、看连续输错口令后有没有锁定或延时。
- `fw`：扫固件解包后的目录——烧在固件里的口令哈希（所有设备同一个口令）、空口令账号、开机脚本里的 telnetd/adbd、`inittab` 串口免登录 shell、私钥文件、配置里的明文口令（只报位置和长度，不输出值）、gdbserver 等调试工具、BusyBox/OpenSSL/Dropbear 等组件版本。

输出一张按条款号排好的差距表，每条都对上《网络安全标识 消费类网联摄像头安全要求》（TC260-PG-20265A）的条款，并标出对应的 EN 18031-1 机制大类和英国 PSTI 要求，出口欧盟、英国的产品也能拿来用。

纯 Python 标准库，3.8+，MIT 许可。

> English: **iot-label-precheck** is a stdlib-only Python 3 pre-certification self-check for China's voluntary Cybersecurity Label for consumer IoT products (CAC/MIIT/MPS, effective 2026-07-01; first batch: consumer network cameras, standard TC260-PG-20265A; second batch in consultation: smart door locks, smart speakers, children's smartwatches). `net` scans **your own** device on the LAN (open ports vs. the ports declared in the manual, Telnet/ADB, unauthenticated RTSP/ONVIF/MQTT, version banners, legacy TLS, opt-in default-credential and lockout checks) and drafts the port/service document; `fw` statically scans an unpacked firmware root filesystem (baked-in password hashes, empty passwords, telnetd/adbd in init scripts, serial console shells, private keys, hard-coded secrets reported without values, debug binaries, component versions). Findings are mapped to TC260-PG-20265A clauses with EN 18031-1 mechanism families and UK PSTI requirements alongside.

## 先弄清楚这个标识是什么（2026-12-10 核对原文）

| 项目 | 内容 | 出处 |
|---|---|---|
| 依据 | 《网络安全标识管理办法》，2026-07-01 施行 | 网信办等三部门 |
| 第一批 | 消费类网联摄像头（不含公共安全领域摄像头），国信办通字〔2026〕3号，2026-06-15 | <https://www.cac.gov.cn/2026-06/18/c_1783525604615337.htm> |
| 第二批 | 消费类智能门锁、智能音箱、儿童智能手表，征求意见至 2026-12-20 | 网信办 2026-11-20 通知 |
| 是否强制 | **自愿**：生产者自愿申请 | 实施规则 |
| 分级 | 基础级/增强级/领先级 = 一星/二星/三星；“木桶”原则，同级所有单项都满足才给该级 | 实施规则 |
| 谁来测 | 一星、二星可用自有实验室或第三方（二星用自有实验室要有 CNAS 网络安全检测资质）；三星还要第三方渗透测试 | 实施规则 |
| 备案 | 中国电子技术标准化研究院，平台 www.cncsl.cn，形式审查 10 个工作日 | 实施规则 |
| 有效期 | 3 年；关键技术参数变了要重测重备案 | 实施规则 |
| 检测单元 | 同芯片、固件、通信模组、管理方式等可合并为一个单元，抽 10%（向上取整）型号做一致性检测 | 实施规则 |
| 第二批特别处 | 门锁按生物特征传感器/算法划单元；智能音箱按**内置 AI 模型的服务提供方及代际**划单元（换模型供应商要重测）；儿童手表按通信方式划单元 | 第二批征求意见稿 |

**送检会怎么测端口（附录 B.2.3.1 原意）：** 实验室用端口扫描工具扫默认状态下开放的端口，和说明书里声明的逐个对比；未登录时看端口暴露的信息是否精简；看能否手动关闭非必要服务；看文档是否说明了所有端口的用途和对应服务。所以**说明书里没写的端口开着，二星就是“不符合”**。

## 一星最常见的坑（脚本能查的）

| 坑 | 条款 | 本工具怎么查 |
|---|---|---|
| 全系列一个默认口令（admin/12345、root/固件里写死的哈希） | 5.2.1b：每台初始口令唯一随机生成 | `fw` 看 `/etc/shadow`；`net --creds` 用你家说明书上的默认口令试登 |
| 口令太短 | 5.2.1a：≥8 位且含 2 类字符 | `--creds` 登录成功时顺带判 |
| 输错多少次都不锁 | 5.2.1d：宜 10 次以下后锁定/延时/验证码 | `net --bruteforce-probe 12` |
| 遗留的 telnet、运维账号 | 5.2.2b：不存在未公开账号和登录方式 | `net` 看 23/2323/5555；`fw` 看开机脚本和 passwd |
| RTSP 不要口令就能拉流 | 5.2.2c：网络登录要鉴别 | `net` 发 DESCRIBE |
| 固件里带私钥、配置里写明文口令 | 5.2.3b：不硬编码关键安全参数 | `fw` |
| 老组件有已知高危漏洞 | 5.4.1a：参考 CNVD/CNNVD/NVDB | `fw` 列版本，漏洞要你去查 |

人工才能准备的材料（信息清除符合 GB 46864-2025、个人信息处理规则、安全更新期限公示、漏洞响应机制、安全启动、日志等）用 `checklist` 打印。信息清除的自测记录可以配合同一作者开源的 erase-log-kit 工具做。

## 用法

```bash
# 1) 网络侧：设备恢复出厂、按说明书完成激活后，接在测试局域网里
python iot_label_precheck.py net 192.168.1.64 --declared declared_ports.json --ports-doc ports.md --json net.json

#    declared_ports.json 写说明书里声明的端口：
#    {"80": "网页配置", "554": "RTSP 取流", "8000": "私有 SDK"}

# 2) 只对自己的设备：核对厂商默认口令、看防暴破
python iot_label_precheck.py net 192.168.1.64 --i-own-this-device --creds vendor_defaults.txt --bruteforce-probe 12
#    vendor_defaults.txt 每行 user:password，写你们自己出厂用过的口令

# 3) 固件：先用 binwalk -e / unsquashfs 解开
python iot_label_precheck.py fw ./squashfs-root --json fw.json

# 4) 合并成一份报告给研发
python iot_label_precheck.py merge net.json fw.json --out report.md

# 5) 人工清单
python iot_label_precheck.py checklist
```

- 默认扫 30 个摄像头/IoT 常见端口（含 RTSP、ONVIF、MQTT、ADB、TR-069、涂鸦/雄迈/大华私有端口），`--all-ports` 扫全部 65535 个。
- 目标是公网地址会拒绝，确认是自己的设备再加 `--allow-public`。登录类测试必须加 `--i-own-this-device`。
- `--strict`：有“不符合”时退出码为 1，可以放进固件出版本的 CI。
- 示例报告：[examples/sample_fw_report.md](examples/sample_fw_report.md)（`python examples/make_example.py` 重新生成）。

## 报错和现象原话

| 你看到的 | 是什么意思 |
|---|---|
| `xxx 是公网地址。本工具只用于检查你自己的设备` | 默认只扫内网，自己的设备在公网上才加 `--allow-public` |
| `口令核对和防暴破测试会实际登录设备……请加 --i-own-this-device` | 登录类测试要你确认设备是自己的 |
| `RTSP 554/ 不鉴别就给出了媒体描述（能直接拉流）` | VLC 打开 `rtsp://IP/` 不输口令就能看画面，5.2.2c 不符合 |
| `ONVIF 8000 未认证就返回了设备信息` | ONVIF Device Manager 不登录就能看到型号、固件版本、序列号 |
| `账号 root 的口令哈希直接烧在固件里` | 每台设备 root 口令都一样，拆一台就等于拆了全系列 |
| `串口/控制台直接给 shell，不要求登录` | 接 TTL 线上电就是 `#` 提示符 |
| 扫描结果 `RTSP 554 要求鉴别（Basic）` 后面跟“口令明文过网” | Basic 只是 Base64，抓包可还原口令，改 Digest 或 RTSPS |

## 不做什么

- 不是检测机构，报告不能用于备案，也不能据此宣称“已获得网络安全标识”。
- 不做漏洞利用、不做渗透测试；默认口令只用你自己提供的清单，不内置爆破字典。
- 条款号依据 TC260-PG-20265A（摄像头）。门锁、音箱、儿童手表的安全要求还在征求意见，正式发布后以各自的实践指南为准；脚本查的这几项（默认口令、调试接口、未认证访问、硬编码密钥）在三类产品里大概率不变。
- EN 18031-1 只标到机制大类（ACM/AUM/SCM/SUM/SSM/GEC），具体条目号请对照标准原文。

## 测试

```bash
python -m unittest discover -s tests
```

用本机临时起的假 RTSP（含 Digest 鉴别）、ONVIF、Telnet、MQTT 服务和假固件目录测试，不联网。

## 作者

格里灰丝 · [myagilab.com](https://myagilab.com)：做 AI 落地和业务自动化。有问题欢迎提 Issue。
