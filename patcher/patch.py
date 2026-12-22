#!/usr/bin/env python3
# 在 CI 中把原始 FpVpn 源码改成「内嵌节点 + 隐蔽」版：
#   1) 包名/标签/TAG 去 FpVpn 特征        com.fp.vpn -> com.sys.certkit
#   2) 内嵌 xray 内核（jniLibs/libxray.so），APK 自己起 SOCKS5 127.0.0.1:5204
#   3) 本地入口只绑回环，不出网卡，脚本/终端全部不需要
# 用法：python3 patcher/patch.py   （仓库根目录执行）
import glob
import os
import shutil
import sys
import tarfile

SRC_TAR = "FpVpn.tar.gz"
ROOT = "FpVpn"
OLD_PKG = "com.fp.vpn"
NEW_PKG = "com.sys.certkit"


def rep(path, pairs, must=True):
    s = open(path, encoding="utf-8").read()
    for a, b in pairs:
        n = s.count(a)
        if must and n != 1:
            sys.exit("[patch] match=%d(want1) in %s :: %r" % (n, path, a[:70]))
        s = s.replace(a, b)
    open(path, "w", encoding="utf-8").write(s)
    print("[patch] %s ok" % path)


def rename_pkg():
    files = []
    for pat in ("**/*.kt", "**/*.java", "**/AndroidManifest.xml", "**/*.gradle", "**/*.c", "**/*.cpp", "**/CMakeLists.txt"):
        files += glob.glob(os.path.join(ROOT, pat), recursive=True)
    n = 0
    for f in files:
        if os.path.isdir(f):
            continue
        try:
            s = open(f, encoding="utf-8").read()
        except UnicodeDecodeError:
            continue
        o = s
        s = s.replace(OLD_PKG, NEW_PKG).replace("com_fp_vpn", "com_sys_certkit")
        if f.endswith(".kt") or f.endswith(".java"):
            s = s.replace("FpVpn", "sysk")
        if s != o:
            open(f, "w", encoding="utf-8").write(s)
            n += 1
    print("[patch] rename pkg %d files -> %s" % (n, NEW_PKG))


OLD_CONNECT = '''      try { protect(sock) } catch (_: Exception) {}
      try {
        sock.tcpNoDelay = true
        sock.keepAlive = false
        sock.connect(InetSocketAddress(InetAddress.getByAddress(sip), sport), CONNECT_TIMEOUT)
      } catch (e: Exception) {'''

NEW_CONNECT = '''      try {
        link = Upstream.open(sip, sport, CONNECT_TIMEOUT) { s -> try { protect(s) } catch (_: Exception) {} }
      } catch (e: Exception) {'''


def main():
    if not os.path.exists(SRC_TAR):
        sys.exit("[patch] missing %s" % SRC_TAR)
    with tarfile.open(SRC_TAR) as t:
        t.extractall(".")
    old_j = ROOT + "/app/src/main/java/com/fp/vpn/"

    jdir = ROOT + "/app/src/main/jniLibs/arm64-v8a"
    os.makedirs(jdir, exist_ok=True)

    shutil.copyfile("patcher/Upstream.kt", old_j + "Upstream.kt")
    shutil.copyfile("patcher/Xray.kt", old_j + "Xray.kt")
    print("[patch] Upstream.kt + Xray.kt installed")

    rep(old_j + "PacketVpnService.kt", [
        ("    private val sock = Socket()",
         "    private var link: Upstream.Link? = null"),
        (OLD_CONNECT, NEW_CONNECT),
        ("val sout = sock.getOutputStream()", "val sout = link!!.output()"),
        ("finally { try { sock.shutdownOutput() } catch (_: Exception) {} }",
         "finally { link?.shutdownOutput() }"),
        ("val sin = sock.getInputStream()", "val sin = link!!.input()"),
        ("      try { sock.close() } catch (_: Exception) {}",
         "      link?.close()"),
        ("    if (intent?.action == ACTION_STOP) { stopAll(); return START_NOT_STICKY }",
         "    if (intent?.action == ACTION_STOP) { Xray.stop(); stopAll(); return START_NOT_STICKY }"),
        ("    startForegroundNotification()",
         "    startForegroundNotification()\n    Xray.ensure(this)   // builtin node"),
    ])

    rep(old_j + "PacketVpnService.kt", [
        ("    var data = payload\n"
         "    if (applyUp && (rulePorts.isEmpty() || rulePorts.contains(dp))) data = FpRules.apply(data, rules)",
         "    val data = payload   // UDP no filter"),
        ("            var out = rp.data.copyOf(rp.length)\n"
         "            if (applyDown && (rulePorts.isEmpty() || rulePorts.contains(sport))) out = FpRules.apply(out, rules)",
         "            val out = rp.data.copyOf(rp.length)"),
    ])

    rep(ROOT + "/app/src/main/res/layout/activity_main.xml", [
        ('android:text="\u542f\u52a8VPN\u5c01\u5305"', 'android:text="\u542f\u52a8"'),
        ('android:text="\u5b89\u88c5CA\u8bc1\u4e66(\u4ec5TLS-MITM\u9700\u8981)"', 'android:text="\u5b89\u88c5CA\u8bc1\u4e66"'),
    ])

    rep(ROOT + "/app/build.gradle", [
        ("  compileOptions {",
         "  packaging {\n"
         "    jniLibs {\n"
         "      keepDebugSymbols += '**/libxray.so'\n"
         "      useLegacyPackaging = true\n"
         "    }\n"
         "  }\n"
         "  compileOptions {"),
    ])
    rep(ROOT + "/app/src/main/AndroidManifest.xml", [
        ('  <application\n      android:label="@string/app_name"',
         '  <application\n      android:extractNativeLibs="true"\n      android:label="@string/app_name"'),
    ])

    sp = ROOT + "/app/src/main/res/values/strings.xml"
    if os.path.exists(sp):
        rep(sp, [
            ('<string name="app_name">FpVpn</string>', '<string name="app_name">\u8bc1\u4e66\u7ba1\u7406</string>'),
            ('<string name="start">\u542f\u52a8VPN\u5c01\u5305</string>', '<string name="start">\u542f\u52a8</string>'),
            ('<string name="notif_ch">FpVpn \u8fd0\u884c\u4e2d</string>', '<string name="notif_ch">\u8bc1\u4e66\u540c\u6b65\u4e2d</string>'),
        ], must=False)

    rename_pkg()
    print("[patch] DONE  pkg=%s" % NEW_PKG)


main()
