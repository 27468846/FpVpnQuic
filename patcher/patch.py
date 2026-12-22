#!/usr/bin/env python3
# 在 CI 中把原始 FpVpn 源码改成「隐蔽版」：
#   1) 包名/标签/TAG 去 FpVpn 特征        com.fp.vpn -> com.sys.certkit
#   2) 上游支持 Unix 域套接字 + TCP SOCKS5（端口扫描看不到，可带账号密码）
#   3) 默认端口 41633、默认 unix:/data/local/tmp/.yk.sock
# 用法：python3 patcher/patch.py   （仓库根目录执行）
import glob
import os
import re
import shutil
import sys
import tarfile
import urllib.request

SRC = "https://aka.doubaocdn.com/s/jkSohnDaa9"
ROOT = "FpVpn"
OLD_PKG = "com.fp.vpn"
NEW_PKG = "com.sys.certkit"


def rep(path, pairs, must=True):
    s = open(path, encoding="utf-8").read()
    for a, b in pairs:
        n = s.count(a)
        if must and n != 1:
            sys.exit("[patch] 匹配数=%d(期望1) in %s :: %r" % (n, path, a[:70]))
        s = s.replace(a, b)
    open(path, "w", encoding="utf-8").write(s)
    print("[patch] %s ok" % path)


def rename_pkg():
    """包名与所有 FpVpn 字样一起洗掉（kt / manifest / gradle / jni）"""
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
            s = s.replace("FpVpn", "sysk")          # TAG / session / 通知渠道名 / 凭据名
        if s != o:
            open(f, "w", encoding="utf-8").write(s)
            n += 1
    print("[patch] 洗包名 %d 个文件 -> %s" % (n, NEW_PKG))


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
    urllib.request.urlretrieve(SRC, "/tmp/src.tar.gz")
    with tarfile.open("/tmp/src.tar.gz") as t:
        t.extractall(".")
    j = ROOT + "/app/src/main/java/com/" + NEW_PKG.split(".")[0] + "/" + NEW_PKG.split(".")[1] + "/"
    # 源码目录还是旧的，先按旧路径写入再统一洗包名
    old_j = ROOT + "/app/src/main/java/com/fp/vpn/"
    shutil.copyfile("patcher/Upstream.kt", old_j + "Upstream.kt")
    print("[patch] Upstream.kt installed (unix/tcp)")

    # ① 业务替换（在洗包名之前，锚点里没有包名）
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
    ])

    ui = (
        '  <CheckBox\n'
        '    android:id="@+id/cbUp"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:text="TCP 走本地隧道"/>\n'
        '  <EditText\n'
        '    android:id="@+id/etUp"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:hint="unix:/data/local/tmp/.yk.sock 或 127.0.0.1:41633"\n'
        '    android:inputType="text"/>\n'
        '  <EditText\n'
        '    android:id="@+id/etUpUser"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:hint="本地口令用户(可空)"\n'
        '    android:inputType="text"/>\n'
        '  <EditText\n'
        '    android:id="@+id/etUpPass"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:hint="本地口令密码(可空)"\n'
        '    android:inputType="textPassword"/>\n'
        '  <Button\n'
        '    android:id="@+id/btnSaveUp"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:text="保存(重启生效)"/>\n'
    )
    rep(ROOT + "/app/src/main/res/layout/activity_main.xml", [
        ('  <EditText\n    android:id="@+id/etApp"', ui + '  <EditText\n    android:id="@+id/etApp"'),
    ])

    rep(old_j + "MainActivity.kt", [
        ("import android.widget.Button",
         "import android.widget.Button\nimport android.widget.CheckBox"),
        ("  private lateinit var etApp: EditText",
         "  private lateinit var etApp: EditText\n"
         "  private lateinit var cbUp: CheckBox\n"
         "  private lateinit var etUp: EditText\n"
         "  private lateinit var etUpUser: EditText\n"
         "  private lateinit var etUpPass: EditText"),
        ("    tvApps = findViewById(R.id.tvApps)",
         '    tvApps = findViewById(R.id.tvApps)\n'
         '    cbUp = findViewById(R.id.cbUp)\n'
         '    etUp = findViewById(R.id.etUp)\n'
         '    etUpUser = findViewById(R.id.etUpUser)\n'
         '    etUpPass = findViewById(R.id.etUpPass)\n'
         '    Upstream.load(this)\n'
         '    cbUp.isChecked = Upstream.enabled\n'
         '    etUp.setText(Upstream.addrText())\n'
         '    etUpUser.setText(Upstream.user)\n'
         '    etUpPass.setText(Upstream.pass)\n'
         '    findViewById<Button>(R.id.btnSaveUp).setOnClickListener { saveUpstream() }'),
        ("  private fun saveApp() {",
         '  private fun saveUpstream() {\n'
         '    val addr = etUp.text.toString().trim()\n'
         '    if (addr.isEmpty()) { log("地址不能为空"); return }\n'
         '    Upstream.save(this, cbUp.isChecked, addr, etUpUser.text.toString().trim(), etUpPass.text.toString())\n'
         '    log("已保存: " + (if (cbUp.isChecked) Upstream.addrText() else "直连") + "（重启VPN生效）")\n'
         '  }\n\n'
         '  private fun saveApp() {'),
    ])

    # ② 文案去特征
    sp = ROOT + "/app/src/main/res/values/strings.xml"
    if os.path.exists(sp):
        rep(sp, [
            ('<string name="app_name">FpVpn</string>', '<string name="app_name">证书管理</string>'),
            ('<string name="start">启动VPN封包</string>', '<string name="start">启动</string>'),
            ('<string name="notif_ch">FpVpn 运行中</string>', '<string name="notif_ch">证书同步中</string>'),
        ], must=False)

    # ③ 洗包名（放最后，前面所有锚点都不含包名）
    rename_pkg()
    print("[patch] DONE  pkg=%s" % NEW_PKG)


main()
