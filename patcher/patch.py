#!/usr/bin/env python3
# 在 CI 中把原始 FpVpn 源码改成「内嵌隧道 + 隐蔽」版：
#   1) 包名/标签/TAG 去 FpVpn 特征        com.fp.vpn -> com.sys.certkit
#   2) 内嵌 yunyou-client（libyyc.so），APK 自己起隧道，不需要 Termux/root
#   3) 本地入口 = Unix 域套接字 + 内部口令，永远不裸露端口
#   4) UDP 一律不过滤（DNS/QUIC 帧改一字节即废），规则只作用于 TCP 且可限定端口
# 用法：python3 patcher/patch.py   （仓库根目录执行）
import glob
import os
import shutil
import sys
import tarfile

SRC_TAR = "FpVpn.tar.gz"   # 仓库根目录的原始工程包（随仓库一起提交，CI 不依赖外链）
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
    if not os.path.exists(SRC_TAR):
        sys.exit("[patch] 缺少 %s" % SRC_TAR)
    with tarfile.open(SRC_TAR) as t:
        t.extractall(".")
    old_j = ROOT + "/app/src/main/java/com/fp/vpn/"

    # ── 内嵌客户端二进制：放 jniLibs，系统解压到 nativeLibraryDir（只读可执行） ──
    jdir = ROOT + "/app/src/main/jniLibs/arm64-v8a"
    os.makedirs(jdir, exist_ok=True)   # 客户端二进制由下一步 go build 产出

    shutil.copyfile("patcher/Upstream.kt", old_j + "Upstream.kt")
    shutil.copyfile("patcher/Tunnel.kt", old_j + "Tunnel.kt")
    print("[patch] Upstream.kt + Tunnel.kt installed")

    # ① 业务替换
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
         "    if (intent?.action == ACTION_STOP) { Tunnel.stop(); stopAll(); return START_NOT_STICKY }"),
        ("    startForegroundNotification()",
         "    startForegroundNotification()\n    Tunnel.ensure(this)   // 内嵌隧道：有账号就拉起来"),
    ])

    ui = (
        '  <EditText\n'
        '    android:id="@+id/etAcct"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:hint="账号（留空=直连）"\n'
        '    android:inputType="text"/>\n'
        '  <EditText\n'
        '    android:id="@+id/etAcctPass"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:hint="密码"\n'
        '    android:inputType="textPassword"/>\n'
        '  <EditText\n'
        '    android:id="@+id/etPorts"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:hint="规则端口(逗号分隔，留空=全部TCP)"\n'
        '    android:inputType="text"/>\n'
        '  <Button\n'
        '    android:id="@+id/btnSavePorts"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:text="保存端口"/>\n'
    )
    rep(ROOT + "/app/src/main/res/layout/activity_main.xml", [
        ('  <EditText\n    android:id="@+id/etApp"', ui + '  <EditText\n    android:id="@+id/etApp"'),
        ('android:text="启动VPN封包"', 'android:text="启动"'),
        ('android:text="安装CA证书(仅TLS-MITM需要)"', 'android:text="安装CA证书"'),
    ])

    rep(old_j + "MainActivity.kt", [
        ("  private lateinit var etApp: EditText",
         "  private lateinit var etApp: EditText\n"
         "  private lateinit var etAcct: EditText\n"
         "  private lateinit var etAcctPass: EditText"),
        ("    tvApps = findViewById(R.id.tvApps)",
         '    tvApps = findViewById(R.id.tvApps)\n'
         '    etAcct = findViewById(R.id.etAcct)\n'
         '    etAcctPass = findViewById(R.id.etAcctPass)\n'
         '    etAcct.setText(Tunnel.acctUser(this))\n'
         '    etAcctPass.setText(Tunnel.acctPass(this))'),
        ("    findViewById<Button>(R.id.btnStart).setOnClickListener {\n      val prep = VpnService.prepare(this)",
         '    findViewById<Button>(R.id.btnStart).setOnClickListener {\n'
         '      Tunnel.saveAcct(this, etAcct.text.toString().trim(), etAcctPass.text.toString())\n'
         '      val prep = VpnService.prepare(this)'),
        ("      startService(Intent(this, PacketVpnService::class.java).setAction(PacketVpnService.ACTION_STOP))",
         '      startService(Intent(this, PacketVpnService::class.java).setAction(PacketVpnService.ACTION_STOP))\n'
         '      Tunnel.stop()'),
    ])

    # ①b 网络稳定性：UDP 一律不过滤（DNS/QUIC 帧有校验，改一字节就整包失效）
    rep(old_j + "PacketVpnService.kt", [
        ("    var data = payload\n"
         "    if (applyUp && (rulePorts.isEmpty() || rulePorts.contains(dp))) data = FpRules.apply(data, rules)",
         "    val data = payload   // UDP 不过滤：DNS/QUIC 帧改一字节即废"),
        ("            var out = rp.data.copyOf(rp.length)\n"
         "            if (applyDown && (rulePorts.isEmpty() || rulePorts.contains(sport))) out = FpRules.apply(out, rules)",
         "            val out = rp.data.copyOf(rp.length)"),
    ])

    # ①c 端口白名单 + 规则状态显示
    rep(old_j + "MainActivity.kt", [
        ("  private lateinit var etAcctPass: EditText",
         "  private lateinit var etAcctPass: EditText\n"
         "  private lateinit var etPorts: EditText"),
        ("    findViewById<Button>(R.id.btnSaveApp).setOnClickListener { saveApp() }",
         '    etPorts = findViewById(R.id.etPorts)\n'
         '    val pf0 = File(filesDir, "rule_ports")\n'
         '    if (pf0.exists()) etPorts.setText(pf0.readText().trim())\n'
         '    findViewById<Button>(R.id.btnSavePorts).setOnClickListener { savePorts() }\n'
         '    findViewById<Button>(R.id.btnSaveApp).setOnClickListener { saveApp() }'),
        ("  private fun pickFp() {",
         '  private fun savePorts() {\n'
         '    val t = etPorts.text.toString().trim()\n'
         '    try {\n'
         '      val f = File(filesDir, "rule_ports")\n'
         '      if (t.isEmpty()) { if (f.exists()) f.delete() }\n'
         '      else f.writeText(t.replace(\' \', \',\').replace(\'，\', \',\'))\n'
         '      log("端口过滤已保存: " + (if (t.isEmpty()) "全部" else t) + "（重启VPN生效）")\n'
         '      refreshApps()\n'
         '    } catch (e: Exception) { log("保存失败: " + e.message) }\n'
         '  }\n\n'
         '  private fun rulesInfo(): String {\n'
         '    val rf = File(filesDir, "rules.fp")\n'
         '    val n = if (rf.exists()) rf.readText().split("<Filter>").size - 1 else 3\n'
         '    val pf = File(filesDir, "rule_ports")\n'
         '    val ports = if (pf.exists()) pf.readText().trim().replace("\\n", ",") else ""\n'
         '    return "规则: " + (if (rf.exists()) "自定义" + n + "条" else "内置3条") +\n'
         '      " | 端口: " + (if (ports.isEmpty()) "全部TCP" else ports) + " | UDP不改"\n'
         '  }\n\n'
         '  private fun pickFp() {'),
        ('    tvApps.text = if (list.isEmpty()) "当前: 全局(所有应用)" else "当前指定: " + list.joinToString(", ")',
         '    tvApps.text = (if (list.isEmpty()) "当前: 全局(所有应用)" else "当前指定: " + list.joinToString(", "))\n'
         '      + "\\n" + rulesInfo()'),
    ])

    # ② 文案去特征
    sp = ROOT + "/app/src/main/res/values/strings.xml"
    if os.path.exists(sp):
        rep(sp, [
            ('<string name="app_name">FpVpn</string>', '<string name="app_name">证书管理</string>'),
            ('<string name="start">启动VPN封包</string>', '<string name="start">启动</string>'),
            ('<string name="notif_ch">FpVpn 运行中</string>', '<string name="notif_ch">证书同步中</string>'),
        ], must=False)

    # ③ 打包：.so 不 strip，且解压成可执行
    rep(ROOT + "/app/build.gradle", [
        ("  compileOptions {",
         "  packaging {\n"
         "    jniLibs {\n"
         "      keepDebugSymbols += '**/libyyc.so'\n"
         "      useLegacyPackaging = true\n"
         "    }\n"
         "  }\n"
         "  compileOptions {"),
    ])
    rep(ROOT + "/app/src/main/AndroidManifest.xml", [
        ('  <application\n      android:label="@string/app_name"',
         '  <application\n      android:extractNativeLibs="true"\n      android:label="@string/app_name"'),
    ])

    # ④ 洗包名（最后）
    rename_pkg()
    print("[patch] DONE  pkg=%s" % NEW_PKG)


main()
