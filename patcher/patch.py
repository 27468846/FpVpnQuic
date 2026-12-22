#!/usr/bin/env python3
# 在 CI 中把原始 FpVpn 源码改造成「TCP 可走上游 SOCKS5 隧道」的版本
# 用法：python3 patcher/patch.py   （在仓库根目录执行）
import sys, tarfile, urllib.request, shutil

SRC = "https://aka.doubaocdn.com/s/jkSohnDaa9"
ROOT = "FpVpn"


def rep(path, pairs):
    s = open(path, encoding="utf-8").read()
    for a, b in pairs:
        n = s.count(a)
        if n != 1:
            sys.exit("[patch] 匹配数=%d(期望1) in %s :: %r" % (n, path, a[:70]))
        s = s.replace(a, b, 1)
    open(path, "w", encoding="utf-8").write(s)
    print("[patch] %s ok" % path)


OLD_CONNECT = '''      try { protect(sock) } catch (_: Exception) {}
      try {
        sock.tcpNoDelay = true
        sock.keepAlive = false
        sock.connect(InetSocketAddress(InetAddress.getByAddress(sip), sport), CONNECT_TIMEOUT)
      } catch (e: Exception) {'''

NEW_CONNECT = '''      try {
        if (Upstream.enabled) {
          sock = Upstream.open(sip, sport, CONNECT_TIMEOUT) { s -> try { protect(s) } catch (_: Exception) {} }
        } else {
          try { protect(sock) } catch (_: Exception) {}
          sock.tcpNoDelay = true
          sock.keepAlive = false
          sock.connect(InetSocketAddress(InetAddress.getByAddress(sip), sport), CONNECT_TIMEOUT)
        }
      } catch (e: Exception) {'''


def main():
    urllib.request.urlretrieve(SRC, "/tmp/src.tar.gz")
    with tarfile.open("/tmp/src.tar.gz") as t:
        t.extractall(".")
    j = ROOT + "/app/src/main/java/com/fp/vpn/"
    shutil.copyfile("patcher/Upstream.kt", j + "Upstream.kt")
    print("[patch] Upstream.kt installed")

    rep(j + "PacketVpnService.kt", [
        ("    private val sock = Socket()", "    private var sock: Socket = Socket()"),
        ('    Log.i(TAG, "rules loaded="', '    Upstream.load(this)\n    Log.i(TAG, "rules loaded="'),
        (OLD_CONNECT, NEW_CONNECT),
    ])

    ui = (
        '  <CheckBox\n'
        '    android:id="@+id/cbUp"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:text="TCP 走上游 SOCKS5 隧道"/>\n'
        '  <EditText\n'
        '    android:id="@+id/etUp"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:hint="上游 host:port 如 127.0.0.1:1080"\n'
        '    android:inputType="text"/>\n'
        '  <EditText\n'
        '    android:id="@+id/etUpUser"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:hint="上游账号(可空)"\n'
        '    android:inputType="text"/>\n'
        '  <EditText\n'
        '    android:id="@+id/etUpPass"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:hint="上游密码(可空)"\n'
        '    android:inputType="textPassword"/>\n'
        '  <Button\n'
        '    android:id="@+id/btnSaveUp"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="wrap_content"\n'
        '    android:text="保存上游(重启VPN生效)"/>\n'
    )
    rep(ROOT + "/app/src/main/res/layout/activity_main.xml", [
        ('  <EditText\n    android:id="@+id/etApp"', ui + '  <EditText\n    android:id="@+id/etApp"'),
    ])

    rep(j + "MainActivity.kt", [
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
         '    etUp.setText(Upstream.host + ":" + Upstream.port)\n'
         '    etUpUser.setText(Upstream.user)\n'
         '    etUpPass.setText(Upstream.pass)\n'
         '    findViewById<Button>(R.id.btnSaveUp).setOnClickListener { saveUpstream() }'),
        ("  private fun saveApp() {",
         '  private fun saveUpstream() {\n'
         '    val addr = etUp.text.toString().trim()\n'
         '    val i = addr.lastIndexOf(":")\n'
         '    if (i <= 0) { log("上游地址格式应为 host:port"); return }\n'
         '    val h = addr.substring(0, i)\n'
         '    val pt = addr.substring(i + 1).toIntOrNull() ?: run { log("端口不是数字"); return }\n'
         '    Upstream.save(this, cbUp.isChecked, h, pt, etUpUser.text.toString().trim(), etUpPass.text.toString())\n'
         '    log("上游已保存: " + (if (cbUp.isChecked) "SOCKS5 " else "直连") + " " + h + ":" + pt)\n'
         '  }\n\n'
         '  private fun saveApp() {'),
    ])
    print("[patch] DONE")


main()
