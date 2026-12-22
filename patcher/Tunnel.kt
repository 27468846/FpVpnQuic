package com.fp.vpn

import android.content.Context
import android.util.Log
import java.io.File
import java.security.SecureRandom

/**
 * 内嵌隧道管理：APK 自带 libyyc.so（yunyou-client 编译产物，放在 jniLibs 里，
 * 由系统解压到 nativeLibraryDir，该目录只读、可执行，符合 Android 10+ 的 exec 限制）。
 *
 * 启动顺序：MainActivity 存账号 -> PacketVpnService.onStartCommand 里 ensure()
 *          -> 起进程 -> 等 unix socket 出现 -> 把 Upstream 指向它 -> 正常拦包。
 * 停止：ACTION_STOP / onDestroy -> stop()。
 */
object Tunnel {
  private const val TAG = "sysnet"
  private const val PREF = "sysnet_tun"
  private const val DEFAULT_SERVER = "43.248.3.66:2025"
  private const val LOCAL_USER = "u"

  @Volatile private var proc: Process? = null

  fun isRunning(): Boolean = try { proc?.isAlive == true } catch (_: Exception) { false }

  fun sockPath(ctx: Context): String = File(ctx.filesDir, ".t.sock").absolutePath
  private fun logFile(ctx: Context) = File(ctx.filesDir, "t.log")

  fun saveAcct(ctx: Context, user: String, pass: String) {
    ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit()
      .putString("user", user).putString("pass", pass).apply()
  }

  fun acctUser(ctx: Context): String =
    ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).getString("user", "") ?: ""

  fun acctPass(ctx: Context): String =
    ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).getString("pass", "") ?: ""

  private fun server(ctx: Context): String {
    val v = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).getString("server", "") ?: ""
    return v.ifEmpty { DEFAULT_SERVER }
  }

  /** 本地口令：首次随机生成，之后固定 */
  private fun localPass(ctx: Context): String {
    val sp = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE)
    var v = sp.getString("lp", null)
    if (v.isNullOrEmpty()) {
      val b = ByteArray(8)
      SecureRandom().nextBytes(b)
      val sb = StringBuilder()
      for (x in b) sb.append(String.format("%02x", x))
      v = sb.toString()
      sp.edit().putString("lp", v).apply()
    }
    return v
  }

  /** 起隧道；成功返回 true，并把 Upstream 指向内嵌 socket */
  fun ensure(ctx: Context): Boolean {
    if (isRunning()) { sync(ctx); return true }
    val u = acctUser(ctx)
    val p = acctPass(ctx)
    if (u.isEmpty() || p.isEmpty()) {
      Log.w(TAG, "tunnel: 未填账号密码，走直连")
      Upstream.enabled = false
      return false
    }
    val bin = File(ctx.applicationInfo.nativeLibraryDir, "libyyc.so")
    if (!bin.exists()) {
      Log.e(TAG, "tunnel: 缺少 " + bin.absolutePath)
      Upstream.enabled = false
      return false
    }
    val sock = sockPath(ctx)
    try { File(sock).delete() } catch (_: Exception) {}
    return try {
      val pb = ProcessBuilder(
        bin.absolutePath,
        "-server", server(ctx),
        "-user", u,
        "-pass", p,
        "-listen", "unix:$sock",
        "-localuser", LOCAL_USER,
        "-localpass", localPass(ctx)
      )
      pb.redirectErrorStream(true)
      pb.redirectOutput(ProcessBuilder.Redirect.appendTo(logFile(ctx)))
      proc = pb.start()
      val t0 = System.currentTimeMillis()
      while (System.currentTimeMillis() - t0 < 6000) {
        if (File(sock).exists()) break
        if (!isRunning()) break
        Thread.sleep(150)
      }
      val ok = File(sock).exists() && isRunning()
      Log.i(TAG, "tunnel ensure ok=" + ok + " sock=" + sock)
      if (ok) sync(ctx) else { stop(); Upstream.enabled = false }
      ok
    } catch (e: Exception) {
      Log.e(TAG, "tunnel start fail", e)
      Upstream.enabled = false
      false
    }
  }

  private fun sync(ctx: Context) {
    Upstream.mode = Upstream.MODE_UNIX
    Upstream.path = sockPath(ctx)
    Upstream.user = LOCAL_USER
    Upstream.pass = localPass(ctx)
    Upstream.enabled = true
  }

  fun stop() {
    try { proc?.destroy() } catch (_: Exception) {}
    proc = null
    Upstream.enabled = false
  }
}
