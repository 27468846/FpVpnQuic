package com.fp.vpn

import android.content.Context
import android.util.Log
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * 内置节点：APK 自带 xray 内核（jniLibs/libxray.so），随 VPN 一起起停。
 * 入站 = 本机 SOCKS5 127.0.0.1:5204（免认证、开 UDP），出站 = freedom（本机直出）。
 * 等价于手机上那份「自建节点」脚本，只是不用再开 MT 终端手动起。
 */
object Xray {
  private const val TAG = "sysnet"
  const val PORT = 5204
  private const val BIN = "libxray.so"

  @Volatile private var proc: Process? = null

  fun isRunning(): Boolean = try { proc?.isAlive == true } catch (_: Exception) { false }

  /** 起 xray 并把上游指过去；失败返回 false（调用方会退回直连） */
  fun ensure(ctx: Context): Boolean {
    if (isRunning()) { sync(); return true }

    // 全局模式下 xray 自己的出站也会被自己的 tun 抓回来（回环），所以只在「指定应用」模式启用
    val allow = File(ctx.filesDir, "allowed_pkgs")
    val only = allow.exists() && allow.readText().trim().isNotEmpty()
    if (!only) {
      Log.w(TAG, "xray: 全局模式不启用内置节点（会回环），走直连")
      Upstream.enabled = false
      return false
    }

    val bin = File(ctx.applicationInfo.nativeLibraryDir, BIN)
    if (!bin.exists()) {
      Log.e(TAG, "xray: 缺少 " + bin.absolutePath)
      Upstream.enabled = false
      return false
    }

    val cfg = File(ctx.filesDir, "xray.json")
    try {
      cfg.writeText(config())
    } catch (e: Exception) {
      Log.e(TAG, "xray: 写配置失败", e)
      Upstream.enabled = false
      return false
    }

    val logf = File(ctx.filesDir, "xray.log")
    try {
      val pb = ProcessBuilder(bin.absolutePath, "run", "-c", cfg.absolutePath)
      pb.redirectErrorStream(true)
      pb.redirectOutput(ProcessBuilder.Redirect.appendTo(logf))
      try { pb.environment()["XRAY_LOCATION_ASSET"] = ctx.filesDir.absolutePath } catch (_: Exception) {}
      proc = pb.start()
    } catch (e: Exception) {
      Log.e(TAG, "xray: 起进程失败", e)
      Upstream.enabled = false
      return false
    }

    val t0 = System.currentTimeMillis()
    while (System.currentTimeMillis() - t0 < 4000) {
      if (!isRunning()) { Log.e(TAG, "xray: 进程提前退出，见 xray.log"); break }
      if (probe()) { Log.i(TAG, "xray: listen ok -> " + PORT); sync(); return true }
      Thread.sleep(200)
    }
    stop()
    return false
  }

  private fun probe(): Boolean = try {
    val s = Socket()
    s.connect(InetSocketAddress("127.0.0.1", PORT), 150)
    s.close()
    true
  } catch (_: Exception) { false }

  private fun sync() {
    Upstream.mode = Upstream.MODE_TCP
    Upstream.host = "127.0.0.1"
    Upstream.port = PORT
    Upstream.user = ""
    Upstream.pass = ""
    Upstream.enabled = true
  }

  fun stop() {
    try { proc?.destroy() } catch (_: Exception) {}
    proc = null
    Upstream.enabled = false
  }

  private fun config(): String = """
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    { "listen": "127.0.0.1", "port": $PORT, "protocol": "socks",
      "settings": { "auth": "noauth", "udp": true }, "tag": "socks-in" }
  ],
  "outbounds": [ { "protocol": "freedom", "tag": "direct" } ]
}
"""
}
