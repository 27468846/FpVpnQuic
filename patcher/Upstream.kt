package com.fp.vpn

import android.content.Context
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.util.Log
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * 上游传输层：TCP 直连 / TCP 走上游 SOCKS5 / Unix 域套接字走上游 SOCKS5。
 *
 * 链路：TcpFlow -> Link(明文流) -> (可选 SOCKS5 握手) -> yunyou-client -> QUIC/UDP 2025 -> 中继
 *
 * 地址写法（界面里一个输入框搞定）：
 *   127.0.0.1:41633        走 TCP 上游
 *   unix:/data/local/tmp/.yk.sock  走 Unix 域套接字（端口扫描看不到，隐蔽性更高）
 */
object Upstream {
  private const val TAG = "sysnet"
  private const val PREF = "sysnet_up"

  const val MODE_TCP = "tcp"
  const val MODE_UNIX = "unix"

  @Volatile var enabled = false
  @Volatile var mode = MODE_UNIX
  @Volatile var host = "127.0.0.1"
  @Volatile var port = 41633
  @Volatile var path = "/data/local/tmp/.yk.sock"
  @Volatile var user = ""
  @Volatile var pass = ""

  /** 统一抽象：Socket 与 LocalSocket 都套成它，PacketVpnService 不关心底层类型 */
  interface Link {
    fun input(): InputStream
    fun output(): OutputStream
    fun shutdownOutput()
    fun close()
  }

  private class SocketLink(private val s: Socket) : Link {
    override fun input(): InputStream = s.getInputStream()
    override fun output(): OutputStream = s.getOutputStream()
    override fun shutdownOutput() { try { s.shutdownOutput() } catch (_: Exception) {} }
    override fun close() { try { s.close() } catch (_: Exception) {} }
  }

  private class LocalLink(private val s: LocalSocket) : Link {
    override fun input(): InputStream = s.inputStream
    override fun output(): OutputStream = s.outputStream
    override fun shutdownOutput() { try { s.shutdownOutput() } catch (_: Exception) {} }
    override fun close() { try { s.close() } catch (_: Exception) {} }
  }

  fun load(ctx: Context) {
    val sp = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE)
    enabled = sp.getBoolean("enabled", false)
    mode = sp.getString("mode", MODE_UNIX) ?: MODE_UNIX
    host = sp.getString("host", "127.0.0.1") ?: "127.0.0.1"
    port = sp.getInt("port", 41633)
    path = sp.getString("path", "/data/local/tmp/.yk.sock") ?: "/data/local/tmp/.yk.sock"
    user = sp.getString("user", "") ?: ""
    pass = sp.getString("pass", "") ?: ""
  }

  /** addr 支持 "unix:/path" 或 "host:port"；空串=直连 */
  fun save(ctx: Context, en: Boolean, addr: String, u: String, pw: String) {
    val a = addr.trim()
    val sp = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit()
    sp.putBoolean("enabled", en)
    if (a.startsWith("unix:")) {
      mode = MODE_UNIX
      path = a.removePrefix("unix:").ifEmpty { path }
      sp.putString("mode", MODE_UNIX).putString("path", path)
    } else if (a.contains(":")) {
      val i = a.lastIndexOf(':')
      val h = a.substring(0, i).ifEmpty { host }
      val p = a.substring(i + 1).toIntOrNull() ?: port
      mode = MODE_TCP; host = h; port = p
      sp.putString("mode", MODE_TCP).putString("host", h).putInt("port", p)
    }
    user = u; pass = pw
    sp.putString("user", u).putString("pass", pw).apply()
    enabled = en
  }

  fun addrText(): String = if (mode == MODE_UNIX) "unix:$path" else "$host:$port"

  /**
   * 建立到 dst:dstPort 的明文流。
   * enabled=false：直连目标；enabled=true：连上游并做 SOCKS5 握手。
   */
  fun open(dst: ByteArray, dstPort: Int, timeoutMs: Int, protect: (Socket) -> Unit): Link {
    if (!enabled) {
      val s = Socket()
      try {
        protect(s)
        s.tcpNoDelay = true
        s.keepAlive = false
        s.connect(InetSocketAddress(InetAddress.getByAddress(dst), dstPort), timeoutMs)
        s.soTimeout = 0
        return SocketLink(s)
      } catch (e: Exception) {
        try { s.close() } catch (_: Exception) {}
        throw e
      }
    }

    return if (mode == MODE_UNIX) openUnix(dst, dstPort, timeoutMs) else openTcp(dst, dstPort, timeoutMs, protect)
  }

  private fun openUnix(dst: ByteArray, dstPort: Int, timeoutMs: Int): Link {
    val s = LocalSocket()
    try {
      s.connect(LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM))
      s.soTimeout = timeoutMs
      socks(s.inputStream, s.outputStream, dst, dstPort)
      s.soTimeout = 0
      Log.i(TAG, "unix upstream ok -> ${dstPort}")
      return LocalLink(s)
    } catch (e: Exception) {
      try { s.close() } catch (_: Exception) {}
      throw e
    }
  }

  private fun openTcp(dst: ByteArray, dstPort: Int, timeoutMs: Int, protect: (Socket) -> Unit): Link {
    val s = Socket()
    try {
      protect(s)
      s.tcpNoDelay = true
      s.keepAlive = false
      s.connect(InetSocketAddress(host, port), timeoutMs)
      s.soTimeout = timeoutMs
      socks(s.getInputStream(), s.getOutputStream(), dst, dstPort)
      s.soTimeout = 0
      Log.i(TAG, "tcp upstream ok -> ${dstPort}")
      return SocketLink(s)
    } catch (e: Exception) {
      try { s.close() } catch (_: Exception) {}
      throw e
    }
  }

  /** RFC1928/1929：问候 -> (可选账号密码) -> CONNECT -> 读回复 */
  private fun socks(inp: InputStream, out: OutputStream, dst: ByteArray, dstPort: Int) {
    val useAuth = user.isNotEmpty()
    out.write(if (useAuth) byteArrayOf(5, 1, 2) else byteArrayOf(5, 1, 0))
    out.flush()
    val r = ByteArray(2); readFully(inp, r)
    if ((r[0].toInt() and 0xFF) != 5) throw IOException("upstream not socks5")
    when (r[1].toInt() and 0xFF) {
      0 -> { /* 无认证 */ }
      2 -> {
        if (!useAuth) throw IOException("upstream wants auth")
        val ub = user.toByteArray(Charsets.UTF_8)
        val pb = pass.toByteArray(Charsets.UTF_8)
        if (ub.size > 255 || pb.size > 255) throw IOException("cred too long")
        val b = ByteArray(3 + ub.size + pb.size)
        b[0] = 1; b[1] = ub.size.toByte()
        System.arraycopy(ub, 0, b, 2, ub.size)
        b[2 + ub.size] = pb.size.toByte()
        System.arraycopy(pb, 0, b, 3 + ub.size, pb.size)
        out.write(b); out.flush()
        val a = ByteArray(2); readFully(inp, a)
        if ((a[0].toInt() and 0xFF) != 1 || (a[1].toInt() and 0xFF) != 0) throw IOException("upstream auth rejected")
      }
      0xFF -> throw IOException("upstream no auth method")
      else -> throw IOException("upstream bad method ${r[1]}")
    }

    val req = ByteArray(4 + dst.size + 2)
    req[0] = 5; req[1] = 1; req[2] = 0
    req[3] = when (dst.size) { 4 -> 1; 16 -> 4; else -> throw IOException("bad addr len") }
    System.arraycopy(dst, 0, req, 4, dst.size)
    req[4 + dst.size] = ((dstPort shr 8) and 0xFF).toByte()
    req[5 + dst.size] = (dstPort and 0xFF).toByte()
    out.write(req); out.flush()

    val head = ByteArray(4); readFully(inp, head)
    if ((head[0].toInt() and 0xFF) != 5) throw IOException("bad reply ver")
    if ((head[1].toInt() and 0xFF) != 0) throw IOException("connect rejected rep=${head[1]}")
    when (head[3].toInt() and 0xFF) {
      1 -> skip(inp, 6)
      4 -> skip(inp, 18)
      3 -> { val l = ByteArray(1); readFully(inp, l); skip(inp, (l[0].toInt() and 0xFF) + 2) }
      else -> throw IOException("bad atyp")
    }
  }

  private fun readFully(i: InputStream, b: ByteArray) {
    var off = 0
    while (off < b.size) {
      val n = i.read(b, off, b.size - off)
      if (n < 0) throw IOException("upstream closed early")
      off += n
    }
  }

  private fun skip(i: InputStream, n: Int) {
    val b = ByteArray(n); readFully(i, b)
  }
}
