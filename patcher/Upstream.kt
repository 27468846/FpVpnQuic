package com.fp.vpn

import android.content.Context
import android.util.Log
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket

/**
 * 上游传输层：把 TcpFlow 的“直连真实目标”改成“走上游 SOCKS5”。
 *
 * 用途：上游填 127.0.0.1:1080，由 yunyou-client（或任意 SOCKS5）承接，
 *      于是 TCP 明文流先进隧道，再跑 FpRules 改写，等价于“灵宝隧道 + 改包”。
 *
 * SOCKS5 握手按 RFC1928 / RFC1929 实现：
 *   05 01 00|02 → 05 00|02 → (01 ULEN USER PLEN PASS → 01 00) → 05 01 00 ATYP ADDR PORT → 05 REP 00 ...
 */
object Upstream {
  private const val TAG = "FpVpn"
  private const val PREF = "fpvpn_upstream"

  @Volatile var enabled = false
  @Volatile var host = "127.0.0.1"
  @Volatile var port = 1080
  @Volatile var user = ""
  @Volatile var pass = ""

  fun load(ctx: Context) {
    val sp = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE)
    enabled = sp.getBoolean("enabled", false)
    host = sp.getString("host", "127.0.0.1") ?: "127.0.0.1"
    port = sp.getInt("port", 1080)
    user = sp.getString("user", "") ?: ""
    pass = sp.getString("pass", "") ?: ""
  }

  fun save(ctx: Context, en: Boolean, h: String, p: Int, u: String, pw: String) {
    ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit()
      .putBoolean("enabled", en).putString("host", h).putInt("port", p)
      .putString("user", u).putString("pass", pw).apply()
    enabled = en; host = h; port = p; user = u; pass = pw
  }

  /**
   * 连上游并完成 SOCKS5 握手，返回已连到 dst 的 Socket（里面是裸字节流）。
   * @param dst 目标地址原始字节（4=IPv4，16=IPv6）
   */
  fun open(dst: ByteArray, dstPort: Int, timeoutMs: Int, protect: (Socket) -> Unit): Socket {
    val s = Socket()
    try {
      protect(s)
      s.tcpNoDelay = true
      s.keepAlive = false
      s.connect(InetSocketAddress(host, port), timeoutMs)
      s.soTimeout = timeoutMs
      val out: OutputStream = s.getOutputStream()
      val inp: InputStream = s.getInputStream()

      // ① 问候：有账号就给 02(用户密码)，否则 00(无认证)
      out.write(if (user.isEmpty()) byteArrayOf(5, 1, 0) else byteArrayOf(5, 1, 2))
      out.flush()
      val r = ByteArray(2); readFully(inp, r)
      if (r[0].toInt() and 0xFF != 5) throw IOException("上游不是 SOCKS5（版本 ${r[0]}）")
      when (r[1].toInt() and 0xFF) {
        0 -> { /* 无认证 */ }
        2 -> {
          if (user.isEmpty()) throw IOException("上游要求账号密码，但本机没填")
          val ub = user.toByteArray(Charsets.UTF_8)
          val pb = pass.toByteArray(Charsets.UTF_8)
          if (ub.size > 255 || pb.size > 255) throw IOException("账号或密码超过 255 字节")
          val b = ByteArray(3 + ub.size + pb.size)
          b[0] = 1
          b[1] = ub.size.toByte()
          System.arraycopy(ub, 0, b, 2, ub.size)
          b[2 + ub.size] = pb.size.toByte()
          System.arraycopy(pb, 0, b, 3 + ub.size, pb.size)
          out.write(b); out.flush()
          val a = ByteArray(2); readFully(inp, a)
          if ((a[0].toInt() and 0xFF) != 1 || (a[1].toInt() and 0xFF) != 0) {
            throw IOException("上游认证失败（%02x %02x）".format(a[0], a[1]))
          }
        }
        0xFF -> throw IOException("上游无可用认证方式")
        else -> throw IOException("上游选择了不支持的方法 ${r[1]}")
      }

      // ② CONNECT
      val req = ByteArray(4 + dst.size + 2)
      req[0] = 5; req[1] = 1; req[2] = 0
      req[3] = when (dst.size) {
        4 -> 1.toByte()
        16 -> 4.toByte()
        else -> throw IOException("目标地址长度异常 ${dst.size}")
      }
      System.arraycopy(dst, 0, req, 4, dst.size)
      req[4 + dst.size] = ((dstPort shr 8) and 0xFF).toByte()
      req[5 + dst.size] = (dstPort and 0xFF).toByte()
      out.write(req); out.flush()

      // ③ 回复
      val head = ByteArray(4); readFully(inp, head)
      if ((head[0].toInt() and 0xFF) != 5) throw IOException("CONNECT 回复版本异常")
      if ((head[1].toInt() and 0xFF) != 0) throw IOException("上游拒绝 CONNECT（REP=${head[1]}）")
      when (head[3].toInt() and 0xFF) {
        1 -> skip(inp, 6)
        4 -> skip(inp, 18)
        3 -> { val l = ByteArray(1); readFully(inp, l); skip(inp, (l[0].toInt() and 0xFF) + 2) }
        else -> throw IOException("未知 ATYP ${head[3]}")
      }
      s.soTimeout = 0
      Log.i(TAG, "upstream ok -> $host:$port -> ${dstPort}")
      return s
    } catch (e: Exception) {
      try { s.close() } catch (_: Exception) {}
      throw e
    }
  }

  private fun readFully(i: InputStream, b: ByteArray) {
    var off = 0
    while (off < b.size) {
      val n = i.read(b, off, b.size - off)
      if (n < 0) throw IOException("上游提前关闭")
      off += n
    }
  }

  private fun skip(i: InputStream, n: Int) {
    val b = ByteArray(n); readFully(i, b)
  }
}
