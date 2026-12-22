// yunyou-client —— 按逆向结果复现的灵宝新版隧道客户端（协议参考实现）
//
// 逆向依据见同目录《新版_封包协议_精确版.md》：
//   传输层 = QUIC v1（quic-go），TLS1.3，ALPN = "yunyou-quic/1"，服务端 SPKI 固定校验
//   每条 TCP 连接 = 一条 QUIC 双向流，流内是标准 SOCKS5（RFC1928）+ 用户名密码认证（RFC1929）
//
// 用法：
//   go build -o yunyou-client .
//   ./yunyou-client -server 43.248.3.66:2025 -user ksjs46649 -pass Abc123456 -target example.com:80
//   ./yunyou-client -server 43.248.3.66:2025 -user xxx -pass yyy -probe    # 只做认证，验证账号
//
// 认证成功后，stdin 的字节被送进流，流的字节写到 stdout，可用于管道验证。
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
)

const alpn = "yunyou-quic/1"

// 内置服务器配置里的 pin_hex（P-256 SPKI，DER 91 字节）
const defaultPin = "3059301306072a8648ce3d020106082a8648ce3d03010703420004464a9d1a9d1a82918f7251c35701512d97abf737f14618b425a9d561d0183907ecb90003103ce0a748bbbe641be4b16198ffb2dad88a1c76e56e623f34d4ee2e"

func main() {
	server := flag.String("server", "43.248.3.66:2025", "QUIC 服务端 host:port")
	user := flag.String("user", "", "账号")
	pass := flag.String("pass", "", "密码")
	target := flag.String("target", "", "目标 host:port（-probe 时可不填）")
	pinHex := flag.String("pin", defaultPin, "服务端 SPKI pin(hex)，留空=跳过校验")
	probe := flag.Bool("probe", false, "只做握手+认证，不转发数据")
	listen := flag.String("listen", "", "本地 SOCKS5 监听地址，如 127.0.0.1:1080（给 FpVpn 当上游）")
	udpAssoc := flag.Bool("udpassoc", false, "探测服务端是否支持 SOCKS5 UDP ASSOCIATE（CMD=03）")
	localUser := flag.String("localuser", "", "本地 SOCKS5 要求的口令用户（留空=不认证）")
	localPass := flag.String("localpass", "", "本地 SOCKS5 口令密码")
	keepAlive := flag.Duration("keepalive", 15*time.Second, "QUIC 保活间隔")
	udpFrame := flag.Bool("udpframe", false, "ASSOCIATE 成功后，再发一个 SOCKS5 UDP 数据报（DNS 到 8.8.8.8:53）")
	timeout := flag.Duration("timeout", 12*time.Second, "握手/认证超时")
	flag.Parse()

	if *user == "" {
		fmt.Fprintln(os.Stderr, "缺少 -user")
		os.Exit(2)
	}

	var pinDER []byte
	if *pinHex != "" {
		var err error
		if pinDER, err = hex.DecodeString(*pinHex); err != nil {
			fmt.Fprintln(os.Stderr, "pin 不是合法 hex:", err)
			os.Exit(2)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	// 本地 SOCKS5 服务端模式（给 FpVpn / 浏览器 / curl 当上游）
	if *listen != "" {
		ka = *keepAlive
		d := &flowDialer{server: *server, pinDER: pinDER, user: *user, pass: *pass}
		if err := serveSocks(*listen, d, *localUser, *localPass); err != nil {
			fmt.Fprintln(os.Stderr, "监听失败:", err)
			os.Exit(1)
		}
		return
	}

	conn, err := dialQUIC(ctx, *server, pinDER)
	if err != nil {
		fmt.Fprintln(os.Stderr, "QUIC 连接失败:", err)
		os.Exit(1)
	}
	defer conn.CloseWithError(0, "")

	// 每条 TCP = 一条双向流
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "开流失败:", err)
		os.Exit(1)
	}
	defer stream.Close()

	if err := handshake(stream, *user, *pass); err != nil {
		fmt.Fprintln(os.Stderr, "认证失败:", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "[ok] SOCKS5 认证通过")

	if *probe {
		return
	}

	// UDP ASSOCIATE 探测：05 03 00 ... → 看服务端回 05 xx
	if *udpAssoc {
		repl, err := cmdProbe(stream, 3, *udpFrame)
		fmt.Fprintf(os.Stderr, "[udp] CMD=03 回复: %s  (%s)\n", hex.EncodeToString(repl), explainReply(repl))
		if err != nil {
			fmt.Fprintln(os.Stderr, "[udp] 读回复失败:", err)
			os.Exit(1)
		}
		if len(repl) >= 2 && repl[0] == 5 && repl[1] == 0 {
			fmt.Fprintln(os.Stderr, "[udp] 服务端接受 UDP ASSOCIATE —— 可实现 SOCKS5 UDP 转发")
		} else {
			fmt.Fprintln(os.Stderr, "[udp] 服务端拒绝 —— 该链路的 UDP 不是 SOCKS5 ASSOCIATE 形态")
		}
		return
	}

	if *target == "" {
		fmt.Fprintln(os.Stderr, "缺少 -target")
		os.Exit(2)
	}

	if err := request(stream, *target); err != nil {
		fmt.Fprintln(os.Stderr, "CONNECT 失败:", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "[ok] CONNECT", *target)

	done := make(chan struct{}, 2)
	go func() { io.Copy(stream, os.Stdin); stream.Close(); done <- struct{}{} }()
	go func() { io.Copy(os.Stdout, stream); done <- struct{}{} }()
	<-done
}

func dialQUIC(ctx context.Context, addr string, pinDER []byte) (quic.Connection, error) {
	tlsConf := &tls.Config{
		InsecureSkipVerify: true, // 用 pin 自己做校验（与 App 一致）
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{alpn},
	}
	if len(pinDER) > 0 {
		tlsConf.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("服务端未提供证书")
			}
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			spki, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
			if err != nil {
				return err
			}
			if !bytes.Equal(spki, pinDER) {
				return errors.New("公钥 pin 校验失败")
			}
			return nil
		}
	}
	ka := keepAlivePeriod()
	return quic.DialAddr(ctx, addr, tlsConf, &quic.Config{
		HandshakeIdleTimeout: 10 * time.Second,
		KeepAlivePeriod:      ka,
	})
}

// handshake: 05 01 02 → 05 02 → 01 ULEN USER PLEN PASS → 01 00
func handshake(s io.ReadWriter, user, pass string) error {
	w, rd := s, s
	if _, err := w.Write([]byte{5, 1, 2}); err != nil {
		return err
	}
	var r2 [2]byte
	if _, err := io.ReadFull(rd, r2[:]); err != nil {
		return err
	}
	if r2[0] != 5 || r2[1] != 2 {
		return fmt.Errorf("SOCKS 协商被拒: %x（期望 0502）", r2[:])
	}

	buf := make([]byte, 0, 3+len(user)+len(pass))
	buf = append(buf, 1, byte(len(user)))
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)
	if _, err := w.Write(buf); err != nil {
		return err
	}
	if _, err := io.ReadFull(rd, r2[:]); err != nil {
		return err
	}
	if r2[0] != 1 || r2[1] != 0 {
		return fmt.Errorf("账号或密码错误: %x（期望 0100）", r2[:])
	}
	return nil
}

// request: 05 01 00 ATYP ADDR PORT，然后读 05 REP 00 ATYP BND.ADDR BND.PORT
func request(s io.ReadWriter, target string) error {
	w, rd := s, s
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return err
	}
	req := []byte{5, 1, 0} // VER CMD=CONNECT RSV
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 1)
		req = append(req, ip.To4()...)
	} else if ip != nil {
		req = append(req, 4)
		req = append(req, ip.To16()...)
	} else {
		if len(host) > 255 {
			return errors.New("域名过长")
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := w.Write(req); err != nil {
		return err
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(rd, head); err != nil {
		return err
	}
	if head[0] != 5 {
		return fmt.Errorf("回复版本异常: %x", head[0])
	}
	if head[1] != 0 {
		return fmt.Errorf("CONNECT 被拒, REP=%d", head[1])
	}
	switch head[3] {
	case 1:
		io.CopyN(io.Discard, rd, 4+2)
	case 4:
		io.CopyN(io.Discard, rd, 16+2)
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(rd, l[:]); err != nil {
			return err
		}
		io.CopyN(io.Discard, rd, int64(l[0])+2)
	default:
		return fmt.Errorf("未知 ATYP: %d", head[3])
	}
	return nil
}

// cmdProbe：在同一流上发一条 SOCKS5 请求（CMD 可自定义），打印服务端回复
func cmdProbe(s quic.Stream, cmd byte, withFrame bool) ([]byte, error) {
	req := []byte{5, cmd, 0, 1, 0, 0, 0, 0, 0, 0} // 0.0.0.0:0
	if _, err := s.Write(req); err != nil {
		return nil, err
	}
	_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 4)
	if _, err := io.ReadFull(s, head); err != nil {
		return head, err
	}
	out := append([]byte{}, head...)
	// 按 ATYP 读完剩下的 BND.ADDR + PORT
	switch head[3] {
	case 1:
		b := make([]byte, 6)
		io.ReadFull(s, b)
		out = append(out, b...)
	case 4:
		b := make([]byte, 18)
		io.ReadFull(s, b)
		out = append(out, b...)
	case 3:
		var l [1]byte
		io.ReadFull(s, l[:])
		b := make([]byte, int(l[0])+2)
		io.ReadFull(s, b)
		out = append(out, l[0])
		out = append(out, b...)
	}
	if withFrame && len(out) >= 2 && out[0] == 5 && out[1] == 0 {
		// SOCKS5 UDP 数据报：RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT DATA
		q := dnsQuery("example.com")
		frame := []byte{0, 0, 0, 1, 8, 8, 8, 8, 0, 53}
		frame = append(frame, q...)
		if _, err := s.Write(frame); err != nil {
			return out, err
		}
		fmt.Fprintln(os.Stderr, "[udp] 已发数据报 8.8.8.8:53,", len(frame), "字节")
		_ = s.SetReadDeadline(time.Now().Add(8 * time.Second))
		buf := make([]byte, 1500)
		n, err := s.Read(buf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "[udp] 数据报无回复:", err)
			return out, nil
		}
		fmt.Fprintf(os.Stderr, "[udp] 数据报回复 %d 字节: %s\n", n, hex.EncodeToString(buf[:min(n, 32)]))
	}
	return out, nil
}

func explainReply(b []byte) string {
	if len(b) < 2 {
		return "空回复"
	}
	if b[0] != 5 {
		return fmt.Sprintf("不是 SOCKS5 回复(首字节 %02x)", b[0])
	}
	rep := map[byte]string{0: "成功", 1: "一般失败", 2: "规则不允许", 3: "网络不可达",
		4: "主机不可达", 5: "连接被拒", 6: "TTL 过期", 7: "命令不支持", 8: "地址类型不支持"}[b[1]]
	if rep == "" {
		rep = fmt.Sprintf("未知 REP=%d", b[1])
	}
	return rep
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// dnsQuery：构造 A 查询（无压缩、无 EDNS）
func dnsQuery(name string) []byte {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, part := range strings.Split(name, ".") {
		q = append(q, byte(len(part)))
		q = append(q, part...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	return q
}
