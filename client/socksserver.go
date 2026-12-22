// socksserver.go —— 本地 SOCKS5 服务端模式（-listen）
//
// 作用：把「FpVpn / 任意 App 的 TCP」接进来，每条连接开一条 QUIC 流，
//      再按逆向出的协议（SOCKS5 认证 + CONNECT）送到灵宝中继。
//
//	App -> 127.0.0.1:1080 (本文件) -> QUIC/UDP 2025 -> 中继 -> 目标
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

type flowDialer struct {
	server string
	pinDER []byte
	user   string
	pass   string

	mu   sync.Mutex
	conn quic.Connection
}

func (d *flowDialer) get(ctx context.Context) (quic.Connection, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn != nil {
		select {
		case <-d.conn.Context().Done():
			d.conn = nil // 已断开，重拨
		default:
			return d.conn, nil
		}
	}
	c, err := dialQUIC(ctx, d.server, d.pinDER)
	if err != nil {
		return nil, err
	}
	d.conn = c
	return c, nil
}

// openFlow：开一条流并完成「认证 + CONNECT target」，返回裸字节流
func (d *flowDialer) openFlow(target string) (quic.Stream, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var lastErr error
	for i := 0; i < 2; i++ {
		c, err := d.get(ctx)
		if err != nil {
			lastErr = err
			continue
		}
		st, err := c.OpenStreamSync(ctx)
		if err != nil {
			lastErr = err
			d.mu.Lock()
			d.conn = nil
			d.mu.Unlock()
			continue
		}
		if err := handshake(st, d.user, d.pass); err != nil {
			st.Close()
			return nil, err
		}
		if err := request(st, target); err != nil {
			st.Close()
			return nil, err
		}
		return st, nil
	}
	return nil, lastErr
}

// serveSocks：addr 形如 127.0.0.1:41633 或 unix:/data/local/tmp/.yk.sock
// unix 模式下端口扫描看不到，权限 0600，只有本 App/本用户能连。
func serveSocks(addr string, d *flowDialer, authUser, authPass string) error {
	var ln net.Listener
	var err error
	if strings.HasPrefix(addr, "unix:") {
		p := strings.TrimPrefix(addr, "unix:")
		os.Remove(p) // 清掉上次残留的 socket 文件
		ln, err = net.Listen("unix", p)
		if err == nil {
			os.Chmod(p, 0600)
		}
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		return err
	}
	auth := "无认证"
	if authUser != "" {
		auth = "口令认证"
	}
	log.Printf("[listen] SOCKS5 on %s -> %s (%s)", addr, d.server, auth)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go handleSocksClient(c, d, authUser, authPass)
	}
}

func handleSocksClient(c net.Conn, d *flowDialer, authUser, authPass string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	// ① 问候
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 5 {
		return
	}
	n := int(hdr[1])
	methods := make([]byte, n)
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if authUser == "" {
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return
		}
	} else {
		// 要求用户名密码（RFC1929），拒绝匿名
		okM := false
		for _, m := range methods {
			if m == 2 {
				okM = true
			}
		}
		if !okM {
			c.Write([]byte{5, 0xFF})
			return
		}
		if _, err := c.Write([]byte{5, 2}); err != nil {
			return
		}
		var v [2]byte
		if _, err := io.ReadFull(c, v[:]); err != nil || v[0] != 1 {
			return
		}
		u := make([]byte, int(v[1]))
		if _, err := io.ReadFull(c, u); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(c, pl[:]); err != nil {
			return
		}
		pw := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(c, pw); err != nil {
			return
		}
		if string(u) != authUser || string(pw) != authPass {
			c.Write([]byte{1, 1})
			return
		}
		if _, err := c.Write([]byte{1, 0}); err != nil {
			return
		}
	}

	// ② 请求
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	if req[1] != 1 { // 只支持 CONNECT
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	host, err := readAddr(c, req[3])
	if err != nil {
		c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb[:]))))

	st, err := d.openFlow(target)
	if err != nil {
		log.Printf("[flow] %s 失败: %v", target, err)
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}) // general failure
		return
	}
	defer st.Close()

	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	go func() { io.Copy(st, c); st.Close(); done <- struct{}{} }()
	go func() { io.Copy(c, st); done <- struct{}{} }()
	<-done
	// 等另一方向收尾，最多 5s
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

// readAddr：ATYP=1 -> 4B；4 -> 16B；3 -> len+域名
func readAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		if l[0] == 0 {
			return "", errors.New("empty domain")
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	default:
		return "", fmt.Errorf("address type %d", atyp)
	}
}

// keepalive 在 main 里由 -keepalive 指定
var ka = 15 * time.Second

func keepAlivePeriod() time.Duration {
	if ka <= 0 {
		return 15 * time.Second
	}
	return ka
}
