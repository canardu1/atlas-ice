package main

// Fake Android Debug Bridge on :5555, the port the ADB.Miner family scans
// for. Speaks enough of the wire protocol to look like an open device:
// CNXN handshake, OPEN a service, WRTE/OKAY data, CLSE. Every "shell:..."
// service string and every pushed file is logged; nothing runs.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"strings"
	"time"
)

const (
	adbCnxn   = 0x4e584e43
	adbAuth   = 0x48545541
	adbOpen   = 0x4e45504f
	adbOkay   = 0x59414b4f
	adbClse   = 0x45534c43
	adbWrte   = 0x45545257
	adbFail   = 0x4c494146
	adbVer    = 0x01000000
	adbMaxPay = 256 << 10
)

// The device's identity: a cheap Chinese TV box, the usual open-ADB prey.
var adbBanner = "device::ro.product.name=once;ro.product.model=Hi3798MV200;ro.product.device=Hi3798MV200;" +
	"features=shell_v2,cmd,stat_v2,ls_v2,fixed_push_mkdir,apex,abb,fixed_push,symlink_v2"

func serveADB(addr string) { serveLines(addr, adbConn) }

type adbMsg struct {
	cmd        uint32
	arg0, arg1 uint32
	data       string
}

func adbSend(w io.Writer, cmd, arg0, arg1 uint32, data string) error {
	var h [24]byte
	binary.LittleEndian.PutUint32(h[0:], cmd)
	binary.LittleEndian.PutUint32(h[4:], arg0)
	binary.LittleEndian.PutUint32(h[8:], arg1)
	binary.LittleEndian.PutUint32(h[12:], uint32(len(data)))
	binary.LittleEndian.PutUint32(h[16:], crc32.ChecksumIEEE([]byte(data)))
	binary.LittleEndian.PutUint32(h[20:], cmd^0xffffffff)
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	if len(data) > 0 { // a zero-length write on net.Pipe blocks until a read
		_, err := io.WriteString(w, data)
		return err
	}
	return nil
}

func adbRecv(r *bufio.Reader) (*adbMsg, error) {
	var h [24]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	m := &adbMsg{
		cmd:  binary.LittleEndian.Uint32(h[0:]),
		arg0: binary.LittleEndian.Uint32(h[4:]),
		arg1: binary.LittleEndian.Uint32(h[8:]),
	}
	if binary.LittleEndian.Uint32(h[20:]) != m.cmd^0xffffffff {
		return nil, fmt.Errorf("bad magic")
	}
	n := binary.LittleEndian.Uint32(h[12:])
	if n > adbMaxPay {
		return nil, fmt.Errorf("oversize payload")
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	if crc32.ChecksumIEEE(data) != binary.LittleEndian.Uint32(h[16:]) {
		return nil, fmt.Errorf("bad checksum")
	}
	m.data = string(data)
	return m, nil
}

// adbShellOut fakes the few probes a human tries; bots never check the answer.
func adbShellOut(cmd string) string {
	switch strings.TrimSpace(cmd) {
	case "id":
		return "uid=2000(shell) gid=2000(shell) groups=2000(shell)\n"
	case "whoami":
		return "shell\n"
	case "uname -a":
		return "Linux localhost 3.10.33 #1 SMP PREEMPT armv7l GNU/Linux\n"
	case "pwd":
		return "/\n"
	case "getprop ro.product.model":
		return "Hi3798MV200\n"
	case "getprop ro.product.cpu.abi":
		return "armeabi-v7a\n"
	}
	if strings.HasPrefix(strings.TrimSpace(cmd), "getprop ") {
		return "\n"
	}
	return ""
}

func adbConn(c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Minute))
	c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	r := bufio.NewReader(c)

	first, err := adbRecv(r)
	if err != nil || first.cmd != adbCnxn {
		return
	}
	L.put("adb", ip, "connect", strings.TrimRight(first.data, "\x00"))
	if adbSend(c, adbCnxn, adbVer, adbMaxPay, adbBanner) != nil {
		return
	}

	var localID uint32
	service := ""
	sentOut := false
	for {
		m, err := adbRecv(r)
		if err != nil {
			return
		}
		switch m.cmd {
		case adbOpen:
			service = strings.TrimRight(m.data, "\x00")
			localID = m.arg0 // answer with the client's local id as our remote id
			if adbSend(c, adbOkay, 1, m.arg0, "") != nil {
				return
			}
			cmd := ""
			switch {
			case strings.HasPrefix(service, "shell:"): // shell:<cmd>
				cmd = service[6:]
			case strings.HasPrefix(service, "shell,"): // shell,v2,raw:<cmd>
				if i := strings.LastIndex(service, ":"); i >= 0 {
					cmd = service[i+1:]
				}
			}
			if cmd != "" {
				L.put("adb", ip, "exec", cmd)
				out := adbShellOut(cmd)
				if out == "" {
					out = "\n"
				}
				if adbSend(c, adbWrte, 1, localID, out) != nil ||
					adbSend(c, adbClse, 1, localID, "") != nil {
					return
				}
				sentOut = true
			} else {
				L.put("adb", ip, "open", service)
			}
		case adbWrte:
			d := m.data
			out := ""
			switch {
			case strings.HasPrefix(service, "shell") && !sentOut:
				// shell,v2 frames: stream id byte + uint32 len + data
				if len(d) > 5 && d[0] == 0 {
					d = d[5:]
				}
				if s := strings.TrimSpace(d); s != "" {
					L.put("adb", ip, "exec", s)
					out = adbShellOut(s)
					if out == "" {
						out = "\n"
					}
					sentOut = true
				}
			case strings.HasPrefix(service, "sync:"):
				// sync sub-protocol: SEND /path,size → the payload they push
				for len(d) >= 8 {
					sub := d[:4]
					ln := int(binary.LittleEndian.Uint32([]byte(d[4:8])))
					if ln < 0 || ln > len(d)-8 {
						break
					}
					if sub == "SEND" {
						name := strings.SplitN(d[8:8+ln], ",", 2)[0]
						L.put("adb", ip, "push", name)
					}
					d = d[8+ln:]
				}
			}
			// log first, then ack
			if adbSend(c, adbOkay, 1, m.arg0, "") != nil {
				return
			}
			if out != "" && (adbSend(c, adbWrte, 1, m.arg0, out) != nil ||
				adbSend(c, adbClse, 1, m.arg0, "") != nil) {
				return
			}
		case adbClse:
			adbSend(c, adbClse, 1, m.arg0, "")
			service, sentOut = "", false
		case adbAuth:
			// a client only auths after we ask; we never do
			adbSend(c, adbFail, 0, 0, "")
			return
		}
	}
}
