package main

// Fake ProFTPD: captures the credentials bots spray at :21 and the payloads
// they STOR onto the box. Everything works over one-shot PASV listeners;
// nothing an attacker sends is kept or run.

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"strings"
	"time"
)

var ftpTries = &counter{m: map[string]int{}}

// The fake FTP root: a plausible web backup share.
var ftpFiles = map[string]string{
	"/backups/":                  "",
	"/backups/prod-secrets.json": `{"db":{"host":"10.0.3.12","name":"billing","user":"billing_app","pass":"Spr1ngtime!2024"},"backup_bucket":"office-backups","aws_region":"eu-south-1"}` + "\n",
	"/www/":                      "",
	"/www/index.html":            "<html><body><h1>It works!</h1></body></html>\n",
	"/www/wp-config.php":         "<?php\ndefine('DB_NAME','wp_office');\ndefine('DB_USER','wp_admin');\ndefine('DB_PASSWORD','Spr1ngtime!2024');\ndefine('DB_HOST','localhost');\n",
}

func ftpList(path string) string {
	p := path
	if p == "" {
		p = "/"
	}
	var b strings.Builder
	if p == "/" {
		b.WriteString("drwxr-x---   3 ftp      ftp          4096 Jan  7 02:30 backups\r\n")
		b.WriteString("drwxr-x---   4 ftp      ftp          4096 Jan  2 18:04 www\r\n")
		return b.String()
	}
	for f := range ftpFiles {
		if dir, _, ok := strings.Cut(f[1:], "/"); ok && "/"+dir+"/" == p {
			name := f[len(p):]
			if name != "" && !strings.Contains(name, "/") {
				b.WriteString(fmt.Sprintf("-rw-r-----   1 ftp      ftp          %5d Jan  7 02:30 %s\r\n", len(ftpFiles[f])+400, name))
			}
		}
	}
	return b.String()
}

// Passive data ports come from the range Plesk's firewall leaves open, not from
// the kernel's ephemeral range (32768-60999), half of which it drops.
const pasvMin, pasvMax = 49152, 65535

func pasvListen() (net.Listener, error) {
	var err error
	for i := 0; i < 20; i++ {
		var d net.Listener
		d, err = net.Listen("tcp", fmt.Sprintf(":%d", pasvMin+rand.IntN(pasvMax-pasvMin+1)))
		if err == nil {
			return d, nil
		}
	}
	return nil, err
}

func serveFTP(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("ftp listen %s: %v", addr, err)
		return
	}
	ftpServe(ln)
}

func ftpServe(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go ftpConn(c)
	}
}

func ftpConn(c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Minute))
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	L.put("ftp", ip, "connect", "")
	host, _, _ := net.SplitHostPort(c.LocalAddr().String())
	r := bufio.NewReader(c)
	var pasv net.Listener
	defer func() {
		if pasv != nil {
			pasv.Close()
		}
	}()
	user := ""
	mailLine(c, "220 ProFTPD Server ("+MachineFQDN+") ["+host+"]")
	data := func() (net.Conn, error) {
		if pasv == nil {
			mailLine(c, "425 Use PASV first")
			return nil, fmt.Errorf("no PASV")
		}
		if tl, ok := pasv.(*net.TCPListener); ok {
			tl.SetDeadline(time.Now().Add(60 * time.Second))
		}
		d, err := pasv.Accept()
		pasv.Close()
		pasv = nil
		return d, err
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "USER":
			user = arg
			mailLine(c, "331 Password required for "+arg)
		case "PASS":
			if arg == "" {
				arg = "(empty)"
			}
			n := ftpTries.inc(ip)
			L.put("ftp", ip, "login", fmt.Sprintf("%s / %s (try %d)", user, arg, n))
			mailLine(c, "230 User "+user+" logged in")
		case "SYST":
			mailLine(c, "215 UNIX Type: L8")
		case "FEAT":
			mailLine(c, "211-Features:")
			mailLine(c, " MDTM")
			mailLine(c, " SIZE")
			mailLine(c, " PASV")
			mailLine(c, " EPSV")
			mailLine(c, "211 End")
		case "PWD", "XPWD":
			mailLine(c, `257 "/" is the current directory`)
		case "CWD", "XCWD", "CDUP", "XCUP":
			mailLine(c, "250 "+verb+" command successful")
		case "TYPE":
			mailLine(c, "200 Type set to I")
		case "PORT", "EPRT", "LPRT":
			mailLine(c, "502 Active mode disabled: use PASV")
		case "PASV":
			v4 := net.ParseIP(host).To4()
			if v4 == nil {
				mailLine(c, "522 Network protocol not supported, use EPSV")
				continue
			}
			if pasv != nil {
				pasv.Close()
			}
			d, err := pasvListen()
			if err != nil {
				mailLine(c, "425 Cannot open data connection")
				continue
			}
			pasv = d
			port := d.Addr().(*net.TCPAddr).Port
			mailLine(c, fmt.Sprintf("227 Entering Passive Mode (%d,%d,%d,%d,%d,%d)", v4[0], v4[1], v4[2], v4[3], port>>8, port&0xff))
		case "EPSV":
			if pasv != nil {
				pasv.Close()
			}
			d, err := pasvListen()
			if err != nil {
				mailLine(c, "425 Cannot open data connection")
				continue
			}
			pasv = d
			mailLine(c, fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", d.Addr().(*net.TCPAddr).Port))
		case "LIST", "NLIST":
			dc, err := data()
			if err != nil {
				continue
			}
			mailLine(c, "150 Opening ASCII mode data connection for file list")
			fmt.Fprintf(dc, "%s", ftpList(arg))
			dc.Close()
			mailLine(c, "226 Transfer complete")
		case "RETR":
			path := arg
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			body, ok := ftpFiles[path]
			if !ok {
				mailLine(c, "550 "+arg+": No such file or directory")
				continue
			}
			dc, err := data()
			if err != nil {
				continue
			}
			mailLine(c, "150 Opening BINARY mode data connection for "+path)
			fmt.Fprintf(dc, "%s", body)
			dc.Close()
			mailLine(c, "226 Transfer complete")
			L.put("ftp", ip, "get", path)
		case "STOR", "STOU", "APPE":
			dc, err := data()
			if err != nil {
				continue
			}
			mailLine(c, "150 Opening BINARY mode data connection for "+arg)
			n, _ := io.CopyN(io.Discard, dc, 64<<10)
			dc.Close()
			mailLine(c, "226 Transfer complete")
			L.put("ftp", ip, "put", fmt.Sprintf("%s (%d bytes)", arg, n))
		case "DELE":
			L.put("ftp", ip, "del", arg)
			mailLine(c, "250 DELE command successful")
		case "MKD", "XMKD", "RMD", "XRMD":
			L.put("ftp", ip, "mkdir", arg)
			mailLine(c, `250 `+arg+` directory created`)
		case "RNFR", "RNTO":
			mailLine(c, "550 No such file or directory")
		case "SIZE", "MDTM":
			if _, ok := ftpFiles[arg]; ok {
				mailLine(c, "213 "+fmt.Sprint(len(ftpFiles[arg])+400))
			} else {
				mailLine(c, "550 "+arg+": No such file or directory")
			}
		case "SITE", "HELP":
			mailLine(c, "214 Commands: USER PASS PASV LIST RETR STOR DELE PWD CWD TYPE QUIT")
		case "NOOP":
			mailLine(c, "200 NOOP command successful")
		case "QUIT":
			mailLine(c, "221 Goodbye.")
			return
		default:
			mailLine(c, "500 Unknown command")
		}
	}
}
