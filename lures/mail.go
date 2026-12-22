package main

// Fake mail daemons: SMTP (submission), POP3 and IMAP. They capture the
// credentials bots spray at mail ports and the spam they try to relay.
// Nothing is ever forwarded: MAIL/DATA bytes are logged and dropped; the
// POP3/IMAP "mailbox" holds two canned messages only.

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

var mailTries = &counter{m: map[string]int{}}

// Domains that count as local delivery; anything else is a relay attempt.
func localMailDomain(d string) bool {
	d = strings.ToLower(strings.Trim(d, "<>[] \t"))
	return d == "" || d == "localhost" || d == "office.lan" ||
		strings.EqualFold(d, MachineFQDN) || strings.HasSuffix(d, ".office.lan")
}

func addrOf(s string) string {
	if i := strings.Index(s, "@"); i >= 0 {
		return s[i+1:]
	}
	return s
}

func mailLine(c net.Conn, s string) {
	c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	fmt.Fprintf(c, "%s\r\n", s)
}

// ---------- SMTP ----------

func serveSMTP(addr string) { serveLines(addr, smtpConn) }

// serveLines accepts line-oriented protocol connections with sane limits.
func serveLines(addr string, conn func(net.Conn)) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("listen %s: %v", addr, err)
		return
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go conn(c)
	}
}

func smtpAuth(c net.Conn, ok bool) {
	if ok {
		mailLine(c, "235 2.7.0 Authentication successful")
	} else {
		mailLine(c, "535 5.7.8 Error: authentication failed")
	}
}

func smtpConn(c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Minute))
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	L.put("smtp", ip, "connect", "")
	r := bufio.NewReader(c)
	var from, tos []string
	mailLine(c, "220 "+MachineFQDN+" ESMTP Postfix (Ubuntu)")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO", "HELO":
			mailLine(c, "250-"+MachineFQDN)
			mailLine(c, "250-PIPELINING")
			mailLine(c, "250-SIZE 10240000")
			mailLine(c, "250-VRFY")
			mailLine(c, "250-ETRN")
			mailLine(c, "250-AUTH LOGIN PLAIN")
			mailLine(c, "250 8BITMIME")
		case "AUTH":
			mech, rest, _ := strings.Cut(arg, " ")
			switch strings.ToUpper(mech) {
			case "LOGIN":
				u := rest // AUTH LOGIN may carry the b64 user inline
				if u == "" {
					mailLine(c, "334 VXNlcm5hbWU6")
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					u = l
				}
				mailLine(c, "334 UGFzc3dvcmQ6")
				pw, err := r.ReadString('\n')
				if err != nil {
					return
				}
				smtpAuth(c, mailLogin("smtp", ip, unb64(u), unb64(pw)))
			case "PLAIN":
				b64 := rest
				if b64 == "" {
					mailLine(c, "334 ")
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					b64 = strings.TrimSpace(l)
				}
				user, pass, ok := saslPlain(b64)
				smtpAuth(c, ok && mailLogin("smtp", ip, user, pass))
			default:
				mailLine(c, "504 5.5.4 Unrecognized authentication type")
			}
		case "MAIL":
			from = from[:0]
			if i := strings.Index(strings.ToUpper(arg), "FROM:"); i >= 0 {
				f := arg[i+5:]
				f = strings.Trim(f, "<> ")
				from = append(from, f)
			}
			mailLine(c, "250 2.1.0 Ok")
		case "RCPT":
			t := arg
			if i := strings.Index(strings.ToUpper(arg), "TO:"); i >= 0 {
				t = arg[i+3:]
			}
			t = strings.Trim(t, "<> ")
			tos = append(tos, t)
			mailLine(c, "250 2.1.5 Ok")
		case "DATA":
			if len(tos) == 0 {
				mailLine(c, "503 5.5.1 Error: need RCPT command")
				continue
			}
			mailLine(c, "354 End data with <CR><LF>.<CR><LF>")
			body, err := readSMTPData(r)
			if err != nil {
				return
			}
			relay := false
			for _, t := range tos {
				if !localMailDomain(addrOf(t)) {
					relay = true
				}
			}
			subject := ""
			for _, h := range strings.Split(body, "\n") {
				if strings.HasPrefix(strings.ToLower(h), "subject:") {
					subject = strings.TrimSpace(h[8:])
					break
				}
				if strings.TrimSpace(h) == "" {
					break
				}
			}
			f := ""
			if len(from) > 0 {
				f = from[0]
			}
			detail := fmt.Sprintf("%s -> %s | %d bytes | %s", f, strings.Join(tos, ","), len(body), subject)
			if relay {
				L.put("smtp", ip, "relay", detail)
			} else {
				L.put("smtp", ip, "accept", detail)
			}
			mailLine(c, fmt.Sprintf("250 2.0.0 Ok: queued as %X", len(body)*2654435761%0xFFFFFF))
			from, tos = from[:0], tos[:0]
		case "VRFY":
			L.put("smtp", ip, "vrfy", arg)
			mailLine(c, "252 2.0.0 "+arg)
		case "EXPN":
			mailLine(c, "502 5.5.1 Error: command not implemented")
		case "RSET":
			from, tos = from[:0], tos[:0]
			mailLine(c, "250 2.0.0 Ok")
		case "NOOP":
			mailLine(c, "250 2.0.0 Ok")
		case "STARTTLS":
			// no TLS on the lure: a failed upgrade still reads like a real server
			mailLine(c, "454 4.7.0 TLS not available due to local problem")
		case "HELP", "ETRN":
			mailLine(c, "502 5.5.1 Error: command not implemented")
		case "QUIT":
			mailLine(c, "221 2.0.0 Bye")
			return
		default:
			if len(line) > 0 && !strings.HasPrefix(line, " ") {
				mailLine(c, "502 5.5.2 Error: command not recognized")
			}
		}
	}
}

// readSMTPData consumes the DATA block up to the terminating dot line.
func readSMTPData(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for b.Len() < 256<<10 {
		line, err := r.ReadString('\n')
		if err != nil {
			return b.String(), err
		}
		if line == ".\r\n" || line == ".\n" {
			return b.String(), nil
		}
		b.WriteString(line)
	}
	for { // overlong mail: keep draining until the dot anyway
		line, err := r.ReadString('\n')
		if err != nil || line == ".\r\n" || line == ".\n" {
			return b.String(), err
		}
	}
}

// ---------- canned mailbox (POP3 + IMAP share it) ----------

var cannedMail = []struct {
	uid  string
	body string
}{
	{"AAAABBBB0001", "From: root <root@" + MachineFQDN + ">\r\n" +
		"To: backup <backup@" + MachineFQDN + ">\r\n" +
		"Subject: Cron <root@" + MachineHostname + "> /usr/local/bin/backup-invoices.sh\r\n" +
		"Date: Mon, 5 Jan 2026 02:30:01 +0100\r\n" +
		"Message-ID: <cron.20260105@" + MachineFQDN + ">\r\n\r\n" +
		"rsync: sent 1842114 bytes  received 1038 bytes  total size 94210032\r\n" +
		"backup complete: /srv/invoices -> /mnt/backup/invoices-2026-01-05.tar.zst\r\n"},
	{"AAAABBBB0002", "From: nagios <nagios@" + MachineFQDN + ">\r\n" +
		"To: sysadmin <sysadmin@" + MachineFQDN + ">\r\n" +
		"Subject: disk almost full on /var/backups\r\n" +
		"Date: Wed, 7 Jan 2026 09:12:44 +0100\r\n" +
		"Message-ID: <nagios.20260107@" + MachineFQDN + ">\r\n\r\n" +
		"WARNING: /var/backups at 91% (812GB free). The accounting archive\r\n" +
		"is rotated manually by Ugo every quarter - remind him before Friday.\r\n"},
}

// ---------- POP3 ----------

func servePOP3(addr string) { serveLines(addr, pop3Conn) }

func pop3Conn(c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Minute))
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	L.put("pop3", ip, "connect", "")
	hc := &headConn{Conn: c}
	r := bufio.NewReader(hc)
	firstLogged := false
	mailLine(c, "+OK "+MachineFQDN+" POP3 server ready")
	authed := false
	user := "?"
	for {
		line, err := r.ReadString('\n')
		if !firstLogged {
			firstLogged = true
			logFirst("pop3", ip, hc)
		}
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		if !authed && slices.Contains([]string{"STAT", "LIST", "UIDL", "RETR", "TOP", "DELE", "RSET", "NOOP"}, verb) {
			mailLine(c, "-ERR Unknown command.")
			continue
		}
		switch verb {
		case "USER":
			user = arg
			mailLine(c, "+OK")
		case "PASS":
			if !mailLogin("pop3", ip, user, arg) {
				mailLine(c, "-ERR [AUTH] Authentication failed.")
				continue
			}
			mailLine(c, "+OK Logged in.")
			authed = true
		case "CAPA":
			mailLine(c, "+OK Capability list follows")
			mailLine(c, "TOP")
			mailLine(c, "UIDL")
			mailLine(c, "USER")
			mailLine(c, ".")
		case "STAT":
			mailLine(c, "+OK 2 4021")
		case "LIST":
			mailLine(c, "+OK 2 messages:")
			mailLine(c, "1 1876")
			mailLine(c, "2 2145")
			mailLine(c, ".")
		case "UIDL":
			mailLine(c, "+OK")
			for i, m := range cannedMail {
				mailLine(c, fmt.Sprintf("%d %s", i+1, m.uid))
			}
			mailLine(c, ".")
		case "RETR", "TOP":
			num, _, _ := strings.Cut(arg, " ") // TOP adds a number of lines
			n, _ := strconv.Atoi(num)
			if n < 1 || n > len(cannedMail) {
				mailLine(c, "-ERR No such message")
				continue
			}
			mailLine(c, "+OK")
			mailLine(c, cannedMail[n-1].body)
			mailLine(c, ".")
		case "DELE":
			L.put("pop3", ip, "dele", arg)
			mailLine(c, "+OK message "+arg+" deleted")
		case "RSET", "NOOP":
			mailLine(c, "+OK")
		case "QUIT":
			mailLine(c, "+OK Bye")
			return
		default:
			mailLine(c, "-ERR Unknown command")
		}
	}
}

// ---------- IMAP ----------

func serveIMAP(addr string) { serveLines(addr, imapConn) }

func imapConn(c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Minute))
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	L.put("imap", ip, "connect", "")
	hc := &headConn{Conn: c}
	r := bufio.NewReader(hc)
	firstLogged := false
	mailLine(c, "* OK [CAPABILITY IMAP4rev1 LITERAL+ SASL-IR LOGIN-REFERRALS ID ENABLE IDLE AUTH=PLAIN AUTH=LOGIN] "+MachineFQDN+" Dovecot ready.")
	selected, authed := false, false
	loggedIn := func(tag string, ok bool) {
		if ok {
			authed = true
			mailLine(c, tag+" OK [CAPABILITY IMAP4rev1 LITERAL+ SASL-IR LOGIN-REFERRALS ID ENABLE IDLE SORT SORT=DISPLAY THREAD=REFERENCES THREAD=REFS] Logged in")
		} else {
			mailLine(c, tag+" NO [AUTHENTICATIONFAILED] Authentication failed.")
		}
	}
	ask := func(prompt string) (string, error) {
		mailLine(c, "+ "+prompt)
		l, err := r.ReadString('\n')
		return strings.TrimSpace(l), err
	}
	for {
		line, err := r.ReadString('\n')
		if !firstLogged {
			firstLogged = true
			logFirst("imap", ip, hc)
		}
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		tag, rest, _ := strings.Cut(line, " ")
		verb, arg, _ := strings.Cut(rest, " ")
		if tag == "" {
			continue
		}
		verb = strings.ToUpper(verb)
		if !authed && slices.Contains([]string{"SELECT", "EXAMINE", "LIST", "LSUB", "STATUS", "FETCH", "UID", "STORE", "COPY", "MOVE", "APPEND", "IDLE"}, verb) {
			mailLine(c, tag+" BAD Error in IMAP command "+verb+": Unknown command.")
			continue
		}
		switch verb {
		case "CAPABILITY":
			mailLine(c, "* CAPABILITY IMAP4rev1 LITERAL+ SASL-IR LOGIN-REFERRALS ID ENABLE IDLE AUTH=PLAIN AUTH=LOGIN")
			mailLine(c, tag+" OK Capability completed.")
		case "NOOP":
			mailLine(c, tag+" OK NOOP completed.")
		case "LOGIN":
			user, pass := arg, ""
			if i := strings.Index(arg, " "); i >= 0 {
				user, pass = arg[:i], strings.Trim(arg[i+1:], `"`)
			}
			user = strings.Trim(user, `"`)
			loggedIn(tag, mailLogin("imap", ip, user, pass))
		case "AUTHENTICATE":
			mech, first, _ := strings.Cut(arg, " ")
			user, pass, ok := "", "", false
			switch strings.ToUpper(mech) {
			case "PLAIN":
				if first == "" {
					if first, err = ask(""); err != nil {
						return
					}
				}
				user, pass, ok = saslPlain(first)
			case "LOGIN":
				if first == "" {
					if first, err = ask("VXNlcm5hbWU6"); err != nil {
						return
					}
				}
				pw, err := ask("UGFzc3dvcmQ6")
				if err != nil {
					return
				}
				user, pass, ok = unb64(first), unb64(pw), true
			default:
				mailLine(c, tag+" NO Unsupported authentication mechanism.")
				continue
			}
			loggedIn(tag, ok && mailLogin("imap", ip, user, pass))
		case "SELECT", "EXAMINE":
			selected = true
			mailLine(c, "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)")
			mailLine(c, "* OK [PERMANENTFLAGS ()] Read-only mailbox.")
			mailLine(c, "* 2 EXISTS")
			mailLine(c, "* 1 RECENT")
			mailLine(c, "* OK [UNSEEN 2] First unseen.")
			mailLine(c, "* OK [UIDVALIDITY 1767500000] UIDs valid")
			mailLine(c, tag+" OK [READ-ONLY] "+verb+" completed.")
		case "LIST", "LSUB":
			mailLine(c, `* LIST (\HasNoChildren) "/" INBOX`)
			mailLine(c, tag+" OK List completed.")
		case "STATUS":
			mailLine(c, "* STATUS INBOX (MESSAGES 2 RECENT 1 UNSEEN 1 UIDNEXT 3 UIDVALIDITY 1767500000)")
			mailLine(c, tag+" OK Status completed.")
		case "FETCH":
			if !selected {
				mailLine(c, tag+" BAD No mailbox selected")
				continue
			}
			mailLine(c, "* 1 FETCH (RFC822 {"+strconv.Itoa(len(cannedMail[0].body))+"}")
			io.WriteString(c, cannedMail[0].body)
			mailLine(c, ")")
			mailLine(c, tag+" OK Fetch completed.")
			L.put("imap", ip, "fetch", arg)
		case "UID":
			mailLine(c, tag+" OK "+strings.ToUpper(verb)+" completed.")
		case "STORE", "COPY", "MOVE":
			mailLine(c, tag+" NO Mailbox is read-only")
		case "APPEND":
			// accept the upload, then drop it: the file only exists in the log
			L.put("imap", ip, "append", arg)
			mailLine(c, "+ Ready for argument")
		case "IDLE":
			mailLine(c, "+ idling")
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.EqualFold(strings.TrimSpace(l), "DONE") {
					mailLine(c, tag+" OK Idle completed.")
					break
				}
			}
		case "LOGOUT":
			mailLine(c, "* BYE Logging out")
			mailLine(c, tag+" OK Logout completed.")
			return
		case "ID":
			mailLine(c, "* ID NIL")
			mailLine(c, tag+" OK ID completed.")
		default:
			mailLine(c, tag+" BAD Error in IMAP command "+strings.ToUpper(verb)+": Unknown command.")
		}
	}
}
