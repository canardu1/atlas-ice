package main

import "net"

// localIPs are the addresses of this machine's network cards.
func localIPs() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP)
		}
	}
	return out
}

// isSelf says ip is this server. A program on the machine that opens one of the
// traps looks like any thief, but a ban on 127.0.0.1, or on the server's own
// public address, cuts the brain, CrowdSec and the web server off from each other.
func (b *brain) isSelf(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	if p.IsLoopback() || p.IsUnspecified() {
		return true
	}
	for _, own := range b.selfIPs() {
		if own.Equal(p) {
			return true
		}
	}
	return false
}
