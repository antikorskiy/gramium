// Package discovery finds other Gramium nodes: multicast on the local network
// (LSD) and addresses received from connected peers (PeX). Everything it reads
// is untrusted; the libp2p handshake later proves the peer identity.
package discovery

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	lsdMagic    = "GRAMIUM-LSD1"
	lsdInterval = 30 * time.Second
	lsdMinGap   = 5 * time.Second
	maxDatagram = 256
	maxIDLength = 128
)

// lsdGroup is in the administratively scoped range: routers do not forward it.
var lsdGroup = &net.UDPAddr{IP: net.IPv4(239, 255, 71, 82), Port: 47821}

// LSD announces this node on the local network and reports the others.
type LSD struct {
	id        string
	port      uint16
	found     func(id string, addr netip.AddrPort)
	listeners []*net.UDPConn
	done      chan struct{}
	wg        sync.WaitGroup

	mu       sync.Mutex
	lastSent time.Time
}

// StartLSD announces the TCP port of this node. found is called from background goroutines.
func StartLSD(id string, port uint16, found func(string, netip.AddrPort)) (*LSD, error) {
	l := &LSD{id: id, port: port, found: found, done: make(chan struct{})}
	for _, ifi := range multicastInterfaces() {
		conn, err := net.ListenMulticastUDP("udp4", &ifi.iface, lsdGroup)
		if err == nil {
			l.listeners = append(l.listeners, conn)
		}
	}
	if len(l.listeners) == 0 {
		return nil, errors.New("no network interface supports multicast")
	}
	for _, conn := range l.listeners {
		l.wg.Add(1)
		go l.read(conn)
	}
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		tick := time.NewTicker(lsdInterval)
		defer tick.Stop()
		for {
			l.announce()
			select {
			case <-l.done:
				return
			case <-tick.C:
			}
		}
	}()
	return l, nil
}

// Close stops the announcements and the listeners.
func (l *LSD) Close() {
	close(l.done)
	for _, conn := range l.listeners {
		conn.Close()
	}
	l.wg.Wait()
}

type lanInterface struct {
	iface net.Interface
	ip    net.IP
}

// multicastInterfaces lists running interfaces with an IPv4 address.
func multicastInterfaces() []lanInterface {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []lanInterface
	for _, ifi := range interfaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				out = append(out, lanInterface{ifi, n.IP.To4()})
				break
			}
		}
	}
	return out
}

// announce sends one datagram on every interface, at most once per lsdMinGap.
func (l *LSD) announce() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.lastSent) < lsdMinGap {
		return
	}
	l.lastSent = time.Now()
	message := encodeAnnounce(l.id, l.port)
	for _, ifi := range multicastInterfaces() {
		// Binding the source address selects the outgoing interface.
		conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: ifi.ip}, lsdGroup)
		if err != nil {
			continue
		}
		conn.Write(message)
		conn.Close()
	}
}

func (l *LSD) read(conn *net.UDPConn) {
	defer l.wg.Done()
	buf := make([]byte, maxDatagram+1)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-l.done:
				return
			case <-time.After(time.Second):
				continue
			}
		}
		id, port, ok := parseAnnounce(buf[:n])
		ip := from.Addr().Unmap()
		// Only the sender's own address is used, so nobody can point us at a third party.
		if !ok || id == l.id || !(ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
			continue
		}
		l.found(id, netip.AddrPortFrom(ip, port))
	}
}

// Reply announces again soon, so that a node that just started learns about us.
func (l *LSD) Reply() { l.announce() }

func encodeAnnounce(id string, port uint16) []byte {
	return []byte(lsdMagic + "\n" + id + "\n" + strconv.Itoa(int(port)) + "\n")
}

func parseAnnounce(data []byte) (id string, port uint16, ok bool) {
	if len(data) > maxDatagram {
		return "", 0, false
	}
	parts := strings.Split(string(data), "\n")
	if len(parts) != 4 || parts[0] != lsdMagic || parts[3] != "" || !validID(parts[1]) {
		return "", 0, false
	}
	p, err := strconv.ParseUint(parts[2], 10, 16)
	if err != nil || p == 0 {
		return "", 0, false
	}
	return parts[1], uint16(p), true
}

// validID accepts base58 and base32 peer IDs.
func validID(s string) bool {
	if len(s) == 0 || len(s) > maxIDLength {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
