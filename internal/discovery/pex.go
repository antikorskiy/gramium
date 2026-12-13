package discovery

import (
	"encoding/json"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

const (
	// MaxPexPeers and maxPexBytes limit one exchange.
	MaxPexPeers = 20
	maxPexBytes = 8 << 10
)

// Address is a parsed "/ip4|ip6/<ip>/tcp/<port>[/p2p/<id>]" multiaddress.
type Address struct {
	IP   netip.Addr
	Port uint16
	ID   string // empty if the address has no /p2p part
}

// ParseAddress accepts only plain TCP addresses: no DNS names and no relay circuits.
func ParseAddress(s string) (Address, bool) {
	var a Address
	if len(s) > 256 {
		return a, false
	}
	parts := strings.Split(s, "/")
	if (len(parts) != 5 && len(parts) != 7) || parts[0] != "" || parts[3] != "tcp" {
		return a, false
	}
	ip, err := netip.ParseAddr(parts[2])
	if err != nil || ip.Zone() != "" || (parts[1] != "ip4" || !ip.Is4()) && (parts[1] != "ip6" || !ip.Is6() || ip.Is4In6()) {
		return a, false
	}
	port, err := strconv.ParseUint(parts[4], 10, 16)
	if err != nil || port == 0 {
		return a, false
	}
	if len(parts) == 7 {
		if parts[5] != "p2p" || !validID(parts[6]) {
			return a, false
		}
		a.ID = parts[6]
	}
	a.IP, a.Port = ip, uint16(port)
	return a, true
}

var sharedNAT = netip.MustParsePrefix("100.64.0.0/10")

// Shareable reports whether an address may be passed on or dialled.
// Local ranges are allowed only in a private network.
func Shareable(ip netip.Addr, allowLocal bool) bool {
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return false
	}
	return allowLocal || ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedNAT.Contains(ip)
}

// WritePeers sends up to MaxPexPeers addresses, each with its /p2p ID.
func WritePeers(w io.Writer, addrs []string) error {
	if len(addrs) > MaxPexPeers {
		addrs = addrs[:MaxPexPeers]
	}
	return json.NewEncoder(w).Encode(addrs)
}

// ReadPeers returns the valid addresses of one reply, one per peer.
func ReadPeers(r io.Reader, allowLocal bool) ([]string, error) {
	var raw []string
	if err := json.NewDecoder(io.LimitReader(r, maxPexBytes)).Decode(&raw); err != nil {
		return nil, err
	}
	if len(raw) > MaxPexPeers {
		raw = raw[:MaxPexPeers]
	}
	seen := make(map[string]bool)
	var out []string
	for _, s := range raw {
		a, ok := ParseAddress(s)
		if ok && a.ID != "" && !seen[a.ID] && Shareable(a.IP, allowLocal) {
			seen[a.ID] = true
			out = append(out, s)
		}
	}
	return out, nil
}
