package notify

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

var errDestination = errors.New("this address is not allowed as a webhook destination")

// policy decides which addresses webhooks may go to.
type policy struct {
	blockPrivate bool // LABWARDEN_NOTIFY_BLOCK_PRIVATE
}

var (
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	cgnat       = netip.MustParsePrefix("100.64.0.0/10")
	nat64       = netip.MustParsePrefix("64:ff9b::/96") // the last 4 bytes are an IPv4 address
	broadcast   = netip.MustParseAddr("255.255.255.255")
	awsMetadata = netip.MustParseAddr("fd00:ec2::254")
)

// allows refuses addresses no receiver has (link-local ones serve cloud
// metadata) and, when asked to, private ones.
func (p policy) allows(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte(b[12:]))
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || thisNetwork.Contains(ip) ||
		ip == broadcast || ip == awsMetadata {
		return false
	}
	return !p.blockPrivate || !(ip.IsPrivate() || ip.IsLoopback() || cgnat.Contains(ip))
}

// checkHost refuses a URL whose host is a literal address that is not allowed.
func (p policy) checkHost(u *url.URL) error {
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !p.allows(ip) {
		return errDestination
	}
	return nil
}

// control runs with the address a connection is about to be made to, after the
// name was resolved, so a name cannot point somewhere else than was checked.
func (p policy) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !p.allows(ap.Addr()) {
		return errDestination
	}
	return nil
}

// transport applies the policy. Behind an HTTP proxy the proxy resolves names,
// so only literal addresses can be checked there.
type transport struct {
	policy          policy
	direct, proxied http.RoundTripper
}

func newTransport(p policy) http.RoundTripper {
	proxied := http.DefaultTransport.(*http.Transport).Clone()
	direct := proxied.Clone()
	direct.Proxy = nil
	direct.DialContext = (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second, Control: p.control}).DialContext
	return &transport{policy: p, direct: direct, proxied: proxied}
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.policy.checkHost(req.URL); err != nil {
		return nil, err
	}
	if proxy, err := http.ProxyFromEnvironment(req); err != nil || proxy != nil {
		return t.proxied.RoundTrip(req)
	}
	return t.direct.RoundTrip(req)
}
