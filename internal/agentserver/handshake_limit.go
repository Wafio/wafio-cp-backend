package agentserver

import (
	"errors"
	"log"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc/credentials"
)

// Nobody has shown a certificate yet while a connection to the agent port is being set up, so what
// such connections hold together is bounded: their number, the time each may take and the bytes each
// may send. An agent needs about 4 KiB and one round trip or two.
const (
	handshakeTime       = 10 * time.Second // until the connection can carry calls
	handshakeBytes      = 16 << 10
	handshakesAtOnce    = 1024
	handshakesByAddress = handshakesAtOnce / 2
	handshakeKnownFor   = 2 * grpcMaxConnectionAge // every agent connects again within one
)

var errHandshakeBytes = errors.New("more bytes than a TLS handshake of an agent needs")

// limitedHandshakes is the TLS of the agent port with those bounds. A new connection is never turned
// away: the oldest unfinished one makes room for it, of its own address when that has its share, else
// of the address that has most. An address from which an agent has shown its certificate comes last, so
// that a flood from elsewhere does not end the handshakes of agents that come back.
type limitedHandshakes struct {
	credentials.TransportCredentials
	open *openHandshakes
}

func newLimitedHandshakes(c credentials.TransportCredentials) credentials.TransportCredentials {
	return &limitedHandshakes{TransportCredentials: c, open: newOpenHandshakes()}
}

func (l *limitedHandshakes) Clone() credentials.TransportCredentials {
	return &limitedHandshakes{TransportCredentials: l.TransportCredentials.Clone(), open: l.open}
}

func (l *limitedHandshakes) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	h := &handshake{Conn: raw, address: networkOf(raw.RemoteAddr()), left: handshakeBytes}
	l.open.add(h)
	defer l.open.remove(h)
	conn, info, err := l.TransportCredentials.ServerHandshake(h)
	h.done = true // the connection is read by this goroutine only until it is returned
	if err == nil {
		l.open.showedCertificate(h.address)
	}
	return conn, info, err
}

// handshake is a connection that may read handshakeBytes until it is done.
type handshake struct {
	net.Conn
	address string
	known   bool // an agent has shown its certificate from address
	left    int
	done    bool
}

func (h *handshake) Read(b []byte) (int, error) {
	if h.done {
		return h.Conn.Read(b)
	}
	if h.left == 0 {
		return 0, errHandshakeBytes
	}
	n, err := h.Conn.Read(b[:min(len(b), h.left)])
	h.left -= n
	return n, err
}

type openHandshakes struct {
	mu        sync.Mutex
	inOrder   []*handshake // the oldest first
	byAddress map[string]int
	known     map[string]time.Time // addresses of agents, and when one last showed its certificate
	lastLog   time.Time
}

func newOpenHandshakes() *openHandshakes {
	return &openHandshakes{byAddress: map[string]int{}, known: map[string]time.Time{}}
}

func (o *openHandshakes) add(h *handshake) {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, h.known = o.known[h.address]
	if o.byAddress[h.address] >= handshakesByAddress {
		o.end(slices.IndexFunc(o.inOrder, func(other *handshake) bool { return other.address == h.address }))
	} else if len(o.inOrder) >= handshakesAtOnce {
		// The oldest of the address with most, and one of a known address only when there is no other.
		oldest, most := 0, -handshakesAtOnce
		for i, other := range o.inOrder {
			n := o.byAddress[other.address]
			if other.known {
				n -= handshakesAtOnce
			}
			if n > most {
				oldest, most = i, n
			}
		}
		o.end(oldest)
	}
	o.inOrder = append(o.inOrder, h)
	o.byAddress[h.address]++
}

// showedCertificate remembers that an enrolled agent connects from address.
func (o *openHandshakes) showedCertificate(address string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	maps.DeleteFunc(o.known, func(_ string, at time.Time) bool { return now.Sub(at) >= handshakeKnownFor })
	o.known[address] = now
}

// end closes the unfinished connection at i. Called with mu held.
func (o *openHandshakes) end(i int) {
	h := o.inOrder[i]
	if now := time.Now(); now.Sub(o.lastLog) >= time.Minute {
		o.lastLog = now
		log.Printf("[agentserver] many unfinished connections to the agent port (%d, %d from %s): the oldest make room for new ones",
			len(o.inOrder), o.byAddress[h.address], h.address)
	}
	o.drop(i)
	_ = h.Close()
}

func (o *openHandshakes) remove(h *handshake) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if i := slices.Index(o.inOrder, h); i >= 0 {
		o.drop(i)
	}
}

func (o *openHandshakes) drop(i int) {
	h := o.inOrder[i]
	o.inOrder = slices.Delete(o.inOrder, i, i+1)
	if o.byAddress[h.address]--; o.byAddress[h.address] == 0 {
		delete(o.byAddress, h.address)
	}
}

// networkOf names where a connection comes from: an IPv4 address whole, an IPv6 one by its /64, any
// address of which one host may use.
func networkOf(a net.Addr) string {
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return clientNetwork(host)
}

func clientNetwork(address string) string {
	if a, err := netip.ParseAddr(address); err == nil && a.Is6() && !a.Is4In6() {
		if p, perr := a.Prefix(64); perr == nil {
			return p.String()
		}
	}
	return address
}
