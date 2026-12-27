// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// A server with a look claims to be a real site, to those who probe it and, by
// the name in every handshake, to those who watch. What its own answers look
// like should then be what that site's look like, and the first thing about a
// site's answer is which key exchange it chooses: the look's server always
// answers with the hybrid group, since that is what carries its keys, and a
// site that does not offer that group answers the same hello with a ServerHello
// a kilobyte shorter. SiteTLS is what a site sent a browser's hello, for a
// server to check its site against when it starts.
type SiteTLS struct {
	Hybrid     bool   // the site chose the hybrid group, as the look's server does
	HelloRetry bool   // the site asked for another hello instead of answering
	Group      uint16 // the group it chose
	Suite      uint16 // and the cipher suite
	Hello      int    // the size of its ServerHello record
	Flight     []int  // the sizes of the application-data records that followed, its certificate among them
}

// ProbeSiteTLS sends conn the hello a client of the look sends, with keys of its
// own and nothing sealed in it, and reports what the site answered. It reads
// until the site has sent nothing for wait.
func ProbeSiteTLS(conn net.Conn, tmpl *Template, serverName string, wait time.Duration) (SiteTLS, error) {
	var st SiteTLS
	hi, err := crypto.NewHybridInitiator(make([]byte, crypto.PSKSize))
	if err != nil {
		return st, err
	}
	init, err := hi.Init(echPayloadLens[mrand.IntN(len(echPayloadLens))] - echNonceLen)
	if err != nil {
		return st, err
	}
	alone, enc, err := shares(init.X25519, false)
	if err != nil {
		return st, err
	}
	var random [32]byte
	sessionID, cfg := make([]byte, 32), make([]byte, 1)
	payload := make([]byte, echNonceLen+len(init.Sealed)) // a browser's placeholder: random bytes
	for _, b := range [][]byte{random[:], sessionID, cfg, payload} {
		if _, err := rand.Read(b); err != nil {
			return st, err
		}
	}
	hello, err := tmpl.Build(Fill{
		Random:     random,
		SessionID:  sessionID,
		ServerName: serverName,
		HybridKey:  append(append([]byte(nil), init.KEMKey...), init.X25519...),
		X25519Key:  alone,
		ECHPayload: echBody(cfg[0], enc, payload),
	})
	if err != nil {
		return st, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(appendRecord(nil, recHandshake, 0x0301, hello)); err != nil {
		return st, err
	}
	typ, body, err := readRecord(conn)
	if err != nil {
		return st, err
	}
	if typ != recHandshake {
		return st, fmt.Errorf("mimic: the site's first record is of type %d (an alert is 21)", typ)
	}
	st.Hello = len(body)
	sh, _, err := ParseServerHello(body)
	if errors.Is(err, ErrHelloRetryRequest) {
		st.HelloRetry = true
		return st, nil
	}
	if err != nil {
		return st, errors.New("mimic: the site's first record is not a ServerHello")
	}
	st.Suite = sh.Suite
	if ks, ok := sh.ServerKeyShare(); ok {
		st.Group = ks.Group
		st.Hybrid = ks.Group == GroupX25519MLKEM768 && len(ks.Key) == hybridServerShareLen
	}
	for len(st.Flight) < 16 {
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		typ, body, err := readRecord(conn)
		if err != nil {
			break // the site has sent its flight and waits for the client's
		}
		if typ == recApplicationData {
			st.Flight = append(st.Flight, len(body))
		}
	}
	return st, nil
}

// SitePacket is one packet of a datagram a site sent.
type SitePacket struct {
	Kind byte // 'i': Initial; 'h': Handshake; 's': a short-header packet; 'z': zero bytes outside any packet; '?': anything else
	Size int
	// Of an Initial packet, which anyone can open:
	Ack    bool     // it acknowledges
	Crypto [][2]int // the offset and length of each piece of the ServerHello it carries
	Wide   bool     // and gives a length in two bytes where one would do
}

// SiteDatagram is one datagram a site sent, and how long after the client's
// flight.
type SiteDatagram struct {
	After   time.Duration
	Size    int
	Packets []SitePacket
}

// SiteQUIC is what a site sent a browser's first QUIC flight.
type SiteQUIC struct {
	Hybrid    bool   // it chose the hybrid group, as the look's server does
	Group     uint16 // the group it chose
	Suite     uint16 // and the cipher suite
	Hello     int    // the size of its ServerHello
	ConnID    int    // the length of the connection ID it chose
	Retry     bool   // it asked for the flight again with a token
	Datagrams []SiteDatagram
}

// siteFlightGap is the silence that ends a site's first flight: what comes after
// it is the flight again, sent because nothing acknowledged it.
const siteFlightGap = 100 * time.Millisecond

// FirstFlight is the site's first flight: its datagrams up to the first silence.
func (s SiteQUIC) FirstFlight() []SiteDatagram {
	for i := 1; i < len(s.Datagrams); i++ {
		if s.Datagrams[i].After-s.Datagrams[i-1].After > siteFlightGap {
			return s.Datagrams[:i]
		}
	}
	return s.Datagrams
}

// String is the datagram in a line: when, how long, and its packets.
func (d SiteDatagram) String() string {
	out := fmt.Sprintf("%4d ms %5d:", d.After.Milliseconds(), d.Size)
	for _, p := range d.Packets {
		switch p.Kind {
		case 'i':
			out += fmt.Sprintf(" initial(%d)[", p.Size)
			if p.Ack {
				out += "ack"
			}
			for _, c := range p.Crypto {
				out += fmt.Sprintf(" crypto %d+%d", c[0], c[1])
			}
			out += "]"
		case 'h':
			out += fmt.Sprintf(" handshake(%d)", p.Size)
		case 's':
			out += fmt.Sprintf(" short(%d)", p.Size)
		case 'z':
			out += fmt.Sprintf(" zeros(%d)", p.Size)
		default:
			out += fmt.Sprintf(" ?(%d)", p.Size)
		}
	}
	return out
}

// sitePackets walks the packets of a datagram from a site. keys open its Initial
// packets; what they carry of the ServerHello is added to hello.
func sitePackets(d []byte, keys InitialKeys, hello *CryptoStream) (packets []SitePacket, connID int, retry bool) {
	for len(d) > 0 {
		switch {
		case d[0] == 0:
			return append(packets, SitePacket{Kind: 'z', Size: len(d)}), connID, retry
		case d[0]&0x80 == 0:
			return append(packets, SitePacket{Kind: 's', Size: len(d)}), connID, retry
		case d[0]&0xf0 == 0xf0:
			return append(packets, SitePacket{Kind: '?', Size: len(d)}), connID, true
		}
		if h, err := ParseInitialHeader(d); err == nil {
			p := SitePacket{Kind: 'i', Size: h.End}
			connID = len(h.SCID)
			if _, _, payload, err := keys.Open(append([]byte(nil), d[:h.End]...), h.PNOffset, -1); err == nil {
				if frames, err := ParseFrames(payload); err == nil {
					for _, f := range frames {
						switch f.Type {
						case FrameAck, FrameAckECN:
							p.Ack = true
						case FrameCrypto:
							p.Crypto = append(p.Crypto, [2]int{int(f.Offset), len(f.Data)})
							p.Wide = p.Wide || f.Len > run{int(f.Offset), int(f.Offset) + len(f.Data)}.size()
							hello.Add(f.Offset, f.Data)
						}
					}
				}
			}
			packets = append(packets, p)
			d = d[h.End:]
			continue
		}
		if _, _, _, end, err := parseHandshakeHeader(d); err == nil {
			packets = append(packets, SitePacket{Kind: 'h', Size: end})
			d = d[end:]
			continue
		}
		return append(packets, SitePacket{Kind: '?', Size: len(d)}), connID, retry
	}
	return packets, connID, retry
}

// ProbeSiteQUIC sends conn, a UDP socket connected to the site, the first flight
// a client of the look sends, with keys of its own and nothing sealed that the
// site could tell from a browser's placeholder, and reports what came back until
// nothing had for wait. It acknowledges nothing, so a site that waits sends its
// flight again: FirstFlight tells the first from the repeats.
func ProbeSiteQUIC(conn net.Conn, tmpl *Template, serverName string, wait time.Duration) (SiteQUIC, error) {
	var st SiteQUIC
	rng := mrand.New(mrand.NewPCG(mrand.Uint64(), mrand.Uint64()))
	psk := make([]byte, crypto.PSKSize)
	if _, err := rand.Read(psk); err != nil {
		return st, err
	}
	cl, flight, err := StartHandshake(tmpl, psk, serverName, ChromeTransportParams(rng), DefaultShape, rng)
	if err != nil {
		return st, err
	}
	secrets, err := DeriveInitialSecrets(cl.dcid)
	if err != nil {
		return st, err
	}
	start := time.Now()
	for _, d := range flight {
		if _, err := conn.Write(d); err != nil {
			return st, err
		}
	}
	var hello CryptoStream
	buf := make([]byte, 65535)
	for len(st.Datagrams) < 24 {
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		packets, connID, retry := sitePackets(buf[:n], secrets.Server, &hello)
		st.Datagrams = append(st.Datagrams, SiteDatagram{After: time.Since(start), Size: n, Packets: packets})
		st.Retry = st.Retry || retry
		if connID > 0 {
			st.ConnID = connID
		}
		if st.Group == 0 {
			if sh, n, err := ParseServerHello(hello.Contiguous()); err == nil {
				st.Suite, st.Hello = sh.Suite, n
				if ks, ok := sh.ServerKeyShare(); ok {
					st.Group = ks.Group
					st.Hybrid = ks.Group == GroupX25519MLKEM768 && len(ks.Key) == hybridServerShareLen
				}
			}
		}
	}
	if len(st.Datagrams) == 0 {
		return st, errors.New("mimic: the site sent nothing back")
	}
	return st, nil
}
