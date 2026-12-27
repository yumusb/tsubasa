// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"crypto/ed25519"
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
	"time"
)

// Record is what a node says of itself.
type Record struct {
	Node    ID
	Version uint32 // counts up with every change
	At      []Place
	Links   []Link // the nodes it has a session with now, and no others
	Wants   []ID   // the nodes it would have a way to with none between
	Runs    string // the program, and its version
}

// Place is where a node can be sent to.
type Place struct {
	Addr netip.AddrPort
	Seen bool // as others see it come, through its router: it can be sent to once it has sent there
	Near bool // on the network behind that router
}

// Link is a neighbour as a node finds it, on the way to it where the two ways
// differ. What is not known is 0.
type Link struct {
	To   ID
	RTT  time.Duration
	Loss float64
	Rate float64 // bytes a second it was seen to take
	Via  bool    // there is no way to it but by another node, and the rest is of that
}

const (
	maxLinks = 48
	maxWants = 8
	maxRuns  = 40
)

// A link's figures in the units they are sent in: a tenth of a millisecond, one
// in 255, and the eighths of a power of two of kbit/s.
func (l Link) coarse() (rtt uint16, loss, rate byte) {
	rtt = uint16(min(max(l.RTT/(100*time.Microsecond), 0), math.MaxUint16))
	loss = byte(math.Round(255 * min(max(l.Loss, 0), 1)))
	if k := l.Rate * 8 / 1000; k > 1 {
		rate = byte(min(math.Round(8*math.Log2(k)), 255))
	}
	return rtt, loss, rate
}

func fine(to ID, rtt uint16, loss, rate byte, via bool) Link {
	l := Link{To: to, RTT: time.Duration(rtt) * 100 * time.Microsecond, Loss: float64(loss) / 255, Via: via}
	if rate > 0 {
		l.Rate = math.Exp2(float64(rate)/8) * 1000 / 8
	}
	return l
}

// moved reports whether a link is worth saying again: by a tenth and 5 ms of its
// round trip, two in a hundred of its loss, a quarter of its rate. Less than
// that is what a path does all the time.
func (l Link) moved(was Link) bool {
	d := (l.RTT - was.RTT).Abs()
	hi, lo := max(l.Rate, was.Rate), min(l.Rate, was.Rate)
	return d >= 5*time.Millisecond && d*10 >= was.RTT || math.Abs(l.Loss-was.Loss) >= 0.02 || hi > 1.25*lo
}

// sign is the record as it is sent. The lists are cut to what fits.
func (r Record) sign(net Network, k Key) []byte {
	b := append([]byte{kindRecord}, r.Node[:]...)
	b = binary.BigEndian.AppendUint32(b, r.Version)
	links, wants := r.Links[:min(len(r.Links), maxLinks)], r.Wants[:min(len(r.Wants), maxWants)]
	b = append(appendPlaces(b, r.At), byte(len(links)))
	for _, l := range links {
		rtt, loss, rate := l.coarse()
		b = append(binary.BigEndian.AppendUint16(append(b, l.To[:]...), rtt), loss, rate, bit(l.Via))
	}
	b = append(b, byte(len(wants)))
	for _, w := range wants {
		b = append(b, w[:]...)
	}
	runs := r.Runs[:min(len(r.Runs), maxRuns)]
	b = append(append(b, byte(len(runs))), runs...)
	return append(b, ed25519.Sign(k.sign, net.over(recordLabel, b))...)
}

func bit(is bool) byte {
	if is {
		return 1
	}
	return 0
}

// readRecord takes a record apart. Whose it is it says itself: Network.signed says
// whether that is so.
func readRecord(raw []byte) (r Record, err error) {
	if len(raw) < 1+ed25519.SignatureSize || raw[0] != kindRecord {
		return r, errShort
	}
	d := reader{b: raw[1 : len(raw)-ed25519.SignatureSize]}
	copy(r.Node[:], d.take(len(r.Node)))
	r.Version = d.u32()
	r.At = d.places()
	for range d.count(maxLinks) {
		var to ID
		copy(to[:], d.take(len(to)))
		rtt := d.u16()
		loss, rate := d.u8(), d.u8()
		r.Links = append(r.Links, fine(to, rtt, loss, rate, d.u8()&1 != 0))
	}
	for range d.count(maxWants) {
		var w ID
		copy(w[:], d.take(len(w)))
		r.Wants = append(r.Wants, w)
	}
	r.Runs = string(d.take(int(d.u8())))
	if d.bad {
		return Record{}, errShort
	}
	return r, nil
}

// same reports whether two records say the same, but for figures that have
// hardly moved; topology whether who and where are the same.
func (r Record) same(was Record) (topology, figures bool) {
	topology = slices.Equal(r.At, was.At) && slices.Equal(r.Wants, was.Wants) && r.Runs == was.Runs &&
		slices.EqualFunc(r.Links, was.Links, func(a, b Link) bool { return a.To == b.To && a.Via == b.Via })
	figures = topology && !slices.ContainsFunc(r.Links, func(l Link) bool {
		i := slices.IndexFunc(was.Links, func(x Link) bool { return x.To == l.To })
		return i < 0 || l.moved(was.Links[i])
	})
	return topology, figures
}
