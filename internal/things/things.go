// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package things finds out what a machine has for the others of its network: what
// listens on it, whose program that is, and what it speaks.
//
// The system says what listens and whose it is, when it is asked and not before. What a
// program speaks it says itself: a request for a page is made of it, once for as long as
// it listens, and those that are no web server say as much, or say what they are before
// anything is asked of them.
package things

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/procmatch"
)

// Thing is something that listens for connections.
type Thing struct {
	Port    uint16 `json:"port"`
	Program string `json:"program,omitempty"` // whose it is, by the name of its file
	Speaks  string `json:"speaks,omitempty"`  // http or https if it has a page, ssh, smb, rdp, vnc; "" if that is not known
	Title   string `json:"title,omitempty"`   // of its page, if it has one
}

// listener is one row of the system's table.
type listener struct {
	at  netip.AddrPort // where it can be asked from here
	pid uint32
	exe string
}

// Finder finds them, and keeps what it was told. The zero one is ready.
type Finder struct {
	Table func() ([]procmatch.Flow, error) // what listens; nil: as the system has it

	mu    sync.Mutex
	known map[listener]said
}

type said struct {
	speaks, title string
	at            time.Time
}

const (
	patience = time.Second // for one that says nothing
	again    = time.Minute // after which one that said nothing is asked again: it may have been beginning
)

// On is what takes in connections made to own, in the order of the ports: what listens on
// every address or on that one, and not on the loopback alone.
func (f *Finder) On(ctx context.Context, own netip.Addr) ([]Thing, error) {
	found, err := f.listening(own)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	was := f.known
	f.known = map[listener]said{}
	var asking sync.WaitGroup
	told := make([]said, len(found))
	for i, l := range found {
		if s, ok := was[l]; ok && (s.speaks != "" || now.Sub(s.at) < again) {
			told[i] = s
			continue
		}
		asking.Go(func() {
			told[i].at = now
			told[i].speaks, told[i].title = ask(ctx, l.at)
		})
	}
	asking.Wait()
	out := make([]Thing, len(found))
	for i, l := range found {
		if ctx.Err() == nil {
			f.known[l] = told[i]
		}
		out[i] = Thing{l.at.Port(), strings.TrimSuffix(l.exe, ".exe"), told[i].speaks, told[i].title}
	}
	return out, ctx.Err()
}

// listening is who takes in connections made to own, but for this program itself.
func (f *Finder) listening(own netip.Addr) ([]listener, error) {
	table := f.Table
	if table == nil {
		table = procmatch.Listening
	}
	rows, err := table()
	if err != nil {
		return nil, err
	}
	me := uint32(os.Getpid())
	var out []listener
	for _, r := range rows {
		at := r.LocalIP
		switch {
		case at == own:
		case !at.IsUnspecified():
			continue
		case at.Is4():
			at = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		default:
			at = netip.IPv6Loopback()
		}
		l := listener{netip.AddrPortFrom(at, r.LocalPort), r.Process.PID, r.Process.Name}
		if l.pid == me && me != 0 {
			continue
		}
		i, there := slices.BinarySearchFunc(out, r.LocalPort, func(o listener, port uint16) int { return int(o.at.Port()) - int(port) })
		if !there {
			out = slices.Insert(out, i, l)
		} else if l.at.Addr().Is4() { // one that listens for both kinds of address is here twice
			out[i] = l
		}
	}
	return out, nil
}

// quiet is what is known by its port, for it waits to be spoken to in its own tongue.
var quiet = map[uint16]string{445: "smb", 3389: "rdp"}

// ask finds out what listens at a place, and the title of its page if it has one.
func ask(ctx context.Context, at netip.AddrPort) (speaks, title string) {
	if speaks = quiet[at.Port()]; speaks != "" {
		return speaks, ""
	}
	if at.Port() >= 9100 && at.Port() <= 9107 { // a printer's: it prints whatever it is sent
		return "", ""
	}
	first := begins(ctx, at)
	switch {
	case bytes.HasPrefix(first, []byte("SSH-")):
		return "ssh", ""
	case bytes.HasPrefix(first, []byte("RFB ")):
		return "vnc", ""
	case first == nil:
		return "", ""
	}
	speaks = "https" // one that would not have that may want it under TLS
	if bytes.HasPrefix(first, []byte("HTTP/1.")) && !bytes.HasPrefix(first[min(len(first), 8):], []byte(" 400")) {
		speaks = "http"
	}
	if title, ok := page(ctx, speaks+"://"+at.String()+"/"); ok {
		return speaks, title
	}
	return "", ""
}

// begins is how what listens at a place answers a request for a page; nil if it does not.
func begins(ctx context.Context, at netip.AddrPort) []byte {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	c, err := new(net.Dialer).DialContext(ctx, "tcp", at.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	end, _ := ctx.Deadline()
	_ = c.SetDeadline(end)
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	b := make([]byte, 64)
	n, err := io.ReadAtLeast(c, b, 12)
	if n == 0 && errors.Is(err, os.ErrDeadlineExceeded) {
		return nil
	}
	return b[:n]
}

var inTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// page says whether url is a page to be opened, or would be with a password, and what it
// is called.
func page(ctx context.Context, url string) (title string, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	c := http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // nothing is told it, and it is on this machine
		CheckRedirect: func(to *http.Request, via []*http.Request) error {
			if to.URL.Host != via[0].URL.Host || len(via) > 3 {
				return http.ErrUseLastResponse
			}
			return nil
		}}
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", false
	}
	got, err := c.Do(q)
	if err != nil {
		return "", false
	}
	defer got.Body.Close()
	if got.StatusCode >= 400 && got.StatusCode != http.StatusUnauthorized {
		return "", false
	}
	b, _ := io.ReadAll(io.LimitReader(got.Body, 64<<10))
	if m := inTitle.FindSubmatch(b); m != nil {
		title = strings.Join(strings.Fields(html.UnescapeString(strings.ToValidUTF8(string(m[1]), ""))), " ")
		if r := []rune(title); len(r) > 80 {
			title = string(r[:80])
		}
	}
	return title, true
}
