// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/sizing"
)

// ipUDPHeader is the IPv4 + UDP header that sits in front of the wire payload.
// qbreak reports the drop window in IP-total-length units; tsubasa shapes the UDP
// payload, so we subtract this to convert.
const ipUDPHeader = 28

// ParseConnWindow parses how much a stream connection lets its peer send
// ahead of what is read, as 32M (K, M or G: 1024, 1024², 1024³ bytes); ""
// and "0" are 0, the stream layer's own. Less than 256K is refused: a
// stream has a quarter of it, which would be a few packets.
func ParseConnWindow(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	shift := map[byte]uint{'k': 10, 'K': 10, 'm': 20, 'M': 20, 'g': 30, 'G': 30}[s[len(s)-1]]
	v, err := strconv.ParseUint(s[:len(s)-1], 10, 64)
	if shift == 0 || err != nil || v > 1<<(40-shift) {
		return 0, fmt.Errorf("%q: want a whole number and K, M or G, as 32M", s)
	}
	if v<<shift < 256<<10 {
		return 0, fmt.Errorf("%q: 256K at the least", s)
	}
	return v << shift, nil
}

// ParseHop parses how long a session is kept (Config.Hop): "" is as the look has
// it, 0 for good.
func ParseHop(s string) (time.Duration, error) {
	if s = strings.TrimSpace(s); s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%q: want a duration, as 15m, or 0 for never", s)
	}
	if d == 0 {
		return -1, nil
	}
	return d, nil
}

// ParseWindowIPTotal parses "lo-hi" expressed as IPv4 total length (the unit
// qbreak headlines) and converts it to a wire/UDP-payload window. "", "none"
// and "0" yield an inactive window (no shaping).
func ParseWindowIPTotal(s string) (sizing.Window, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "none" || s == "0" || s == "auto" {
		return sizing.Window{}, nil
	}
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return sizing.Window{}, fmt.Errorf("window %q: want LO-HI (IP total length)", s)
	}
	loN, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil {
		return sizing.Window{}, fmt.Errorf("window low %q: %w", lo, err)
	}
	hiN, err := strconv.Atoi(strings.TrimSpace(hi))
	if err != nil {
		return sizing.Window{}, fmt.Errorf("window high %q: %w", hi, err)
	}
	if hiN < loN {
		return sizing.Window{}, fmt.Errorf("window %q: high < low", s)
	}
	w := sizing.Window{Lo: loN - ipUDPHeader, Hi: hiN - ipUDPHeader}
	if w.Lo < 0 {
		w.Lo = 0
	}
	if w.Hi < 0 {
		w.Hi = 0
	}
	return w, nil
}

// ParsePolicy maps a flag string to a sizing.Policy.
func ParsePolicy(s string) (sizing.Policy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return sizing.Auto, nil
	case "padup", "pad-up", "pad":
		return sizing.PadUp, nil
	case "split":
		return sizing.Split, nil
	default:
		return sizing.Auto, fmt.Errorf("policy %q: want auto|padup|split", s)
	}
}

// Password resolves the PSK password, preferring the TSUBASA_PASSWORD environment
// variable (not visible in `ps`) over the -password flag.
func Password(flagVal string) (string, error) {
	if v := os.Getenv("TSUBASA_PASSWORD"); v != "" {
		return v, nil
	}
	if flagVal != "" {
		return flagVal, nil
	}
	return "", errors.New("no password: set TSUBASA_PASSWORD env or pass -password")
}

// UpstreamPassword resolves a middle node's upstream-segment PSK (toward the next
// hop), preferring TSUBASA_UP_PASSWORD, then the -up-password flag, and finally
// falling back to the downstream password so a single-PSK chain just works.
func UpstreamPassword(flagVal, fallback string) string {
	if v := os.Getenv("TSUBASA_UP_PASSWORD"); v != "" {
		return v
	}
	if flagVal != "" {
		return flagVal
	}
	return fallback
}
