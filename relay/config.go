// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"errors"
	"fmt"
	"math"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/fec"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// Validate checks the effective sizing budget before a command touches sockets,
// TUN devices, or host routes. It mirrors the setup mutations applied to Link:
// transport framing first, then FEC repair headroom, then outer obfuscation.
func (c Config) Validate() error {
	// A server may hold only its peers' keys; everything else needs the shared one.
	if len(c.PSK) != crypto.PSKSize && !(len(c.PSK) == 0 && len(c.Peers) > 0) {
		return fmt.Errorf("relay config: PSK must be %d bytes, got %d", crypto.PSKSize, len(c.PSK))
	}
	if err := c.validatePeers(); err != nil {
		return err
	}
	switch c.Transport {
	case "", "udp", "faketcp", "auto":
	default:
		return fmt.Errorf("relay config: invalid transport %q", c.Transport)
	}
	if c.Idle < 0 || c.Report < 0 || c.Autotune < 0 || c.ReorderHold < 0 {
		return fmt.Errorf("relay config: durations must not be negative")
	}
	if c.Workers < 0 || c.Workers > 1024 {
		return fmt.Errorf("relay config: workers %d out of range 0..1024", c.Workers)
	}
	if c.ReorderDepth < 0 || c.ReorderDepth > 1<<16 {
		return fmt.Errorf("relay config: reorder depth %d out of range 0..65536", c.ReorderDepth)
	}
	if c.Paths < 0 || c.Paths > crypto.MaxPaths {
		return fmt.Errorf("relay config: paths %d out of range 1..%d", c.Paths, crypto.MaxPaths)
	}
	if c.ObfsPrefix != "" && c.ObfsPrefix != "none" && c.ObfsPrefix != "tls" {
		return fmt.Errorf("relay config: invalid obfs prefix %q", c.ObfsPrefix)
	}
	switch c.Look {
	case "":
		if c.LookName != "" {
			return fmt.Errorf("relay config: a look's name without the look")
		}
	case "quic":
		if c.Obfs {
			return fmt.Errorf("relay config: the QUIC look takes the obfuscation's place; set one of them")
		}
		// Under TCP headers (faketcp, or auto when it has changed to them) the
		// look takes the form a TCP flow opens with, a TLS handshake.
	case "tls":
		if c.Transport != "faketcp" {
			return errors.New(`relay config: look "tls" is for fake-TCP; over UDP the look is "quic"`)
		}
		if c.Obfs {
			return fmt.Errorf("relay config: the TLS look takes the obfuscation's place; set one of them")
		}
	default:
		return fmt.Errorf("relay config: invalid look %q", c.Look)
	}
	if err := c.FEC.validate(); err != nil {
		return err
	}
	if c.Transport == "auto" {
		udp := c
		udp.Transport = "udp"
		if err := udp.validateLinkBudget(); err != nil {
			return err
		}
		ftcp := c
		ftcp.Transport = "faketcp"
		if err := ftcp.validateLinkBudget(); err != nil {
			return fmt.Errorf("relay config auto/faketcp: %w", err)
		}
		return nil
	}
	return c.validateLinkBudget()
}

func (f FECConfig) validate() error {
	if f.MaxGen < 0 || f.MaxGen > fec.MaxGenK {
		return fmt.Errorf("relay config: FEC generation %d out of range 0..%d", f.MaxGen, fec.MaxGenK)
	}
	maxGen := f.maxGen()
	if f.MinRedundancy < 0 || f.MinRedundancy > maxGen {
		return fmt.Errorf("relay config: FEC minimum redundancy %d out of range 0..%d", f.MinRedundancy, maxGen)
	}
	if f.MaxRedundancy < 0 || f.MaxRedundancy > maxGen {
		return fmt.Errorf("relay config: FEC maximum redundancy %d out of range 0..%d", f.MaxRedundancy, maxGen)
	}
	if f.MinRedundancy > 0 && f.MaxRedundancy > 0 && f.MinRedundancy > f.MaxRedundancy {
		return fmt.Errorf("relay config: FEC minimum redundancy exceeds maximum")
	}
	if f.FlushInterval < 0 || f.AdaptInterval < 0 {
		return fmt.Errorf("relay config: FEC intervals must not be negative")
	}
	if math.IsNaN(f.ResidualTarget) || f.ResidualTarget < 0 || f.ResidualTarget >= 1 {
		return fmt.Errorf("relay config: FEC residual target %v out of range [0, 1)", f.ResidualTarget)
	}
	return nil
}

func (c Config) validateLinkBudget() error {
	cfg := c.linkConfig()
	maxWire := cfg.MaxWire
	overhead := crypto.Overhead
	if cfg.FEC.Enabled {
		overhead += frame.FecDataHdr
		maxWire -= (frame.FecRepairHdr - frame.FecDataHdr) + fec.SymOverhead
	}
	overhead += cfg.shaper(nil, false).Overhead() // as much as any other takes, or more
	p := sizing.Params{
		Overhead: overhead,
		DataHdr:  frame.DataHdr,
		FragHdr:  frame.FragHdr,
		MaxWire:  maxWire,
		Win:      cfg.Win,
		Policy:   cfg.Policy,
	}
	if err := p.Validate(); err != nil {
		return fmt.Errorf("relay config: %w", err)
	}
	return nil
}
