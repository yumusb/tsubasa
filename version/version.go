// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package version is the release a binary was built as.
package version

import (
	"fmt"
	"os"
	"runtime"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/fec"
)

// Version is the release: two numbers, as 300.01. The first is the generation
// of the wire formats, which moves by ten when both ends have to be upgraded.
// The second counts the builds of that generation that went to the release
// tests (tools/release/next.sh takes one), published or not, so the releases'
// numbers rise with gaps. A release build sets it:
//
//	go build -ldflags "-X github.com/AFK-in-RL/tsubasa/version.Version=300.01" ./cmd/...
//
// and a build from the tree has the generation and no number. One made between two releases
// may say after which, as 312.25+0ffc736f: the next is newer than that. Releases before
// 300.01 were semantic versions, the last of them 1.0.0-rc.3.
//
// What two ends need in common is still what they settle in the handshake
// (crypto.Version and the capabilities), not this.
var Version = "313-dev"

// String is the line a command prints for -version. Its last item is what does
// the error correction's arithmetic on this processor (gfni512, gfni, avx2,
// ssse3, neon-pmull, neon, or table when none of them is there).
func String(command string) string {
	return fmt.Sprintf("%s %s (wire protocol %d; %s %s/%s; fec %s)", command, Version, crypto.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH, fec.Kernel())
}

// Print writes String(command) to standard output.
func Print(command string) { fmt.Fprintln(os.Stdout, String(command)) }
