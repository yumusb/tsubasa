// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"fmt"
	"log"
	"math"
	"os"
	"path"
	"runtime/debug"
	"strconv"
	"strings"
)

// heedMemory tells the Go runtime how much memory the server may have, unless GOMEMLIMIT
// did. Not told, it lets garbage grow to as much as is in use: a server held to
// 300 MB was killed with 150 in use.
func heedMemory() {
	if n := memoryLimit(""); n > 0 && debug.SetMemoryLimit(-1) == math.MaxInt64 {
		debug.SetMemoryLimit(n)
		log.Printf("tsubasa-tun server: keeping within %d MB of memory", n>>20)
	}
}

// memoryLimit is three quarters of the least the control groups the process is in are
// held to, or of the machine's memory; 0 where neither is known, as anywhere but on Linux.
// The rest is for what the runtime does not count: the kernel's buffers for its sockets,
// and the program itself. (A server at its limit was not always killed. With no swap
// its own code is what the kernel takes back, and reads again: for 100 s it did next to
// nothing, and let nobody in.)
func memoryLimit(root string) int64 {
	read := func(file string) string {
		b, _ := os.ReadFile(root + file)
		return strings.TrimSpace(string(b))
	}
	limit := int64(math.MaxInt64)
	var kb int64
	if _, err := fmt.Sscanf(read("/proc/meminfo"), "MemTotal: %d kB", &kb); err == nil {
		limit = kb << 10
	}
	for _, line := range strings.Split(read("/proc/self/cgroup"), "\n") {
		at, ok := strings.CutPrefix(line, "0::") // version 2's
		for ; ok; at = path.Dir(at) {
			for _, file := range []string{"memory.max", "memory.high"} {
				if n, err := strconv.ParseInt(read(path.Join("/sys/fs/cgroup", at, file)), 10, 64); err == nil {
					limit = min(limit, n)
				}
			}
			ok = at != "/" && at != "."
		}
	}
	if limit == math.MaxInt64 {
		return 0
	}
	return limit / 4 * 3
}
