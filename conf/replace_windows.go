// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package conf

import "os"

// Windows does not expose portable directory fsync through os.File.Sync. The
// file itself is flushed before the atomic replacement, which is the strongest
// portable guarantee available here.
func syncDir(string) error { return nil }

func keepOwner(*os.File, string) {}

func LikeOwner(*os.File, string) bool { return true }

const NoFollow = 0
