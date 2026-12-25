// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows && !freebsd && !darwin

package netcfg

import "context"

func hearChanges(func()) (func(context.Context), error) { return nil, errUnsupported }
