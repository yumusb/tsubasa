// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows && !darwin && !freebsd

package conf

import (
	"context"
	"errors"
)

func watch(context.Context, string, string, func()) error { return errors.ErrUnsupported }
