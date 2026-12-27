// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package tun

import (
	"errors"
	"os"
)

// File and Of are Linux's.
func (d *Device) File() (*os.File, error) { return nil, errors.ErrUnsupported }
func Of(*os.File) (*Device, error)        { return nil, errors.ErrUnsupported }
