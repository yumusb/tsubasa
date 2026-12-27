// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package anew

import (
	"errors"
	"os"
)

const goes = false

func inMemory() (*os.File, error) { return nil, errors.ErrUnsupported }
func again(int) (int, error)      { return 0, errors.ErrUnsupported }
func shut(int)                    {}
func pass(int, bool)              {}
