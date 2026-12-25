// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin || freebsd

package netcfg

import (
	"context"

	"golang.org/x/sys/unix"
)

func hearChanges(changed func()) (func(context.Context), error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return hearSocket(fd, func(m []byte) bool {
		if len(m) < 4 {
			return false
		}
		switch m[3] { // the message's type; questions and their answers come here as well
		case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE, unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO:
			return true
		}
		return false
	}, changed), nil
}
