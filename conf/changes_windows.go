// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package conf

import (
	"context"

	"golang.org/x/sys/windows"
)

// watch calls stir when something in dir, where the file is, has changed.
func watch(ctx context.Context, dir, _ string, stir func()) error {
	h, err := windows.FindFirstChangeNotification(dir, false, windows.FILE_NOTIFY_CHANGE_FILE_NAME|windows.FILE_NOTIFY_CHANGE_SIZE|windows.FILE_NOTIFY_CHANGE_LAST_WRITE)
	if err != nil {
		return err
	}
	over, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.FindCloseChangeNotification(h)
		return err
	}
	context.AfterFunc(ctx, func() { _ = windows.SetEvent(over) })
	go func() {
		defer windows.CloseHandle(over)
		defer windows.FindCloseChangeNotification(h)
		for {
			if s, err := windows.WaitForMultipleObjects([]windows.Handle{h, over}, false, windows.INFINITE); err != nil || s != windows.WAIT_OBJECT_0 {
				return
			}
			stir()
			if windows.FindNextChangeNotification(h) != nil {
				return
			}
		}
	}()
	return nil
}
