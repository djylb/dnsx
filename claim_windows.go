package dnsx

import (
	"errors"
	"fmt"
	"io/fs"
	"runtime"

	"golang.org/x/sys/windows"
)

// Windows mutex ownership belongs to a thread. Keep that thread reserved
// until release, even when Open and Close run on different goroutines.
func claimTag(tag string) (func(), error) {
	name, err := windows.UTF16PtrFromString(`Global\dnsx-` + tag)
	if err != nil {
		return nil, fmt.Errorf("encode claim name: %w", err)
	}
	ready := make(chan error)
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		h, err := acquireMutex(name)
		ready <- err
		if err == nil {
			<-release
			_ = windows.ReleaseMutex(h)
			_ = windows.CloseHandle(h)
		}
		close(done)
	}()
	if err := <-ready; err != nil {
		return nil, err
	}
	return func() { close(release); <-done }, nil
}

func acquireMutex(name *uint16) (windows.Handle, error) {
	h, err := windows.CreateMutex(nil, true, name)
	if err == nil {
		return h, nil
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// It exists and belongs to a user, such as SYSTEM, whose objects this
		// one may not open. It exists only as long as somebody holds it.
		return 0, fs.ErrExist
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return 0, fmt.Errorf("create claim mutex: %w", err)
	}
	state, err := windows.WaitForSingleObject(h, 0)
	if err == nil && (state == windows.WAIT_OBJECT_0 || state == windows.WAIT_ABANDONED) {
		return h, nil
	}
	_ = windows.CloseHandle(h)
	if err != nil {
		return 0, fmt.Errorf("wait for claim mutex: %w", err)
	}
	return 0, fs.ErrExist
}
