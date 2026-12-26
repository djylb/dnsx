//go:build windows

package dnsx

import (
	"errors"
	"io/fs"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A claim held by another user, such as a service that runs as SYSTEM, cannot
// be opened from here. It is held all the same.
func TestClaimOfAnotherUser(t *testing.T) {
	t.Parallel()
	const tag = "test-claim-of-another-user"
	sd, err := windows.SecurityDescriptorFromString("D:P")
	if err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(`Global\dnsx-` + tag)
	if err != nil {
		t.Fatal(err)
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateMutex(&sa, false, name)
	if err != nil {
		t.Fatal(err)
	}
	_, claimErr := claimTag(tag)
	if err = windows.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(claimErr, fs.ErrExist) {
		t.Fatalf("claim held elsewhere: %v", claimErr)
	}
	release, err := claimTag(tag)
	if err != nil {
		t.Fatalf("claim after its holder left: %v", err)
	}
	release()
}
