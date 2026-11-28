//go:build !linux && !windows && !darwin

package dnsx

func newSystemDNS(string) (SystemDNS, error) { return nil, ErrUnavailable }
