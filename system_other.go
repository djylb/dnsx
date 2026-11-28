//go:build !linux && !windows && !darwin

package dnsx

func newSystemDNS(SystemConfig) (SystemDNS, error) { return nil, ErrUnavailable }
