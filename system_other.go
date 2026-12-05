//go:build !linux && !windows && !darwin

package dnsx

func newSystemDNS(SystemConfig) (*System, error) { return nil, ErrUnavailable }
