//go:build !linux && !windows && !darwin

package dnsx

func newSystemDNS(SystemConfig) (systemDriver, error) { return nil, ErrUnavailable }
