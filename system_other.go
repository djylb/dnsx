//go:build !linux && !windows && !darwin

package dnsx

func newSystemDNS(SystemConfig) (*System, error) { return nil, ErrUnavailable }

func claimTag(string) (func(), error) { return nil, ErrUnavailable }
