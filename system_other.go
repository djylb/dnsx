//go:build !linux && !windows && !darwin

package dnsx

func newSystemDNS(SystemConfig) (*System, error) { return nil, ErrUnsupportedOS }

func claimTag(string) (func(), error) { return nil, ErrUnsupportedOS }
