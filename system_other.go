//go:build !linux && !windows && !darwin

package dnsx

import "net"

func bindInterface(*net.Dialer, string) {}

func newSystemDNS(SystemConfig) (*System, error) { return nil, ErrUnsupportedOS }

func claimTag(string) (func(), error) { return nil, ErrUnsupportedOS }
