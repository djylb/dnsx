//go:build windows

package dnsx

import "context"

var ErrPolicyOverride = errPolicyOverride

type NRPTTestRule = nrptRule

func NewNRPTTestSystem(instance string, hasPolicy func() bool, read func(context.Context) ([]NRPTTestRule, error), add, remove func(NRPTTestRule) error, refresh func() error) *System {
	store := &nrptStore{read: read, add: add, remove: remove, refresh: refresh}
	return &System{tag: instanceTag(instance), claim: claimTag, driver: &windowsDNS{
		lookup: func(context.Context) ([]dnsRoute, error) { return nil, nil },
		list:   func(context.Context) ([]string, error) { return []string{instanceTag(instance)}, nil },
		tag:    instanceTag(instance), hasPolicy: hasPolicy, run: store.run,
	}}
}

func PolicyRules() bool { return policyRules() }

func NRPTSupported(major, minor uint32) error { return nrptSupported(major, minor) }
