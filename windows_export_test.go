//go:build windows

package dnsx

import "context"

func InstanceTag(instance string) string { return instanceTag(instance) }

var ErrPolicyOverride = errPolicyOverride

const NRPTUpdateScript = updateNRPTScript

// NewNRPTTestSystem leaves the update unbounded: the PowerShell substitute
// may start slowly on a loaded host, and the test binary's -timeout still
// bounds it.
func NewNRPTTestSystem(instance string, hasPolicy func() bool, run func(context.Context, []string) ([]byte, error)) *System {
	return &System{tag: instanceTag(instance), claim: claimTag, driver: &windowsDNS{
		list: func(context.Context) ([]string, error) { return []string{instanceTag(instance)}, nil },
		tag:  instanceTag(instance), hasPolicy: hasPolicy,
		run: func(ctx context.Context, update nrptUpdate) ([]byte, error) {
			return run(ctx, update.environ())
		},
	}}
}

func PolicyRules() bool { return policyRules() }

func NRPTSupported(major, minor uint32) error { return nrptSupported(major, minor) }

func ConsoleText(b []byte, cp uint32) string { return consoleText(b, cp) }
