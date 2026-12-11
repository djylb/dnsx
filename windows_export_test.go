//go:build windows

package dnsx

import "context"

func InstanceTag(instance string) string { return instanceTag(instance) }

var ErrPolicyOverride = errPolicyOverride

const NRPTUpdateScript = updateNRPTScript

func NewNRPTTestSystem(instance string, hasPolicy func() bool, run func(context.Context, []string) ([]byte, error)) *System {
	return &System{driver: &windowsDNS{
		tag: instanceTag(instance), hasPolicy: hasPolicy,
		run: func(ctx context.Context, update nrptUpdate) ([]byte, error) {
			return run(ctx, update.environ())
		},
	}}
}

func PolicyRules() bool { return policyRules() }
