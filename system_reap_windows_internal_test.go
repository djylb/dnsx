//go:build windows

package dnsx

import (
	"context"
	"slices"
	"testing"
)

func TestNRPTReap(t *testing.T) {
	t.Parallel()
	claims := fakeClaims{liveTag: true}
	var removed []string
	w := &windowsDNS{
		tag: ownTag,
		list: func(context.Context) ([]string, error) {
			return []string{ownTag, liveTag, deadTag, deadTag + "-other", "manual"}, nil
		},
		run: func(_ context.Context, update nrptUpdate) ([]byte, error) {
			if !claims[update.tag] || update.names != "" || update.server != "" {
				t.Fatalf("unexpected update %+v with claims %v", update, claims)
			}
			removed = append(removed, update.tag)
			return nil, nil
		},
	}
	claims.sweep(t, w)
	if !slices.Equal(removed, []string{ownTag, deadTag}) {
		t.Fatalf("removed rules = %v", removed)
	}
}
