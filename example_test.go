package dnsx_test

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/djylb/dnsx"
)

func ExampleResolver() {
	var r dnsx.Resolver
	err := r.Update("office", dnsx.Zone{Suffix: "example.test", OnLookup: func(q dnsx.Question) dnsx.Answer {
		if q.Name == "build.example.test" {
			return dnsx.Answer{Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}, TTL: time.Minute}
		}
		return dnsx.Answer{Code: dnsx.RCodeNXDomain}
	}})
	if err != nil {
		panic(err)
	}
	answer, ok := r.Resolve(dnsx.Question{Name: "build.example.test", Type: dnsx.TypeA})
	fmt.Println(answer.Addrs, ok)
	// Output: [192.0.2.10] true
}
