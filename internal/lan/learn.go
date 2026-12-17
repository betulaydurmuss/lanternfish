package lan

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/betulaydurmuss/lanternfish/internal/policy"
)

// Skip is something Learn left out of the policy, and why.
type Skip struct {
	Subject string `json:"subject"`
	Reason  string `json:"reason"`
}

// Draft is a policy learned from a capture, with what it left out.
type Draft struct {
	Policy  *policy.Policy `json:"policy"`
	Skipped []Skip         `json:"skipped"`
}

// suspects are the hosts behind the findings that make their claims
// untrustworthy.
var suspects = []string{"name-poisoner", "wpad-answered", "name-hijack", "mdns-ttl"}

// Learn drafts a policy from what was heard: the networks, every name
// claimed by one host only, and LLMNR off when nobody used it. Names
// claimed by several hosts, by suspect hosts or from outside the network
// are left out, with the reason.
func (a *Auditor) Learn() Draft {
	d := Draft{Policy: &policy.Policy{Networks: []netip.Prefix{}, Hosts: []policy.Host{}, Deny: []string{}}, Skipped: []Skip{}}
	for _, n := range a.Networks() {
		if pr, err := netip.ParsePrefix(n); err == nil {
			d.Policy.Networks = append(d.Policy.Networks, pr)
		}
	}
	bad := map[string]bool{}
	conflict := map[string]bool{}
	for _, f := range a.derive() {
		for _, c := range suspects {
			if f.Code == c {
				bad[f.Subject] = true
			}
		}
		if f.Code == "name-conflict" {
			conflict[f.Subject] = true
		}
	}
	names := make([]string, 0, len(a.claims))
	for n := range a.claims {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		skip := func(reason string) { d.Skipped = append(d.Skipped, Skip{n, reason}) }
		switch {
		case n == "wpad":
			skip("a WPAD answer is never learned: list it by hand if a proxy really serves it")
			continue
		case conflict[n]:
			skip("claimed by more than one host: find out which one owns it")
			continue
		case !policy.ValidName(n):
			skip("not a name a policy can hold")
			continue
		}
		h := policy.Host{Name: policy.Name(n)}
		var why string
		for _, by := range sortedKeys(a.claims[n]) {
			switch {
			case bad[by.String()]:
				why = fmt.Sprintf("claimed by %s, which has findings against it", by)
			case !a.local(by):
				why = fmt.Sprintf("claimed by %s, outside the network", by)
			}
			for _, x := range a.claims[n][by].addrs {
				h.Addrs = addAddr(h.Addrs, x)
			}
		}
		if why != "" {
			skip(why)
			continue
		}
		if len(h.Addrs) == 0 {
			continue
		}
		d.Policy.Hosts = append(d.Policy.Hosts, h)
	}
	llmnr := map[netip.Addr]bool{}
	for k, l := range a.lookups {
		if k.proto == LLMNR {
			for x := range l.askers {
				llmnr[x] = true
			}
		}
	}
	if len(llmnr) == 0 {
		d.Policy.LLMNR = "off"
	} else {
		d.Skipped = append(d.Skipped, Skip{"llmnr", fmt.Sprintf("%s used LLMNR: turn it off on them, then add 'llmnr off'", plural(len(llmnr), "host"))})
	}
	return d
}
