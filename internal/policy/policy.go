// Package policy reads what a local network is meant to look like: its
// subnets, which hosts own which names, whether LLMNR may be used and
// which services must not be advertised.
//
//	# The subnets that are on the link.
//	network 192.0.2.0/24 2001:db8:1::/64
//
//	# Names and the only addresses that may claim them.
//	host storage 192.0.2.11 2001:db8:1::11
//	host office-printer 192.0.2.10
//
//	# LLMNR is turned off by group policy here.
//	llmnr off
//
//	# Remote desktops and telnet must not be advertised.
//	deny-service _rfb._tcp _telnet._tcp
package policy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Host is a name and the addresses that may claim it.
type Host struct {
	Name  string       `json:"name"`
	Addrs []netip.Addr `json:"addrs"`
	Line  int          `json:"line"`
}

// Allows reports whether a may claim the host's name.
func (h Host) Allows(a netip.Addr) bool { return slices.Contains(h.Addrs, a.Unmap()) }

// Policy is a parsed policy file.
type Policy struct {
	Source   string         `json:"source"`
	Networks []netip.Prefix `json:"networks"`
	Hosts    []Host         `json:"hosts"`
	// LLMNR is "on", "off" or "" when the policy does not say.
	LLMNR string `json:"llmnr,omitempty"`
	// Deny lists service types that must not be advertised.
	Deny []string `json:"deny"`
}

// Name canonicalises a host name: lower case, without a trailing dot or
// ".local", so mDNS and LLMNR names compare equal.
func Name(s string) string {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	return strings.TrimSuffix(s, ".local")
}

// ValidName reports whether a name, after Name, can be listed as a host.
func ValidName(s string) bool { return nameRE.MatchString(Name(s)) }

// Local reports whether a lies in one of the networks.
func (p *Policy) Local(a netip.Addr) bool {
	a = a.Unmap()
	return slices.ContainsFunc(p.Networks, func(pr netip.Prefix) bool { return pr.Contains(a) })
}

// Host finds a listed name.
func (p *Policy) Host(name string) (Host, bool) {
	name = Name(name)
	for _, h := range p.Hosts {
		if h.Name == name {
			return h, true
		}
	}
	return Host{}, false
}

// Denied reports whether a service type must not be advertised.
func (p *Policy) Denied(service string) bool {
	return slices.Contains(p.Deny, strings.ToLower(service))
}

const maxLine = 64 << 10

var (
	nameRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	serviceRE = regexp.MustCompile(`^_[a-z0-9]([a-z0-9-]{0,14})\._(tcp|udp)$`)
)

// Load reads a policy. The first problem is returned as "source:line:
// message" and nothing is loaded.
func Load(r io.Reader, source string) (*Policy, error) {
	p := &Policy{Source: source, Networks: []netip.Prefix{}, Hosts: []Host{}, Deny: []string{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), maxLine)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		f := strings.Fields(text)
		if len(f) == 0 {
			continue
		}
		if err := p.statement(f, line); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, line, err)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%s:%d: line longer than %d bytes", source, line+1, maxLine)
		}
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return p, nil
}

func (p *Policy) statement(f []string, line int) error {
	switch f[0] {
	case "network":
		if len(f) < 2 {
			return errors.New("network needs at least one prefix")
		}
		for _, s := range f[1:] {
			pr, err := prefix(s)
			if err != nil {
				return err
			}
			if slices.Contains(p.Networks, pr) {
				return fmt.Errorf("network %s is listed twice", pr)
			}
			p.Networks = append(p.Networks, pr)
		}
		return nil
	case "host":
		return p.host(f, line)
	case "llmnr":
		if len(f) != 2 || (f[1] != "on" && f[1] != "off") {
			return errors.New("llmnr takes on or off")
		}
		p.LLMNR = f[1]
		return nil
	case "deny-service":
		if len(f) < 2 {
			return errors.New("deny-service needs at least one service type, such as _rfb._tcp")
		}
		for _, s := range f[1:] {
			s = strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(s, "."), ".local"))
			if !serviceRE.MatchString(s) {
				return fmt.Errorf("%q is not a service type such as _ssh._tcp", s)
			}
			if !slices.Contains(p.Deny, s) {
				p.Deny = append(p.Deny, s)
			}
		}
		return nil
	}
	return fmt.Errorf("unknown statement %q", f[0])
}

func prefix(s string) (netip.Prefix, error) {
	pr, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a prefix such as 192.0.2.0/24", s)
	}
	if pr.Masked() != pr {
		return netip.Prefix{}, fmt.Errorf("prefix %s has host bits set; did you mean %s?", s, pr.Masked())
	}
	return pr, nil
}

func (p *Policy) host(f []string, line int) error {
	if len(f) < 3 {
		return errors.New("host needs a name and at least one address")
	}
	name := Name(f[1])
	if !nameRE.MatchString(name) {
		return fmt.Errorf("%q is not a host name", f[1])
	}
	if _, ok := p.Host(name); ok {
		return fmt.Errorf("host %s is listed twice", name)
	}
	h := Host{Name: name, Line: line}
	for _, s := range f[2:] {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return fmt.Errorf("%q is not an IP address", s)
		}
		a = a.Unmap()
		if a.IsMulticast() || a.IsUnspecified() {
			return fmt.Errorf("%s is not a unicast address", a)
		}
		if !slices.Contains(h.Addrs, a) {
			h.Addrs = append(h.Addrs, a)
		}
	}
	p.Hosts = append(p.Hosts, h)
	return nil
}

// Format writes a policy in the form Load reads, with a comment on top.
func Format(w io.Writer, p *Policy, comment string) error {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(comment), "\n") {
		if l != "" {
			fmt.Fprintf(&b, "# %s\n", l)
		}
	}
	if len(p.Networks) > 0 {
		b.WriteString("\nnetwork")
		for _, pr := range p.Networks {
			fmt.Fprintf(&b, " %s", pr)
		}
		b.WriteString("\n")
	}
	if len(p.Hosts) > 0 {
		b.WriteString("\n")
	}
	for _, h := range p.Hosts {
		fmt.Fprintf(&b, "host %s", h.Name)
		for _, a := range h.Addrs {
			fmt.Fprintf(&b, " %s", a)
		}
		b.WriteString("\n")
	}
	sep := "\n"
	if p.LLMNR != "" {
		fmt.Fprintf(&b, "%sllmnr %s\n", sep, p.LLMNR)
		sep = ""
	}
	if len(p.Deny) > 0 {
		fmt.Fprintf(&b, "%sdeny-service %s\n", sep, strings.Join(p.Deny, " "))
	}
	_, err := io.WriteString(w, b.String())
	return err
}
