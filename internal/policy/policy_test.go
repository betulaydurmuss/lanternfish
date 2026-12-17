package policy

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const example = `# office LAN
network 192.0.2.0/24 2001:db8:1::/64

host storage 192.0.2.11 2001:db8:1::11   # the NAS
host Office-Printer.local. 192.0.2.10 192.0.2.10
host wpad ::ffff:192.0.2.5

llmnr off
deny-service _rfb._tcp _telnet._tcp.local
deny-service _RFB._tcp
`

func TestLoad(t *testing.T) {
	p, err := Load(strings.NewReader(example), "site.policy")
	if err != nil {
		t.Fatal(err)
	}
	if p.Source != "site.policy" || len(p.Networks) != 2 || len(p.Hosts) != 3 || p.LLMNR != "off" {
		t.Fatalf("%+v", p)
	}
	if !reflect.DeepEqual(p.Deny, []string{"_rfb._tcp", "_telnet._tcp"}) {
		t.Fatal(p.Deny)
	}
	h, ok := p.Host("OFFICE-PRINTER.local")
	if !ok || h.Name != "office-printer" || len(h.Addrs) != 1 || h.Line != 5 {
		t.Fatalf("%+v", h)
	}
	if !h.Allows(netip.MustParseAddr("::ffff:192.0.2.10")) || h.Allows(netip.MustParseAddr("192.0.2.66")) {
		t.Fatal("allows")
	}
	if w, _ := p.Host("wpad"); w.Addrs[0] != netip.MustParseAddr("192.0.2.5") {
		t.Fatal(w)
	}
	if _, ok := p.Host("nas"); ok {
		t.Fatal("unknown host found")
	}
	if !p.Local(netip.MustParseAddr("192.0.2.200")) || !p.Local(netip.MustParseAddr("2001:db8:1::99")) || p.Local(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("local")
	}
	if !p.Denied("_RFB._tcp") || p.Denied("_ipp._tcp") {
		t.Fatal("denied")
	}
	if Name("Storage.Local.") != "storage" {
		t.Fatal(Name("Storage.Local."))
	}
}

func TestLoadErrors(t *testing.T) {
	for text, want := range map[string]string{
		"network":                            "network needs",
		"network 192.0.2.1/24":               "host bits set; did you mean 192.0.2.0/24",
		"network 192.0.2.0":                  "is not a prefix",
		"network 10.0.0.0/8 10.0.0.0/8":      "listed twice",
		"host":                               "needs a name",
		"host storage":                       "needs a name",
		"host bad_name 192.0.2.1":            "is not a host name",
		"host a 192.0.2.300":                 "is not an IP address",
		"host a fe80::1%eth0":                "is not an IP address",
		"host a 224.0.0.251":                 "is not a unicast",
		"host a 0.0.0.0":                     "is not a unicast",
		"host a 192.0.2.1\nhost A 192.0.2.2": "listed twice",
		"llmnr":                              "on or off",
		"llmnr maybe":                        "on or off",
		"deny-service":                       "needs at least one",
		"deny-service ssh":                   "is not a service type",
		"server 192.0.2.1":                   "unknown statement",
	} {
		_, err := Load(strings.NewReader(text), "p")
		if err == nil || !strings.Contains(err.Error(), want) || !strings.HasPrefix(err.Error(), "p:") {
			t.Errorf("%q: %v", text, err)
		}
	}
	_, err := Load(strings.NewReader("# x\n"+strings.Repeat("a", maxLine+1)), "p")
	if err == nil || !strings.Contains(err.Error(), "p:2: line longer") {
		t.Fatal(err)
	}
	_, err = Load(failReader{}, "p")
	if !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
}

var errBoom = errors.New("boom")

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errBoom }

func TestFormatRoundTrip(t *testing.T) {
	p, err := Load(strings.NewReader(example), "a")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := Format(&b, p, "Learned from a.\nCheck it."); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "# Learned from a.\n# Check it.\n\nnetwork 192.0.2.0/24 2001:db8:1::/64\n\nhost storage") {
		t.Fatalf("%s", b.String())
	}
	q, err := Load(&b, "a")
	if err != nil {
		t.Fatal(err)
	}
	for i := range q.Hosts {
		q.Hosts[i].Line = p.Hosts[i].Line
	}
	if !reflect.DeepEqual(p, q) {
		t.Fatalf("%+v\n%+v", p, q)
	}
	b.Reset()
	if err := Format(&b, &Policy{Deny: []string{"_ssh._tcp"}}, ""); err != nil || b.String() != "\ndeny-service _ssh._tcp\n" {
		t.Fatalf("%q %v", b.String(), err)
	}
}
