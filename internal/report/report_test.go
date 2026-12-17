package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/lanternfish/internal/capture"
	"github.com/betulaydurmuss/lanternfish/internal/demo"
	"github.com/betulaydurmuss/lanternfish/internal/lan"
	"github.com/betulaydurmuss/lanternfish/internal/policy"
)

var (
	demoView capture.View
	demoCap  *capture.Capture
)

func view(t *testing.T) capture.View {
	t.Helper()
	if demoCap == nil {
		p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		o := lan.DefaultOptions()
		o.Policy = p
		c := capture.New("1", "demo.pcap", "demo.pcap", o)
		var buf bytes.Buffer
		if _, err := demo.WritePcap(&buf); err != nil {
			t.Fatal(err)
		}
		if err := c.ReadFrom(context.Background(), &buf); err != nil {
			t.Fatal(err)
		}
		demoCap, demoView = c, c.View()
	}
	return demoView
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestOptions(t *testing.T) {
	for _, o := range []Options{{Format: "xml"}, {Format: Table, Level: "loud"}, {Format: Table, Code: "nope"}, {Format: Table, Limit: -1}} {
		if o.Check() == nil {
			t.Errorf("%+v accepted", o)
		}
	}
	fs := view(t).Findings
	if got := Pick(fs, Options{Level: lan.Bad}); len(got) != 6 || got[len(got)-1].Level != lan.Bad {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Level: lan.Warn}); len(got) != 14 {
		t.Fatal(len(got))
	}
	if got := Pick(fs, Options{Code: "reflection"}); len(got) != 1 {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Limit: 2}); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestAudit(t *testing.T) {
	v := view(t)
	var b bytes.Buffer
	if err := Audit(&b, v, "demo.policy", Options{Format: Table}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"demo.pcap  ethernet  382 frames over 7m48s, policy demo.policy: under attack or exposed",
		"14 hosts, 13 services, 4 UPnP devices; 322 messages (60 mDNS, 43 LLMNR, 219 SSDP); 6 names looked up, 6 answered; 3 unreadable",
		"network 192.0.2.0/24, 2001:db8:1::/64",
		"findings: 6 bad, 8 warn, 3 info",
		"LEVEL  FINDING",
		"name-poisoner",
		"storage 192.0.2.66",
		"Design Studio Screen",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: JSON, Level: lan.Bad}); err != nil {
		t.Fatal(err)
	}
	var j struct {
		Summary  lan.Summary   `json:"summary"`
		Findings []lan.Finding `json:"findings"`
	}
	if err := json.Unmarshal(b.Bytes(), &j); err != nil || len(j.Findings) != 6 || j.Summary.Hosts != 14 {
		t.Fatal(err, j.Summary)
	}
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "upnp-old-stack"}); err != nil {
		t.Fatal(err)
	}
	md := b.String()
	for _, want := range []string{"# Discovery audit: demo.pcap", "no policy", "## Hosts", "| Host | Name |", "203.0.113.50 (outside)", "### bad: UPnP stack with known holes", "*What to do:*"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "remote-access"}); err != nil || !strings.Contains(b.String(), "None.") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Audit(&b, capture.View{}, "", Options{Format: Table}); err != nil || !strings.Contains(b.String(), "No findings.") || !strings.Contains(b.String(), ": clean") {
		t.Fatal(err, b.String())
	}
	if Audit(&b, v, "", Options{Format: "xml"}) == nil {
		t.Fatal("bad format accepted")
	}
}

func TestVerdict(t *testing.T) {
	for _, c := range []struct {
		s    lan.Summary
		want string
	}{
		{lan.Summary{Bad: 1, Warn: 2}, "under attack or exposed"},
		{lan.Summary{Warn: 1}, "needs attention"},
		{lan.Summary{Info: 3}, "clean"},
		{lan.Summary{}, "clean"},
	} {
		if got := Verdict(c.s); got != c.want {
			t.Errorf("%+v: %s", c.s, got)
		}
	}
	if Worst(lan.Summary{Info: 1}) != lan.Info || Worst(lan.Summary{}) != "" {
		t.Fatal("worst")
	}
}

func TestListings(t *testing.T) {
	v := view(t)
	for name, fn := range map[string]func(string) (string, error){
		"hosts": func(f string) (string, error) {
			var b bytes.Buffer
			err := Hosts(&b, v.Hosts, f)
			return b.String(), err
		},
		"services": func(f string) (string, error) {
			var b bytes.Buffer
			err := Services(&b, v.Services, f)
			return b.String(), err
		},
		"devices": func(f string) (string, error) {
			var b bytes.Buffer
			err := Devices(&b, v.Devices, f)
			return b.String(), err
		},
		"lookups": func(f string) (string, error) {
			var b bytes.Buffer
			err := Lookups(&b, v.Lookups, f)
			return b.String(), err
		},
		"checks": func(f string) (string, error) {
			var b bytes.Buffer
			err := Checks(&b, f)
			return b.String(), err
		},
	} {
		want := map[string][]string{
			"hosts":    {"HOST", "office-printer", "00:00:5e:00:53:0a", "_http._tcp, _ipp._tcp, _printer._tcp"},
			"services": {"TYPE", "_rfb._tcp", "Design Studio Screen", "design-studio 192.0.2.23", "5900", "rp=ipp/print"},
			"devices":  {"DEVICE", "InternetGatewayDevice", "Portable SDK for UPnP devices/1.6.6", "MediaRenderer", "gone"},
			"lookups":  {"NAME", "wpad", "192.0.2.21, 192.0.2.24", "storage 192.0.2.66: 192.0.2.66"},
			"checks":   {"LEVEL", "name-poisoner", "policy"},
		}[name]
		out, err := fn(Table)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: missing %q in\n%s", name, w, out)
			}
		}
		if out, err := fn(Markdown); err != nil || !strings.HasPrefix(out, "| ") && !strings.HasPrefix(out, "## ") {
			t.Errorf("%s markdown: %v\n%s", name, err, out)
		}
		out, err = fn(JSON)
		if err != nil || !json.Valid([]byte(out)) {
			t.Errorf("%s json: %v", name, err)
		}
		if _, err := fn("xml"); err == nil {
			t.Errorf("%s: bad format accepted", name)
		}
	}
	var b bytes.Buffer
	if err := Checks(&b, Markdown); err != nil || !strings.Contains(b.String(), "## name-hijack (bad, needs a policy)") {
		t.Fatal(err, b.String())
	}
}

func TestHostPage(t *testing.T) {
	view(t)
	d, ok := demoCap.Host(netip.MustParseAddr("192.0.2.11"))
	if !ok {
		t.Fatal("no NAS")
	}
	var b bytes.Buffer
	if err := Host(&b, d, Table); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"host storage 192.0.2.11", "kind", "storage", "on the link", "storage.local", "SERVICES", "UPNP DEVICES", "MediaServer", "LOOKUPS IT ANSWERED", "FINDINGS", "name-conflict"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	d, _ = demoCap.Host(netip.MustParseAddr("192.0.2.21"))
	b.Reset()
	if err := Host(&b, d, Markdown); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# Host 192.0.2.21", "## Names it looked up", "| wpad | llmnr |", "- **warn** Looks up WPAD"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in\n%s", want, b.String())
		}
	}
	d, _ = demoCap.Host(netip.MustParseAddr("203.0.113.50"))
	b.Reset()
	if err := Host(&b, d, Table); err != nil || !strings.Contains(b.String(), "outside the network") || !strings.Contains(b.String(), "bad   reflection") {
		t.Fatal(err, b.String())
	}
	quiet, _ := demoCap.Host(netip.MustParseAddr("192.0.2.10"))
	b.Reset()
	if err := Host(&b, quiet, Table); err != nil || !strings.Contains(b.String(), "FINDINGS\nNone.") || !strings.Contains(b.String(), "ARM Linux") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Host(&b, d, JSON); err != nil || !json.Valid(b.Bytes()) {
		t.Fatal(err)
	}
	if Host(&b, d, "xml") == nil {
		t.Fatal("bad format accepted")
	}
}

func TestHelpers(t *testing.T) {
	if mdEscape("a|b*c_d`e<f\ng\\") != `a\|b\*c\_d\`+"`"+`e&lt;f g\\` {
		t.Fatal(mdEscape("a|b*c_d`e<f\ng\\"))
	}
	if plural(1, "reply") != "1 reply" || plural(2, "reply") != "2 replies" || plural(3, "host") != "3 hosts" {
		t.Fatal("plural")
	}
	if clockTime(time.Time{}) != "-" || Dur(1500*time.Microsecond) != "2ms" || Dur(1234*time.Millisecond) != "1.2s" || Dur(90*time.Second) != "1m30s" {
		t.Fatal(Dur(1500 * time.Microsecond))
	}
	if list([]string{"a", "b", "c"}, 2) != "a, b +1" || orDash("") != "-" {
		t.Fatal("list")
	}
	if subject(lan.Finding{Kind: lan.KindName, Subject: "storage", Label: "storage.local"}) != "storage.local" || subject(lan.Finding{Subject: "x"}) != "x" {
		t.Fatal("subject")
	}
	if Audit(failWriter{}, view(t), "", Options{Format: Table}) == nil {
		t.Fatal("write error lost")
	}
}
