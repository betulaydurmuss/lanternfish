package demo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/lanternfish/internal/lan"
	"github.com/betulaydurmuss/lanternfish/internal/packet"
	"github.com/betulaydurmuss/lanternfish/internal/pcap"
	"github.com/betulaydurmuss/lanternfish/internal/policy"
)

func run(t *testing.T, withPolicy bool) *lan.Auditor {
	t.Helper()
	o := lan.DefaultOptions()
	if withPolicy {
		p, err := policy.Load(strings.NewReader(Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		o.Policy = p
	}
	a := lan.New(o)
	skipped := 0
	for _, f := range Frames() {
		p, err := packet.Decode(pcap.LinkEthernet, f.Data)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := lan.Protocol(p); !ok {
			skipped++
		}
		a.Add(p, Start.Add(f.At))
	}
	if skipped != 60 {
		t.Fatal("other traffic", skipped)
	}
	return a
}

func found(a *lan.Auditor) map[string][]string {
	m := map[string][]string{}
	for _, f := range a.Findings() {
		m[f.Code] = append(m[f.Code], f.Subject)
	}
	for _, s := range m {
		slices.Sort(s)
	}
	return m
}

func TestEveryProblemIsFound(t *testing.T) {
	a := run(t, true)
	got := found(a)
	want := map[string][]string{
		"name-poisoner":      {"192.0.2.66"},
		"wpad-answered":      {"192.0.2.66"},
		"name-conflict":      {"storage"},
		"name-hijack":        {"192.0.2.66"},
		"reflection":         {"192.0.2.1"},
		"upnp-old-stack":     {gwUUID[5:]},
		"wpad-lookup":        {"192.0.2.21", "192.0.2.24"},
		"llmnr-forbidden":    {"192.0.2.21", "192.0.2.24"},
		"mdns-ttl":           {"192.0.2.66"},
		"location-elsewhere": {speakerUUID[5:]},
		"search-flood":       {"192.0.2.30"},
		"denied-service":     {"Design Studio Screen._rfb._tcp.local"},
		"upnp-gateway":       {gwUUID[5:]},
		"owner-names":        {"names"},
		"malformed":          {"malformed"},
	}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	// Every check that can run on the demo does.
	for _, c := range lan.Checks {
		if _, ok := got[c.Code]; !ok && c.Code != "remote-access" && c.Code != "llmnr-in-use" {
			t.Errorf("%s is not in the demo", c.Code)
		}
	}
	s := a.Summary()
	if s.Bad != 6 || s.Warn != 8 || s.Info != 3 || s.Hosts != 14 || s.Services != 13 || s.Devices != 4 || s.Lookups != 6 || s.Malformed != 3 {
		t.Fatalf("%+v", s)
	}
	for _, f := range a.Findings() {
		switch f.Code {
		case "name-poisoner":
			if !strings.Contains(f.Detail, "4 names (fileserv, intranet, printr, wpad)") {
				t.Error(f.Detail)
			}
		case "reflection":
			if !strings.Contains(f.Detail, "25 messages of SSDP answers to 203.0.113.50") || !strings.Contains(f.Detail, "times as much") {
				t.Error(f.Detail)
			}
		case "upnp-old-stack":
			if !strings.Contains(f.Detail, "1.6.6") {
				t.Error(f.Detail)
			}
		case "search-flood":
			if !strings.Contains(f.Detail, "30 searches within 10s") {
				t.Error(f.Detail)
			}
		}
	}
}

func TestPicture(t *testing.T) {
	a := run(t, true)
	kinds := map[string]string{}
	for _, h := range a.Hosts() {
		kinds[h.Addr] = h.Kind
	}
	for addr, want := range map[string]string{
		"192.0.2.1": "router", "192.0.2.10": "printer", "192.0.2.11": "storage", "192.0.2.12": "media",
		"192.0.2.20": "computer", "192.0.2.21": "computer", "192.0.2.22": "camera", "192.0.2.40": "media",
	} {
		if kinds[addr] != want {
			t.Errorf("%s: %s", addr, kinds[addr])
		}
	}
	nas, ok := a.Host(nas)
	if !ok || nas.Label != "storage" || len(nas.Services) != 3 || len(nas.Devices) != 1 || nas.Level != lan.Bad {
		t.Fatalf("%+v", nas)
	}
	pr, _ := a.Host(printer)
	if pr.HInfo != "ARM Linux" || len(pr.Names) != 1 || pr.Level != "" || len(pr.Findings) != 0 {
		t.Fatalf("%+v", pr)
	}
	out, _ := a.Host(outsider)
	if out.Local || out.SSDP != 5 {
		t.Fatalf("%+v", out)
	}
	ls := a.Lookups()
	if len(ls) != 6 || ls[0].Name != "wpad" || ls[0].Level != lan.Bad || ls[len(ls)-1].Name != "alexs-laptop" || ls[len(ls)-1].Level != "" {
		t.Fatalf("%+v", ls)
	}
	act := a.Activity()
	if len(act.SSDP) > 120 || act.Step != 4 {
		t.Fatalf("%+v", act)
	}
	if s := a.Summary(); !slices.Equal(s.Networks, []string{"192.0.2.0/24", "2001:db8:1::/64"}) {
		t.Fatal(s.Networks)
	}
}

func TestWithoutPolicy(t *testing.T) {
	got := found(run(t, false))
	for _, code := range []string{"name-hijack", "llmnr-forbidden", "denied-service"} {
		if len(got[code]) != 0 {
			t.Errorf("%s without a policy: %v", code, got[code])
		}
	}
	if !slices.Equal(got["remote-access"], []string{"Design Studio Screen._rfb._tcp.local"}) || !slices.Equal(got["llmnr-in-use"], []string{"llmnr"}) {
		t.Fatal(got)
	}
	d := run(t, false).Learn()
	if len(d.Policy.Hosts) < 5 || d.Policy.LLMNR != "" || len(d.Skipped) < 3 {
		t.Fatalf("%+v", d)
	}
	for _, h := range d.Policy.Hosts {
		if h.Name == "storage" || h.Name == "wpad" {
			t.Fatalf("%s learned", h.Name)
		}
	}
}

func TestFramesAreStable(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != len(b) || len(a) < 300 {
		t.Fatal(len(a), len(b))
	}
	for i := range a {
		if a[i].At != b[i].At || !bytes.Equal(a[i].Data, b[i].Data) {
			t.Fatalf("frame %d differs", i)
		}
		if i > 0 && a[i].At < a[i-1].At {
			t.Fatal("not sorted")
		}
		if a[i].At < 0 || a[i].At >= Length {
			t.Fatal("outside the capture", a[i].At)
		}
	}
}

func TestWritePcap(t *testing.T) {
	var buf bytes.Buffer
	n, err := WritePcap(&buf)
	if err != nil {
		t.Fatal(err)
	}
	r, err := pcap.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if p.Link != pcap.LinkEthernet || count == 0 && !p.Time.Equal(Start.Add(Frames()[0].At)) {
			t.Fatalf("%+v", p)
		}
		count++
	}
	if count != n {
		t.Fatal(count, n)
	}
	if _, err := WritePcap(failWriter{}); err == nil {
		t.Fatal("write error lost")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestReplayStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	done := make(chan struct{})
	go func() {
		Replay(ctx, 1000, func(pcap.Packet) {
			n++
			if n == 50 {
				cancel()
			}
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("replay did not stop")
	}
	if n < 50 || n > 360 {
		t.Fatal(n)
	}
	m := 0
	Replay(context.Background(), 1e9, func(pcap.Packet) { m++ })
	if m != len(Frames()) {
		t.Fatal(m)
	}
	// Speed 0 means real time; a cancelled replay returns at once.
	Replay(ctx, 0, func(pcap.Packet) { t.Fatal("frame after cancel") })
}
