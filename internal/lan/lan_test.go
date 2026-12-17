package lan

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/lanternfish/internal/dns"
	"github.com/betulaydurmuss/lanternfish/internal/packet"
	"github.com/betulaydurmuss/lanternfish/internal/policy"
	"github.com/betulaydurmuss/lanternfish/internal/ssdp"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

// lab is a small network that sends datagrams into an auditor.
type lab struct {
	a   *Auditor
	now time.Time
}

func newLab(t testing.TB, pol string, tune ...func(*Options)) *lab {
	t.Helper()
	opt := DefaultOptions()
	if pol != "" {
		p, err := policy.Load(strings.NewReader(pol), "test.policy")
		if err != nil {
			t.Fatal(err)
		}
		opt.Policy = p
	}
	for _, f := range tune {
		f(&opt)
	}
	if err := opt.Check(); err != nil {
		t.Fatal(err)
	}
	return &lab{a: New(opt), now: t0}
}

func (l *lab) tick(d time.Duration) { l.now = l.now.Add(d) }

func (l *lab) send(src, dst string, sport, dport uint16, ttl uint8, payload []byte) {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	l.a.Add(packet.Packet{Src: s, Dst: d, SrcPort: sport, DstPort: dport, TTL: ttl, Payload: payload, Len: len(payload),
		MAC: packet.MACOf(s), HasMAC: true}, l.now)
}

func (l *lab) mdns(src string, m dns.Message) {
	l.send(src, "224.0.0.251", 5353, 5353, 255, m.Marshal())
}

func a4(s string) netip.Addr { return netip.MustParseAddr(s) }

func announce(host, addr string, services ...[3]string) dns.Message {
	m := dns.Message{Flags: dns.FlagResponse | dns.FlagAuthoritative}
	name := host + ".local"
	for _, s := range services {
		full := s[0] + "." + s[1] + ".local"
		m.Answers = append(m.Answers,
			dns.Record{Name: s[1] + ".local", Type: dns.TypePTR, TTL: 4500, Target: full},
			dns.Record{Name: full, Type: dns.TypeSRV, TTL: 120, Port: port(s[2]), Target: name},
			dns.Record{Name: full, Type: dns.TypeTXT, TTL: 4500, Text: []string{"txtvers=1"}},
			dns.Record{Name: dns.Browse, Type: dns.TypePTR, TTL: 4500, Target: s[1] + ".local"})
	}
	m.Additional = append(m.Additional, dns.Record{Name: name, Type: dns.TypeA, Flush: true, TTL: 120, Addr: a4(addr)})
	return m
}

func port(s string) uint16 {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return uint16(n) //nolint:gosec // test ports are small
}

func (l *lab) llmnrAsk(src, name string) {
	q := dns.Message{ID: 1, Questions: []dns.Question{{Name: name, Type: dns.TypeA}}}
	l.send(src, "224.0.0.252", 50000, 5355, 1, q.Marshal())
}

func (l *lab) llmnrAnswer(src, dst, name, addr string) {
	m := dns.Message{ID: 1, Flags: dns.FlagResponse, Questions: []dns.Question{{Name: name, Type: dns.TypeA}},
		Answers: []dns.Record{{Name: name, Type: dns.TypeA, TTL: 30, Addr: a4(addr)}}}
	l.send(src, dst, 5355, 50000, 64, m.Marshal())
}

func (l *lab) ssdp(src, dst string, sport, dport uint16, m ssdp.Message) {
	l.send(src, dst, sport, dport, 4, m.Marshal())
}

const (
	gwUSN  = "uuid:00000000-0000-0000-0000-000000000001"
	nasUSN = "uuid:00000000-0000-0000-0000-000000000011"
)

func codes(fs []Finding) map[string]int {
	out := map[string]int{}
	for _, f := range fs {
		out[f.Code]++
	}
	return out
}

func find(t testing.TB, fs []Finding, code, subject string) Finding {
	t.Helper()
	for _, f := range fs {
		if f.Code == code && (subject == "" || f.Subject == subject) {
			return f
		}
	}
	t.Fatalf("no %s finding about %q in %+v", code, subject, fs)
	return Finding{}
}

func TestOptionsCheck(t *testing.T) {
	for _, f := range []func(*Options){
		func(o *Options) { o.PoisonNames = 1 },
		func(o *Options) { o.SearchBurst = 1 },
		func(o *Options) { o.SearchWindow = 0 },
		func(o *Options) { o.MaxSeconds = 0 },
	} {
		o := DefaultOptions()
		f(&o)
		if o.Check() == nil {
			t.Errorf("%+v passed", o)
		}
	}
}

func TestMap(t *testing.T) {
	l := newLab(t, "")
	pr := announce("office-printer", "192.0.2.10", [3]string{"Office Printer", "_ipp._tcp", "631"}, [3]string{"Office Printer", "_http._tcp", "80"})
	pr.Authority = []dns.Record{{Name: "office-printer.local", Type: dns.TypeHINFO, TTL: 120, Text: []string{"ARM", "Linux"}}}
	l.mdns("192.0.2.10", pr)
	l.tick(3 * time.Second)
	l.mdns("192.0.2.11", announce("storage", "192.0.2.11", [3]string{"storage", "_smb._tcp", "445"}))
	l.ssdp("192.0.2.11", "239.255.255.250", 1900, 1900,
		ssdp.NewNotify("urn:schemas-upnp-org:device:MediaServer:1", nasUSN+"::urn:schemas-upnp-org:device:MediaServer:1", "http://192.0.2.11:8200/rootDesc.xml", "Linux/5.10 UPnP/1.0 MiniDLNA/1.3.0", 1800))
	l.ssdp("192.0.2.11", "239.255.255.250", 1900, 1900,
		ssdp.NewNotify("urn:schemas-upnp-org:service:ContentDirectory:1", nasUSN+"::urn:schemas-upnp-org:service:ContentDirectory:1", "http://192.0.2.11:8200/rootDesc.xml", "Linux/5.10 UPnP/1.0 MiniDLNA/1.3.0", 1800))
	l.tick(2 * time.Second)
	// A browser asks which services there are: a query, not a host.
	l.mdns("192.0.2.20", dns.Message{Questions: []dns.Question{{Name: "_ipp._tcp.local", Type: dns.TypePTR}}})
	// Other ports are not ours.
	l.send("192.0.2.20", "192.0.2.10", 40000, 631, 64, []byte("x"))

	s := l.a.Summary()
	if s.Hosts != 3 || s.Services != 3 || s.Devices != 1 || s.MDNS != 3 || s.SSDP != 2 || s.LLMNR != 0 || s.Messages != 5 || s.Duration != 5 {
		t.Fatalf("%+v", s)
	}
	if !slices.Equal(s.Networks, []string{"192.0.2.0/24"}) || s.Bad+s.Warn+s.Info != 0 {
		t.Fatalf("%+v", s)
	}
	hosts := l.a.Hosts()
	if len(hosts) != 3 || hosts[0].Addr != "192.0.2.10" || hosts[2].Addr != "192.0.2.20" {
		t.Fatalf("%+v", hosts)
	}
	p := hosts[0]
	if p.Label != "office-printer" || p.Kind != "printer" || p.HInfo != "ARM Linux" || !p.Local || p.Services != 2 || p.Answers != 1 ||
		!slices.Equal(p.Offers, []string{"_http._tcp", "_ipp._tcp"}) || !slices.Equal(p.MACs, []string{"00:00:5e:00:53:0a"}) ||
		!slices.Equal(p.Names, []string{"office-printer.local"}) {
		t.Fatalf("%+v", p)
	}
	if n := hosts[1]; n.Kind != "storage" || n.Devices != 1 || n.SSDP != 2 || !slices.Contains(n.Offers, "MediaServer") {
		t.Fatalf("%+v", n)
	}
	if b := hosts[2]; b.Kind != "device" || b.Asks != 1 || b.Label != "192.0.2.20" {
		t.Fatalf("%+v", b)
	}
	svcs := l.a.Services()
	if len(svcs) != 3 || svcs[0].Type != "_http._tcp" || svcs[1].Type != "_ipp._tcp" || svcs[2].Type != "_smb._tcp" {
		t.Fatalf("%+v", svcs)
	}
	ipp := svcs[1]
	if ipp.Instance != "Office Printer" || ipp.Port != 631 || ipp.Target != "office-printer.local" || ipp.HostLabel != "office-printer" ||
		ipp.Announcements != 1 || !slices.Equal(ipp.Text, []string{"txtvers=1"}) || ipp.Gone || ipp.Domain != "local" {
		t.Fatalf("%+v", ipp)
	}
	devs := l.a.Devices()
	if len(devs) != 1 {
		t.Fatal(devs)
	}
	d := devs[0]
	if d.UUID != nasUSN[5:] || d.Type != "MediaServer" || !slices.Equal(d.Services, []string{"ContentDirectory"}) || d.Notifies != 2 ||
		d.MaxAge != 1800 || d.HostLabel != "storage" || len(d.Products) != 3 || d.Location == "" {
		t.Fatalf("%+v", d)
	}
	act := l.a.Activity()
	if act.Step != 1 || len(act.MDNS) != 6 || act.MDNS[0] != 1 || act.MDNS[3] != 1 || act.SSDP[3] != 2 || act.MDNS[5] != 1 {
		t.Fatalf("%+v", act)
	}
	if len(l.a.Lookups()) != 0 {
		t.Fatal("service browsing is not a name lookup")
	}
	// A goodbye withdraws the service.
	bye := dns.Message{Flags: dns.FlagResponse, Answers: []dns.Record{{Name: "_smb._tcp.local", Type: dns.TypePTR, TTL: 0, Target: "storage._smb._tcp.local"}}}
	l.mdns("192.0.2.11", bye)
	if s := l.a.Services()[2]; !s.Gone {
		t.Fatalf("%+v", s)
	}
}

func TestEmpty(t *testing.T) {
	a := New(DefaultOptions())
	s := a.Summary()
	if s.Hosts != 0 || s.Networks == nil || s.Duration != 0 {
		t.Fatalf("%+v", s)
	}
	if act := a.Activity(); act.MDNS == nil || len(act.MDNS) != 0 {
		t.Fatalf("%+v", act)
	}
	if len(a.Findings()) != 0 || a.Hosts() == nil || a.Services() == nil || a.Devices() == nil || a.Lookups() == nil {
		t.Fatal("empty lists")
	}
	if _, ok := a.Host(a4("192.0.2.1")); ok {
		t.Fatal("unknown host found")
	}
	if _, ok := Protocol(packet.Packet{SrcPort: 53, DstPort: 53}); ok {
		t.Fatal("dns is not ours")
	}
}

func TestPoisoner(t *testing.T) {
	l := newLab(t, "")
	for _, n := range []string{"fileserv", "intranet", "printr"} {
		l.llmnrAsk("192.0.2.20", n)
		l.tick(10 * time.Millisecond)
		l.llmnrAnswer("192.0.2.66", "192.0.2.20", n, "192.0.2.66")
		l.tick(time.Second)
	}
	l.llmnrAsk("192.0.2.21", "intranet")
	l.llmnrAnswer("192.0.2.66", "192.0.2.21", "intranet", "192.0.2.66")
	// A name nobody answers.
	l.llmnrAsk("192.0.2.21", "nas-old")

	fs := l.a.Findings()
	f := find(t, fs, "name-poisoner", "192.0.2.66")
	if f.Level != Bad || f.Count != 4 || !slices.Equal(f.Hosts, []string{"192.0.2.20", "192.0.2.21"}) ||
		f.Detail != "answered LLMNR lookups for 3 names (fileserv, intranet, printr) asked by 192.0.2.20, 192.0.2.21" {
		t.Fatalf("%+v", f)
	}
	in := find(t, fs, "llmnr-in-use", "llmnr")
	if in.Detail != "2 hosts looked up 4 names with LLMNR" || in.Count != 9 {
		t.Fatalf("%+v", in)
	}
	if c := codes(fs); len(c) != 2 {
		t.Fatal(c)
	}
	ls := l.a.Lookups()
	if len(ls) != 4 || ls[0].Name != "intranet" || ls[0].Level != Bad || ls[0].Queries != 2 || ls[3].Name != "nas-old" || len(ls[3].Answers) != 0 {
		t.Fatalf("%+v", ls)
	}
	if s := l.a.Summary(); s.Lookups != 4 || s.Answered != 3 || s.Bad != 1 || s.Info != 1 {
		t.Fatalf("%+v", s)
	}
	for _, h := range l.a.Hosts() {
		// The victims are marked only for using LLMNR.
		want := Info
		if h.Addr == "192.0.2.66" {
			want = Bad
		}
		if h.Level != want {
			t.Errorf("%s: %q", h.Addr, h.Level)
		}
	}
	d, ok := l.a.Host(a4("192.0.2.20"))
	if !ok || len(d.Asked) != 3 || len(d.Answered) != 0 || len(d.Findings) != 2 || d.Findings[0].Code != "name-poisoner" || d.Findings[1].Code != "llmnr-in-use" {
		t.Fatalf("%+v", d)
	}
	atk, _ := l.a.Host(a4("192.0.2.66"))
	if len(atk.Answered) != 3 || atk.Kind != "device" || atk.Answers != 4 || atk.Label != "192.0.2.66" || len(atk.Names) != 0 {
		t.Fatalf("%+v", atk)
	}
}

func TestWPAD(t *testing.T) {
	run := func(pol string) []Finding {
		l := newLab(t, pol)
		l.llmnrAsk("192.0.2.21", "wpad")
		l.tick(time.Second)
		l.llmnrAsk("192.0.2.21", "WPAD")
		l.llmnrAnswer("192.0.2.5", "192.0.2.21", "wpad", "192.0.2.5")
		return l.a.Findings()
	}
	fs := run("")
	if f := find(t, fs, "wpad-answered", "192.0.2.5"); f.Detail != "answered the LLMNR wpad lookup of 192.0.2.21 with 192.0.2.5" {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, "wpad-lookup", "192.0.2.21"); f.Level != Warn || f.Detail != "looked up wpad 2 times with LLMNR" {
		t.Fatalf("%+v", f)
	}
	fs = run("host wpad 192.0.2.5\nllmnr on")
	if c := codes(fs); c["wpad-answered"] != 0 || c["wpad-lookup"] != 1 || c["llmnr-in-use"] != 0 || len(c) != 1 {
		t.Fatal(c)
	}
}

func TestConflictAndHijack(t *testing.T) {
	run := func(pol string) []Finding {
		l := newLab(t, pol)
		l.mdns("192.0.2.11", announce("storage", "192.0.2.11"))
		l.tick(time.Minute)
		l.mdns("192.0.2.66", announce("Storage", "192.0.2.66"))
		// A sleep proxy answering for the NAS with the NAS's own address
		// is no conflict.
		l.mdns("192.0.2.2", announce("storage", "192.0.2.11"))
		// A probe proposes a name.
		l.mdns("192.0.2.30", dns.Message{Questions: []dns.Question{{Name: "cam-lobby.local", Type: dns.TypeANY}},
			Authority: []dns.Record{{Name: "cam-lobby.local", Type: dns.TypeA, TTL: 120, Addr: a4("192.0.2.30")}}})
		return l.a.Findings()
	}
	fs := run("")
	f := find(t, fs, "name-conflict", "storage")
	if f.Kind != KindName || f.Label != "storage.local" || !slices.Equal(f.Hosts, []string{"192.0.2.11", "192.0.2.66"}) ||
		f.Detail != "192.0.2.11 says 192.0.2.11, as does 192.0.2.2; 192.0.2.66 says 192.0.2.66" || f.Count != 3 || !f.First.Equal(t0) {
		t.Fatalf("%+v", f)
	}
	if c := codes(fs); len(c) != 1 {
		t.Fatal(c)
	}
	fs = run("network 192.0.2.0/24\nhost storage 192.0.2.11\nhost cam-lobby 192.0.2.31")
	h := find(t, fs, "name-hijack", "192.0.2.66")
	if h.Detail != "claimed storage as 192.0.2.66; the policy gives it to 192.0.2.11" {
		t.Fatalf("%+v", h)
	}
	find(t, fs, "name-hijack", "192.0.2.30")
	if c := codes(fs); c["name-hijack"] != 2 || c["name-conflict"] != 1 {
		t.Fatal(c)
	}
}

func TestReflection(t *testing.T) {
	l := newLab(t, "")
	l.ssdp("192.0.2.1", "239.255.255.250", 1900, 1900, ssdp.NewNotify("upnp:rootdevice", gwUSN+"::upnp:rootdevice", "http://192.0.2.1:5000/igd.xml", "Linux/4.4 UPnP/1.0 MiniUPnPd/2.3", 1800))
	// A local control point asks the router directly: fine.
	l.ssdp("192.0.2.20", "192.0.2.1", 50000, 1900, ssdp.NewSearch("ssdp:all", 1))
	l.ssdp("192.0.2.1", "192.0.2.20", 1900, 50000, ssdp.NewResponse("upnp:rootdevice", gwUSN+"::upnp:rootdevice", "http://192.0.2.1:5000/igd.xml", "Linux/4.4 UPnP/1.0 MiniUPnPd/2.3", 1800))
	// Someone outside asks, and the router answers with several messages.
	search := ssdp.NewSearch("ssdp:all", 1)
	l.ssdp("203.0.113.50", "192.0.2.1", 40000, 1900, search)
	for _, st := range []string{"upnp:rootdevice", "urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:service:WANIPConnection:1"} {
		l.tick(10 * time.Millisecond)
		l.ssdp("192.0.2.1", "203.0.113.50", 1900, 40000, ssdp.NewResponse(st, gwUSN+"::"+st, "http://192.0.2.1:5000/igd.xml", "Linux/4.4 UPnP/1.0 MiniUPnPd/2.3", 1800))
	}
	// And mDNS: a unicast query from outside to 5353, answered.
	l.send("198.51.100.9", "192.0.2.11", 41000, 5353, 50, (dns.Message{Questions: []dns.Question{{Name: dns.Browse, Type: dns.TypePTR}}}).Marshal())
	l.send("192.0.2.11", "198.51.100.9", 5353, 41000, 255, announce("storage", "192.0.2.11", [3]string{"storage", "_smb._tcp", "445"}).Marshal())

	fs := l.a.Findings()
	r := find(t, fs, "reflection", "192.0.2.1")
	if r.Count != 3 || !slices.Equal(r.Hosts, []string{"203.0.113.50"}) || !strings.Contains(r.Detail, "sent 3 messages of SSDP answers to 203.0.113.50 outside the network") ||
		!strings.Contains(r.Detail, "times as much)") {
		t.Fatalf("%+v", r)
	}
	if m := find(t, fs, "reflection", "192.0.2.11"); !strings.Contains(m.Detail, "of MDNS answers to 198.51.100.9") {
		t.Fatalf("%+v", m)
	}
	g := find(t, fs, "upnp-gateway", gwUSN[5:])
	if g.Label != "InternetGatewayDevice on 192.0.2.1" || g.Level != Info {
		t.Fatalf("%+v", g)
	}
	if c := codes(fs); c["reflection"] != 2 || len(c) != 2 {
		t.Fatal(c)
	}
	// With a policy that calls 203.0.113.0/24 local, the outside asker is
	// on the network after all.
	p := newLab(t, "network 192.0.2.0/24 203.0.113.0/24")
	p.ssdp("203.0.113.50", "192.0.2.1", 40000, 1900, search)
	p.ssdp("192.0.2.1", "203.0.113.50", 1900, 40000, ssdp.NewResponse("upnp:rootdevice", gwUSN+"::upnp:rootdevice", "", "", 0))
	if c := codes(p.a.Findings()); c["reflection"] != 0 {
		t.Fatal(c)
	}
	if n := p.a.Summary().Networks; len(n) != 2 {
		t.Fatal(n)
	}
}

func TestDeviceFindings(t *testing.T) {
	l := newLab(t, "")
	old := "Linux/3.4 UPnP/1.0 Portable SDK for UPnP devices/1.6.6"
	l.ssdp("192.0.2.22", "239.255.255.250", 1900, 1900, ssdp.NewNotify("urn:schemas-upnp-org:device:DigitalSecurityCamera:1", "uuid:cam::urn:schemas-upnp-org:device:DigitalSecurityCamera:1", "http://192.0.2.22:49152/desc.xml", old, 300))
	l.ssdp("192.0.2.40", "239.255.255.250", 1900, 1900, ssdp.NewNotify("urn:schemas-upnp-org:device:MediaRenderer:1", "uuid:spk::urn:schemas-upnp-org:device:MediaRenderer:1", "http://198.51.100.7:8080/d.xml", "OS/1 UPnP/1.1 Speaker/2.0", 1800))
	// No USN: keyed by the sender.
	l.ssdp("192.0.2.41", "239.255.255.250", 1900, 1900, ssdp.Message{Kind: ssdp.Notify, Headers: map[string]string{"NT": "upnp:rootdevice", "NTS": "ssdp:alive"}})
	l.tick(time.Minute)
	l.ssdp("192.0.2.40", "239.255.255.250", 1900, 1900, ssdp.NewBye("urn:schemas-upnp-org:device:MediaRenderer:1", "uuid:spk::urn:schemas-upnp-org:device:MediaRenderer:1"))

	fs := l.a.Findings()
	o := find(t, fs, "upnp-old-stack", "cam")
	if o.Label != "DigitalSecurityCamera on 192.0.2.22" || !strings.HasPrefix(o.Detail, "Portable SDK for UPnP devices 1.6.6: libupnp before 1.6.18") ||
		!strings.HasSuffix(o.Detail, "; fixed in 1.6.18") || !slices.Equal(o.Hosts, []string{"192.0.2.22"}) {
		t.Fatalf("%+v", o)
	}
	e := find(t, fs, "location-elsewhere", "spk")
	if e.Detail != "sent from 192.0.2.40, described at http://198.51.100.7:8080/d.xml" || !slices.Equal(e.Hosts, []string{"192.0.2.40", "198.51.100.7"}) {
		t.Fatalf("%+v", e)
	}
	devs := l.a.Devices()
	if len(devs) != 3 || devs[0].Type != "DigitalSecurityCamera" || devs[0].Level != Bad || !devs[1].Gone || devs[1].Notifies != 2 || devs[2].UUID != "at 192.0.2.41" || devs[2].Type != "" {
		t.Fatalf("%+v", devs)
	}
	hosts := l.a.Hosts()
	if hosts[0].Kind != "camera" || hosts[0].Level != Bad || hosts[1].Kind != "media" || hosts[1].Level != Warn {
		t.Fatalf("%+v", hosts)
	}
}

func TestHostFindings(t *testing.T) {
	l := newLab(t, "llmnr off\ndeny-service _ssh._tcp", func(o *Options) { o.SearchBurst = 5; o.SearchWindow = 2 * time.Second })
	// A scanner: five searches within two seconds.
	for range 6 {
		l.ssdp("192.0.2.30", "239.255.255.250", 50001, 1900, ssdp.NewSearch("ssdp:all", 1))
		l.tick(300 * time.Millisecond)
	}
	// An answer to the group that came through a router.
	l.send("192.0.2.70", "224.0.0.251", 5353, 5353, 63, announce("relay", "192.0.2.70").Marshal())
	// Services the policy denies, and remote access it does not mention.
	l.mdns("192.0.2.20", announce("Alexs-Laptop", "192.0.2.20", [3]string{"alexs-laptop", "_ssh._tcp", "22"}, [3]string{"Alex’s Screen", "_rfb._tcp", "5900"}))
	l.llmnrAsk("192.0.2.21", "printr")
	// Garbage on each port.
	l.send("192.0.2.99", "224.0.0.251", 5353, 5353, 255, []byte{1, 2})
	l.send("192.0.2.99", "224.0.0.252", 5355, 5355, 1, []byte{1})
	l.send("192.0.2.99", "239.255.255.250", 1900, 1900, 4, []byte("GET / HTTP/1.1\r\n\r\n"))

	fs := l.a.Findings()
	if f := find(t, fs, "search-flood", "192.0.2.30"); f.Detail != "sent 5 searches within 2s, looking for ssdp:all" || f.Count != 6 || !f.First.Equal(t0) {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, "mdns-ttl", "192.0.2.70"); f.Detail != "sent 1 answer to the group with a hop limit of 63" {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, "denied-service", "alexs-laptop._ssh._tcp.local"); f.Kind != KindService || f.Detail != "alexs-laptop on Alexs-Laptop advertises _ssh._tcp, which the policy denies" {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, "remote-access", "Alex’s Screen._rfb._tcp.local"); f.Detail != "Alex’s Screen on Alexs-Laptop offers VNC on port 5900" {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, "llmnr-forbidden", "192.0.2.21"); f.Detail != "sent 1 LLMNR message although the policy turns LLMNR off" {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, "owner-names", "names"); f.Detail != "1 name: Alexs-Laptop" || !slices.Equal(f.Hosts, []string{"192.0.2.20"}) {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, "malformed", "malformed"); f.Detail != "1 MDNS, 1 LLMNR, 1 SSDP" || !slices.Equal(f.Hosts, []string{"192.0.2.99"}) || f.Count != 3 {
		t.Fatalf("%+v", f)
	}
	if c := codes(fs); len(c) != 7 || c["llmnr-in-use"] != 0 {
		t.Fatal(c)
	}
	for i := 1; i < len(fs); i++ {
		if Rank(fs[i].Level) > Rank(fs[i-1].Level) {
			t.Fatal("findings out of order")
		}
	}
	hosts := l.a.Hosts()
	for _, h := range hosts {
		if h.Addr == "192.0.2.20" && (h.Level != Warn || h.Kind != "computer") {
			t.Fatalf("%+v", h)
		}
		if h.Addr == "192.0.2.21" && h.Kind != "computer" {
			t.Fatalf("%+v", h)
		}
	}
	if s := l.a.Summary(); s.Malformed != 3 {
		t.Fatalf("%+v", s)
	}
	svc := l.a.Services()
	if svc[0].Type != "_rfb._tcp" || svc[0].Level != Warn {
		t.Fatalf("%+v", svc[0])
	}
}

func TestLimits(t *testing.T) {
	l := newLab(t, "", func(o *Options) {
		o.MaxHosts, o.MaxServices, o.MaxDevices, o.MaxLookups, o.MaxFindings, o.MaxSeconds = 2, 1, 1, 2, 1, 2
	})
	for i := range 4 {
		src := "192.0.2." + string(rune('1'+i))
		l.mdns(src, announce("h"+src[len(src)-1:], src, [3]string{"s", "_http._tcp", "80"}))
		l.ssdp(src, "239.255.255.250", 1900, 1900, ssdp.NewNotify("upnp:rootdevice", "uuid:"+src+"::upnp:rootdevice", "", "", 0))
		l.llmnrAsk(src, "name"+src)
		l.tick(time.Second)
	}
	l.send("203.0.113.1", "192.0.2.1", 1900, 1900, 4, ssdp.NewResponse("upnp:rootdevice", "uuid:x", "", "", 0).Marshal())
	l.send("203.0.113.2", "192.0.2.1", 1900, 1900, 4, ssdp.NewResponse("upnp:rootdevice", "uuid:x", "", "", 0).Marshal())
	s := l.a.Summary()
	if s.Hosts != 2 || s.Services != 1 || s.Devices != 1 || s.Lookups != 2 || s.Dropped == 0 {
		t.Fatalf("%+v", s)
	}
	if n := len(l.a.Findings()); n != 1 {
		t.Fatal(n)
	}
	if act := l.a.Activity(); len(act.MDNS) != 5 {
		t.Fatalf("%+v", act)
	}
	// Long captures fold into at most 120 steps.
	long := newLab(t, "")
	for range 3 {
		long.llmnrAsk("192.0.2.5", "x")
		long.tick(2 * time.Hour)
	}
	if act := long.a.Activity(); len(act.LLMNR) > 120 || act.Step != 121 || act.LLMNR[0] != 1 {
		t.Fatalf("%d %v", len(act.LLMNR), act.Step)
	}
}

func TestLearn(t *testing.T) {
	l := newLab(t, "")
	l.mdns("192.0.2.10", announce("office-printer", "192.0.2.10"))
	l.mdns("192.0.2.11", announce("storage", "192.0.2.11"))
	l.mdns("192.0.2.66", announce("storage", "192.0.2.66"))
	l.mdns("192.0.2.70", announce("Odd Name", "192.0.2.70"))
	l.send("192.0.2.71", "224.0.0.251", 5353, 5353, 64, announce("relay", "192.0.2.71").Marshal())
	l.send("198.51.100.4", "192.0.2.10", 5353, 5353, 255, announce("visitor", "198.51.100.4").Marshal())
	l.llmnrAsk("192.0.2.21", "wpad")
	l.llmnrAnswer("192.0.2.66", "192.0.2.21", "wpad", "192.0.2.66")
	d := l.a.Learn()
	if len(d.Policy.Hosts) != 1 || d.Policy.Hosts[0].Name != "office-printer" || d.Policy.LLMNR != "" || len(d.Policy.Networks) != 1 {
		t.Fatalf("%+v", d.Policy)
	}
	reasons := map[string]string{}
	for _, s := range d.Skipped {
		reasons[s.Subject] = s.Reason
	}
	for subject, want := range map[string]string{
		"storage":  "claimed by more than one host",
		"wpad":     "never learned",
		"odd name": "not a name",
		"relay":    "has findings against it",
		"visitor":  "outside the network",
		"llmnr":    "1 host used LLMNR",
	} {
		if !strings.Contains(reasons[subject], want) {
			t.Errorf("%s: %q", subject, reasons[subject])
		}
	}
	var b bytes.Buffer
	if err := policy.Format(&b, d.Policy, "learned"); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Load(&b, "learned"); err != nil {
		t.Fatal(err)
	}
	quiet := newLab(t, "")
	quiet.mdns("192.0.2.10", announce("office-printer", "192.0.2.10"))
	if d := quiet.a.Learn(); d.Policy.LLMNR != "off" || len(d.Skipped) != 0 {
		t.Fatalf("%+v", d)
	}
}

func TestFormatting(t *testing.T) {
	if Size(12) != "12 B" || Size(2048) != "2.0 KB" || Size(3<<20) != "3.0 MB" {
		t.Fatal(Size(2048))
	}
	if plural(2, "entry") != "2 entries" || plural(1, "entry") != "1 entry" || plural(3, "match") != "3 matches" {
		t.Fatal(plural(2, "entry"))
	}
	if list([]string{"a", "b", "c"}, 2) != "a, b and 1 more" || or("", "x") != "x" {
		t.Fatal("list")
	}
	if Rank("other") != 0 || CheckFor("reflection").Level != Bad {
		t.Fatal("rank")
	}
	for _, c := range Checks {
		if c.Why == "" || c.Fix == "" || c.Title == "" {
			t.Errorf("%s is incomplete", c.Code)
		}
	}
	if byAddr("b", "a") <= 0 {
		t.Fatal("byAddr")
	}
}
