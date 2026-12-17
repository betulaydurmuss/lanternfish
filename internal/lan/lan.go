// Package lan is the engine of lanternfish. It reads the service discovery
// traffic of a capture (multicast DNS, LLMNR and SSDP), keeps the hosts it
// hears with the names they claim, the services they advertise and the
// UPnP devices they are, follows which names are looked up and who
// answers, and raises findings, on its own or against a policy.
//
// Nothing here sends a packet: the map is built only from what hosts say
// to the whole link.
package lan

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/betulaydurmuss/lanternfish/internal/dns"
	"github.com/betulaydurmuss/lanternfish/internal/packet"
	"github.com/betulaydurmuss/lanternfish/internal/policy"
	"github.com/betulaydurmuss/lanternfish/internal/ssdp"
)

// Protocols, in the order counts are kept.
const (
	MDNS = iota
	LLMNR
	SSDP
	protocols
)

// ProtocolNames are the names of the protocols, by index.
var ProtocolNames = [protocols]string{"mdns", "llmnr", "ssdp"}

// Options tune the engine.
type Options struct {
	Policy *policy.Policy
	// PoisonNames is how many different names one host may answer LLMNR
	// lookups for before it is a poisoner.
	PoisonNames int
	// SearchBurst searches within SearchWindow are a flood.
	SearchBurst  int
	SearchWindow time.Duration
	// Maximums bound memory; what comes after is counted, not stored.
	MaxHosts, MaxServices, MaxDevices, MaxLookups, MaxFindings, MaxSeconds int
}

// DefaultOptions suit an office network.
func DefaultOptions() Options {
	return Options{
		PoisonNames: 3, SearchBurst: 30, SearchWindow: 10 * time.Second,
		MaxHosts: 4096, MaxServices: 8192, MaxDevices: 4096, MaxLookups: 8192, MaxFindings: 2048, MaxSeconds: 86400,
	}
}

// Check reports the first option that cannot work.
func (o Options) Check() error {
	switch {
	case o.PoisonNames < 2:
		return errors.New("poison names must be at least 2")
	case o.SearchBurst < 2 || o.SearchWindow <= 0:
		return errors.New("search burst must be at least 2 and its window positive")
	case o.MaxHosts < 1 || o.MaxServices < 1 || o.MaxDevices < 1 || o.MaxLookups < 1 || o.MaxFindings < 1 || o.MaxSeconds < 1:
		return errors.New("maximums must be positive")
	}
	return nil
}

// Finding is one problem, about a host, a name, a service, a device or
// the network.
type Finding struct {
	Code    string    `json:"code"`
	Level   string    `json:"level"`
	Title   string    `json:"title"`
	Kind    string    `json:"kind"`
	Subject string    `json:"subject"`
	Label   string    `json:"label"`
	Detail  string    `json:"detail"`
	Hosts   []string  `json:"hosts"`
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

type host struct {
	addr  netip.Addr
	macs  []string
	names []string
	// llmnrNames are the names it answered LLMNR lookups for; a poisoner
	// answers for anything, so they name the host only when they are few.
	llmnrNames    []string
	hinfo         string
	sent          [protocols]int
	bytes         int
	asks, answers int
	malformed     int
	first, last   time.Time
	// ttlBad counts mDNS answers to the group with a hop limit below 255.
	ttlBad, ttl int
	// searches holds the times of the last SearchBurst searches; flood is
	// the start of the first window that held too many.
	searches      []time.Time
	flood         time.Time
	floodMax      int
	searchTargets []string
}

type service struct {
	key                      string
	name, instance, typ, dom string
	host                     netip.Addr
	target                   string
	port                     uint16
	text                     []string
	announcements            int
	first, last              time.Time
	gone                     bool
}

type device struct {
	uuid                string
	host                netip.Addr
	types, services     []string
	location, server    string
	maxAge              int
	notifies, responses int
	first, last         time.Time
	gone                bool
}

// claim is what one sender said a name resolves to.
type claim struct {
	display     string
	addrs       []netip.Addr
	protos      [protocols]bool
	count       int
	first, last time.Time
}

type lookupKey struct {
	proto int
	name  string
}

type lookup struct {
	lookupKey
	display     string
	askers      map[netip.Addr]int
	queries     int
	answers     map[netip.Addr]*claim
	first, last time.Time
}

type replyKey struct {
	proto     int
	responder netip.Addr
	asker     netip.Addr
}

type reply struct {
	bytes, count int
	first, last  time.Time
}

// Auditor builds the picture of a network from its discovery traffic. It
// is not safe for concurrent use.
type Auditor struct {
	opts     Options
	hosts    map[netip.Addr]*host
	services map[string]*service
	devices  map[string]*device
	claims   map[string]map[netip.Addr]*claim
	lookups  map[lookupKey]*lookup
	replies  map[replyKey]*reply
	// requests counts the bytes each address sent as queries, by protocol.
	requests map[replyKey]int
	// links are the subnets of hosts heard sending to a link-local group.
	links    map[netip.Prefix]bool
	seconds  map[int64]*[protocols]int
	messages [protocols]int
	bytes    int
	bad      [protocols]int
	dropped  int
	start    time.Time
	end      time.Time
}

// New returns an empty auditor.
func New(opt Options) *Auditor {
	return &Auditor{
		opts: opt, hosts: map[netip.Addr]*host{}, services: map[string]*service{}, devices: map[string]*device{},
		claims: map[string]map[netip.Addr]*claim{}, lookups: map[lookupKey]*lookup{}, replies: map[replyKey]*reply{},
		requests: map[replyKey]int{}, links: map[netip.Prefix]bool{}, seconds: map[int64]*[protocols]int{},
	}
}

// Protocol says which discovery protocol a datagram belongs to, by port.
func Protocol(p packet.Packet) (int, bool) {
	switch {
	case p.SrcPort == dns.PortMDNS || p.DstPort == dns.PortMDNS:
		return MDNS, true
	case p.SrcPort == dns.PortLLMNR || p.DstPort == dns.PortLLMNR:
		return LLMNR, true
	case p.SrcPort == ssdp.Port || p.DstPort == ssdp.Port:
		return SSDP, true
	}
	return 0, false
}

// Add feeds one datagram seen at ts. Datagrams of other protocols are
// ignored.
func (a *Auditor) Add(p packet.Packet, ts time.Time) {
	proto, ok := Protocol(p)
	if !ok {
		return
	}
	p.Src, p.Dst = p.Src.Unmap(), p.Dst.Unmap()
	if a.start.IsZero() || ts.Before(a.start) {
		a.start = ts
	}
	if ts.After(a.end) {
		a.end = ts
	}
	a.messages[proto]++
	a.bytes += p.Len
	a.second(proto, ts)
	if p.Dst.IsMulticast() && p.Src.IsValid() && !p.Src.IsUnspecified() {
		a.links[subnet(p.Src)] = true
	}
	h := a.host(p, proto, ts)
	switch proto {
	case MDNS:
		a.mdns(p, h, ts)
	case LLMNR:
		a.llmnr(p, h, ts)
	default:
		a.ssdp(p, h, ts)
	}
}

// subnet is the /24 or /64 an address is taken to share with its link.
func subnet(x netip.Addr) netip.Prefix {
	bits := 64
	if x.Is4() {
		bits = 24
	}
	pr, _ := x.Prefix(bits)
	return pr
}

func (a *Auditor) second(proto int, ts time.Time) {
	s := ts.Unix()
	c := a.seconds[s]
	if c == nil {
		if len(a.seconds) >= a.opts.MaxSeconds {
			return
		}
		c = &[protocols]int{}
		a.seconds[s] = c
	}
	c[proto]++
}

func macString(m [6]byte) string {
	const hex = "0123456789abcdef"
	b := make([]byte, 0, 17)
	for i, c := range m {
		if i > 0 {
			b = append(b, ':')
		}
		b = append(b, hex[c>>4], hex[c&15])
	}
	return string(b)
}

func (a *Auditor) host(p packet.Packet, proto int, ts time.Time) *host {
	if !p.Src.IsValid() || p.Src.IsUnspecified() || p.Src.IsMulticast() {
		return nil
	}
	h := a.hosts[p.Src]
	if h == nil {
		if len(a.hosts) >= a.opts.MaxHosts {
			a.dropped++
			return nil
		}
		h = &host{addr: p.Src, first: ts}
		a.hosts[p.Src] = h
	}
	h.last = later(h.last, ts)
	h.sent[proto]++
	h.bytes += p.Len
	if p.HasMAC {
		if m := macString(p.MAC); !slices.Contains(h.macs, m) && len(h.macs) < 8 {
			h.macs = append(h.macs, m)
		}
	}
	return h
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func addOnce(list []string, s string, limit int) []string {
	if s == "" || slices.Contains(list, s) || len(list) >= limit {
		return list
	}
	return append(list, s)
}

func (a *Auditor) malformed(proto int, h *host) {
	a.bad[proto]++
	if h != nil {
		h.malformed++
	}
}

func asksAddress(t dns.Type) bool { return t == dns.TypeA || t == dns.TypeAAAA || t == dns.TypeANY }

func (a *Auditor) mdns(p packet.Packet, h *host, ts time.Time) {
	m, err := dns.Parse(p.Payload)
	if err != nil {
		a.malformed(MDNS, h)
		return
	}
	if !m.Response() {
		if h != nil {
			h.asks++
		}
		for _, q := range m.Questions {
			if _, _, _, svc := dns.Service(q.Name); !svc && asksAddress(q.Type) {
				a.ask(MDNS, q.Name, p.Src, ts)
			}
		}
		// A probe proposes the records it is about to claim.
		for _, r := range m.Authority {
			if r.Type == dns.TypeA || r.Type == dns.TypeAAAA {
				a.claim(MDNS, r.Name, p.Src, r.Addr, ts)
			}
		}
		a.request(MDNS, p)
		return
	}
	if h != nil {
		h.answers++
		if p.Dst.IsMulticast() && p.TTL != 255 {
			h.ttlBad++
			h.ttl = int(p.TTL)
		}
	}
	a.reply(MDNS, p, ts)
	// Each service counts one announcement per message, however many of
	// its records the message holds.
	seen := map[*service]bool{}
	for _, r := range m.Records() {
		switch r.Type {
		case dns.TypeA, dns.TypeAAAA:
			a.claim(MDNS, r.Name, p.Src, r.Addr, ts)
			a.answer(MDNS, r.Name, p.Src, r.Addr, ts)
		case dns.TypePTR:
			if inst, _, _, ok := dns.Service(r.Target); ok && inst != "" && dns.Canonical(r.Name) != dns.Browse {
				if s := a.service(r.Target, p.Src, ts, seen); s != nil {
					s.gone = r.TTL == 0
				}
			}
		case dns.TypeSRV:
			if s := a.service(r.Name, p.Src, ts, seen); s != nil {
				s.target, s.port = r.Target, r.Port
				s.gone = r.TTL == 0
			}
		case dns.TypeTXT:
			if inst, _, _, ok := dns.Service(r.Name); ok && inst != "" {
				if s := a.service(r.Name, p.Src, ts, seen); s != nil {
					s.text = slices.Clone(r.Text[:min(len(r.Text), 32)])
				}
			}
		case dns.TypeHINFO:
			if h != nil {
				h.hinfo = strings.Join(r.Text, " ")
			}
		}
	}
}

func (a *Auditor) llmnr(p packet.Packet, h *host, ts time.Time) {
	m, err := dns.Parse(p.Payload)
	if err != nil {
		a.malformed(LLMNR, h)
		return
	}
	if !m.Response() {
		if h != nil {
			h.asks++
		}
		for _, q := range m.Questions {
			if asksAddress(q.Type) {
				a.ask(LLMNR, q.Name, p.Src, ts)
			}
		}
		a.request(LLMNR, p)
		return
	}
	if h != nil {
		h.answers++
	}
	a.reply(LLMNR, p, ts)
	for _, r := range m.Answers {
		if r.Type == dns.TypeA || r.Type == dns.TypeAAAA {
			a.claim(LLMNR, r.Name, p.Src, r.Addr, ts)
			a.answer(LLMNR, r.Name, p.Src, r.Addr, ts)
		}
	}
}

func (a *Auditor) ssdp(p packet.Packet, h *host, ts time.Time) {
	m, err := ssdp.Parse(p.Payload)
	if err != nil {
		a.malformed(SSDP, h)
		return
	}
	switch m.Kind {
	case ssdp.Search:
		a.request(SSDP, p)
		if h == nil {
			return
		}
		h.asks++
		h.searchTargets = addOnce(h.searchTargets, m.Target(), 16)
		h.searches = append(h.searches, ts)
		if len(h.searches) > a.opts.SearchBurst {
			h.searches = h.searches[1:]
		}
		if n := len(h.searches); n >= a.opts.SearchBurst && ts.Sub(h.searches[0]) <= a.opts.SearchWindow {
			if h.flood.IsZero() {
				h.flood = h.searches[0]
			}
			h.floodMax = n
		}
	case ssdp.Notify, ssdp.Response:
		if m.Kind == ssdp.Response {
			if h != nil {
				h.answers++
			}
			a.reply(SSDP, p, ts)
		}
		d := a.device(m, p.Src, ts)
		if d == nil {
			return
		}
		if m.Kind == ssdp.Notify {
			d.notifies++
			d.gone = m.Bye()
		} else {
			d.responses++
			d.gone = false
		}
	}
}

func (a *Auditor) request(proto int, p packet.Packet) {
	k := replyKey{proto: proto, asker: p.Src}
	if _, ok := a.requests[k]; ok || len(a.requests) < a.opts.MaxLookups {
		a.requests[k] += p.Len
	}
}

// reply counts an answer sent straight to one address rather than to the
// group.
func (a *Auditor) reply(proto int, p packet.Packet, ts time.Time) {
	if p.Dst.IsMulticast() || !p.Dst.IsValid() {
		return
	}
	k := replyKey{proto, p.Src, p.Dst}
	r := a.replies[k]
	if r == nil {
		if len(a.replies) >= a.opts.MaxLookups {
			a.dropped++
			return
		}
		r = &reply{first: ts}
		a.replies[k] = r
	}
	r.bytes += p.Len
	r.count++
	r.last = later(r.last, ts)
}

func (a *Auditor) ask(proto int, name string, from netip.Addr, ts time.Time) {
	k := lookupKey{proto, dns.Host(name)}
	l := a.lookups[k]
	if l == nil {
		if len(a.lookups) >= a.opts.MaxLookups {
			a.dropped++
			return
		}
		l = &lookup{lookupKey: k, display: strings.TrimSuffix(name, "."), askers: map[netip.Addr]int{}, answers: map[netip.Addr]*claim{}, first: ts}
		a.lookups[k] = l
	}
	l.queries++
	l.last = later(l.last, ts)
	if _, ok := l.askers[from]; ok || len(l.askers) < 64 {
		l.askers[from]++
	}
}

// answer ties an answer to the lookup it answers, when one was heard.
func (a *Auditor) answer(proto int, name string, by, addr netip.Addr, ts time.Time) {
	l := a.lookups[lookupKey{proto, dns.Host(name)}]
	if l == nil {
		return
	}
	c := l.answers[by]
	if c == nil {
		if len(l.answers) >= 64 {
			return
		}
		c = &claim{first: ts}
		l.answers[by] = c
	}
	c.note(proto, name, addr, ts)
}

func (c *claim) note(proto int, name string, addr netip.Addr, ts time.Time) {
	c.display = strings.TrimSuffix(name, ".")
	c.protos[proto] = true
	c.count++
	c.last = later(c.last, ts)
	if addr = addr.Unmap(); addr.IsValid() && !slices.Contains(c.addrs, addr) && len(c.addrs) < 16 {
		c.addrs = append(c.addrs, addr)
	}
}

// claim records that a sender said a host name resolves to addr.
func (a *Auditor) claim(proto int, name string, by, addr netip.Addr, ts time.Time) {
	if _, _, _, svc := dns.Service(name); svc {
		return
	}
	key := dns.Host(name)
	if key == "" {
		return
	}
	senders := a.claims[key]
	if senders == nil {
		if len(a.claims) >= a.opts.MaxLookups {
			a.dropped++
			return
		}
		senders = map[netip.Addr]*claim{}
		a.claims[key] = senders
	}
	c := senders[by]
	if c == nil {
		if len(senders) >= 16 {
			return
		}
		c = &claim{first: ts}
		senders[by] = c
	}
	c.note(proto, name, addr, ts)
	if h := a.hosts[by]; h != nil {
		if proto == MDNS {
			h.names = addOnce(h.names, c.display, 16)
		} else {
			h.llmnrNames = addOnce(h.llmnrNames, c.display, 16)
		}
	}
}

func (a *Auditor) service(name string, by netip.Addr, ts time.Time, seen map[*service]bool) *service {
	inst, typ, dom, ok := dns.Service(name)
	if !ok || inst == "" {
		return nil
	}
	key := dns.Canonical(name) + "|" + by.String()
	s := a.services[key]
	if s == nil {
		if len(a.services) >= a.opts.MaxServices {
			a.dropped++
			return nil
		}
		s = &service{key: key, name: strings.TrimSuffix(name, "."), instance: inst, typ: typ, dom: dom, host: by, first: ts}
		a.services[key] = s
	}
	if !seen[s] {
		seen[s] = true
		s.announcements++
	}
	s.last = later(s.last, ts)
	return s
}

func (a *Auditor) device(m ssdp.Message, by netip.Addr, ts time.Time) *device {
	id := ssdp.UUID(m.Get("USN"))
	if id == "" {
		id = "at " + by.String()
	}
	d := a.devices[id]
	if d == nil {
		if len(a.devices) >= a.opts.MaxDevices {
			a.dropped++
			return nil
		}
		d = &device{uuid: id, host: by, first: ts}
		a.devices[id] = d
	}
	d.last = later(d.last, ts)
	target := m.Target()
	switch {
	case ssdp.IsDevice(target):
		d.types = addOnce(d.types, ssdp.DeviceType(target), 16)
	case ssdp.DeviceType(target) != target:
		d.services = addOnce(d.services, ssdp.DeviceType(target), 32)
	}
	if loc := m.Get("LOCATION"); loc != "" {
		d.location = loc
	}
	if srv := m.Get("SERVER"); srv != "" {
		d.server = srv
	}
	if age := m.MaxAge(); age > 0 {
		d.maxAge = age
	}
	return d
}
