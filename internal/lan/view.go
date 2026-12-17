package lan

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/betulaydurmuss/lanternfish/internal/ssdp"
)

// Summary counts what the capture held.
type Summary struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Duration float64   `json:"duration"`
	Messages int       `json:"messages"`
	// MDNS, LLMNR and SSDP count messages by protocol.
	MDNS      int      `json:"mdns"`
	LLMNR     int      `json:"llmnr"`
	SSDP      int      `json:"ssdp"`
	Bytes     int      `json:"bytes"`
	Hosts     int      `json:"hosts"`
	Services  int      `json:"services"`
	Devices   int      `json:"devices"`
	Lookups   int      `json:"lookups"`
	Answered  int      `json:"answered"`
	Malformed int      `json:"malformed"`
	Dropped   int      `json:"dropped"`
	Networks  []string `json:"networks"`
	Bad       int      `json:"bad"`
	Warn      int      `json:"warn"`
	Info      int      `json:"info"`
}

// Host is one address heard on the link.
type Host struct {
	Addr  string   `json:"addr"`
	Label string   `json:"label"`
	Kind  string   `json:"kind"`
	MACs  []string `json:"macs"`
	Names []string `json:"names"`
	HInfo string   `json:"hinfo,omitempty"`
	Local bool     `json:"local"`
	// MDNS, LLMNR and SSDP count the messages it sent.
	MDNS     int       `json:"mdns"`
	LLMNR    int       `json:"llmnr"`
	SSDP     int       `json:"ssdp"`
	Bytes    int       `json:"bytes"`
	Asks     int       `json:"asks"`
	Answers  int       `json:"answers"`
	Services int       `json:"services"`
	Devices  int       `json:"devices"`
	Offers   []string  `json:"offers"`
	Searches []string  `json:"searches"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Level    string    `json:"level"`
}

// Service is one DNS-SD service instance.
type Service struct {
	Name          string    `json:"name"`
	Instance      string    `json:"instance"`
	Type          string    `json:"type"`
	Domain        string    `json:"domain"`
	Host          string    `json:"host"`
	HostLabel     string    `json:"hostLabel"`
	Target        string    `json:"target,omitempty"`
	Port          int       `json:"port,omitempty"`
	Text          []string  `json:"text"`
	Announcements int       `json:"announcements"`
	First         time.Time `json:"first"`
	Last          time.Time `json:"last"`
	Gone          bool      `json:"gone"`
	Level         string    `json:"level"`
}

// Device is one UPnP device, by its UUID.
type Device struct {
	UUID      string         `json:"uuid"`
	Host      string         `json:"host"`
	HostLabel string         `json:"hostLabel"`
	Type      string         `json:"type"`
	Types     []string       `json:"types"`
	Services  []string       `json:"services"`
	Location  string         `json:"location,omitempty"`
	Server    string         `json:"server,omitempty"`
	Products  []ssdp.Product `json:"products"`
	MaxAge    int            `json:"maxAge,omitempty"`
	Notifies  int            `json:"notifies"`
	Responses int            `json:"responses"`
	First     time.Time      `json:"first"`
	Last      time.Time      `json:"last"`
	Gone      bool           `json:"gone"`
	Level     string         `json:"level"`
}

// Answer is what one responder said to a lookup.
type Answer struct {
	By    string   `json:"by"`
	Label string   `json:"label"`
	Addrs []string `json:"addrs"`
	Count int      `json:"count"`
}

// Lookup is a name hosts asked for, with the answers they got.
type Lookup struct {
	Protocol string    `json:"protocol"`
	Name     string    `json:"name"`
	Askers   []string  `json:"askers"`
	Queries  int       `json:"queries"`
	Answers  []Answer  `json:"answers"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Level    string    `json:"level"`
}

// Activity counts messages per protocol over time, in equal steps.
type Activity struct {
	Start time.Time `json:"start"`
	Step  float64   `json:"step"`
	MDNS  []int     `json:"mdns"`
	LLMNR []int     `json:"llmnr"`
	SSDP  []int     `json:"ssdp"`
}

// HostDetail is one host with everything tied to it.
type HostDetail struct {
	Host
	Services []Service `json:"services"`
	Devices  []Device  `json:"devices"`
	// Asked are the names the host looked up; Answered the lookups it
	// answered.
	Asked    []Lookup  `json:"asked"`
	Answered []Lookup  `json:"answered"`
	Findings []Finding `json:"findings"`
}

// local reports whether an address is on the link: in the policy's
// networks, or else in a subnet heard sending to a link-local group.
func (a *Auditor) local(x netip.Addr) bool {
	if x.IsLinkLocalUnicast() || x.IsLoopback() {
		return true
	}
	if p := a.opts.Policy; p != nil && len(p.Networks) > 0 {
		return p.Local(x)
	}
	return a.links[subnet(x)]
}

// Networks are the policy's networks, or the subnets heard on the link.
func (a *Auditor) Networks() []string {
	var out []string
	if p := a.opts.Policy; p != nil && len(p.Networks) > 0 {
		for _, pr := range p.Networks {
			out = append(out, pr.String())
		}
		return out
	}
	prs := make([]netip.Prefix, 0, len(a.links))
	for pr := range a.links {
		if !pr.Addr().IsLinkLocalUnicast() {
			prs = append(prs, pr)
		}
	}
	sort.Slice(prs, func(i, j int) bool { return prs[i].Addr().Less(prs[j].Addr()) })
	for _, pr := range prs {
		out = append(out, pr.String())
	}
	return out
}

var kindByService = map[string]string{
	"_ipp._tcp": "printer", "_ipps._tcp": "printer", "_printer._tcp": "printer", "_pdl-datastream._tcp": "printer", "_scanner._tcp": "printer",
	"_smb._tcp": "storage", "_afpovertcp._tcp": "storage", "_nfs._tcp": "storage", "_webdav._tcp": "storage",
	"_rtsp._tcp": "camera", "_daap._tcp": "media", "_raop._tcp": "media",
	"_ssh._tcp": "computer", "_sftp-ssh._tcp": "computer", "_workstation._tcp": "computer", "_rfb._tcp": "computer", "_rdp._tcp": "computer",
}

var kindByDevice = map[string]string{
	"InternetGatewayDevice": "router", "WANDevice": "router", "WANConnectionDevice": "router",
	"Printer": "printer", "DigitalSecurityCamera": "camera", "MediaServer": "storage", "MediaRenderer": "media",
}

var kindOrder = []string{"router", "printer", "camera", "storage", "media", "computer"}

func (a *Auditor) kind(h *host, svcs []*service, devs []*device) string {
	seen := map[string]bool{}
	for _, s := range svcs {
		seen[kindByService[s.typ]] = true
	}
	for _, d := range devs {
		for _, t := range d.types {
			seen[kindByDevice[t]] = true
		}
	}
	for _, k := range kindOrder {
		if seen[k] {
			return k
		}
	}
	if h.asks > 0 && h.sent[LLMNR] > 0 {
		return "computer"
	}
	return "device"
}

// owned gathers the services and devices of every host in one pass.
type owned struct {
	svcs map[netip.Addr][]*service
	devs map[netip.Addr][]*device
}

func (a *Auditor) owned() owned {
	o := owned{svcs: map[netip.Addr][]*service{}, devs: map[netip.Addr][]*device{}}
	for _, s := range a.services {
		o.svcs[s.host] = append(o.svcs[s.host], s)
	}
	for _, d := range a.devices {
		o.devs[d.host] = append(o.devs[d.host], d)
	}
	return o
}

func (a *Auditor) label(addr netip.Addr, o owned) string {
	h := a.hosts[addr]
	if h != nil {
		if ns := a.names(h); len(ns) > 0 {
			return strings.TrimSuffix(ns[0], ".local")
		}
	}
	svcs := o.svcs[addr]
	if len(svcs) > 0 {
		sort.Slice(svcs, func(i, j int) bool { return svcs[i].key < svcs[j].key })
		return svcs[0].instance
	}
	if devs := o.devs[addr]; len(devs) > 0 && len(devs[0].types) > 0 {
		return devs[0].types[0]
	}
	return addr.String()
}

// names are the names a host claimed with mDNS, then those it answered
// LLMNR lookups for, unless it answered for too many to be believed.
func (a *Auditor) names(h *host) []string {
	out := nonNil(h.names)
	if len(h.llmnrNames) < a.opts.PoisonNames {
		for _, n := range h.llmnrNames {
			out = addFold(out, n)
		}
	}
	return out
}

// addFold adds s unless the list holds it in any case.
func addFold(list []string, s string) []string {
	for _, x := range list {
		if strings.EqualFold(strings.TrimSuffix(x, ".local"), strings.TrimSuffix(s, ".local")) {
			return list
		}
	}
	return append(list, s)
}

func (a *Auditor) snapHost(h *host, o owned, worst map[string]string) Host {
	svcs, devs := o.svcs[h.addr], o.devs[h.addr]
	v := Host{
		Addr: h.addr.String(), Label: a.label(h.addr, o), Kind: a.kind(h, svcs, devs), MACs: nonNil(h.macs), Names: a.names(h),
		HInfo: h.hinfo, Local: a.local(h.addr), MDNS: h.sent[MDNS], LLMNR: h.sent[LLMNR], SSDP: h.sent[SSDP], Bytes: h.bytes,
		Asks: h.asks, Answers: h.answers, Services: len(svcs), Devices: len(devs), Offers: []string{}, Searches: nonNil(h.searchTargets),
		First: h.first, Last: h.last, Level: worst[h.addr.String()],
	}
	for _, s := range svcs {
		v.Offers = addOnce(v.Offers, s.typ, 64)
	}
	for _, d := range devs {
		for _, t := range d.types {
			v.Offers = addOnce(v.Offers, t, 64)
		}
	}
	sort.Strings(v.Offers)
	return v
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

func byAddr(a, b string) int {
	x, errX := netip.ParseAddr(a)
	y, errY := netip.ParseAddr(b)
	if errX != nil || errY != nil {
		return strings.Compare(a, b)
	}
	return x.Compare(y)
}

// Hosts lists every host by address.
func (a *Auditor) Hosts() []Host {
	o, worst := a.owned(), a.worst()
	out := make([]Host, 0, len(a.hosts))
	for _, h := range a.hosts {
		out = append(out, a.snapHost(h, o, worst))
	}
	slices.SortFunc(out, func(x, y Host) int { return byAddr(x.Addr, y.Addr) })
	return out
}

func (a *Auditor) snapService(s *service, o owned, worst map[string]string) Service {
	return Service{
		Name: s.name, Instance: s.instance, Type: s.typ, Domain: s.dom, Host: s.host.String(), HostLabel: a.label(s.host, o),
		Target: s.target, Port: int(s.port), Text: nonNil(s.text), Announcements: s.announcements, First: s.first, Last: s.last,
		Gone: s.gone, Level: worst[s.name],
	}
}

// Services lists every service by type, then instance.
func (a *Auditor) Services() []Service {
	o, worst := a.owned(), a.worst()
	out := make([]Service, 0, len(a.services))
	for _, s := range a.services {
		out = append(out, a.snapService(s, o, worst))
	}
	sortServices(out)
	return out
}

func sortServices(out []Service) {
	slices.SortFunc(out, func(x, y Service) int {
		if c := strings.Compare(x.Type, y.Type); c != 0 {
			return c
		}
		if c := strings.Compare(strings.ToLower(x.Instance), strings.ToLower(y.Instance)); c != 0 {
			return c
		}
		return byAddr(x.Host, y.Host)
	})
}

func (a *Auditor) snapDevice(d *device, o owned, worst map[string]string) Device {
	v := Device{
		UUID: d.uuid, Host: d.host.String(), HostLabel: a.label(d.host, o), Types: nonNil(d.types), Services: nonNil(d.services),
		Location: d.location, Server: d.server, Products: ssdp.Products(d.server), MaxAge: d.maxAge, Notifies: d.notifies,
		Responses: d.responses, First: d.first, Last: d.last, Gone: d.gone, Level: worst[d.uuid],
	}
	if v.Products == nil {
		v.Products = []ssdp.Product{}
	}
	if len(d.types) > 0 {
		v.Type = d.types[0]
		for _, t := range d.types {
			if kindByDevice[t] != "" {
				v.Type = t
				break
			}
		}
	}
	return v
}

// Devices lists every UPnP device by host, then UUID.
func (a *Auditor) Devices() []Device {
	o, worst := a.owned(), a.worst()
	out := make([]Device, 0, len(a.devices))
	for _, d := range a.devices {
		out = append(out, a.snapDevice(d, o, worst))
	}
	sortDevices(out)
	return out
}

func sortDevices(out []Device) {
	slices.SortFunc(out, func(x, y Device) int {
		if c := byAddr(x.Host, y.Host); c != 0 {
			return c
		}
		return strings.Compare(x.UUID, y.UUID)
	})
}

func (a *Auditor) snapLookup(l *lookup, o owned, lv map[lookupKey]string) Lookup {
	v := Lookup{Protocol: ProtocolNames[l.proto], Name: l.display, Askers: addrList(l.askers), Queries: l.queries, Answers: []Answer{},
		First: l.first, Last: l.last, Level: lv[l.lookupKey]}
	for by, c := range l.answers {
		v.Answers = append(v.Answers, Answer{By: by.String(), Label: a.label(by, o), Addrs: addrs(c.addrs), Count: c.count})
	}
	slices.SortFunc(v.Answers, func(x, y Answer) int { return byAddr(x.By, y.By) })
	return v
}

func addrList[V any](m map[netip.Addr]V) []string {
	out := make([]netip.Addr, 0, len(m))
	for x := range m {
		out = append(out, x)
	}
	return addrs(out)
}

func addrs(xs []netip.Addr) []string {
	s := slices.Clone(xs)
	slices.SortFunc(s, netip.Addr.Compare)
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = x.String()
	}
	return out
}

// lookupLevels marks lookups that went wrong: answered by a poisoner or,
// for wpad, answered at all (bad) or only asked (warn).
func (a *Auditor) lookupLevels() map[lookupKey]string {
	poisoners := a.poisoners()
	out := map[lookupKey]string{}
	for k, l := range a.lookups {
		switch {
		case k.name == "wpad" && len(a.wpadAnswers(l)) > 0:
			out[k] = Bad
		case k.name == "wpad":
			out[k] = Warn
		}
		for by := range l.answers {
			if poisoners[by] != nil {
				out[k] = Bad
			}
		}
	}
	return out
}

// Lookups lists the names hosts asked for, most asked first.
func (a *Auditor) Lookups() []Lookup {
	o, lv := a.owned(), a.lookupLevels()
	out := make([]Lookup, 0, len(a.lookups))
	for _, l := range a.lookups {
		out = append(out, a.snapLookup(l, o, lv))
	}
	sortLookups(out)
	return out
}

func sortLookups(out []Lookup) {
	slices.SortFunc(out, func(x, y Lookup) int {
		if r := Rank(y.Level) - Rank(x.Level); r != 0 {
			return r
		}
		if x.Queries != y.Queries {
			return y.Queries - x.Queries
		}
		if c := strings.Compare(x.Name, y.Name); c != 0 {
			return c
		}
		return strings.Compare(x.Protocol, y.Protocol)
	})
}

// Host returns one host with its services, devices, lookups and findings.
func (a *Auditor) Host(addr netip.Addr) (HostDetail, bool) {
	h := a.hosts[addr.Unmap()]
	if h == nil {
		return HostDetail{}, false
	}
	o, worst, lv := a.owned(), a.worst(), a.lookupLevels()
	d := HostDetail{Host: a.snapHost(h, o, worst), Services: []Service{}, Devices: []Device{}, Asked: []Lookup{}, Answered: []Lookup{}, Findings: []Finding{}}
	for _, s := range o.svcs[h.addr] {
		d.Services = append(d.Services, a.snapService(s, o, worst))
	}
	sortServices(d.Services)
	for _, dv := range o.devs[h.addr] {
		d.Devices = append(d.Devices, a.snapDevice(dv, o, worst))
	}
	sortDevices(d.Devices)
	for _, l := range a.lookups {
		if _, ok := l.askers[h.addr]; ok {
			d.Asked = append(d.Asked, a.snapLookup(l, o, lv))
		}
		if _, ok := l.answers[h.addr]; ok {
			d.Answered = append(d.Answered, a.snapLookup(l, o, lv))
		}
	}
	sortLookups(d.Asked)
	sortLookups(d.Answered)
	s := h.addr.String()
	for _, f := range a.Findings() {
		if (f.Kind == KindHost && f.Subject == s) || slices.Contains(f.Hosts, s) {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

// Summary counts the capture.
func (a *Auditor) Summary() Summary {
	s := Summary{
		Start: a.start, End: a.end, Messages: a.messages[MDNS] + a.messages[LLMNR] + a.messages[SSDP],
		MDNS: a.messages[MDNS], LLMNR: a.messages[LLMNR], SSDP: a.messages[SSDP], Bytes: a.bytes,
		Hosts: len(a.hosts), Services: len(a.services), Devices: len(a.devices), Lookups: len(a.lookups),
		Malformed: a.bad[MDNS] + a.bad[LLMNR] + a.bad[SSDP], Dropped: a.dropped, Networks: a.Networks(),
	}
	if s.Networks == nil {
		s.Networks = []string{}
	}
	if !a.start.IsZero() {
		s.Duration = a.end.Sub(a.start).Seconds()
	}
	for _, l := range a.lookups {
		if len(l.answers) > 0 {
			s.Answered++
		}
	}
	for _, f := range a.Findings() {
		switch f.Level {
		case Bad:
			s.Bad++
		case Warn:
			s.Warn++
		default:
			s.Info++
		}
	}
	return s
}

// Activity counts messages per protocol in at most 120 steps.
func (a *Auditor) Activity() Activity {
	out := Activity{Start: a.start, MDNS: []int{}, LLMNR: []int{}, SSDP: []int{}}
	if a.start.IsZero() {
		return out
	}
	first, last := a.start.Unix(), a.end.Unix()
	span := last - first + 1
	step := max(1, (span+119)/120)
	n := int((span + step - 1) / step)
	out.Step = float64(step)
	out.Start = time.Unix(first, 0).UTC()
	out.MDNS, out.LLMNR, out.SSDP = make([]int, n), make([]int, n), make([]int, n)
	for sec, c := range a.seconds {
		i := int((sec - first) / step)
		if i < 0 || i >= n {
			continue
		}
		out.MDNS[i] += c[MDNS]
		out.LLMNR[i] += c[LLMNR]
		out.SSDP[i] += c[SSDP]
	}
	return out
}

// worst maps hosts, services and devices to the worst level of their
// findings. A finding about a host marks that host only: the hosts it
// lists are its victims or its peers.
func (a *Auditor) worst() map[string]string {
	out := map[string]string{}
	mark := func(k, level string) {
		if Rank(level) > Rank(out[k]) {
			out[k] = level
		}
	}
	for _, f := range a.derive() {
		if f.Kind != KindNet && f.Kind != KindName {
			mark(f.Subject, f.Level)
		}
		if f.Kind == KindHost {
			continue
		}
		for _, h := range f.Hosts {
			mark(h, f.Level)
		}
	}
	return out
}

// Findings lists every finding, worst first.
func (a *Auditor) Findings() []Finding {
	fs := a.derive()
	if len(fs) > a.opts.MaxFindings {
		fs = fs[:a.opts.MaxFindings]
	}
	return fs
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	switch {
	case strings.HasSuffix(word, "y"):
		word = word[:len(word)-1] + "ie"
	case strings.HasSuffix(word, "s") || strings.HasSuffix(word, "h"):
		word += "e"
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// Size writes a byte count for people.
func Size(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func list(xs []string, limit int) string {
	if len(xs) <= limit {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:limit], ", ") + fmt.Sprintf(" and %d more", len(xs)-limit)
}

func (a *Auditor) finding(code, kind, subject, label, detail string, hosts []string, count int, first, last time.Time) Finding {
	c := CheckFor(code)
	if hosts == nil {
		hosts = []string{}
	}
	return Finding{Code: code, Level: c.Level, Title: c.Title, Kind: kind, Subject: subject, Label: label, Detail: detail,
		Hosts: hosts, Count: count, First: first, Last: last}
}

// poisoners maps hosts that answered LLMNR lookups for too many names to
// the names.
func (a *Auditor) poisoners() map[netip.Addr][]string {
	names := map[netip.Addr][]string{}
	for k, l := range a.lookups {
		if k.proto != LLMNR {
			continue
		}
		for by := range l.answers {
			names[by] = append(names[by], l.display)
		}
	}
	out := map[netip.Addr][]string{}
	for by, ns := range names {
		if len(ns) >= a.opts.PoisonNames {
			sort.Strings(ns)
			out[by] = ns
		}
	}
	return out
}

// wpadAnswers are the answers to a wpad lookup the policy does not allow.
func (a *Auditor) wpadAnswers(l *lookup) map[netip.Addr]*claim {
	out := map[netip.Addr]*claim{}
	var allowed func(netip.Addr) bool
	if p := a.opts.Policy; p != nil {
		if h, ok := p.Host("wpad"); ok {
			allowed = h.Allows
		}
	}
	for by, c := range l.answers {
		if allowed == nil || !allowed(by) {
			out[by] = c
		}
	}
	return out
}

// conflictGroups puts the senders of one name together when the addresses
// they give overlap: a host and a proxy answering for it agree. More than
// one group is a conflict. Groups come in the order of their first sender.
func conflictGroups(senders map[netip.Addr]*claim, keys []netip.Addr) [][]netip.Addr {
	var groups, seen [][]netip.Addr
	for _, x := range keys {
		joined := false
		for i := range groups {
			if !disjoint(seen[i], senders[x].addrs) {
				groups[i] = append(groups[i], x)
				for _, ad := range senders[x].addrs {
					seen[i] = addAddr(seen[i], ad)
				}
				joined = true
				break
			}
		}
		if !joined {
			groups = append(groups, []netip.Addr{x})
			seen = append(seen, slices.Clone(senders[x].addrs))
		}
	}
	return groups
}

func disjoint(x, y []netip.Addr) bool {
	for _, a := range x {
		if slices.Contains(y, a) {
			return false
		}
	}
	return true
}

var ownerRE = regexp.MustCompile(`(?i)^([a-z]{2,}?)(?:'s|’s|s)[- _]+(iphone|ipad|phone|laptop|macbook|notebook|pc|desktop|tablet|tv|watch|computer)\b`)

var remoteAccess = map[string]string{"_rfb._tcp": "VNC", "_rdp._tcp": "RDP", "_telnet._tcp": "telnet"}

func sortedKeys[V any](m map[netip.Addr]V) []netip.Addr {
	out := make([]netip.Addr, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// derive works out every finding from what was heard.
func (a *Auditor) derive() []Finding {
	var out []Finding
	pol := a.opts.Policy
	o := a.owned()
	lbl := func(x netip.Addr) string { return a.label(x, o) }

	// Lookups: poisoners, wpad, LLMNR use.
	poisoners := a.poisoners()
	for _, by := range sortedKeys(poisoners) {
		ns := poisoners[by]
		askers, count := map[netip.Addr]bool{}, 0
		var first, last time.Time
		for k, l := range a.lookups {
			if c := l.answers[by]; c != nil && k.proto == LLMNR {
				for x := range l.askers {
					askers[x] = true
				}
				count += c.count
				if first.IsZero() || c.first.Before(first) {
					first = c.first
				}
				last = later(last, c.last)
			}
		}
		hosts := addrList(askers)
		out = append(out, a.finding("name-poisoner", KindHost, by.String(), lbl(by),
			fmt.Sprintf("answered LLMNR lookups for %s (%s) asked by %s", plural(len(ns), "name"), list(ns, 6), list(hosts, 4)),
			hosts, count, first, last))
	}
	llmnrAskers := map[netip.Addr]bool{}
	llmnrNames := 0
	for _, k := range a.lookupKeys() {
		l := a.lookups[k]
		if k.proto == LLMNR {
			llmnrNames++
			for x := range l.askers {
				llmnrAskers[x] = true
			}
		}
		if k.name != "wpad" {
			continue
		}
		for _, by := range sortedKeys(a.wpadAnswers(l)) {
			c := l.answers[by]
			out = append(out, a.finding("wpad-answered", KindHost, by.String(), lbl(by),
				fmt.Sprintf("answered the %s wpad lookup of %s with %s", strings.ToUpper(ProtocolNames[k.proto]), list(addrList(l.askers), 4), list(addrs(c.addrs), 2)),
				addrList(l.askers), c.count, c.first, c.last))
		}
		for _, x := range sortedKeys(l.askers) {
			out = append(out, a.finding("wpad-lookup", KindHost, x.String(), lbl(x),
				fmt.Sprintf("looked up wpad %s with %s", plural(l.askers[x], "time"), strings.ToUpper(ProtocolNames[k.proto])),
				nil, l.askers[x], l.first, l.last))
		}
	}
	if len(llmnrAskers) > 0 {
		hosts := addrList(llmnrAskers)
		switch {
		case pol != nil && pol.LLMNR == "off":
			for _, x := range sortedKeys(llmnrAskers) {
				h := a.hosts[x]
				n := 0
				if h != nil {
					n = h.sent[LLMNR]
				}
				out = append(out, a.finding("llmnr-forbidden", KindHost, x.String(), lbl(x),
					fmt.Sprintf("sent %s although the policy turns LLMNR off", plural(n, "LLMNR message")), nil, n, a.start, a.end))
			}
		case pol == nil || pol.LLMNR == "":
			out = append(out, a.finding("llmnr-in-use", KindNet, "llmnr", "LLMNR",
				fmt.Sprintf("%s looked up %s with LLMNR", plural(len(hosts), "host"), plural(llmnrNames, "name")),
				hosts, a.messages[LLMNR], a.start, a.end))
		}
	}

	// Claims: conflicts and names the policy gives to others.
	names := make([]string, 0, len(a.claims))
	for n := range a.claims {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		senders := a.claims[n]
		keys := sortedKeys(senders)
		if groups := conflictGroups(senders, keys); len(groups) > 1 {
			var parts []string
			var reps []netip.Addr
			count, first, last := 0, time.Time{}, time.Time{}
			for _, g := range groups {
				rep := g[0]
				for _, x := range g {
					if slices.Contains(senders[x].addrs, x) {
						rep = x
						break
					}
				}
				part := fmt.Sprintf("%s says %s", rep, list(addrs(senders[rep].addrs), 2))
				var others []string
				for _, x := range g {
					if x != rep {
						others = append(others, x.String())
					}
					c := senders[x]
					count += c.count
					if first.IsZero() || c.first.Before(first) {
						first = c.first
					}
					last = later(last, c.last)
				}
				if len(others) > 0 {
					part += ", as does " + list(others, 2)
				}
				parts = append(parts, part)
				reps = append(reps, rep)
			}
			out = append(out, a.finding("name-conflict", KindName, n, senders[reps[0]].display,
				strings.Join(parts, "; "), addrs(reps), count, first, last))
		}
		if pol == nil {
			continue
		}
		ph, ok := pol.Host(n)
		if !ok {
			continue
		}
		for _, x := range keys {
			c := senders[x]
			var wrong []netip.Addr
			for _, ad := range c.addrs {
				if !ph.Allows(ad) {
					wrong = append(wrong, ad)
				}
			}
			if len(wrong) == 0 {
				continue
			}
			out = append(out, a.finding("name-hijack", KindHost, x.String(), lbl(x),
				fmt.Sprintf("claimed %s as %s; the policy gives it to %s", ph.Name, list(addrs(wrong), 2), list(addrs(ph.Addrs), 3)),
				nil, c.count, c.first, c.last))
		}
	}

	// Answers sent outside the network.
	type refl struct {
		bytes, count, asked int
		askers              []netip.Addr
		first, last         time.Time
	}
	refls := map[replyKey]*refl{}
	for k, r := range a.replies {
		if a.local(k.asker) || k.asker.IsMulticast() {
			continue
		}
		rk := replyKey{proto: k.proto, responder: k.responder}
		x := refls[rk]
		if x == nil {
			x = &refl{first: r.first}
			refls[rk] = x
		}
		x.bytes += r.bytes
		x.count += r.count
		x.asked += a.requests[replyKey{proto: k.proto, asker: k.asker}]
		x.askers = addAddr(x.askers, k.asker)
		if r.first.Before(x.first) {
			x.first = r.first
		}
		x.last = later(x.last, r.last)
	}
	rkeys := make([]replyKey, 0, len(refls))
	for k := range refls {
		rkeys = append(rkeys, k)
	}
	slices.SortFunc(rkeys, func(x, y replyKey) int {
		if c := x.responder.Compare(y.responder); c != 0 {
			return c
		}
		return x.proto - y.proto
	})
	for _, k := range rkeys {
		x := refls[k]
		detail := fmt.Sprintf("sent %s of %s answers to %s outside the network", plural(x.count, "message"), strings.ToUpper(ProtocolNames[k.proto]), list(addrs(x.askers), 3))
		detail += fmt.Sprintf(", %s", Size(x.bytes))
		if x.asked > 0 {
			detail += fmt.Sprintf(" for %s asked (%.0f times as much)", Size(x.asked), float64(x.bytes)/float64(x.asked))
		}
		out = append(out, a.finding("reflection", KindHost, k.responder.String(), lbl(k.responder), detail, addrs(x.askers), x.count, x.first, x.last))
	}

	// Hosts: hop limits and search floods.
	for _, x := range sortedKeys(a.hosts) {
		h := a.hosts[x]
		if h.ttlBad > 0 {
			out = append(out, a.finding("mdns-ttl", KindHost, x.String(), lbl(x),
				fmt.Sprintf("sent %s to the group with a hop limit of %d", plural(h.ttlBad, "answer"), h.ttl), nil, h.ttlBad, h.first, h.last))
		}
		if h.floodMax > 0 {
			out = append(out, a.finding("search-flood", KindHost, x.String(), lbl(x),
				fmt.Sprintf("sent %s within %s, looking for %s", plural(h.floodMax, "search"), a.opts.SearchWindow, list(h.searchTargets, 3)),
				nil, h.asks, h.flood, h.last))
		}
	}

	// Devices.
	ids := make([]string, 0, len(a.devices))
	for id := range a.devices {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		d := a.devices[id]
		host := []string{d.host.String()}
		label := lbl(d.host)
		if len(d.types) > 0 {
			if label == d.types[0] {
				label = d.host.String()
			}
			label = d.types[0] + " on " + label
		}
		if p, s, ok := ssdp.Vulnerable(d.server); ok {
			out = append(out, a.finding("upnp-old-stack", KindDevice, id, label,
				fmt.Sprintf("%s %s: %s; fixed in %s", p.Name, p.Version, s.Why, s.Fixed), host, d.notifies+d.responses, d.first, d.last))
		}
		if slices.ContainsFunc(d.types, func(t string) bool { return kindByDevice[t] == "router" }) {
			out = append(out, a.finding("upnp-gateway", KindDevice, id, label,
				fmt.Sprintf("announced itself as an Internet Gateway Device at %s", or(d.location, d.host.String())), host, d.notifies+d.responses, d.first, d.last))
		}
		msg := ssdp.Message{Headers: map[string]string{"LOCATION": d.location}}
		if loc, ok := msg.LocationHost(); ok && loc != d.host {
			out = append(out, a.finding("location-elsewhere", KindDevice, id, label,
				fmt.Sprintf("sent from %s, described at %s", d.host, d.location), []string{d.host.String(), loc.String()}, d.notifies+d.responses, d.first, d.last))
		}
	}

	// Services.
	svcs := make([]*service, 0, len(a.services))
	for _, s := range a.services {
		svcs = append(svcs, s)
	}
	slices.SortFunc(svcs, func(x, y *service) int { return strings.Compare(x.key, y.key) })
	for _, s := range svcs {
		host := []string{s.host.String()}
		switch {
		case pol != nil && pol.Denied(s.typ):
			out = append(out, a.finding("denied-service", KindService, s.name, s.instance,
				fmt.Sprintf("%s on %s advertises %s, which the policy denies", s.instance, lbl(s.host), s.typ), host, s.announcements, s.first, s.last))
		case remoteAccess[s.typ] != "":
			out = append(out, a.finding("remote-access", KindService, s.name, s.instance,
				fmt.Sprintf("%s on %s offers %s on port %d", s.instance, lbl(s.host), remoteAccess[s.typ], s.port), host, s.announcements, s.first, s.last))
		}
	}

	// Names that give their owners away.
	var owners, ownerHosts []string
	for _, x := range sortedKeys(a.hosts) {
		named := false
		for _, n := range a.hosts[x].names {
			if ownerRE.MatchString(n) {
				owners = addFold(owners, strings.TrimSuffix(n, ".local"))
				named = true
			}
		}
		for _, s := range o.svcs[x] {
			if ownerRE.MatchString(s.instance) {
				owners = addFold(owners, s.instance)
				named = true
			}
		}
		if named {
			ownerHosts = append(ownerHosts, x.String())
		}
	}
	if len(owners) > 0 {
		out = append(out, a.finding("owner-names", KindNet, "names", "device names",
			fmt.Sprintf("%s: %s", plural(len(owners), "name"), list(owners, 5)), ownerHosts, len(owners), a.start, a.end))
	}

	// Messages that could not be read.
	if n := a.bad[MDNS] + a.bad[LLMNR] + a.bad[SSDP]; n > 0 {
		var parts, hosts []string
		for i, c := range a.bad {
			if c > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", c, strings.ToUpper(ProtocolNames[i])))
			}
		}
		for _, x := range sortedKeys(a.hosts) {
			if a.hosts[x].malformed > 0 {
				hosts = append(hosts, x.String())
			}
		}
		out = append(out, a.finding("malformed", KindNet, "malformed", "unreadable messages", strings.Join(parts, ", "), hosts, n, a.start, a.end))
	}

	order := map[string]int{}
	for i, c := range Checks {
		order[c.Code] = i
	}
	slices.SortStableFunc(out, func(x, y Finding) int {
		if r := Rank(y.Level) - Rank(x.Level); r != 0 {
			return r
		}
		return order[x.Code] - order[y.Code]
	})
	return out
}

func (a *Auditor) lookupKeys() []lookupKey {
	out := make([]lookupKey, 0, len(a.lookups))
	for k := range a.lookups {
		out = append(out, k)
	}
	slices.SortFunc(out, func(x, y lookupKey) int {
		if c := strings.Compare(x.name, y.name); c != 0 {
			return c
		}
		return x.proto - y.proto
	})
	return out
}

func addAddr(xs []netip.Addr, x netip.Addr) []netip.Addr {
	if slices.Contains(xs, x) {
		return xs
	}
	return append(xs, x)
}

func or(s, def string) string {
	if s != "" {
		return s
	}
	return def
}
