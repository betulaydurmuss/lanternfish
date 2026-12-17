// Package demo writes a made-up capture for trying lanternfish without
// one of one's own: eight minutes of an office network's discovery
// traffic, seen from a switch port that mirrors the LAN. A printer, a NAS,
// a meeting-room screen, a camera and laptops announce themselves with
// multicast DNS; the router, the NAS, the screen and a smart speaker are
// UPnP devices; Windows desktops fall back to LLMNR for names DNS does
// not know. Along the way: the router runs a UPnP library with known
// holes and answers searches from outside, the speaker's description
// lives on another address, a desk runs a discovery tool that floods the
// link, a VNC screen share is advertised, a broken sensor sends junk, and
// an intruder answers every LLMNR lookup, the WPAD one included, and
// tries to take over the NAS's name. Policy is what the office means to
// allow. Every address is from the documentation ranges (192.0.2.0/24,
// 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32).
package demo

import (
	"context"
	"io"
	"math/rand/v2"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"github.com/betulaydurmuss/lanternfish/internal/dns"
	"github.com/betulaydurmuss/lanternfish/internal/packet"
	"github.com/betulaydurmuss/lanternfish/internal/pcap"
	"github.com/betulaydurmuss/lanternfish/internal/ssdp"
)

// Start is when the demo capture begins.
var Start = time.Date(2026, 11, 12, 9, 30, 0, 0, time.UTC)

// Length is how long the demo capture runs.
const Length = 480 * time.Second

// Policy is what the demo office means to allow.
const Policy = `# The office LAN.
network 192.0.2.0/24 2001:db8:1::/64

# Names that matter, and the only addresses that may claim them.
host storage 192.0.2.11 2001:db8:1::11
host office-printer 192.0.2.10 2001:db8:1::10
host gateway 192.0.2.1

# LLMNR is turned off by group policy.
llmnr off

# No remote desktops or telnet on the open LAN.
deny-service _rfb._tcp _telnet._tcp
`

// Frame is one Ethernet frame of the demo capture.
type Frame struct {
	At   time.Duration
	Data []byte
}

func a(s string) netip.Addr { return netip.MustParseAddr(s) }

// The hosts of the office.
var (
	gateway  = a("192.0.2.1")
	printer  = a("192.0.2.10")
	nas      = a("192.0.2.11")
	screen   = a("192.0.2.12")
	laptop   = a("192.0.2.20")
	desk1    = a("192.0.2.21")
	camera   = a("192.0.2.22")
	design   = a("192.0.2.23")
	desk2    = a("192.0.2.24")
	tool     = a("192.0.2.30")
	speaker  = a("192.0.2.40")
	intruder = a("192.0.2.66")
	sensor   = a("192.0.2.99")
	outsider = a("203.0.113.50")
)

// The UPnP identities of the devices.
const (
	gwUUID      = "uuid:3e1a7c52-0c4f-4d5e-9a61-0000c0000201"
	nasUUID     = "uuid:3e1a7c52-0c4f-4d5e-9a61-0000c0000211"
	screenUUID  = "uuid:3e1a7c52-0c4f-4d5e-9a61-0000c0000212"
	speakerUUID = "uuid:3e1a7c52-0c4f-4d5e-9a61-0000c0000240"
	gwServer    = "Linux/3.4 UPnP/1.0 Portable SDK for UPnP devices/1.6.6"
	nasServer   = "Linux/5.10 UPnP/1.0 MiniDLNA/1.3.3"
	tvServer    = "Linux/4.19 UPnP/1.0 Screen/3.2"
	spkServer   = "OS/2.1 UPnP/1.1 Speaker/5.4"
)

type gen struct {
	rng    *rand.Rand
	frames []Frame
	port   uint16
}

// send adds a datagram. A zero ttl means 255 for multicast DNS to the
// group, which is what responders use, and 64 otherwise.
func (g *gen) send(at time.Duration, src, dst netip.AddrPort, ttl uint8, payload []byte) {
	if at < 0 || at >= Length {
		return
	}
	if ttl == 0 {
		ttl = 64
		if dst.Addr().IsMulticast() {
			ttl = 255
			if dst.Port() != dns.PortMDNS {
				ttl = 1
			}
		}
	}
	g.frames = append(g.frames, Frame{At: at, Data: packet.Ethernet(packet.Spec{Src: src, Dst: dst, TTL: ttl, Payload: payload})})
}

// jitter is a small random time up to d.
func (g *gen) jitter(d time.Duration) time.Duration { return time.Duration(g.rng.Int64N(int64(d) + 1)) }

func (g *gen) nextPort() uint16 {
	g.port++
	return 49152 + g.port%16000
}

var (
	mdnsGroup  = netip.AddrPortFrom(dns.MDNSv4, dns.PortMDNS)
	llmnrGroup = netip.AddrPortFrom(dns.LLMNRv4, dns.PortLLMNR)
	ssdpGroup  = netip.AddrPortFrom(ssdp.Group, ssdp.Port)
)

// svc is a DNS-SD service a host advertises.
type svc struct {
	instance, typ string
	port          uint16
	text          []string
}

// mdnsHost is a host that announces itself with multicast DNS.
type mdnsHost struct {
	addr  netip.Addr
	v6    netip.Addr
	name  string
	hinfo []string
	svcs  []svc
}

// announcement is the answer a host multicasts when it starts and again
// as its records near expiry.
func (h mdnsHost) announcement() dns.Message {
	m := dns.Message{Flags: dns.FlagResponse | dns.FlagAuthoritative}
	name := h.name + ".local"
	for _, s := range h.svcs {
		full := s.instance + "." + s.typ + ".local"
		m.Answers = append(m.Answers,
			dns.Record{Name: s.typ + ".local", Type: dns.TypePTR, TTL: 4500, Target: full},
			dns.Record{Name: full, Type: dns.TypeSRV, Flush: true, TTL: 120, Port: s.port, Target: name},
			dns.Record{Name: full, Type: dns.TypeTXT, Flush: true, TTL: 4500, Text: s.text},
			dns.Record{Name: dns.Browse, Type: dns.TypePTR, TTL: 4500, Target: s.typ + ".local"})
	}
	m.Answers = append(m.Answers, dns.Record{Name: name, Type: dns.TypeA, Flush: true, TTL: 120, Addr: h.addr})
	if h.v6.IsValid() {
		m.Answers = append(m.Answers, dns.Record{Name: name, Type: dns.TypeAAAA, Flush: true, TTL: 120, Addr: h.v6})
	}
	if h.hinfo != nil {
		m.Additional = append(m.Additional, dns.Record{Name: name, Type: dns.TypeHINFO, Flush: true, TTL: 120, Text: h.hinfo})
	}
	return m
}

func (g *gen) announce(at time.Duration, h mdnsHost) {
	g.send(at, netip.AddrPortFrom(h.addr, dns.PortMDNS), mdnsGroup, 0, h.announcement().Marshal())
}

// upnp is a device that announces itself with SSDP.
type upnp struct {
	addr     netip.Addr
	uuid     string
	location string
	server   string
	// targets are what it announces besides the root device and its UUID.
	targets []string
}

func (d upnp) all() []string {
	return append([]string{"upnp:rootdevice", d.uuid}, d.targets...)
}

func (d upnp) usn(target string) string {
	if target == d.uuid {
		return d.uuid
	}
	return d.uuid + "::" + target
}

// notify sends one alive announcement per target, as devices do.
func (g *gen) notify(at time.Duration, d upnp) {
	for i, t := range d.all() {
		m := ssdp.NewNotify(t, d.usn(t), d.location, d.server, 1800)
		g.send(at+time.Duration(i)*20*time.Millisecond, netip.AddrPortFrom(d.addr, ssdp.Port), ssdpGroup, 4, m.Marshal())
	}
}

// search sends an M-SEARCH and has every matching device answer the
// asker directly.
func (g *gen) search(at time.Duration, from netip.Addr, to netip.AddrPort, st string, devs []upnp) {
	port := g.nextPort()
	asker := netip.AddrPortFrom(from, port)
	g.send(at, asker, to, 4, ssdp.NewSearch(st, 2).Marshal())
	for _, d := range devs {
		if !to.Addr().IsMulticast() && to.Addr() != d.addr {
			continue
		}
		for i, t := range d.all() {
			if st != "ssdp:all" && st != t {
				continue
			}
			m := ssdp.NewResponse(t, d.usn(t), d.location, d.server, 1800)
			g.send(at+100*time.Millisecond+g.jitter(time.Second)+time.Duration(i)*5*time.Millisecond, netip.AddrPortFrom(d.addr, ssdp.Port), asker, 4, m.Marshal())
		}
	}
}

// ask sends an LLMNR lookup.
func (g *gen) ask(at time.Duration, from netip.Addr, name string, id uint16) netip.AddrPort {
	src := netip.AddrPortFrom(from, g.nextPort())
	q := dns.Message{ID: id, Questions: []dns.Question{{Name: name, Type: dns.TypeA}}}
	g.send(at, src, llmnrGroup, 0, q.Marshal())
	return src
}

// answerLLMNR answers a lookup straight to the asker.
func (g *gen) answerLLMNR(at time.Duration, from netip.Addr, to netip.AddrPort, name string, id uint16, addr netip.Addr) {
	m := dns.Message{ID: id, Flags: dns.FlagResponse, Questions: []dns.Question{{Name: name, Type: dns.TypeA}},
		Answers: []dns.Record{{Name: name, Type: dns.TypeA, TTL: 30, Addr: addr}}}
	g.send(at, netip.AddrPortFrom(from, dns.PortLLMNR), to, 0, m.Marshal())
}

var (
	mPrinter = mdnsHost{addr: printer, v6: a("2001:db8:1::10"), name: "office-printer", hinfo: []string{"ARM", "Linux"}, svcs: []svc{
		{"Office Printer", "_ipp._tcp", 631, []string{"txtvers=1", "rp=ipp/print", "ty=Office Laser", "pdl=application/pdf,image/urf"}},
		{"Office Printer", "_printer._tcp", 515, []string{"txtvers=1", "rp=queue"}},
		{"Office Printer", "_http._tcp", 80, []string{"path=/"}},
	}}
	mNAS = mdnsHost{addr: nas, v6: a("2001:db8:1::11"), name: "storage", svcs: []svc{
		{"storage", "_smb._tcp", 445, nil},
		{"storage", "_afpovertcp._tcp", 548, nil},
		{"storage admin", "_http._tcp", 5000, []string{"path=/admin"}},
	}}
	mScreen = mdnsHost{addr: screen, name: "meeting-room-screen", svcs: []svc{{"Meeting Room", "_raop._tcp", 7000, []string{"am=Screen3"}}}}
	mLaptop = mdnsHost{addr: laptop, name: "Alexs-Laptop", svcs: []svc{
		{"Alexs-Laptop", "_ssh._tcp", 22, nil},
		{"Alexs-Laptop", "_workstation._tcp", 9, nil},
	}}
	mCamera = mdnsHost{addr: camera, name: "cam-lobby", hinfo: []string{"MIPS", "Linux"}, svcs: []svc{
		{"Lobby Camera", "_rtsp._tcp", 554, []string{"path=/stream1"}},
		{"Lobby Camera", "_http._tcp", 80, nil},
	}}
	mDesign = mdnsHost{addr: design, name: "design-studio", svcs: []svc{{"Design Studio Screen", "_rfb._tcp", 5900, nil}}}

	uGateway = upnp{addr: gateway, uuid: gwUUID, location: "http://192.0.2.1:5431/igd.xml", server: gwServer, targets: []string{
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:WANDevice:1",
		"urn:schemas-upnp-org:service:WANIPConnection:1"}}
	uNAS = upnp{addr: nas, uuid: nasUUID, location: "http://192.0.2.11:8200/rootDesc.xml", server: nasServer, targets: []string{
		"urn:schemas-upnp-org:device:MediaServer:1", "urn:schemas-upnp-org:service:ContentDirectory:1"}}
	uScreen = upnp{addr: screen, uuid: screenUUID, location: "http://192.0.2.12:49152/description.xml", server: tvServer, targets: []string{
		"urn:schemas-upnp-org:device:MediaRenderer:1", "urn:schemas-upnp-org:service:AVTransport:1"}}
	uSpeaker = upnp{addr: speaker, uuid: speakerUUID, location: "http://198.51.100.7:8080/speaker/desc.xml", server: spkServer, targets: []string{
		"urn:schemas-upnp-org:device:MediaRenderer:1", "urn:schemas-upnp-org:service:RenderingControl:1"}}

	devices = []upnp{uGateway, uNAS, uScreen, uSpeaker}
)

// Frames returns the demo capture, sorted by time. It is the same on
// every call.
func Frames() []Frame {
	g := &gen{rng: rand.New(rand.NewPCG(5353, 1900))} //nolint:gosec // a fixed demo, not secrets
	g.office()
	g.windows()
	g.attacks()
	g.outside()
	g.noiseTraffic()
	sort.SliceStable(g.frames, func(i, j int) bool { return g.frames[i].At < g.frames[j].At })
	return g.frames
}

// office is the everyday chatter: announcements, browsing and lookups.
func (g *gen) office() {
	hosts := []mdnsHost{mPrinter, mNAS, mScreen, mLaptop, mCamera, mDesign}
	for i, h := range hosts {
		first := time.Duration(i)*1500*time.Millisecond + 2*time.Second
		for at := first; at < Length; at += 100 * time.Second {
			g.announce(at+g.jitter(2*time.Second), h)
		}
	}
	for i, d := range devices {
		first := time.Duration(i)*2*time.Second + 5*time.Second
		for at := first; at < Length; at += 90 * time.Second {
			g.notify(at+g.jitter(time.Second), d)
		}
	}
	// The laptop browses for printers and file shares and looks the NAS up.
	for at := 20 * time.Second; at < Length; at += 60 * time.Second {
		src := netip.AddrPortFrom(laptop, dns.PortMDNS)
		browse := dns.Message{Questions: []dns.Question{{Name: "_ipp._tcp.local", Type: dns.TypePTR}, {Name: "_smb._tcp.local", Type: dns.TypePTR}}}
		g.send(at+g.jitter(time.Second), src, mdnsGroup, 0, browse.Marshal())
		look := dns.Message{Questions: []dns.Question{{Name: "storage.local", Type: dns.TypeA}}}
		g.send(at+3*time.Second, src, mdnsGroup, 0, look.Marshal())
		g.announce(at+3*time.Second+40*time.Millisecond, mNAS)
	}
	// The meeting-room screen and the laptop look for media devices.
	g.search(30*time.Second, screen, ssdpGroup, "urn:schemas-upnp-org:device:MediaServer:1", devices)
	g.search(150*time.Second, laptop, ssdpGroup, "ssdp:all", devices)
	// The speaker leaves before the end.
	for i, t := range uSpeaker.all() {
		g.send(470*time.Second+time.Duration(i)*20*time.Millisecond, netip.AddrPortFrom(speaker, ssdp.Port), ssdpGroup, 4, ssdp.NewBye(t, uSpeaker.usn(t)).Marshal())
	}
}

// windows is two desktops falling back to LLMNR, and searching for UPnP
// devices at logon.
func (g *gen) windows() {
	id := uint16(0x4100)
	for _, d := range []struct {
		addr  netip.Addr
		start time.Duration
		names []string
	}{
		{desk1, 12 * time.Second, []string{"wpad", "fileserv", "printr", "wpad"}},
		{desk2, 41 * time.Second, []string{"wpad", "intranet", "wpad", "fileserv"}},
	} {
		g.search(d.start, d.addr, ssdpGroup, "urn:schemas-upnp-org:device:InternetGatewayDevice:1", devices)
		for i := range 8 {
			name := d.names[i%len(d.names)]
			at := d.start + time.Duration(i)*55*time.Second + g.jitter(3*time.Second)
			id++
			src := g.ask(at, d.addr, name, id)
			// Asked again after 100 ms, as Windows does.
			g.send(at+100*time.Millisecond, src, llmnrGroup, 0, (dns.Message{ID: id, Questions: []dns.Question{{Name: name, Type: dns.TypeA}}}).Marshal())
			// Before the intruder arrives nobody answers; after, it does.
			if at > 200*time.Second {
				g.answerLLMNR(at+3*time.Millisecond, intruder, src, name, id, intruder)
			}
		}
	}
	// The laptop answers LLMNR for its own name, which is no harm.
	src := g.ask(90*time.Second, desk1, "alexs-laptop", 0x4200)
	g.answerLLMNR(90*time.Second+2*time.Millisecond, laptop, src, "alexs-laptop", 0x4200, laptop)
}

// attacks are what the intruder, the discovery tool and the broken sensor
// do.
func (g *gen) attacks() {
	// The intruder claims the NAS's name with a tool that leaves the hop
	// limit at 64.
	fake := mdnsHost{addr: intruder, name: "storage", svcs: []svc{{"storage", "_smb._tcp", 445, nil}}}
	for at := 260 * time.Second; at < Length; at += 60 * time.Second {
		g.send(at, netip.AddrPortFrom(intruder, dns.PortMDNS), mdnsGroup, 64, fake.announcement().Marshal())
	}
	// A discovery tool on a desk sweeps for every device, forty times in
	// ten seconds.
	for i := range 40 {
		at := 330*time.Second + time.Duration(i)*250*time.Millisecond
		g.send(at, netip.AddrPortFrom(tool, 50100), ssdpGroup, 4, ssdp.NewSearch("ssdp:all", 1).Marshal())
	}
	g.search(340*time.Second, tool, ssdpGroup, "ssdp:all", devices)
	// A sensor with broken firmware.
	for i, b := range [][]byte{{0x00, 0x01, 0x84}, {0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x3f, 'x'}, []byte("NOTIFY * HTTP/1.1\r\nbroken")} {
		dst := mdnsGroup
		if i == 2 {
			dst = ssdpGroup
		}
		g.send(time.Duration(i)*120*time.Second+75*time.Second, netip.AddrPortFrom(sensor, dst.Port()), dst, 0, b)
	}
}

// outside is a host on the internet searching the router through a port
// forward, and the router answering it.
func (g *gen) outside() {
	for i := range 5 {
		g.search(380*time.Second+time.Duration(i)*7*time.Second, outsider, netip.AddrPortFrom(gateway, ssdp.Port), "ssdp:all", devices)
	}
}

// noiseTraffic is other UDP on the same mirror port, which lanternfish
// skips.
func (g *gen) noiseTraffic() {
	for i := range 30 {
		at := time.Duration(i)*16*time.Second + 700*time.Millisecond
		q := netip.AddrPortFrom(laptop, g.nextPort())
		resolver := netip.AddrPortFrom(gateway, 53)
		g.send(at, q, resolver, 64, []byte("query "+strconv.Itoa(i)))
		g.send(at+2*time.Millisecond, resolver, q, 64, []byte("answer "+strconv.Itoa(i)))
	}
}

// WritePcap writes the demo capture as a classic pcap file and returns the
// number of frames written.
func WritePcap(w io.Writer) (int, error) {
	pw, err := pcap.NewWriter(w, pcap.LinkEthernet)
	if err != nil {
		return 0, err
	}
	frames := Frames()
	for _, f := range frames {
		if err := pw.Write(Start.Add(f.At), f.Data); err != nil {
			return 0, err
		}
	}
	return len(frames), nil
}

// Replay hands the demo frames to fn in step with a host running speed
// times faster than real time, returning after the last frame or when ctx
// is done. It is the live source for the panel's demo mode.
func Replay(ctx context.Context, speed float64, fn func(pcap.Packet)) {
	if speed <= 0 {
		speed = 1
	}
	begin := time.Now()
	for _, f := range Frames() {
		due := begin.Add(time.Duration(float64(f.At) / speed))
		if wait := time.Until(due); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		fn(pcap.Packet{Time: Start.Add(f.At), Data: f.Data, OrigLen: len(f.Data), Link: pcap.LinkEthernet})
	}
}
