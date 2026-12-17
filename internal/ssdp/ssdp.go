// Package ssdp reads and writes the Simple Service Discovery Protocol
// messages of UPnP: HTTP over UDP to port 1900. Devices announce
// themselves with NOTIFY, control points look for them with M-SEARCH, and
// devices answer a search with an HTTP 200 response. The package also
// reads the product tokens of a SERVER header and compares versions, so
// old UPnP stacks with known holes can be named.
package ssdp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Port is the SSDP port.
const Port = 1900

// Multicast groups of SSDP.
var (
	Group   = netip.MustParseAddr("239.255.255.250")
	GroupV6 = netip.MustParseAddr("ff02::c")
)

// Kind of message.
type Kind int

// Kinds of message.
const (
	Notify Kind = iota + 1
	Search
	Response
)

func (k Kind) String() string {
	switch k {
	case Notify:
		return "notify"
	case Search:
		return "search"
	case Response:
		return "response"
	}
	return "unknown"
}

const (
	maxSize    = 8 << 10
	maxHeaders = 64
)

// Errors of Parse.
var (
	ErrNotSSDP = errors.New("ssdp: not an SSDP message")
	ErrTooBig  = errors.New("ssdp: message too large")
)

// Message is one SSDP message. Header names are kept in upper case.
type Message struct {
	Kind    Kind
	Status  int
	Headers map[string]string
}

// Get returns a header.
func (m Message) Get(name string) string { return m.Headers[strings.ToUpper(name)] }

// Target is what the message is about: NT of a notify, ST of a search or
// a response.
func (m Message) Target() string {
	if m.Kind == Notify {
		return m.Get("NT")
	}
	return m.Get("ST")
}

// Bye reports a notify that says the device is leaving.
func (m Message) Bye() bool {
	return m.Kind == Notify && strings.EqualFold(m.Get("NTS"), "ssdp:byebye")
}

// MaxAge is the max-age of CACHE-CONTROL in seconds, or 0.
func (m Message) MaxAge() int {
	for _, part := range strings.Split(m.Get("CACHE-CONTROL"), ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "max-age") {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				return n
			}
		}
	}
	return 0
}

// MX is how many seconds a search lets devices wait before they answer.
func (m Message) MX() int {
	n, err := strconv.Atoi(strings.TrimSpace(m.Get("MX")))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// LocationHost returns the address in the LOCATION URL, when it is a
// literal address.
func (m Message) LocationHost() (netip.Addr, bool) {
	u, err := url.Parse(m.Get("LOCATION"))
	if err != nil || u.Host == "" {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// Parse decodes a message.
func Parse(b []byte) (Message, error) {
	if len(b) > maxSize {
		return Message{}, ErrTooBig
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 1024), maxSize)
	if !sc.Scan() {
		return Message{}, ErrNotSSDP
	}
	m := Message{Headers: map[string]string{}}
	first := strings.TrimSpace(sc.Text())
	switch {
	case strings.HasPrefix(first, "NOTIFY * HTTP/1."):
		m.Kind = Notify
	case strings.HasPrefix(first, "M-SEARCH * HTTP/1."):
		m.Kind = Search
	case strings.HasPrefix(first, "HTTP/1."):
		f := strings.Fields(first)
		if len(f) < 2 {
			return Message{}, ErrNotSSDP
		}
		code, err := strconv.Atoi(f[1])
		if err != nil || code < 100 || code > 599 {
			return Message{}, fmt.Errorf("%w: status %q", ErrNotSSDP, f[1])
		}
		m.Kind, m.Status = Response, code
	default:
		return Message{}, ErrNotSSDP
	}
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return Message{}, fmt.Errorf("%w: header line %q", ErrNotSSDP, trim(line))
		}
		if len(m.Headers) >= maxHeaders {
			return Message{}, fmt.Errorf("%w: more than %d headers", ErrTooBig, maxHeaders)
		}
		m.Headers[strings.ToUpper(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return m, nil
}

func trim(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

// Marshal encodes the message with its headers in a stable order.
func (m Message) Marshal() []byte {
	var b bytes.Buffer
	switch m.Kind {
	case Notify:
		b.WriteString("NOTIFY * HTTP/1.1\r\n")
	case Search:
		b.WriteString("M-SEARCH * HTTP/1.1\r\n")
	default:
		fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", m.Status, statusText(m.Status))
	}
	keys := make([]string, 0, len(m.Headers))
	for k := range m.Headers {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		oi, oj := order(keys[i]), order(keys[j])
		if oi != oj {
			return oi < oj
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %s\r\n", k, m.Headers[k])
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

var headerOrder = []string{"HOST", "CACHE-CONTROL", "LOCATION", "MAN", "MX", "NT", "NTS", "ST", "SERVER", "USN"}

func order(k string) int {
	for i, h := range headerOrder {
		if h == k {
			return i
		}
	}
	return len(headerOrder)
}

func statusText(code int) string {
	if code == 200 {
		return "OK"
	}
	return "Status"
}

// UUID returns the device UUID of a USN such as
// "uuid:2f402f80-da50-11e1-9b23-001788000001::upnp:rootdevice".
func UUID(usn string) string {
	u, _, _ := strings.Cut(usn, "::")
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(u)), "uuid:")
}

// DeviceType shortens a target such as
// "urn:schemas-upnp-org:device:MediaServer:1" to "MediaServer". Targets
// that name no device or service, like "upnp:rootdevice", come back as
// they are.
func DeviceType(target string) string {
	parts := strings.Split(target, ":")
	if len(parts) >= 5 && strings.EqualFold(parts[0], "urn") && (parts[2] == "device" || parts[2] == "service") {
		return parts[3]
	}
	return target
}

// IsDevice reports whether a target names a device type, not a service,
// a UUID or the root device.
func IsDevice(target string) bool {
	parts := strings.Split(target, ":")
	return len(parts) >= 5 && strings.EqualFold(parts[0], "urn") && parts[2] == "device"
}

// Product is one token of a SERVER header.
type Product struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

var productRE = regexp.MustCompile(`([^/,]+?)/([^\s,]+)`)

// Products reads a SERVER header such as
// "Linux/3.4 UPnP/1.0 Portable SDK for UPnP devices/1.6.6". Names may
// hold spaces, so each token runs from the end of the last version to the
// next slash.
func Products(server string) []Product {
	var out []Product
	for _, m := range productRE.FindAllStringSubmatch(server, 8) {
		out = append(out, Product{Name: strings.TrimSpace(m[1]), Version: m[2]})
	}
	return out
}

// Older reports whether version v is below w, comparing the numbers of
// dotted versions in turn; letters after a number are ignored.
func Older(v, w string) bool {
	a, b := numbers(v), numbers(w)
	for i := range max(len(a), len(b)) {
		x, y := at(a, i), at(b, i)
		if x != y {
			return x < y
		}
	}
	return false
}

func numbers(v string) []int {
	var out []int
	for _, p := range strings.Split(v, ".") {
		end := 0
		for end < len(p) && p[end] >= '0' && p[end] <= '9' {
			end++
		}
		n, _ := strconv.Atoi(p[:end])
		out = append(out, n)
	}
	return out
}

func at(xs []int, i int) int {
	if i < len(xs) {
		return xs[i]
	}
	return 0
}

// Stack is a UPnP library with known holes below a version.
type Stack struct {
	// Match is a lower-case piece of the product name.
	Match string
	Fixed string
	Why   string
}

// Stacks are the UPnP libraries whose old versions have well-known holes.
var Stacks = []Stack{
	{"portable sdk for upnp", "1.6.18", "libupnp before 1.6.18 overflows a stack buffer on a crafted M-SEARCH (CVE-2012-5958 and its siblings)"},
	{"libupnp", "1.6.18", "libupnp before 1.6.18 overflows a stack buffer on a crafted M-SEARCH (CVE-2012-5958 and its siblings)"},
	{"miniupnpd", "1.4", "MiniUPnPd before 1.4 can be crashed and made to leak memory by crafted requests (CVE-2013-0229, CVE-2013-0230)"},
}

// Vulnerable returns the stack in a SERVER header that is older than its
// fixed version.
func Vulnerable(server string) (Product, Stack, bool) {
	for _, p := range Products(server) {
		name := strings.ToLower(p.Name)
		for _, s := range Stacks {
			if strings.Contains(name, s.Match) && Older(p.Version, s.Fixed) {
				return p, s, true
			}
		}
	}
	return Product{}, Stack{}, false
}

// NewSearch builds an M-SEARCH for a target.
func NewSearch(st string, mx int) Message {
	return Message{Kind: Search, Headers: map[string]string{
		"HOST": "239.255.255.250:1900", "MAN": `"ssdp:discover"`, "MX": strconv.Itoa(mx), "ST": st,
	}}
}

// NewNotify builds an alive announcement.
func NewNotify(nt, usn, location, server string, maxAge int) Message {
	return Message{Kind: Notify, Headers: map[string]string{
		"HOST": "239.255.255.250:1900", "CACHE-CONTROL": "max-age=" + strconv.Itoa(maxAge), "LOCATION": location,
		"NT": nt, "NTS": "ssdp:alive", "SERVER": server, "USN": usn,
	}}
}

// NewBye builds a byebye announcement.
func NewBye(nt, usn string) Message {
	return Message{Kind: Notify, Headers: map[string]string{
		"HOST": "239.255.255.250:1900", "NT": nt, "NTS": "ssdp:byebye", "USN": usn,
	}}
}

// NewResponse builds the answer to a search.
func NewResponse(st, usn, location, server string, maxAge int) Message {
	return Message{Kind: Response, Status: 200, Headers: map[string]string{
		"CACHE-CONTROL": "max-age=" + strconv.Itoa(maxAge), "EXT": "", "LOCATION": location,
		"SERVER": server, "ST": st, "USN": usn,
	}}
}
