// Package dns reads and writes the DNS messages that multicast DNS
// (RFC 6762, with DNS-SD from RFC 6763) and LLMNR (RFC 4795) carry. Both
// use the wire format of ordinary DNS: a header, questions and three
// sections of records, with names that may point back into the message.
// The package decodes the records service discovery uses and keeps the
// others as raw data.
package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Ports and groups of the two protocols.
const (
	PortMDNS  = 5353
	PortLLMNR = 5355
)

// Multicast groups of the two protocols.
var (
	MDNSv4  = netip.MustParseAddr("224.0.0.251")
	MDNSv6  = netip.MustParseAddr("ff02::fb")
	LLMNRv4 = netip.MustParseAddr("224.0.0.252")
	LLMNRv6 = netip.MustParseAddr("ff02::1:3")
)

// Type is a record type.
type Type uint16

// Record types service discovery uses.
const (
	TypeA     Type = 1
	TypeNS    Type = 2
	TypeCNAME Type = 5
	TypePTR   Type = 12
	TypeHINFO Type = 13
	TypeTXT   Type = 16
	TypeAAAA  Type = 28
	TypeSRV   Type = 33
	TypeOPT   Type = 41
	TypeNSEC  Type = 47
	TypeANY   Type = 255
)

var typeNames = map[Type]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypePTR: "PTR", TypeHINFO: "HINFO", TypeTXT: "TXT",
	TypeAAAA: "AAAA", TypeSRV: "SRV", TypeOPT: "OPT", TypeNSEC: "NSEC", TypeANY: "ANY",
}

func (t Type) String() string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("TYPE%d", uint16(t))
}

// ClassIN is the Internet class; the top bit of a class is the unicast
// response bit in an mDNS question and the cache flush bit in a record.
const (
	ClassIN  = 1
	topBit   = 0x8000
	maxName  = 255
	maxPtrs  = 64
	maxItems = 512
)

// Header flags.
const (
	flagQR = 0x8000
	flagAA = 0x0400 // the conflict bit, C, in LLMNR
	flagTC = 0x0200
	flagRD = 0x0100 // the tentative bit, T, in LLMNR
)

// Errors of Parse.
var (
	ErrShort = errors.New("dns: message too short")
	ErrName  = errors.New("dns: bad name")
	ErrCount = errors.New("dns: too many records")
)

// Question asks for the records of one name and type.
type Question struct {
	Name string `json:"name"`
	Type Type   `json:"type"`
	// Unicast is the mDNS QU bit: the asker wants the answer sent to it
	// directly rather than to the group.
	Unicast bool `json:"unicast,omitempty"`
}

// Record is a resource record, with the data of the common types decoded.
type Record struct {
	Name string `json:"name"`
	Type Type   `json:"type"`
	// Flush is the mDNS cache flush bit: this record replaces every other
	// of its name and type.
	Flush bool   `json:"flush,omitempty"`
	TTL   uint32 `json:"ttl"`
	// Addr holds an A or AAAA record's address.
	Addr netip.Addr `json:"addr,omitzero"`
	// Target is the name a PTR, CNAME, NS or SRV record points to.
	Target string `json:"target,omitempty"`
	// Priority, Weight and Port are an SRV record's.
	Priority uint16 `json:"priority,omitempty"`
	Weight   uint16 `json:"weight,omitempty"`
	Port     uint16 `json:"port,omitempty"`
	// Text holds the strings of a TXT record, or the CPU and OS of HINFO.
	Text []string `json:"text,omitempty"`
	// Data is the raw data of a type not decoded here.
	Data []byte `json:"-"`
}

// Message is one DNS message.
type Message struct {
	ID         uint16
	Flags      uint16
	Questions  []Question
	Answers    []Record
	Authority  []Record
	Additional []Record
}

// Response reports whether the message is an answer.
func (m Message) Response() bool { return m.Flags&flagQR != 0 }

// Opcode is the kind of query; 0 is a standard one.
func (m Message) Opcode() int { return int(m.Flags>>11) & 0xf }

// Rcode is the response code; 0 means no error.
func (m Message) Rcode() int { return int(m.Flags & 0xf) }

// Truncated reports the TC bit.
func (m Message) Truncated() bool { return m.Flags&flagTC != 0 }

// Conflict reports the LLMNR C bit, set by a responder that knows the name
// is not unique; in mDNS the same bit is AA.
func (m Message) Conflict() bool { return m.Flags&flagAA != 0 }

// Tentative reports the LLMNR T bit, set while a responder is still
// checking that its name is unique.
func (m Message) Tentative() bool { return m.Flags&flagRD != 0 }

// Records returns the answer, authority and additional sections together.
func (m Message) Records() []Record {
	out := make([]Record, 0, len(m.Answers)+len(m.Authority)+len(m.Additional))
	out = append(out, m.Answers...)
	out = append(out, m.Authority...)
	return append(out, m.Additional...)
}

type reader struct {
	b   []byte
	off int
}

// name reads a possibly compressed name starting at r.off.
func (r *reader) name() (string, error) {
	var labels []string
	off, jumped, ptrs, size := r.off, false, 0, 0
	for {
		if off >= len(r.b) {
			return "", ErrShort
		}
		n := int(r.b[off])
		switch {
		case n == 0:
			if !jumped {
				r.off = off + 1
			}
			return strings.Join(labels, "."), nil
		case n&0xc0 == 0xc0:
			if off+1 >= len(r.b) {
				return "", ErrShort
			}
			ptrs++
			if ptrs > maxPtrs {
				return "", fmt.Errorf("%w: pointer loop", ErrName)
			}
			if !jumped {
				r.off = off + 2
			}
			jumped = true
			off = int(binary.BigEndian.Uint16(r.b[off:]) & 0x3fff)
		case n&0xc0 != 0:
			return "", fmt.Errorf("%w: label type %#x", ErrName, n&0xc0)
		default:
			if off+1+n > len(r.b) {
				return "", ErrShort
			}
			size += n + 1
			if size > maxName {
				return "", fmt.Errorf("%w: longer than %d bytes", ErrName, maxName)
			}
			labels = append(labels, escape(r.b[off+1:off+1+n]))
			off += 1 + n
		}
	}
}

// escape writes a label so that dots and backslashes inside it survive
// joining, and bytes that do not print as \DDD.
func escape(l []byte) string {
	var sb strings.Builder
	for _, c := range l {
		switch {
		case c == '.' || c == '\\':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		case c < 0x20 || c == 0x7f:
			fmt.Fprintf(&sb, "\\%03d", c)
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// Labels splits a name into its labels, undoing escape.
func Labels(name string) []string {
	if name == "" {
		return nil
	}
	var (
		out []string
		cur []byte
	)
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '\\' && isDigits(name[i+1:min(i+4, len(name))]):
			v := int(name[i+1]-'0')*100 + int(name[i+2]-'0')*10 + int(name[i+3]-'0')
			cur = append(cur, byte(v)) //nolint:gosec // three digits from escape stay below 256
			i += 3
		case c == '\\' && i+1 < len(name):
			cur = append(cur, name[i+1])
			i++
		case c == '.':
			out = append(out, string(cur))
			cur = cur[:0]
		default:
			cur = append(cur, c)
		}
	}
	return append(out, string(cur))
}

func isDigits(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s <= "255"
}

func (r *reader) u16() (uint16, error) {
	if r.off+2 > len(r.b) {
		return 0, ErrShort
	}
	v := binary.BigEndian.Uint16(r.b[r.off:])
	r.off += 2
	return v, nil
}

func (r *reader) question() (Question, error) {
	n, err := r.name()
	if err != nil {
		return Question{}, err
	}
	t, err := r.u16()
	if err != nil {
		return Question{}, err
	}
	c, err := r.u16()
	if err != nil {
		return Question{}, err
	}
	return Question{Name: n, Type: Type(t), Unicast: c&topBit != 0}, nil
}

func (r *reader) record() (Record, error) {
	n, err := r.name()
	if err != nil {
		return Record{}, err
	}
	if r.off+10 > len(r.b) {
		return Record{}, ErrShort
	}
	h := r.b[r.off:]
	rec := Record{Name: n, Type: Type(binary.BigEndian.Uint16(h)), TTL: binary.BigEndian.Uint32(h[4:])}
	class := binary.BigEndian.Uint16(h[2:])
	rec.Flush = class&topBit != 0 && rec.Type != TypeOPT
	size := int(binary.BigEndian.Uint16(h[8:]))
	r.off += 10
	if r.off+size > len(r.b) {
		return Record{}, ErrShort
	}
	data := r.b[r.off : r.off+size]
	start := r.off
	r.off += size
	switch rec.Type {
	case TypeA, TypeAAAA:
		if a, ok := netip.AddrFromSlice(data); ok && (len(data) == 4) == (rec.Type == TypeA) {
			rec.Addr = a
		} else {
			return Record{}, fmt.Errorf("dns: %s record of %d bytes", rec.Type, size)
		}
	case TypePTR, TypeCNAME, TypeNS:
		sub := reader{b: r.b, off: start}
		if rec.Target, err = sub.name(); err != nil {
			return Record{}, err
		}
	case TypeSRV:
		if size < 7 {
			return Record{}, ErrShort
		}
		rec.Priority = binary.BigEndian.Uint16(data)
		rec.Weight = binary.BigEndian.Uint16(data[2:])
		rec.Port = binary.BigEndian.Uint16(data[4:])
		sub := reader{b: r.b, off: start + 6}
		if rec.Target, err = sub.name(); err != nil {
			return Record{}, err
		}
	case TypeTXT, TypeHINFO:
		for i := 0; i < len(data); {
			l := int(data[i])
			if i+1+l > len(data) {
				return Record{}, ErrShort
			}
			rec.Text = append(rec.Text, string(data[i+1:i+1+l]))
			i += 1 + l
		}
	default:
		rec.Data = append([]byte(nil), data...)
	}
	return rec, nil
}

// Parse decodes a message.
func Parse(b []byte) (Message, error) {
	if len(b) < 12 {
		return Message{}, ErrShort
	}
	m := Message{ID: binary.BigEndian.Uint16(b), Flags: binary.BigEndian.Uint16(b[2:])}
	count := func(i int) int { return int(binary.BigEndian.Uint16(b[4+2*i:])) }
	questions := count(0)
	sections := []struct {
		n   int
		dst *[]Record
	}{{count(1), &m.Answers}, {count(2), &m.Authority}, {count(3), &m.Additional}}
	total := questions
	for _, sec := range sections {
		total += sec.n
	}
	if total > maxItems {
		return Message{}, fmt.Errorf("%w: %d", ErrCount, total)
	}
	r := reader{b: b, off: 12}
	for range questions {
		q, err := r.question()
		if err != nil {
			return Message{}, err
		}
		m.Questions = append(m.Questions, q)
	}
	for _, sec := range sections {
		for range sec.n {
			rec, err := r.record()
			if err != nil {
				return Message{}, err
			}
			*sec.dst = append(*sec.dst, rec)
		}
	}
	return m, nil
}

// Response bits for building messages.
const (
	// FlagResponse marks an answer.
	FlagResponse uint16 = flagQR
	// FlagAuthoritative is AA in mDNS and the conflict bit in LLMNR.
	FlagAuthoritative uint16 = flagAA
)

func putName(b []byte, name string) []byte {
	for _, l := range Labels(name) {
		if l == "" {
			continue
		}
		if len(l) > 63 {
			l = l[:63]
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// Marshal encodes the message, without compressing names.
func (m Message) Marshal() []byte {
	b := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(b, m.ID)
	binary.BigEndian.PutUint16(b[2:], m.Flags)
	for i, n := range []int{len(m.Questions), len(m.Answers), len(m.Authority), len(m.Additional)} {
		binary.BigEndian.PutUint16(b[4+2*i:], uint16(min(n, 0xffff))) //nolint:gosec // bounded above
	}
	for _, q := range m.Questions {
		b = putName(b, q.Name)
		class := uint16(ClassIN)
		if q.Unicast {
			class |= topBit
		}
		b = binary.BigEndian.AppendUint16(b, uint16(q.Type))
		b = binary.BigEndian.AppendUint16(b, class)
	}
	for _, sec := range [][]Record{m.Answers, m.Authority, m.Additional} {
		for _, r := range sec {
			b = r.marshal(b)
		}
	}
	return b
}

func (r Record) marshal(b []byte) []byte {
	b = putName(b, r.Name)
	class := uint16(ClassIN)
	if r.Flush {
		class |= topBit
	}
	b = binary.BigEndian.AppendUint16(b, uint16(r.Type))
	b = binary.BigEndian.AppendUint16(b, class)
	b = binary.BigEndian.AppendUint32(b, r.TTL)
	var data []byte
	switch r.Type {
	case TypeA, TypeAAAA:
		data = r.Addr.AsSlice()
	case TypePTR, TypeCNAME, TypeNS:
		data = putName(nil, r.Target)
	case TypeSRV:
		data = binary.BigEndian.AppendUint16(data, r.Priority)
		data = binary.BigEndian.AppendUint16(data, r.Weight)
		data = binary.BigEndian.AppendUint16(data, r.Port)
		data = putName(data, r.Target)
	case TypeTXT, TypeHINFO:
		for _, t := range r.Text {
			if len(t) > 255 {
				t = t[:255]
			}
			data = append(data, byte(len(t)))
			data = append(data, t...)
		}
	default:
		data = r.Data
	}
	b = binary.BigEndian.AppendUint16(b, uint16(min(len(data), 0xffff))) //nolint:gosec // bounded above
	return append(b, data...)
}

// Canonical lowers a name and drops a trailing dot, for comparing names.
func Canonical(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }

// Host strips the ".local" of an mDNS host name, so "Printer.local" and
// the LLMNR name "printer" compare equal.
func Host(name string) string { return strings.TrimSuffix(Canonical(name), ".local") }

// Service splits a DNS-SD name such as "Office Printer._ipp._tcp.local"
// into the instance, the service type and the domain. A name without a
// service type gives ok false. The instance comes back unescaped, as
// people read it.
func Service(name string) (instance, service, domain string, ok bool) {
	ls := Labels(Canonical(name))
	orig := Labels(strings.TrimSuffix(name, "."))
	for i := 0; i+1 < len(ls); i++ {
		if strings.HasPrefix(ls[i], "_") && (ls[i+1] == "_tcp" || ls[i+1] == "_udp") {
			return strings.Join(orig[:i], "."), ls[i] + "." + ls[i+1], strings.Join(ls[i+2:], "."), true
		}
	}
	return "", "", "", false
}

// Browse is the name a DNS-SD browser asks to list every service type.
const Browse = "_services._dns-sd._udp.local"
