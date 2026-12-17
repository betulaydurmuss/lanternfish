package dns

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	m := Message{
		Flags:     FlagResponse | FlagAuthoritative,
		Questions: []Question{{Name: "_ipp._tcp.local", Type: TypePTR, Unicast: true}},
		Answers: []Record{
			{Name: "_ipp._tcp.local", Type: TypePTR, TTL: 4500, Target: "Office Printer._ipp._tcp.local"},
			{Name: "Office Printer._ipp._tcp.local", Type: TypeSRV, Flush: true, TTL: 120, Priority: 1, Weight: 2, Port: 631, Target: "office-printer.local"},
			{Name: "Office Printer._ipp._tcp.local", Type: TypeTXT, Flush: true, TTL: 4500, Text: []string{"txtvers=1", "rp=ipp/print", ""}},
		},
		Authority: []Record{{Name: "office-printer.local", Type: TypeHINFO, TTL: 120, Text: []string{"ARM", "Linux"}}},
		Additional: []Record{
			{Name: "office-printer.local", Type: TypeA, Flush: true, TTL: 120, Addr: netip.MustParseAddr("192.0.2.10")},
			{Name: "office-printer.local", Type: TypeAAAA, Flush: true, TTL: 120, Addr: netip.MustParseAddr("2001:db8:1::10")},
			{Name: "office-printer.local", Type: TypeNSEC, TTL: 120, Data: []byte{0xc0, 0x0c, 0, 4, 0x40, 0, 0, 8}},
			{Name: "alias.local", Type: TypeCNAME, TTL: 10, Target: "office-printer.local"},
		},
	}
	got, err := Parse(m.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, m) {
		t.Fatalf("got  %+v\nwant %+v", got, m)
	}
	if !got.Response() || !got.Conflict() || got.Truncated() || got.Tentative() || got.Opcode() != 0 || got.Rcode() != 0 {
		t.Fatalf("flags %#x", got.Flags)
	}
	if n := len(got.Records()); n != 8 {
		t.Fatal(n)
	}
	q := Message{ID: 7, Flags: 0x0300 | 0x0003 | 2<<11}
	if q.Response() || !q.Truncated() || !q.Tentative() || q.Rcode() != 3 || q.Opcode() != 2 {
		t.Fatal("query flags")
	}
}

// header writes a message header with the given counts.
func header(counts ...uint16) []byte {
	b := make([]byte, 12)
	for i, c := range counts {
		binary.BigEndian.PutUint16(b[4+2*i:], c)
	}
	return b
}

func TestCompression(t *testing.T) {
	b := header(1, 1)
	b = append(b, 7, 'p', 'r', 'i', 'n', 't', 'e', 'r', 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 1, 0, 1)
	// The answer's name points at the question's; its PTR data points into
	// the middle of it, at "local".
	b = append(b, 0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 60, 0, 6, 3, 'w', 'e', 'b', 0xc0, 20)
	m, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.Questions[0].Name != "printer.local" || m.Answers[0].Name != "printer.local" || m.Answers[0].Target != "web.local" {
		t.Fatalf("%+v", m)
	}
}

func TestBadMessages(t *testing.T) {
	loop := append(header(1), 0xc0, 12, 0, 1, 0, 1)
	label := append(header(1), 0x40, 0, 0, 1, 0, 1)
	long := header(1)
	for range 5 {
		long = append(long, 63)
		long = append(long, strings.Repeat("a", 63)...)
	}
	long = append(long, 0, 0, 1, 0, 1)
	cutLabel := append(header(1), 9, 'a')
	cutPtr := append(header(1), 0xc0)
	noType := append(header(1), 0, 0)
	noClass := append(header(1), 0, 0, 1)
	cutRec := append(header(0, 1), 0, 0, 1, 0, 1)
	cutData := append(header(0, 1), 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0)
	badA := append(header(0, 1), 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 3, 192, 0, 2)
	badSRV := append(header(0, 1), 0, 0, 33, 0, 1, 0, 0, 0, 1, 0, 3, 0, 0, 0)
	badSRVName := append(header(0, 1), 0, 0, 33, 0, 1, 0, 0, 0, 1, 0, 7, 0, 0, 0, 0, 0, 80, 9)
	badPTR := append(header(0, 1), 0, 0, 12, 0, 1, 0, 0, 0, 1, 0, 1, 5)
	badTXT := append(header(0, 1), 0, 0, 16, 0, 1, 0, 0, 0, 1, 0, 2, 5, 'a')
	many := header(300, 300)
	for name, c := range map[string]struct {
		b    []byte
		want error
	}{
		"empty":        {nil, ErrShort},
		"loop":         {loop, ErrName},
		"label type":   {label, ErrName},
		"long":         {long, ErrName},
		"cut label":    {cutLabel, ErrShort},
		"cut pointer":  {cutPtr, ErrShort},
		"no type":      {noType, ErrShort},
		"no class":     {noClass, ErrShort},
		"cut record":   {cutRec, ErrShort},
		"cut data":     {cutData, ErrShort},
		"bad A":        {badA, nil},
		"bad SRV":      {badSRV, ErrShort},
		"bad SRV name": {badSRVName, ErrShort},
		"bad PTR":      {badPTR, ErrShort},
		"bad TXT":      {badTXT, ErrShort},
		"many":         {many, ErrCount},
		"cut question": {header(2), ErrShort},
	} {
		_, err := Parse(c.b)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLabels(t *testing.T) {
	raw := header(0, 1)
	raw = append(raw, 16)
	raw = append(raw, "Living Room.TV\\\x01"...)
	raw = append(raw, 5, '_', 'h', 't', 't', 'p', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 9)
	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	name := got.Answers[0].Name
	if name != `Living Room\.TV\\\001._http._tcp.local` {
		t.Fatal(name)
	}
	ls := Labels(name)
	if len(ls) != 4 || ls[0] != "Living Room.TV\\\x01" {
		t.Fatalf("%q", ls)
	}
	again, err := Parse(got.Marshal())
	if err != nil || again.Answers[0].Name != name {
		t.Fatal(again, err)
	}
	if Labels("") != nil || len(Labels("a.")) != 2 || Labels(`x\999`)[0] != "x999" || Labels(`end\`)[0] != "end\\" {
		t.Fatal("edge labels")
	}
	inst, svc, dom, ok := Service(name)
	if !ok || inst != "Living Room.TV\\\x01" || svc != "_http._tcp" || dom != "local" {
		t.Fatal(inst, svc, dom, ok)
	}
	long := strings.Repeat("b", 80) + ".local"
	if p, err := Parse((Message{Questions: []Question{{Name: long, Type: TypeA}}}).Marshal()); err != nil || len(Labels(p.Questions[0].Name)[0]) != 63 {
		t.Fatal(p, err)
	}
}

func TestNames(t *testing.T) {
	if Canonical("Printer.Local.") != "printer.local" || Host("Printer.local") != "printer" || Host("WPAD") != "wpad" {
		t.Fatal("canonical")
	}
	for name, want := range map[string][3]string{
		"Office Printer._ipp._tcp.local.": {"Office Printer", "_ipp._tcp", "local"},
		"_ipp._tcp.local":                 {"", "_ipp._tcp", "local"},
		"_printer._sub._http._tcp.local":  {"_printer._sub", "_http._tcp", "local"},
		"nas._smb._tcp.example.org":       {"nas", "_smb._tcp", "example.org"},
	} {
		i, s, d, ok := Service(name)
		if !ok || [3]string{i, s, d} != want {
			t.Errorf("%s: %q %q %q", name, i, s, d)
		}
	}
	if _, _, _, ok := Service("printer.local"); ok {
		t.Fatal("host name is no service")
	}
	if TypeSRV.String() != "SRV" || Type(99).String() != "TYPE99" {
		t.Fatal("type names")
	}
}

func TestLongText(t *testing.T) {
	r := Record{Name: "t.local", Type: TypeTXT, Text: []string{strings.Repeat("k", 300)}}
	m, err := Parse((Message{Answers: []Record{r}}).Marshal())
	if err != nil || len(m.Answers[0].Text[0]) != 255 {
		t.Fatal(err)
	}
}
