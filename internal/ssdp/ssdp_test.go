package ssdp

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const (
	usn    = "uuid:5f9ec1b3-ed5f-4a8b-9c2d-000000000011::urn:schemas-upnp-org:device:MediaServer:1"
	server = "Linux/5.10 UPnP/1.0 MiniDLNA/1.3.0"
)

func TestRoundTrip(t *testing.T) {
	for _, m := range []Message{
		NewSearch("ssdp:all", 2),
		NewNotify("urn:schemas-upnp-org:device:MediaServer:1", usn, "http://192.0.2.11:8200/rootDesc.xml", server, 1800),
		NewBye("upnp:rootdevice", "uuid:abc::upnp:rootdevice"),
		NewResponse("upnp:rootdevice", usn, "http://192.0.2.11:8200/rootDesc.xml", server, 1800),
	} {
		got, err := Parse(m.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, m) {
			t.Fatalf("got  %+v\nwant %+v", got, m)
		}
	}
	b := string(NewSearch("ssdp:all", 2).Marshal())
	if !strings.HasPrefix(b, "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN:") || !strings.HasSuffix(b, "\r\n\r\n") {
		t.Fatalf("%q", b)
	}
	if s := string((Message{Kind: Response, Status: 404, Headers: map[string]string{}}).Marshal()); s != "HTTP/1.1 404 Status\r\n\r\n" {
		t.Fatalf("%q", s)
	}
}

func TestFields(t *testing.T) {
	n := NewNotify("urn:schemas-upnp-org:device:MediaServer:1", usn, "http://192.0.2.11:8200/rootDesc.xml", server, 1800)
	if n.Kind.String() != "notify" || n.Target() != "urn:schemas-upnp-org:device:MediaServer:1" || n.Bye() || n.MaxAge() != 1800 {
		t.Fatalf("%+v", n)
	}
	if a, ok := n.LocationHost(); !ok || a != netip.MustParseAddr("192.0.2.11") {
		t.Fatal(a, ok)
	}
	s := NewSearch("upnp:rootdevice", 3)
	if s.Kind.String() != "search" || s.Target() != "upnp:rootdevice" || s.MX() != 3 || s.MaxAge() != 0 {
		t.Fatalf("%+v", s)
	}
	if !NewBye("nt", "usn").Bye() || Response.String() != "response" || Kind(0).String() != "unknown" {
		t.Fatal("kinds")
	}
	m := Message{Headers: map[string]string{"CACHE-CONTROL": "no-cache, max-age = 60", "MX": "x", "LOCATION": "http://[2001:db8:1::5]:80/d.xml"}}
	if m.MaxAge() != 60 || m.MX() != 0 {
		t.Fatal(m.MaxAge(), m.MX())
	}
	if a, ok := m.LocationHost(); !ok || a != netip.MustParseAddr("2001:db8:1::5") {
		t.Fatal(a, ok)
	}
	for _, loc := range []string{"", "http://printer.local/d.xml", "::bad url", "http://192.0.2.4:80/x"} {
		m.Headers["LOCATION"] = loc
		a, ok := m.LocationHost()
		if ok != (loc == "http://192.0.2.4:80/x") || (ok && a != netip.MustParseAddr("192.0.2.4")) {
			t.Errorf("%q: %v %v", loc, a, ok)
		}
	}
}

func TestParseLenient(t *testing.T) {
	m, err := Parse([]byte("NOTIFY * HTTP/1.0\nhost:239.255.255.250:1900\nnt :  upnp:rootdevice  \nNTS: ssdp:alive\n\nbody is ignored"))
	if err != nil || m.Get("nt") != "upnp:rootdevice" || m.Get("HOST") != "239.255.255.250:1900" || len(m.Headers) != 3 {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestParseErrors(t *testing.T) {
	many := "NOTIFY * HTTP/1.1\r\n"
	for i := range 70 {
		many += "X-" + strings.Repeat("A", i+1) + ": 1\r\n"
	}
	for name, c := range map[string]struct {
		b    string
		want error
	}{
		"empty":       {"", ErrNotSSDP},
		"get":         {"GET / HTTP/1.1\r\n\r\n", ErrNotSSDP},
		"bare status": {"HTTP/1.1\r\n\r\n", ErrNotSSDP},
		"bad status":  {"HTTP/1.1 abc OK\r\n\r\n", ErrNotSSDP},
		"low status":  {"HTTP/1.1 42 OK\r\n\r\n", ErrNotSSDP},
		"no colon":    {"M-SEARCH * HTTP/1.1\r\nthis line has no colon and is rather long indeed\r\n\r\n", ErrNotSSDP},
		"big":         {"NOTIFY * HTTP/1.1\r\n" + strings.Repeat("x", 9000), ErrTooBig},
		"many":        {many, ErrTooBig},
	} {
		if _, err := Parse([]byte(c.b)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNames(t *testing.T) {
	if UUID(usn) != "5f9ec1b3-ed5f-4a8b-9c2d-000000000011" || UUID(" UUID:ABC ") != "abc" {
		t.Fatal(UUID(usn))
	}
	for target, want := range map[string]string{
		"urn:schemas-upnp-org:device:MediaServer:1":           "MediaServer",
		"urn:schemas-upnp-org:service:ContentDirectory:1":     "ContentDirectory",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1": "InternetGatewayDevice",
		"upnp:rootdevice": "upnp:rootdevice",
		"uuid:abc":        "uuid:abc",
		"urn:dial-multiscreen-org:service:dial:1":         "dial",
		"urn:schemas-wifialliance-org:device:WFADevice:1": "WFADevice",
		"urn:schemas-upnp-org:other:Thing:1":              "urn:schemas-upnp-org:other:Thing:1",
	} {
		if got := DeviceType(target); got != want {
			t.Errorf("%s: %s", target, got)
		}
	}
	if !IsDevice("urn:schemas-upnp-org:device:MediaServer:1") || IsDevice("urn:schemas-upnp-org:service:ContentDirectory:1") || IsDevice("upnp:rootdevice") {
		t.Fatal("IsDevice")
	}
}

func TestProducts(t *testing.T) {
	got := Products("Linux/3.4 UPnP/1.0 Portable SDK for UPnP devices/1.6.6")
	want := []Product{{"Linux", "3.4"}, {"UPnP", "1.0"}, {"Portable SDK for UPnP devices", "1.6.6"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	if got := Products("OS/1, UPnP/1.1, Camera/2.0b"); len(got) != 3 || got[2].Version != "2.0b" {
		t.Fatalf("%+v", got)
	}
	if Products("no tokens here") != nil {
		t.Fatal("no tokens")
	}
}

func TestOlder(t *testing.T) {
	for _, c := range []struct {
		v, w string
		want bool
	}{
		{"1.6.6", "1.6.18", true},
		{"1.6.18", "1.6.18", false},
		{"1.6.19", "1.6.18", false},
		{"1.6", "1.6.18", true},
		{"1.14.0", "1.6.18", false},
		{"1.3a", "1.4", true},
		{"2", "1.4", false},
	} {
		if Older(c.v, c.w) != c.want {
			t.Errorf("%s < %s", c.v, c.w)
		}
	}
}

func TestVulnerable(t *testing.T) {
	p, s, ok := Vulnerable("Linux/3.4 UPnP/1.0 Portable SDK for UPnP devices/1.6.6")
	if !ok || p.Version != "1.6.6" || s.Fixed != "1.6.18" || !strings.Contains(s.Why, "CVE-2012-5958") {
		t.Fatal(p, s, ok)
	}
	if _, s, ok := Vulnerable("router UPnP/1.0 miniupnpd/1.0"); !ok || s.Match != "miniupnpd" {
		t.Fatal(s, ok)
	}
	for _, srv := range []string{server, "Linux/5.4 UPnP/1.0 libupnp/1.14.18", "OpenWRT/23 UPnP/1.1 MiniUPnPd/2.3.3", ""} {
		if _, _, ok := Vulnerable(srv); ok {
			t.Errorf("%s flagged", srv)
		}
	}
}
