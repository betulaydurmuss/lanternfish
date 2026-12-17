package ssdp

import (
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
