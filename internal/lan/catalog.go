package lan

// Levels of a finding.
const (
	Info = "info"
	Warn = "warn"
	Bad  = "bad"
)

// Rank orders levels: bad above warn above info.
func Rank(level string) int {
	switch level {
	case Bad:
		return 3
	case Warn:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Kinds of subject a finding is about.
const (
	KindHost    = "host"
	KindName    = "name"
	KindService = "service"
	KindDevice  = "device"
	KindNet     = "network"
)

// Check describes one kind of finding.
type Check struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Title string `json:"title"`
	// Why says what the finding means and why it matters.
	Why string `json:"why"`
	// Fix says what to do about it.
	Fix string `json:"fix"`
	// Policy is set on checks that run only with a policy.
	Policy bool `json:"policy,omitempty"`
}

// Checks is every finding lanternfish can raise, worst first.
var Checks = []Check{
	{"name-poisoner", Bad, "Answers lookups for names it does not own",
		"One host answered LLMNR lookups for several different names, each time with its own address. That is what Responder and similar tools do: a client that mistypes a share or looks up a name the DNS server does not know is sent to the attacker, and sends it its Windows credentials.",
		"Find the host by its MAC address and take it off the network. Turn LLMNR off on clients (group policy: 'Turn off multicast name resolution') and NetBIOS name service with it, and require SMB signing.", false},
	{"wpad-answered", Bad, "Someone answered a WPAD lookup",
		"A host answered a lookup for 'wpad'. A client that finds a WPAD host fetches its proxy settings from it, so whoever answers can send that client's web traffic through itself.",
		"Unless this host really serves proxy settings, treat it as hostile. Add a 'wpad' entry to the DNS server so lookups never fall through to LLMNR or mDNS, or turn off automatic proxy discovery.", false},
	{"name-conflict", Bad, "Two hosts claim one name",
		"Two hosts announced or answered for the same name with different addresses. Clients go to whichever answered last. It happens when two devices are given one name, and it is how an attacker on the link takes over a name such as a file server's.",
		"Look at both hosts. Rename the one that should not have the name; if neither should, treat the newer one as hostile.", false},
	{"name-hijack", Bad, "Name claimed from an address the policy does not give it",
		"A host announced or answered for a name the policy assigns to other addresses. Clients that resolve the name may be sent to it.",
		"If the host has moved, update the policy. Otherwise find the host by its MAC address and remove it.", true},
	{"reflection", Bad, "Answers discovery from outside the network",
		"A device answered an SSDP or mDNS query that came from an address outside the local network. Discovery protocols send answers much larger than the question, so such devices are used to reflect floods at forged source addresses, and the answers tell outsiders what is on the network.",
		"Block UDP 1900 and 5353 at the edge of the network, and turn off UPnP on the router's WAN side. Check that the device is not reachable from the internet through port forwarding.", false},
	{"upnp-old-stack", Bad, "UPnP stack with known holes",
		"A device announced a UPnP library older than the release that fixed well-known remote holes, in its SERVER header. Anyone on the network, and anyone outside if the port is exposed, can crash it or run code on it.",
		"Update the device's firmware. If there is no update, turn UPnP off on it, or move it to a network of its own.", false},
	{"wpad-lookup", Warn, "Looks up WPAD with a link-local protocol",
		"A host asked for 'wpad' with LLMNR or mDNS: its DNS server did not know the name, so any host on the link may answer and become its web proxy.",
		"Add a 'wpad' entry to the DNS server, turn off automatic proxy discovery on the host, or turn LLMNR off.", false},
	{"llmnr-forbidden", Warn, "LLMNR in use where the policy turns it off",
		"A host sent LLMNR lookups although the policy says LLMNR is off on this network. The group policy has not reached it, or it is not managed.",
		"Apply the 'Turn off multicast name resolution' group policy to the host, or configure its resolver to stop using LLMNR.", true},
	{"mdns-ttl", Warn, "Multicast DNS answer with a hop limit below 255",
		"Multicast DNS answers are sent with a TTL or hop limit of 255, so a receiver can tell they come from the link. This host's answers arrived with a lower value: they passed through a router, or were crafted by a tool that does not set it.",
		"Look at what the host is. A reflector or a misconfigured gateway forwarding mDNS between networks should be fixed; a tool on a workstation should be removed.", false},
	{"location-elsewhere", Warn, "Device description hosted on another address",
		"A device's SSDP LOCATION points at a different address from the one that sent the announcement. Control points fetch the description from there, so the other address decides what the device appears to be and where its controls go.",
		"Check what serves that address. A forged announcement pointing at an attacker's host is how fake devices are planted on a network.", false},
	{"search-flood", Warn, "Floods the network with SSDP searches",
		"A host sent many M-SEARCH requests in a short time. Discovery tools and network scanners do this, and every device on the link must answer each one.",
		"Find out what runs on the host. A scanner should be known and expected; a misbehaving app should be fixed or limited.", false},
	{"denied-service", Warn, "Advertises a service the policy forbids",
		"A host advertised a service type the policy lists with deny-service.",
		"Turn the service off on the host, or stop it being advertised, and update the policy if it is now allowed.", true},
	{"remote-access", Warn, "Advertises remote access",
		"A host advertised a remote desktop or remote terminal service (VNC, RDP or telnet) to the whole network. These services are a common way in, and are often left with weak or no passwords.",
		"Turn the service off if it is not needed. If it is, require strong authentication and limit who may connect.", false},
	{"llmnr-in-use", Info, "LLMNR in use",
		"Hosts on the network resolve names with LLMNR when DNS fails. Any host on the link can answer those lookups, which is what name poisoning relies on.",
		"Turn LLMNR off on clients and make sure DNS knows every name they need.", false},
	{"upnp-gateway", Info, "Router offers port mapping",
		"A device announced itself as an Internet Gateway Device. Any program on any host of the network can ask it to open ports from the internet, without asking anyone.",
		"Turn UPnP port mapping off on the router unless it is needed, or limit it to the hosts that need it.", false},
	{"owner-names", Info, "Device names say who owns them",
		"Host or service names include a person's name, such as 'Alexs-Laptop'. Everyone on the network, and everyone on a guest network that shares the link, learns who is present and what they carry.",
		"Give devices neutral names, especially laptops and phones that join other networks.", false},
	{"malformed", Info, "Messages that could not be read",
		"Some mDNS, LLMNR or SSDP messages could not be decoded. A few are often cut captures; many from one host are a fuzzer, a broken device or an attack on parsers.",
		"Look at the hosts that sent them. Capture with a larger snap length if the frames were cut.", false},
}

var catalog = func() map[string]Check {
	m := make(map[string]Check, len(Checks))
	for _, c := range Checks {
		m[c.Code] = c
	}
	return m
}()

// CheckFor returns the check of a code.
func CheckFor(code string) Check { return catalog[code] }
