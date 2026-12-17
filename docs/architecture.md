# Architecture

lanternfish is one binary in plain Go with no dependencies. A packet goes
through the same steps whether it comes from a file, a file that is still
growing, an upload or the built-in demo.

```mermaid
flowchart TB
    subgraph input
        F[file or stdin] --> PR[pcap.Reader<br/>pcap, pcapng]
        G[growing file] --> FO[pcap.Follow] --> PR
        U[upload] --> PR
        DM[demo.Frames]
    end
    PR --> CA[capture.Capture]
    DM --> CA
    CA --> DE[packet.Decode<br/>link, MAC, IP, UDP]
    DE -->|5353, 5355| DN[dns.Parse<br/>questions, records, compression]
    DE -->|1900| SS[ssdp.Parse<br/>NOTIFY, M-SEARCH, answers]
    DN --> AU[lan.Auditor]
    SS --> AU
    PO[policy.Policy] --> AU
    AU --> V[views<br/>hosts, services, devices,<br/>lookups, activity, findings]
    V --> RP[report<br/>table, json, markdown]
    V --> SV[server<br/>JSON API, SSE, panel]
```

| Package | Role |
|---|---|
| `internal/pcap` | Reads classic pcap and pcapng, both byte orders and every timestamp resolution; `Follow` turns a file being written into a stream; writes pcap for the demo. |
| `internal/packet` | Decodes Ethernet (with VLAN tags), Linux cooked v1 and v2, BSD loopback and raw IP down to UDP, keeping the source MAC and the TTL or hop limit; builds frames with correct checksums for tests and the demo. |
| `internal/dns` | Reads and writes DNS messages as mDNS and LLMNR use them: compressed names with escapes, A, AAAA, PTR, SRV, TXT and HINFO records, the cache-flush and unicast-response bits; splits DNS-SD names into instance, service type and domain. |
| `internal/ssdp` | Reads and writes SSDP messages: NOTIFY alive and byebye, M-SEARCH and their answers; reads UUIDs, device types and the product tokens of SERVER headers, and knows which UPnP libraries have published holes. |
| `internal/policy` | Reads, checks and writes policy files. |
| `internal/lan` | The engine: keeps hosts, name claims, services, devices and lookups, works out the network, guesses what each host is and raises findings. |
| `internal/capture` | Ties a source of frames to an auditor; safe for the server to read while frames arrive. |
| `internal/report` | Writes the views as a table, JSON or Markdown. |
| `internal/server` | The JSON API, the change stream and the embedded panel. |
| `internal/demo` | Eight minutes of an office network with every problem lanternfish knows. |

## From bytes to message

A frame is decoded down to UDP. Anything that is not UDP, not to or from
port 5353, 5355 or 1900, a fragment, cut short or of an unknown link type
is counted by reason and skipped. Port 5353 is read as mDNS, 5355 as
LLMNR, 1900 as SSDP.

DNS names are read label by label. At most 64 compression pointers are
followed, so a loop cannot spin, and a name stops at 255
bytes; a message stops at 512 questions and records in all. Labels may hold
any byte, as DNS-SD instance names do: a dot or backslash inside a label is
escaped, other unprintable bytes are written as `\DDD`. An SSDP message is
at most 8 KiB and 64 headers; header names are compared without case.

A message that cannot be read is counted against the host that sent it
and becomes the `malformed` finding; it never stops the capture.

## Hosts and what they say

A host is a source address. It keeps the MACs it was seen with, how many
messages of each protocol it sent, the names it asked for and those it
answered, and the SSDP search targets it used.

**Claims.** Every mDNS answer or announcement with an A or AAAA record
claims a name for the addresses in it; an LLMNR answer does the same for
the name asked. Names are compared without case and without `.local`.

**Services.** Every PTR record from a service type to an instance, and
every SRV and TXT record of an instance, builds a service: instance, type,
domain, the host that sent it, its target, port and text. An announcement
is counted once per message. A record with TTL 0 means the service said
goodbye.

**Devices.** A NOTIFY or search answer is a device, keyed by the UUID in
its USN, or by the sending address when it has none. It keeps its device
and service types, its LOCATION, its SERVER header and the products in it,
its max-age, and whether it said byebye.

**Lookups.** Every mDNS or LLMNR question that is not a service browse is a
lookup of a name, by protocol. It keeps who asked, how often, and each host
that answered with the addresses it gave.

**The network.** With a policy that names networks, they are the network.
Without one, it is every /24 (IPv4) and /64 (IPv6) from which a host sent
to one of the multicast groups: a host outside can only reach the groups
through a router, so a host that is heard but never sends to a group, such
as the one asking a gateway from the internet, is outside.

**Kind.** A host's kind is guessed from what it offers: printing and
scanning make a printer, file sharing and media servers storage, RTSP a
camera, media renderers and AirPlay media, an Internet Gateway Device a
router. A host that looks names up with LLMNR is a computer. Anything else
is a device.

**Labels.** A host is shown by the name it claims with mDNS, or by the
name its LLMNR answers gave if it answered fewer names than a poisoner
does, or by its UPnP device type, or by its address.

## Findings

Each check is an entry in `internal/lan/catalog.go` with a level, a title,
what it means and what to do. Findings are worked out from the state when
asked, so they are always up to date with what has been read.

- **name-poisoner.** A host answered LLMNR lookups for at least three
  different names (`PoisonNames`). A real host answers for its own name
  only.
- **wpad-answered**, **wpad-lookup.** Any answer to a lookup for `wpad`,
  and any lookup for it over LLMNR or mDNS.
- **name-conflict.** Two or more hosts claimed one name with addresses that
  do not overlap. Hosts whose addresses overlap agree, as a host and the
  sleep proxy answering for it do, and are grouped first.
- **name-hijack.** A host claimed a name the policy holds, from an address
  the policy does not give it.
- **reflection.** A device answered an SSDP search or an mDNS query sent
  from an address outside the network. The finding gives how much it sent
  against how much it was asked, which is the gain a flood would get.
- **upnp-old-stack.** A product token of a SERVER header is a UPnP library
  older than the release that fixed its published holes: libupnp (or
  "Portable SDK for UPnP devices") before 1.6.18, MiniUPnPd before 1.4.
  Versions are compared number by number.
- **llmnr-forbidden**, **llmnr-in-use.** Any LLMNR lookup, against the
  policy's `llmnr off`, or as a note.
- **mdns-ttl.** Multicast DNS is sent with a TTL or hop limit of 255 so a
  receiver can tell it was not routed. Lower values are counted per host.
- **location-elsewhere.** A device's LOCATION names a host other than the
  address that sent it.
- **search-flood.** A host sent at least 30 M-SEARCH requests within 10
  seconds (`SearchBurst`, `SearchWindow`).
- **denied-service**, **remote-access.** A service of a type the policy
  denies, or of VNC, RDP or telnet.
- **upnp-gateway.** A device announced an Internet Gateway Device.
- **owner-names.** A name of a host or service has a possessive, such as
  `Alexs-Laptop` or `Sam's iPhone`.

A host-kind finding marks its subject; the hosts it lists, such as the
victims of a poisoner, are not marked by it.

## Limits

Everything kept is bounded per capture: 4 096 hosts, 8 192 services,
4 096 devices, 8 192 lookups and 2 048 findings. Beyond that, what arrives
is counted as dropped, not stored. The activity strips keep at most 120
steps whatever the length of the capture.

## Policy format

A policy is plain text, one statement per line; `#` starts a comment.

```
network PREFIX...          the subnets of the link
host NAME ADDRESS...       the only addresses that may claim NAME
llmnr on|off               whether LLMNR may be used
deny-service TYPE...       DNS-SD service types that must not be advertised
```

A name is a DNS host name, with or without `.local`, compared without
case. A service type is `_name._tcp` or `_name._udp`. A statement may be
repeated; a network or host listed twice is refused. Any line that cannot be read
stops the load with its file and line number.

## Panel

`lanternfish serve` runs an HTTP server with the panel and a JSON API:

| Route | Returns |
|---|---|
| `GET /api/meta` | version, mode, whether uploads are allowed, the captures |
| `GET /api/captures` | the captures |
| `POST /api/captures?name=` | reads an uploaded capture |
| `GET /api/captures/{id}` | the summary, hosts, services, devices, lookups, activity and findings |
| `GET /api/captures/{id}/hosts/{addr}` | one host with its services, devices, lookups and findings |
| `GET /api/captures/{id}/learn` | a policy drafted from the capture |
| `GET /api/captures/{id}/report?format=` | the audit as text, JSON or Markdown |
| `GET /api/policy`, `POST /api/policy/check` | the policy in force; checks a policy text |
| `GET /api/checks` | every finding lanternfish can raise |
| `GET /api/stream` | server-sent events: the captures whenever one changes |
| `GET /healthz` | `ok` |

The panel is plain HTML, CSS and JavaScript embedded in the binary. Pages
are drawn from the API and redrawn at most every two seconds while a
capture grows. Everything from the network is set as text.
