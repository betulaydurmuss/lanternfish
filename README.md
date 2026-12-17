<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="lanternfish" src="docs/assets/wordmark-light.svg" width="500">
</picture>

Maps a local network from its service discovery traffic. lanternfish reads mDNS, LLMNR and SSDP out of packet captures, lists every host, name, service and UPnP device it hears, and catches name poisoning, WPAD hijacks, stolen names, reflection and old UPnP stacks.

[![ci](https://github.com/betulaydurmuss/lanternfish/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/lanternfish/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/lanternfish/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/lanternfish/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-b7840f)
[![MIT](https://img.shields.io/badge/license-MIT-5d636b)](LICENSE)

## What it does

Printers, file servers, cameras, speakers and laptops find each other
without anyone setting them up. They do it by shouting to the whole link:
multicast DNS on UDP 5353 announces names and services, LLMNR on UDP 5355
asks everyone for a name the DNS server does not know, and SSDP on UDP 1900
announces UPnP devices and searches for them. Every host hears it all, and
any host may answer. That is why these few ports are the first place an
attacker on a LAN listens, and the first place Responder and its relatives
answer.

lanternfish reads a pcap or pcapng capture, decodes Ethernet, Linux cooked,
loopback and raw IP frames down to UDP, and parses every mDNS, LLMNR and
SSDP message. From them it builds:

- **hosts**: every address that spoke, its MAC, the names it claims, the
  services and devices it offers, what it searched for, and a guess at what
  it is (router, printer, storage, camera, media, computer);
- **services**: each DNS-SD instance advertised with mDNS, its port, target
  and text record, and when it said goodbye;
- **UPnP devices**: each device by UUID, its type, its SERVER header, where
  its description lives and the services it offers;
- **name lookups**: each name asked for over LLMNR or mDNS, who asked, and
  every host that answered and with what.

It checks them against a **policy** that names the subnets of the link, the
addresses that own important names, whether LLMNR may be used and which
services must not be advertised, and raises **findings**: 17 checks, from a
laptop that says who owns it to a host answering for every name it hears.

lanternfish only reads files. It never answers a query and never sends a
packet. It has no dependencies beyond the Go standard library.

## Architecture

```mermaid
flowchart LR
    F[pcap / pcapng<br/>file, upload, growing file] --> R[pcap reader]
    D[demo office] --> C
    R --> C[capture]
    C --> K[packet<br/>Ethernet, SLL, IPv4, IPv6, UDP]
    K --> M[dns<br/>mDNS, LLMNR]
    K --> U[ssdp<br/>NOTIFY, M-SEARCH, answers]
    M --> A[lan<br/>hosts, names, services,<br/>devices, lookups]
    U --> A
    P[policy] --> A
    A --> O[report<br/>table, json, markdown]
    A --> S[panel<br/>API + SSE]
```

How each check decides, the limits and the policy format are described in
[docs/architecture.md](docs/architecture.md).

## Screenshots

The map: every host on the left, every service and device type on the
right, a line for each offer. Hosts with serious findings are ringed in
red. Hovering one end lights what it is joined to. Below it, mDNS, LLMNR
and SSDP over the capture, and the serious findings.

![Map](docs/screenshots/map.png)

Name lookups: who asked the link for which name, and who answered. One
host, 192.0.2.66, answers every LLMNR lookup with its own address, `wpad`
included, and also claims `storage.local`, the name of the real file
server.

![Name lookups](docs/screenshots/names.png)

That host in full: the names it claims, its findings, the service it
copied from the file server and every lookup it answered.

![A host](docs/screenshots/host-192.0.2.66.png)

<details>
<summary>Hosts, services, UPnP devices, findings and policy</summary>

![Hosts](docs/screenshots/hosts.png)
![Services](docs/screenshots/services.png)
![UPnP devices](docs/screenshots/devices.png)
![Findings](docs/screenshots/findings.png)
![Policy](docs/screenshots/policy.png)

</details>

## Install

```sh
go install github.com/betulaydurmuss/lanternfish/cmd/lanternfish@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/lanternfish/releases).

## Capturing

Discovery traffic is multicast, so any port on the LAN sees it; no mirror
port is needed. A filter keeps the capture small:

```sh
tcpdump -i eth0 -w lan.pcap 'udp port 5353 or udp port 5355 or udp port 1900'
```

Devices announce themselves every few minutes and look names up when a
user does something, so a capture of ten minutes to an hour on a working
day shows most of the network. A capture taken on a router or a firewall
also shows discovery traffic arriving from outside.

## Usage

```sh
# Audit a capture against the policy of the network
lanternfish audit -policy site.policy lan.pcap

# Only the serious findings, as Markdown for a ticket
lanternfish audit -policy site.policy -level bad -format markdown lan.pcap > audit.md

# Fail a CI step or a cron job when anything serious turns up
lanternfish audit -policy site.policy -fail-on bad lan.pcap

# Without a policy, the network is taken from what is heard
lanternfish audit lan.pcap

# Hosts, one host in full, services, UPnP devices and name lookups
lanternfish hosts lan.pcap
lanternfish host -addr 192.0.2.66 lan.pcap
lanternfish services -format json lan.pcap
lanternfish devices lan.pcap
lanternfish names lan.pcap

# Draft a policy from a capture of a healthy network, check it
lanternfish learn -o site.policy lan.pcap
lanternfish policy -check site.policy

# Every finding lanternfish can raise
lanternfish checks

# The panel, on files, on a file tcpdump is still writing, or on the demo
lanternfish serve -policy site.policy lan.pcap other.pcapng
lanternfish serve -follow -policy site.policy /tmp/lan.pcap
lanternfish serve -demo                     # http://127.0.0.1:8765/

# Write the demo capture and its policy to look at in other tools
lanternfish demo -o demo.pcap -policy-out demo.policy
```

Flags come before file names.

```
$ lanternfish audit -policy demo.policy -limit 6 demo.pcap
demo.pcap  ethernet  382 frames over 7m48s, policy demo.policy: under attack or exposed
14 hosts, 13 services, 4 UPnP devices; 322 messages (60 mDNS, 43 LLMNR, 219 SSDP); 6 names looked up, 6 answered; 3 unreadable
network 192.0.2.0/24, 2001:db8:1::/64
findings: 6 bad, 8 warn, 3 info

LEVEL  FINDING         SUBJECT                             SEEN  LAST      DETAIL
bad    name-poisoner   storage 192.0.2.66                  9     09:37:07  answered LLMNR lookups for 4 names (fileserv, intranet, printr, wpad) asked by 192.0.2.21, 192.0.2.24
bad    wpad-answered   storage 192.0.2.66                  4     09:36:37  answered the LLMNR wpad lookup of 192.0.2.21, 192.0.2.24 with 192.0.2.66
bad    name-conflict   storage.local                       30    09:37:23  192.0.2.11 says 192.0.2.11, 2001:db8:1::11; 192.0.2.66 says 192.0.2.66
bad    name-hijack     storage 192.0.2.66                  4     09:37:20  claimed storage as 192.0.2.66; the policy gives it to 192.0.2.11, 2001:db8:1::11
bad    reflection      InternetGatewayDevice 192.0.2.1     25    09:36:49  sent 25 messages of SSDP answers to 203.0.113.50 outside the network, 6.9 KB for 470 B asked (15 times as much)
bad    upnp-old-stack  InternetGatewayDevice on 192.0.2.1  67    09:37:35  Portable SDK for UPnP devices 1.6.6: libupnp before 1.6.18 overflows a stack buffer on a crafted M-SEARCH (CVE-2012-5958 and its siblings); fixed in 1.6.18
```

```
$ lanternfish hosts -policy demo.policy demo.pcap
HOST                    NAME                   KIND      MAC                MDNS  LLMNR  SSDP  OFFERS                                                WORST
192.0.2.1               InternetGatewayDevice  router    00:00:5e:00:53:01  0     0      67    InternetGatewayDevice, WANDevice                      bad
192.0.2.10              office-printer         printer   00:00:5e:00:53:0a  5     0      0     _http._tcp, _ipp._tcp, _printer._tcp                  -
192.0.2.11              storage                storage   00:00:5e:00:53:0b  13    0      33    MediaServer, _afpovertcp._tcp, _http._tcp, _smb._tcp  bad
192.0.2.12              meeting-room-screen    media     00:00:5e:00:53:0c  5     0      33    MediaRenderer, _raop._tcp                             -
192.0.2.20              Alexs-Laptop           computer  00:00:5e:00:53:14  21    1      1     _ssh._tcp, _workstation._tcp                          info
192.0.2.21              -                      computer  00:00:5e:00:53:15  0     17     1     -                                                     warn
...
192.0.2.66              storage                storage   00:00:5e:00:53:42  4     9      0     _smb._tcp                                             bad
192.0.2.99              -                      device    00:00:5e:00:53:63  2     0      1     -                                                     info
203.0.113.50 (outside)  -                      device    00:00:5e:00:53:32  0     0      5     -                                                     -
```

```
$ lanternfish names demo.pcap
NAME           PROTOCOL  ASKED BY                QUERIES  ANSWERED BY                                                                    WORST
wpad           llmnr     192.0.2.21, 192.0.2.24  16       storage 192.0.2.66: 192.0.2.66                                                 bad
fileserv       llmnr     192.0.2.21, 192.0.2.24  8        storage 192.0.2.66: 192.0.2.66                                                 bad
storage.local  mdns      192.0.2.20              8        storage 192.0.2.11: 192.0.2.11 2001:db8:1::11; storage 192.0.2.66: 192.0.2.66  bad
intranet       llmnr     192.0.2.24              4        storage 192.0.2.66: 192.0.2.66                                                 bad
printr         llmnr     192.0.2.21              4        storage 192.0.2.66: 192.0.2.66                                                 bad
alexs-laptop   llmnr     192.0.2.21              1        Alexs-Laptop 192.0.2.20: 192.0.2.20                                            -
```

### Policy

```
# The office LAN.
network 192.0.2.0/24 2001:db8:1::/64

# Names that matter, and the only addresses that may claim them.
host storage 192.0.2.11 2001:db8:1::11
host office-printer 192.0.2.10 2001:db8:1::10
host gateway 192.0.2.1

# LLMNR is turned off by group policy.
llmnr off

# No remote desktops or telnet on the open LAN.
deny-service _rfb._tcp _telnet._tcp
```

| Statement | Meaning |
|---|---|
| `network PREFIX...` | the subnets of the link; anything outside is `outside`, and answering it is `reflection`. Without it, the subnets of hosts heard sending to the multicast groups are used |
| `host NAME ADDRESS...` | the only addresses that may claim `NAME` (with or without `.local`); a claim from anywhere else is `name-hijack` |
| `llmnr on\|off` | with `off`, every LLMNR lookup is `llmnr-forbidden` |
| `deny-service TYPE...` | DNS-SD service types, such as `_rfb._tcp`, that must not be advertised; one that is is `denied-service` |

`lanternfish learn` writes a draft from a capture: the networks heard, every
name one host claimed without trouble, and `llmnr off` when nobody used
LLMNR. Left out, and listed on standard error: `wpad`, names two hosts
claimed, names a policy cannot hold, and names claimed from outside the
network or by a host that poisoned names, answered WPAD, took a name the
policy gives to another or sent multicast DNS through a router. Check each
one before trusting it.

### Findings

| Level | Code | Raised when |
|---|---|---|
| bad | `name-poisoner` | one host answers LLMNR lookups for three or more different names |
| bad | `wpad-answered` | anyone answers a lookup for `wpad` |
| bad | `name-conflict` | two hosts claim one name with different addresses (a sleep proxy answering for its sleeper is not counted) |
| bad | `name-hijack` | a host claims a name the policy gives to other addresses |
| bad | `reflection` | a device answers SSDP or mDNS sent from outside the network |
| bad | `upnp-old-stack` | a SERVER header names libupnp before 1.6.18 or MiniUPnPd before 1.4 |
| warn | `wpad-lookup`, `llmnr-forbidden` | a host asks the link for `wpad`, or uses LLMNR where the policy turns it off |
| warn | `mdns-ttl` | multicast DNS answers arrive with a hop limit below 255 |
| warn | `location-elsewhere` | a device's description URL points at another address |
| warn | `search-flood` | a host sends 30 or more M-SEARCH requests within 10 seconds |
| warn | `denied-service`, `remote-access` | a host advertises a service the policy denies, or VNC, RDP or telnet |
| info | `llmnr-in-use`, `upnp-gateway` | LLMNR is in use, or a router offers port mapping |
| info | `owner-names`, `malformed` | names carry a person's name, or messages cannot be read |

`lanternfish checks` lists them with what each means and what to do.

### Formats and links

Classic pcap (microsecond and nanosecond, both byte orders) and pcapng with
several interfaces and timestamp resolutions. Ethernet with VLAN tags,
Linux cooked (v1 and v2), BSD loopback and raw IPv4 and IPv6. IPv6
extension headers are walked; fragments are counted and skipped. MAC
addresses come from Ethernet and Linux cooked headers.

### Container

```sh
docker build -t lanternfish .
docker run --rm -p 127.0.0.1:8765:8765 -e LANTERNFISH_TOKEN=change-me lanternfish
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the captures in a folder instead, read-only, against the policy
beside them, with uploads off.

## Limits

lanternfish sees what the capture saw. Multicast reaches every port, but
unicast mDNS answers, LLMNR answers (which are always unicast) and SSDP
search answers go only to the host that asked: a capture on one laptop
shows the lookups of every host but the answers to that laptop only. A
capture on a mirror port, a router or the host being attacked sees them
all. NetBIOS name service, the older sibling of LLMNR, is not decoded. A
poisoner that answers only one or two names looks like a host with an
unusual name; the conflict and policy checks are what catch it then. The
device kind is a guess from names, service types and UPnP device types.
UPnP descriptions are never fetched, so a device is known only by what it
announced.

## Security note

lanternfish reads untrusted files: every length is checked before use,
DNS name compression is followed at most 64 times and names stop at 255
bytes, SSDP messages stop at 8 KiB and 64 headers, and hosts, services,
devices, lookups and findings are all bounded, so a flood or a fuzzer
cannot exhaust memory. Names, text records and SERVER headers come from
the network and are always shown as text. The panel listens on loopback by
default; any other address needs `-listen-any` and a token. Uploads are
size-limited and can be turned off with `-max-upload 0`. The demo uses
only documentation addresses (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, 2001:db8::/32) and the MAC range set aside for
documentation (00:00:5e:00:53:xx). See [SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
