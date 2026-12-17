# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/lanternfish/security/advisories/new)
rather than a public issue.

## What lanternfish touches

- It is passive. It only reads capture files: the ones named on the command
  line, standard input for `audit -`, and files uploaded through the panel.
  It never opens a raw socket, never answers a query, never fetches a UPnP
  description and never sends a packet. It writes nothing except the files
  `lanternfish demo` and `lanternfish learn -o` are asked to create.
- Capture files are untrusted input, and poisoned answers, forged
  announcements and fuzzed messages are exactly what they record. Every
  length is checked before it is used: a record larger than 256 KiB, an IP
  header that claims more than the frame holds, a UDP length past the
  datagram, a DNS record that runs past the message, a name past 255 bytes,
  more than 64 compression pointers, more than 512 records or an SSDP
  message over 8 KiB or 64 headers stops that message, never a large
  allocation or a panic. The decoders are covered by tests with cut and
  malformed messages.
- Fragments are counted and skipped, not reassembled.
- Memory is bounded per capture: at most 4 096 hosts, 8 192 services,
  4 096 devices, 8 192 lookups and 2 048 findings. Beyond that, what
  arrives is counted, not stored, so a flood cannot exhaust memory.
- Policy files are parsed strictly; a bad line is reported with its file
  and line number and nothing is loaded. A line is at most 64 KiB.

## The panel

- A capture of discovery traffic lists every device on a network, its
  name, often its owner and the services it offers. The panel listens on
  `127.0.0.1:8765`. An address outside loopback needs `-listen-any`, and
  then also a token (`-token` or `$LANTERNFISH_TOKEN`).
- With a token set, every API request must carry it as a bearer header or a
  `token` query parameter, compared in constant time. `/healthz` and the
  static page are the only open routes; the page asks for the token.
- Uploads are limited by `-max-upload` (256 MiB by default) and can be
  turned off with `-max-upload 0`. An upload that is not a capture is
  refused before anything is kept. Uploaded names are reduced to letters,
  digits, dot, dash and underscore. The policy check takes at most 64 KiB.
- Host names, service instances, text records, SERVER headers and LOCATION
  URLs come from the network and may hold anything. They are shown as text,
  never as HTML, and never followed as links; the pages are served under a
  strict content security policy: scripts and styles come from the binary
  itself, nothing inline, no third-party hosts.
