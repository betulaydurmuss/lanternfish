// Package report writes what the auditor found as a table for the
// terminal, as JSON, or as Markdown for a ticket.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/lanternfish/internal/capture"
	"github.com/betulaydurmuss/lanternfish/internal/lan"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

func checkFormat(f string) error {
	switch f {
	case Table, JSON, Markdown:
		return nil
	}
	return fmt.Errorf("format %q is not table, json or markdown", f)
}

// Options filter the findings of an audit.
type Options struct {
	Format string
	// Level keeps findings at this level or worse.
	Level string
	// Code keeps one kind of finding.
	Code  string
	Limit int
}

// Check reports options that make no sense.
func (o Options) Check() error {
	if err := checkFormat(o.Format); err != nil {
		return err
	}
	switch o.Level {
	case "", lan.Info, lan.Warn, lan.Bad:
	default:
		return fmt.Errorf("level %q is not info, warn or bad", o.Level)
	}
	if o.Code != "" && lan.CheckFor(o.Code).Why == "" {
		return fmt.Errorf("no finding is called %q; see lanternfish checks", o.Code)
	}
	if o.Limit < 0 {
		return fmt.Errorf("limit %d is negative", o.Limit)
	}
	return nil
}

// Pick returns the findings the options keep.
func Pick(fs []lan.Finding, o Options) []lan.Finding {
	out := []lan.Finding{}
	for _, f := range fs {
		if o.Level != "" && lan.Rank(f.Level) < lan.Rank(o.Level) {
			continue
		}
		if o.Code != "" && f.Code != o.Code {
			continue
		}
		out = append(out, f)
		if o.Limit > 0 && len(out) == o.Limit {
			break
		}
	}
	return out
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// table writes rows under a header, aligned for the terminal or as a
// Markdown table. Markdown cells are escaped.
func table(b *strings.Builder, md bool, head []string, rows [][]string) error {
	if md {
		b.WriteString("| " + strings.Join(head, " | ") + " |\n|")
		b.WriteString(strings.Repeat("---|", len(head)) + "\n")
		for _, r := range rows {
			cells := make([]string, len(r))
			for i, c := range r {
				cells[i] = mdEscape(c)
			}
			b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		}
		return nil
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.ToUpper(strings.Join(head, "\t")))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

func flush(w io.Writer, b *strings.Builder, err error) error {
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// Audit writes the summary and the findings of a capture.
func Audit(w io.Writer, v capture.View, policyName string, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	fs := Pick(v.Findings, o)
	switch o.Format {
	case JSON:
		return writeJSON(w, struct {
			Info     capture.Info  `json:"info"`
			Summary  lan.Summary   `json:"summary"`
			Findings []lan.Finding `json:"findings"`
		}{v.Info, v.Summary, fs})
	case Markdown:
		return auditMarkdown(w, v, policyName, fs)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n", headline(v, policyName), counts(v))
	if len(fs) == 0 {
		b.WriteString("No findings.\n")
		return flush(w, &b, nil)
	}
	rows := make([][]string, 0, len(fs))
	for _, f := range fs {
		rows = append(rows, []string{f.Level, f.Code, subject(f), fmt.Sprint(f.Count), clockTime(f.Last), f.Detail})
	}
	return flush(w, &b, table(&b, false, []string{"level", "finding", "subject", "seen", "last", "detail"}, rows))
}

// subject names what a finding is about: its label and, when they differ,
// its address or name.
func subject(f lan.Finding) string {
	if f.Label == "" || f.Label == f.Subject {
		return f.Subject
	}
	if f.Kind == lan.KindHost {
		return f.Label + " " + f.Subject
	}
	return f.Label
}

// Worst is the worst level among a summary's findings, or "".
func Worst(s lan.Summary) string {
	switch {
	case s.Bad > 0:
		return lan.Bad
	case s.Warn > 0:
		return lan.Warn
	case s.Info > 0:
		return lan.Info
	}
	return ""
}

// Verdict sums up a summary in a few words.
func Verdict(s lan.Summary) string {
	switch Worst(s) {
	case lan.Bad:
		return "under attack or exposed"
	case lan.Warn:
		return "needs attention"
	}
	return "clean"
}

func headline(v capture.View, policyName string) string {
	pol := "no policy"
	if policyName != "" {
		pol = "policy " + policyName
	}
	return fmt.Sprintf("%s  %s  %s over %s, %s: %s", v.Info.Name, orDash(v.Info.Link), plural(v.Info.Frames, "frame"),
		Dur(time.Duration(v.Summary.Duration*float64(time.Second))), pol, Verdict(v.Summary))
}

func counts(v capture.View) string {
	s := v.Summary
	line := fmt.Sprintf("%s, %s, %s; %s (%d mDNS, %d LLMNR, %d SSDP)",
		plural(s.Hosts, "host"), plural(s.Services, "service"), plural(s.Devices, "UPnP device"), plural(s.Messages, "message"), s.MDNS, s.LLMNR, s.SSDP)
	if s.Lookups > 0 {
		line += fmt.Sprintf("; %s looked up, %d answered", plural(s.Lookups, "name"), s.Answered)
	}
	if s.Malformed > 0 {
		line += fmt.Sprintf("; %d unreadable", s.Malformed)
	}
	if s.Dropped > 0 {
		line += fmt.Sprintf("; %d over the limits", s.Dropped)
	}
	if len(s.Networks) > 0 {
		line += "\nnetwork " + strings.Join(s.Networks, ", ")
	}
	return line + fmt.Sprintf("\nfindings: %d bad, %d warn, %d info", s.Bad, s.Warn, s.Info)
}

func auditMarkdown(w io.Writer, v capture.View, policyName string, fs []lan.Finding) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Discovery audit: %s\n\n", mdEscape(v.Info.Name))
	fmt.Fprintf(&b, "%s\n\n%s\n", mdEscape(headline(v, policyName)), mdEscape(strings.ReplaceAll(counts(v), "\n", "\n\n")))
	if len(v.Hosts) > 0 {
		b.WriteString("\n## Hosts\n\n")
		if err := table(&b, true, hostHead, hostRows(v.Hosts)); err != nil {
			return err
		}
	}
	b.WriteString("\n## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range fs {
		c := lan.CheckFor(f.Code)
		fmt.Fprintf(&b, "### %s: %s\n\n**%s** %s, seen %d times, last at %s.\n\n%s\n\n%s\n\n*What to do:* %s\n\n",
			f.Level, mdEscape(f.Title), f.Code, mdEscape(subject(f)), f.Count, clockTime(f.Last), mdEscape(f.Detail), mdEscape(c.Why), mdEscape(c.Fix))
	}
	return flush(w, &b, nil)
}

var hostHead = []string{"Host", "Name", "Kind", "MAC", "mDNS", "LLMNR", "SSDP", "Offers", "Worst"}

func hostRows(hs []lan.Host) [][]string {
	rows := make([][]string, 0, len(hs))
	for _, h := range hs {
		name := h.Label
		if name == h.Addr {
			name = "-"
		}
		addr := h.Addr
		if !h.Local {
			addr += " (outside)"
		}
		rows = append(rows, []string{
			addr, name, h.Kind, orDash(strings.Join(h.MACs, ", ")), fmt.Sprint(h.MDNS), fmt.Sprint(h.LLMNR), fmt.Sprint(h.SSDP),
			orDash(list(h.Offers, 4)), orDash(h.Level),
		})
	}
	return rows
}

// list joins at most n items and counts the rest.
func list(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" +%d", len(xs)-n)
}

// rows writes a list in the given format.
func rows(w io.Writer, format string, v any, head []string, r [][]string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, v)
	}
	var b strings.Builder
	return flush(w, &b, table(&b, format == Markdown, head, r))
}

// Hosts writes one line per host.
func Hosts(w io.Writer, hs []lan.Host, format string) error {
	return rows(w, format, hs, hostHead, hostRows(hs))
}

var serviceHead = []string{"Type", "Instance", "Host", "Port", "Target", "Text", "Seen", "Worst"}

func serviceRows(ss []lan.Service) [][]string {
	out := make([][]string, 0, len(ss))
	for _, s := range ss {
		host := s.Host
		if s.HostLabel != s.Host {
			host = s.HostLabel + " " + s.Host
		}
		port := "-"
		if s.Port > 0 {
			port = fmt.Sprint(s.Port)
		}
		seen := fmt.Sprint(s.Announcements)
		if s.Gone {
			seen += ", gone"
		}
		out = append(out, []string{s.Type, s.Instance, host, port, orDash(s.Target), orDash(list(s.Text, 3)), seen, orDash(s.Level)})
	}
	return out
}

// Services writes one line per service.
func Services(w io.Writer, ss []lan.Service, format string) error {
	return rows(w, format, ss, serviceHead, serviceRows(ss))
}

var deviceHead = []string{"Device", "Host", "UUID", "Server", "Location", "Seen", "Worst"}

func deviceRows(ds []lan.Device) [][]string {
	out := make([][]string, 0, len(ds))
	for _, d := range ds {
		host := d.Host
		if d.HostLabel != d.Host {
			host = d.HostLabel + " " + d.Host
		}
		seen := fmt.Sprintf("%d notify, %d answer", d.Notifies, d.Responses)
		if d.Gone {
			seen += ", gone"
		}
		out = append(out, []string{orDash(d.Type), host, d.UUID, orDash(d.Server), orDash(d.Location), seen, orDash(d.Level)})
	}
	return out
}

// Devices writes one line per UPnP device.
func Devices(w io.Writer, ds []lan.Device, format string) error {
	return rows(w, format, ds, deviceHead, deviceRows(ds))
}

var lookupHead = []string{"Name", "Protocol", "Asked by", "Queries", "Answered by", "Worst"}

func lookupRows(ls []lan.Lookup) [][]string {
	out := make([][]string, 0, len(ls))
	for _, l := range ls {
		var answers []string
		for _, a := range l.Answers {
			by := a.By
			if a.Label != a.By {
				by = a.Label + " " + a.By
			}
			answers = append(answers, fmt.Sprintf("%s: %s", by, strings.Join(a.Addrs, " ")))
		}
		out = append(out, []string{l.Name, l.Protocol, list(l.Askers, 3), fmt.Sprint(l.Queries), orDash(strings.Join(answers, "; ")), orDash(l.Level)})
	}
	return out
}

// Lookups writes one line per name looked up.
func Lookups(w io.Writer, ls []lan.Lookup, format string) error {
	return rows(w, format, ls, lookupHead, lookupRows(ls))
}

// Host writes one host in full: what it is, what it offers, what it asked
// and answered, and its findings.
func Host(w io.Writer, d lan.HostDetail, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, d)
	}
	md := format == Markdown
	var b strings.Builder
	head := func(s string) {
		if md {
			fmt.Fprintf(&b, "\n## %s\n\n", s)
		} else {
			fmt.Fprintf(&b, "\n%s\n", strings.ToUpper(s))
		}
	}
	title := d.Addr
	if d.Label != d.Addr {
		title = d.Label + " " + d.Addr
	}
	if md {
		fmt.Fprintf(&b, "# Host %s\n\n", mdEscape(title))
	} else {
		fmt.Fprintf(&b, "host %s\n\n", title)
	}
	where := "on the link"
	if !d.Local {
		where = "outside the network"
	}
	settings := [][]string{
		{"kind", d.Kind},
		{"where", where},
		{"MAC", orDash(strings.Join(d.MACs, ", "))},
		{"names", orDash(strings.Join(d.Names, ", "))},
		{"system", orDash(d.HInfo)},
		{"sent", fmt.Sprintf("%d mDNS, %d LLMNR, %d SSDP (%s)", d.MDNS, d.LLMNR, d.SSDP, lan.Size(d.Bytes))},
		{"asked", fmt.Sprint(d.Asks)},
		{"answered", fmt.Sprint(d.Answers)},
		{"searched for", orDash(strings.Join(d.Searches, ", "))},
		{"heard", clockTime(d.First) + " to " + clockTime(d.Last)},
	}
	if err := table(&b, md, []string{"setting", "value"}, settings); err != nil {
		return err
	}
	if len(d.Services) > 0 {
		head("Services")
		if err := table(&b, md, serviceHead, serviceRows(d.Services)); err != nil {
			return err
		}
	}
	if len(d.Devices) > 0 {
		head("UPnP devices")
		if err := table(&b, md, deviceHead, deviceRows(d.Devices)); err != nil {
			return err
		}
	}
	if len(d.Asked) > 0 {
		head("Names it looked up")
		if err := table(&b, md, lookupHead, lookupRows(d.Asked)); err != nil {
			return err
		}
	}
	if len(d.Answered) > 0 {
		head("Lookups it answered")
		if err := table(&b, md, lookupHead, lookupRows(d.Answered)); err != nil {
			return err
		}
	}
	head("Findings")
	if len(d.Findings) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range d.Findings {
		if md {
			fmt.Fprintf(&b, "- **%s** %s: %s\n", f.Level, mdEscape(f.Title), mdEscape(f.Detail))
		} else {
			fmt.Fprintf(&b, "%-4s  %s: %s\n", f.Level, f.Code, f.Detail)
		}
	}
	return flush(w, &b, nil)
}

// Checks writes the catalog of findings.
func Checks(w io.Writer, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, lan.Checks)
	case Markdown:
		var b strings.Builder
		for _, c := range lan.Checks {
			pol := ""
			if c.Policy {
				pol = ", needs a policy"
			}
			fmt.Fprintf(&b, "## %s (%s%s)\n\n**%s.** %s\n\n*What to do:* %s\n\n", c.Code, c.Level, pol, mdEscape(c.Title), mdEscape(c.Why), mdEscape(c.Fix))
		}
		return flush(w, &b, nil)
	}
	out := make([][]string, 0, len(lan.Checks))
	for _, c := range lan.Checks {
		pol := ""
		if c.Policy {
			pol = "policy"
		}
		out = append(out, []string{c.Level, c.Code, c.Title, pol})
	}
	var b strings.Builder
	return flush(w, &b, table(&b, false, []string{"level", "code", "title", "needs"}, out))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// mdEscape keeps text from being read as Markdown or breaking a table.
func mdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "*", `\*`, "_", `\_`, "`", "\\`", "<", "&lt;", "\n", " ").Replace(s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "y") {
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(noun, "y"))
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// clockTime writes a time of day, or a dash for none.
func clockTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("15:04:05")
}

// Dur writes a duration rounded for reading.
func Dur(d time.Duration) string {
	switch {
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}
