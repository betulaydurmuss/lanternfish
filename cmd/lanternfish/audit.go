package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/betulaydurmuss/lanternfish/internal/capture"
	"github.com/betulaydurmuss/lanternfish/internal/demo"
	"github.com/betulaydurmuss/lanternfish/internal/lan"
	"github.com/betulaydurmuss/lanternfish/internal/policy"
	"github.com/betulaydurmuss/lanternfish/internal/report"
)

func init() {
	register(command{"audit", "check the discovery traffic in captures, against a policy if given", auditCmd})
	register(command{"hosts", "list the hosts heard on the link, with what they offer", hostsCmd})
	register(command{"host", "show one host: its names, services, devices, lookups and findings", hostCmd})
	register(command{"services", "list the DNS-SD services advertised with multicast DNS", servicesCmd})
	register(command{"devices", "list the UPnP devices that announced themselves with SSDP", devicesCmd})
	register(command{"names", "list the names looked up with LLMNR and mDNS, and who answered", namesCmd})
	register(command{"learn", "write a policy from a capture of a healthy network", learnCmd})
	register(command{"policy", "check a policy file or print an example", policyCmd})
	register(command{"checks", "list the findings lanternfish can raise", checksCmd})
}

// loadPolicy reads the policy file named, or returns nil for none.
func loadPolicy(name string) (*policy.Policy, error) {
	if name == "" {
		return nil, nil
	}
	f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return policy.Load(f, filepath.Base(name))
}

// load reads capture files into one capture, "-" meaning standard input.
func load(ctx context.Context, names []string, opt lan.Options, stdin io.Reader) (*capture.Capture, error) {
	label := "stdin"
	if len(names) == 1 && names[0] != "-" {
		label = filepath.Base(names[0])
	} else if len(names) > 1 {
		label = fmt.Sprintf("%d captures", len(names))
	}
	c := capture.New("1", label, strings.Join(names, ", "), opt)
	for _, name := range names {
		if err := readOne(ctx, c, name, stdin); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// readOne adds one file to c. A file that breaks off part way keeps what
// was read and only warns.
func readOne(ctx context.Context, c *capture.Capture, name string, stdin io.Reader) error {
	r := stdin
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	before := c.Info().Frames
	if err := c.ReadFrom(ctx, r); err != nil {
		if c.Info().Frames == before {
			return fmt.Errorf("%s: %w", name, err)
		}
		c.SetError(fmt.Errorf("%s: %w", name, err))
	}
	return nil
}

// captureFlags are the flags every command that reads captures takes.
type captureFlags struct {
	policy *string
}

func addCaptureFlags(fs interface {
	String(name, value, usage string) *string
}) captureFlags {
	return captureFlags{policy: fs.String("policy", "", "policy file naming the networks, who owns which names and what is allowed")}
}

func (cf captureFlags) open(args []string, stderr io.Writer) (*capture.Capture, *policy.Policy, error) {
	p, err := loadPolicy(*cf.policy)
	if err != nil {
		return nil, nil, err
	}
	names, err := expand(args)
	if err != nil {
		return nil, nil, err
	}
	opt := lan.DefaultOptions()
	opt.Policy = p
	c, err := load(context.Background(), names, opt, os.Stdin)
	if err != nil {
		return nil, nil, err
	}
	in := c.Info()
	if in.Error != "" {
		fmt.Fprintf(stderr, "lanternfish: stopped early: %s\n", in.Error)
	}
	if in.Frames > 0 && c.View().Summary.Messages == 0 {
		fmt.Fprintln(stderr, "lanternfish: no mDNS, LLMNR or SSDP in the capture: capture with a filter such as \"udp port 5353 or udp port 5355 or udp port 1900\"")
	}
	return c, p, nil
}

// files checks that a command was given capture files.
func files(fs *flag.FlagSet) error {
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	return nil
}

func auditCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("audit", stderr, "capture.pcap[ng]... (- for stdin)")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	level := fs.String("level", "", "list only findings at this level or worse: info, warn or bad")
	code := fs.String("code", "", "list only this finding, as lanternfish checks names it")
	limit := fs.Int("limit", 0, "list at most this many findings (0 for all)")
	failOn := fs.String("fail-on", "", "exit 1 when there is a finding at this level or worse: warn or bad")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	o := report.Options{Format: *format, Level: *level, Code: *code, Limit: *limit}
	if err := o.Check(); err != nil {
		return err
	}
	if *failOn != "" && *failOn != lan.Warn && *failOn != lan.Bad {
		return fmt.Errorf("fail-on %q: want warn or bad", *failOn)
	}
	c, p, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	v := c.View()
	pol := ""
	if p != nil {
		pol = p.Source
	}
	if err := report.Audit(stdout, v, pol, o); err != nil {
		return err
	}
	if *failOn != "" && len(report.Pick(v.Findings, report.Options{Level: *failOn})) > 0 {
		return errFailed
	}
	return nil
}

// listCmd is a command that lists one part of the view.
func listCmd(name string, write func(io.Writer, capture.View, string) error) func([]string, io.Writer, io.Writer) error {
	return func(args []string, stdout, stderr io.Writer) error {
		fs := newFlags(name, stderr, "capture.pcap[ng]...")
		cf := addCaptureFlags(fs)
		format := fs.String("format", "table", "output: table, json or markdown")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if err := files(fs); err != nil {
			return err
		}
		c, _, err := cf.open(fs.Args(), stderr)
		if err != nil {
			return err
		}
		return write(stdout, c.View(), *format)
	}
}

var (
	hostsCmd    = listCmd("hosts", func(w io.Writer, v capture.View, f string) error { return report.Hosts(w, v.Hosts, f) })
	servicesCmd = listCmd("services", func(w io.Writer, v capture.View, f string) error { return report.Services(w, v.Services, f) })
	devicesCmd  = listCmd("devices", func(w io.Writer, v capture.View, f string) error { return report.Devices(w, v.Devices, f) })
	namesCmd    = listCmd("names", func(w io.Writer, v capture.View, f string) error { return report.Lookups(w, v.Lookups, f) })
)

func hostCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("host", stderr, "-addr address capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	addr := fs.String("addr", "", "address of the host")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 || *addr == "" {
		fs.Usage()
		return errUsage
	}
	a, err := netip.ParseAddr(*addr)
	if err != nil {
		return fmt.Errorf("-addr: %w", err)
	}
	c, _, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	d, ok := c.Host(a.Unmap())
	if !ok {
		return errors.New("no discovery traffic from that address; run hosts to list them")
	}
	return report.Host(stdout, d, *format)
}

func learnCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("learn", stderr, "capture.pcap[ng]...")
	out := fs.String("o", "", "write the policy to this file instead of standard output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	names, err := expand(fs.Args())
	if err != nil {
		return err
	}
	c, err := load(context.Background(), names, lan.DefaultOptions(), os.Stdin)
	if err != nil {
		return err
	}
	d := c.Learn()
	for _, s := range d.Skipped {
		fmt.Fprintf(stderr, "lanternfish: left out %s: %s\n", s.Subject, s.Reason)
	}
	p := d.Policy
	if len(p.Hosts) == 0 && len(p.Networks) == 0 {
		return errors.New("no host claimed a name in this capture: nothing to learn")
	}
	comment := "Learned by lanternfish from " + c.Info().Name + ".\nIt lists every name one host claimed: check each one before you trust it."
	if *out == "" {
		return policy.Format(stdout, p, comment)
	}
	var b strings.Builder
	if err := policy.Format(&b, p, comment); err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote a policy with %s and %s to %s\n", count(len(p.Networks), "network"), count(len(p.Hosts), "host"), *out)
	return err
}

func policyCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("policy", stderr, "")
	check := fs.String("check", "", "check a policy file and print it as lanternfish reads it")
	example := fs.Bool("example", false, "print the policy of the demo capture as an example")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case *check != "":
		p, err := loadPolicy(*check)
		if err != nil {
			return err
		}
		return policy.Format(stdout, p, fmt.Sprintf("%s: %s, %s, %s denied.", p.Source, count(len(p.Networks), "network"), count(len(p.Hosts), "host"), count(len(p.Deny), "service")))
	case *example:
		_, err := io.WriteString(stdout, demo.Policy)
		return err
	}
	fs.Usage()
	return errUsage
}

func checksCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("checks", stderr, "")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return report.Checks(stdout, *format)
}

// count writes n with its noun, plural when n is not one.
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "x") {
		return fmt.Sprintf("%d %ses", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
