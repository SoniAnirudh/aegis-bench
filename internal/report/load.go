// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/SoniAnirudh/aegis-bench/internal/load"
)

// RedactLoad is the one place a load report is made safe to publish: every
// load writer calls it, as every run writer calls Redact. It returns a deep
// copy with every free text redacted the same way (the command line, every
// manifest string, the host, the descriptions, the failure and stats-reason
// texts) and every list [] when empty.
func RedactLoad(l *load.Report, secrets []string) *load.Report {
	if l == nil {
		return nil
	}
	d := newRedaction(secrets)
	out := *l
	out.Schema = d.text(l.Schema)
	out.Run = d.run(l.Run)
	out.Target = d.text(l.Target)
	out.Workload = d.text(l.Workload)
	out.Host.CPU, out.Host.DockerOS = d.text(l.Host.CPU), d.text(l.Host.DockerOS)
	if l.Host.DockerInVM != nil {
		v := *l.Host.DockerInVM
		out.Host.DockerInVM = &v
	}
	out.Profiles = make([]load.ProfileResult, len(l.Profiles))
	for i, p := range l.Profiles {
		p.Profile, p.WhatIsOn = d.text(p.Profile), d.text(p.WhatIsOn)
		p.Config = d.config(p.Config)
		pts := slices.Clone(p.Points)
		if pts == nil {
			pts = []load.Point{}
		}
		for j := range pts {
			pts[j].Direct = d.phase(pts[j].Direct)
			pts[j].Gateway = d.phase(pts[j].Gateway)
		}
		p.Points = pts
		out.Profiles[i] = p
	}
	return &out
}

func (d redaction) phase(p load.Phase) load.Phase {
	p.StatsUnavailable = d.text(p.StatsUnavailable)
	p.ErrorSample = d.text(p.ErrorSample)
	if p.CPU != nil {
		v := *p.CPU
		p.CPU = &v
	}
	if p.Memory != nil {
		v := *p.Memory
		p.Memory = &v
	}
	return p
}

// WriteLoadJSON writes the load report as indented JSON ending in a newline,
// redacted first, with every exact occurrence of each secret replaced too.
func WriteLoadJSON(w io.Writer, l load.Report, secrets ...string) error {
	b, err := json.MarshalIndent(RedactLoad(&l, secrets), "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// formatDuration shows a duration to a tenth of a millisecond, or in seconds
// when it is long.
func formatDuration(d time.Duration) string {
	switch {
	case d >= time.Second:
		return fmt.Sprintf("%.2f s", d.Seconds())
	case d < 0:
		return fmt.Sprintf("-%.2f ms", float64(-d)/float64(time.Millisecond))
	}
	return fmt.Sprintf("%.2f ms", float64(d)/float64(time.Millisecond))
}

// addedP99Text is the added p99, with the gateway's published goal beside it
// (when it has one) whether it is met or not. The text carries the goal; no
// colour judges it.
func addedP99Text(goal, d time.Duration) string {
	if goal > 0 {
		return formatDuration(d) + " (target ≤ " + goalMS(goal) + ")"
	}
	return formatDuration(d)
}

func formatBytes(b float64) string {
	return fmt.Sprintf("%.1f MiB", b/(1<<20))
}

// usageText is CPU or memory for a table cell; a null usage says why.
func usageText(cpu, mem bool, p load.Phase) string {
	u := p.Memory
	if cpu {
		u = p.CPU
	}
	switch {
	case u == nil && p.StatsUnavailable != "":
		return "unavailable (" + p.StatsUnavailable + ")"
	case u == nil:
		return "unavailable"
	case cpu:
		return fmt.Sprintf("mean %.1f%%, max %.1f%%", u.Mean, u.Max)
	}
	return "max " + formatBytes(u.Max)
}

func hostLine(h load.Host) string {
	mem := "memory unknown"
	if h.MemoryBytes > 0 {
		mem = fmt.Sprintf("%.1f GiB memory", float64(h.MemoryBytes)/(1<<30))
	}
	vm := "unknown"
	if h.DockerInVM != nil {
		vm = map[bool]string{true: "yes", false: "no"}[*h.DockerInVM]
	}
	return fmt.Sprintf("%s, %d logical CPUs, %s, Docker in a VM: %s", h.CPU, h.Cores, mem, vm)
}

// WriteLoadTerminal prints a load report: the host and workload, then for each
// profile and concurrency the direct and gateway phases and what the gateway
// added. There is no total and no grade.
func WriteLoadTerminal(w io.Writer, l load.Report, secrets ...string) error {
	r := RedactLoad(&l, secrets)
	var b strings.Builder
	fmt.Fprintf(&b, "aegis-bench load: %s\n", r.Target)
	fmt.Fprintf(&b, "host: %s\n", hostLine(r.Host))
	fmt.Fprintf(&b, "workload: %s; warm-up %s, measured %s for each phase\n", r.Workload, r.Warmup, r.Duration)
	for _, p := range r.Profiles {
		fmt.Fprintf(&b, "\nprofile %s (config %s): %s\n", p.Profile, p.Config.Hash, p.WhatIsOn)
		tw := tabwriter.NewWriter(&b, 2, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "conc\tpath\tsamples\tp50\tp90\tp99\tmax\tadded p50\tadded p99\tcalls/s\terrors\tcpu\tmemory")
		for _, pt := range p.Points {
			for _, side := range []struct {
				name string
				ph   load.Phase
			}{{"direct", pt.Direct}, {"gateway", pt.Gateway}} {
				added50, added99, cpu, mem := "-", "-", "-", "-"
				if side.name == "gateway" {
					added50, added99 = formatDuration(pt.AddedP50), addedP99Text(r.AddedP99Goal, pt.AddedP99)
					cpu, mem = usageText(true, false, side.ph), usageText(false, true, side.ph)
				}
				fmt.Fprintf(tw, "%d\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%.1f\t%.1f%%\t%s\t%s\n", pt.Concurrency, side.name,
					side.ph.Samples, formatDuration(side.ph.P50), formatDuration(side.ph.P90), formatDuration(side.ph.P99),
					formatDuration(side.ph.Max), added50, added99, side.ph.Throughput, side.ph.ErrorRate()*100, cpu, mem)
			}
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		for _, pt := range p.Points {
			for _, ph := range []struct {
				name string
				p    load.Phase
			}{{"direct", pt.Direct}, {"gateway", pt.Gateway}} {
				if ph.p.ErrorSample != "" {
					fmt.Fprintf(&b, "  concurrency %d, %s: first error: %s\n", pt.Concurrency, ph.name, sanitize(ph.p.ErrorSample))
				}
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
