// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"sort"

	"github.com/SoniAnirudh/aegis-bench/internal/load"
)

type speedView struct {
	Anchor, Headline, Caveat string
	Rows                     []speedRow
	Tech                     []kv
	Profiles                 []loadProfileView
}

type speedRow struct{ Callers, Typical, Slowest, PerSecond, Failed string }

type loadProfileView struct {
	Profile, WhatIsOn, Hash string
	Rows                    []loadRowView
}

type loadRowView struct {
	Concurrency, Path, Samples     string
	P50, P90, P99, Max             string
	AddedP50, AddedP99, Throughput string
	ErrorRate, CPU, Memory         string
}

func buildLoad(r *load.Report, anchor string) speedView {
	name := gatewayName(r.Target, displayNameOf(r.Run))
	// The goal comes from the manifest; it is shown beside the measurement and
	// said met or missed, and nothing else judges it.
	hasGoal := r.AddedP99Goal > 0
	v := speedView{Anchor: anchor}

	// The measured profile is the one the run was made for.
	var measured *load.ProfileResult
	for i := range r.Profiles {
		if r.Run != nil && r.Profiles[i].Profile == r.Run.Config.Profile {
			measured = &r.Profiles[i]
		}
	}
	if measured == nil && len(r.Profiles) > 0 {
		measured = &r.Profiles[0]
	}
	if measured != nil && len(measured.Points) > 0 {
		pts := append([]load.Point{}, measured.Points...)
		sort.Slice(pts, func(i, j int) bool { return pts[i].Concurrency < pts[j].Concurrency })
		mid := pts[(len(pts)-1)/2]
		v.Headline = fmt.Sprintf("With %s at once, %s added %s to a typical call and %s to the slowest 1 in 100 calls.",
			count(mid.Concurrency, "caller", "callers"), name, plainMS(mid.AddedP50), plainMS(mid.AddedP99))
		if hasGoal {
			verdict := "missed"
			if mid.AddedP99 <= r.AddedP99Goal {
				verdict = "met"
			}
			v.Headline += fmt.Sprintf(" %s's goal is %s or less, and it %s it.", name, goalMS(r.AddedP99Goal), verdict)
		}
		for _, pt := range pts {
			slow := signedMS(pt.AddedP99)
			if hasGoal {
				slow += " (goal ≤ " + goalMS(r.AddedP99Goal) + ")"
			}
			failed := "none"
			if pt.Gateway.Errors > 0 {
				failed = fmt.Sprintf("%.2f%%", pt.Gateway.ErrorRate()*100)
			}
			v.Rows = append(v.Rows, speedRow{Callers: fmt.Sprint(pt.Concurrency), Typical: signedMS(pt.AddedP50), Slowest: slow,
				PerSecond: withCommas(pt.Gateway.Throughput), Failed: failed})
		}
	}
	cpu := r.Host.CPU
	if cpu == "" || cpu == "unknown" {
		cpu = "this machine (CPU model unknown)"
	}
	v.Caveat = "Measured on " + cpu
	if r.Host.DockerInVM != nil && *r.Host.DockerInVM {
		v.Caveat += ", with Docker running inside a virtual machine, which adds its own delay"
	}
	v.Caveat += ". Treat these as rough figures, not exact ones."

	// Technical details: the raw numbers.
	if r.Run != nil {
		v.Tech = append(v.Tech, kv{"Run ID", r.Run.RunID})
	}
	v.Tech = append(v.Tech, kv{"Hardware", hostLine(r.Host)})
	if r.Host.DockerOS != "" {
		v.Tech = append(v.Tech, kv{"Docker", r.Host.DockerOS})
	}
	v.Tech = append(v.Tech, kv{"Workload", r.Workload},
		kv{"Warm-up", r.Warmup.String() + " for each phase, never counted"},
		kv{"Measured", r.Duration.String() + " for each phase"})
	for _, p := range r.Profiles {
		pv := loadProfileView{Profile: p.Profile, WhatIsOn: p.WhatIsOn, Hash: p.Config.Hash}
		for _, pt := range p.Points {
			row := func(path string, ph load.Phase) loadRowView {
				return loadRowView{Concurrency: fmt.Sprint(pt.Concurrency), Path: path, Samples: fmt.Sprint(ph.Samples),
					P50: formatDuration(ph.P50), P90: formatDuration(ph.P90), P99: formatDuration(ph.P99), Max: formatDuration(ph.Max),
					AddedP50: "—", AddedP99: "—", Throughput: fmt.Sprintf("%.1f", ph.Throughput),
					ErrorRate: fmt.Sprintf("%.2f%%", ph.ErrorRate()*100), CPU: "not sampled", Memory: "not sampled"}
			}
			d, g := row("direct", pt.Direct), row("gateway", pt.Gateway)
			g.AddedP50, g.AddedP99 = formatDuration(pt.AddedP50), addedP99Text(r.AddedP99Goal, pt.AddedP99)
			g.CPU, g.Memory = usageText(true, false, pt.Gateway), usageText(false, true, pt.Gateway)
			pv.Rows = append(pv.Rows, d, g)
		}
		v.Profiles = append(v.Profiles, pv)
	}
	return v
}
